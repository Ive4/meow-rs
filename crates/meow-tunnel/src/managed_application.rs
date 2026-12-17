//! Routing entry for a native, authenticated desktop capture adapter.

use crate::{Tunnel, TunnelInner};
use meow_common::flow_diagnostics::private_routing;
use meow_common::{canonical_socket_addr, ConnType, Metadata, Network, ProxyPacketConn};
use std::future::Future;
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use tokio::time::{sleep_until, Instant};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[cfg(test)]
thread_local! {
    static BEFORE_PUBLICATION_LOCK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Original endpoints and image attested by the native adapter before Fake-IP
/// processing. Missing ownership is allowed only for an all-apps lease.
pub struct CapturedFlow {
    pub generation: Uuid,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub image_path: Option<String>,
}

pub(crate) struct Lease {
    generation: Uuid,
    deadline: Instant,
    require_image: bool,
    closed: CancellationToken,
}

impl Lease {
    fn live(&self) -> bool {
        !self.closed.is_cancelled() && Instant::now() < self.deadline
    }

    fn revoke(&self, tunnel: &Tunnel) {
        // Serialize transport shutdown and explicit revocation with activation.
        let _publication = tunnel.inner().managed_application.lock();
        self.closed.cancel();
    }

    async fn closed(&self) {
        tokio::select! {
            () = self.closed.cancelled() => {},
            () = sleep_until(self.deadline) => {},
        }
    }

    async fn run<F: Future>(&self, flow: F) -> Option<F::Output> {
        tokio::select! {
            biased;
            () = self.closed() => None,
            result = flow => Some(result),
        }
    }
}

/// Opaque handle held by the one private transport authenticated by the
/// native owner. The owner ties this handle to the OS-authorized endpoint
/// and drops it on transport failure.
pub struct AuthorizedApplicationTransport {
    tunnel: Tunnel,
    lease: Arc<Lease>,
}

impl Drop for AuthorizedApplicationTransport {
    fn drop(&mut self) {
        self.lease.revoke(&self.tunnel);
    }
}

/// Owner-held, one-use entry for a single capture attempt. Publish it only
/// to code handling the private native adapter channel for this core.
pub struct ManagedApplicationIngress {
    tunnel: Tunnel,
    lease: Arc<Lease>,
    attempted: bool,
}

impl ManagedApplicationIngress {
    /// Mint authority for exactly one adapter transport. The embedder passes
    /// the Task 1 lease ID and a deadline scoped to the live capture session.
    /// This call only reserves authority, without admitting traffic.
    pub fn prepare(
        tunnel: &Tunnel,
        generation: Uuid,
        deadline: Instant,
        require_image: bool,
    ) -> (Self, AuthorizedApplicationTransport) {
        let lease = Arc::new(Lease {
            generation,
            deadline,
            require_image,
            closed: CancellationToken::new(),
        });
        let transport = AuthorizedApplicationTransport {
            tunnel: tunnel.clone(),
            lease: Arc::clone(&lease),
        };
        (
            Self {
                tunnel: tunnel.clone(),
                lease,
                attempted: false,
            },
            transport,
        )
    }

    /// Admit the prepared transport once, with one live owner per tunnel.
    pub fn activate(&mut self) -> io::Result<()> {
        if std::mem::replace(&mut self.attempted, true) || self.lease.generation.is_nil() {
            return Err(denied());
        }
        #[cfg(test)]
        if let Some(hook) = BEFORE_PUBLICATION_LOCK.with_borrow_mut(Option::take) {
            hook();
        }
        let mut active = self.tunnel.inner().managed_application.lock();
        if active.upgrade().is_some_and(|owner| owner.live()) || !self.lease.live() {
            self.lease.closed.cancel();
            return Err(denied());
        }
        *active = Arc::downgrade(&self.lease);
        Ok(())
    }

    /// Fence this adapter and cancel its pending dials and admitted relays.
    pub fn revoke(&self) {
        self.lease.revoke(&self.tunnel);
    }
}

impl Drop for ManagedApplicationIngress {
    fn drop(&mut self) {
        self.revoke();
    }
}

impl AuthorizedApplicationTransport {
    /// Check whether this adapter's transport may accept a new captured flow.
    pub fn is_live(&self) -> bool {
        let active = self.tunnel.inner().managed_application.lock();
        std::ptr::eq(active.as_ptr(), Arc::as_ptr(&self.lease)) && self.lease.live()
    }

    /// Wait for the native owner, adapter shutdown, or lease expiry.
    pub async fn closed(&self) {
        self.lease.closed().await;
    }

    pub async fn relay_tcp<S>(&self, flow: CapturedFlow, mut stream: S) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (metadata, image) = self.admit(flow, Network::Tcp)?;
        let inner = self.tunnel.inner();
        // Box the inner relay future so its debug state machine does not
        // exhaust Tokio's default 2 MiB worker/test thread stack.
        let result = Box::pin(
            self.lease
                .run(private_routing(crate::tcp::route_application_tcp(
                    inner,
                    &mut stream,
                    metadata,
                    image,
                ))),
        )
        .await;
        self.finish_flow(Network::Tcp, result)
    }

    /// Relay one UDP association on an authenticated, ordered flow stream.
    /// Each direction carries a big-endian u16 length followed by that many
    /// payload bytes. Replies use the original destination as their source,
    /// implicit in this flow stream. EOF closes the flow.
    pub async fn relay_udp<S>(&self, flow: CapturedFlow, stream: S) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let original_destination = flow.destination;
        let (metadata, image) = self.admit(flow, Network::Udp)?;
        let inner = self.tunnel.inner();
        let mut flush = inner.udp_flush_watch();
        let result = Box::pin(private_routing(async {
            // Keep ownership beyond the cancellable packet pumps. Once they
            // are gone, close the outbound and settle any writes it accepted.
            let mut relay = UdpRelay::default();
            let result = self
                .lease
                .run(async {
                    tokio::select! {
                        biased;
                        () = flush.flushed() => Err(io::Error::from(ErrorKind::ConnectionAborted)),
                        result = Box::pin(relay_udp(inner, metadata, image, original_destination, stream, &mut relay)) => result,
                    }
                })
                .await;
            relay.finish().await;
            result
        }))
        .await;
        self.finish_flow(Network::Udp, result)
    }

    // The routing boundary constructs these errors from a kind and a static
    // reason. Do not send raw adapters' or capture streams' errors here.
    fn finish_flow(&self, network: Network, result: Option<io::Result<()>>) -> io::Result<()> {
        let result = result.ok_or_else(denied)?;
        if let Err(error) = &result {
            tracing::warn!(
                "managed application {network:?} generation {}: {error} ({:?})",
                self.lease.generation,
                error.kind(),
            );
        }
        result
    }

    fn admit(
        &self,
        flow: CapturedFlow,
        network: Network,
    ) -> io::Result<(Metadata, Option<String>)> {
        if !self.is_live() || flow.generation != self.lease.generation {
            return Err(denied());
        }
        if !valid_endpoint(flow.source)
            || !valid_endpoint(flow.destination)
            || flow.source.ip().is_multicast()
            || flow.source.ip().to_canonical().is_ipv4()
                != flow.destination.ip().to_canonical().is_ipv4()
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "invalid original capture endpoints",
            ));
        }
        match flow.image_path.as_deref() {
            Some(path) if !valid_image_path(path) => {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "invalid captured image",
                ));
            }
            None if self.lease.require_image => return Err(denied()),
            _ => {}
        }
        let metadata = Metadata {
            network,
            conn_type: ConnType::ManagedApplication,
            src_ip: Some(flow.source.ip()),
            src_port: flow.source.port(),
            dst_ip: Some(flow.destination.ip()),
            dst_port: flow.destination.port(),
            ..Default::default()
        };
        Ok((metadata, flow.image_path))
    }
}

fn denied() -> io::Error {
    io::Error::new(
        ErrorKind::PermissionDenied,
        "inactive or unauthorized capture lease",
    )
}

fn valid_endpoint(endpoint: SocketAddr) -> bool {
    endpoint.port() != 0
        && !endpoint.ip().to_canonical().is_unspecified()
        // The normal routing metadata has no zone field. Reject addresses
        // whose scope would be lost when passed to a route or a dial.
        && !matches!(endpoint, SocketAddr::V6(addr) if addr.scope_id() != 0 || addr.ip().is_unicast_link_local())
}

fn valid_image_path(path: &str) -> bool {
    if path.chars().any(char::is_control) {
        return false;
    }
    if let Some(unc) = path.strip_prefix(r"\\") {
        let mut parts = unc.split('\\');
        return matches!(
            (parts.next(), parts.next(), parts.next_back()),
            (Some(server), Some(share), Some(image))
                if !server.is_empty() && !share.is_empty() && !image.is_empty()
        );
    }
    (path.starts_with('/') && !path.ends_with('/'))
        || matches!(path.as_bytes(), [drive, b':', b'\\' | b'/', rest @ ..]
            if drive.is_ascii_alphabetic() && !rest.is_empty() && !path.ends_with(['\\', '/']))
}

#[derive(Default)]
struct UdpRelay(Option<Box<dyn ProxyPacketConn>>);

impl UdpRelay {
    async fn finish(mut self) {
        if let Some(conn) = self.0.take() {
            let _ = conn.close();
            conn.writes_quiesced().await;
        }
    }
}

impl Drop for UdpRelay {
    fn drop(&mut self) {
        if let Some(conn) = &self.0 {
            let _ = conn.close();
        }
    }
}

async fn relay_udp<S>(
    inner: &TunnelInner,
    mut metadata: Metadata,
    image: Option<String>,
    original_destination: SocketAddr,
    stream: S,
    relay: &mut UdpRelay,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut inbound, mut replies) = tokio::io::split(stream);
    let mut outgoing = vec![0; usize::from(u16::MAX)];
    let first = tokio::time::timeout(
        crate::udp::DEFAULT_UDP_IDLE,
        read_packet(&mut inbound, &mut outgoing),
    )
    .await
    .map_err(|_| io::Error::new(ErrorKind::TimedOut, "UDP input timeout"))??;
    let Some(first) = first else {
        return Ok(());
    };
    let routing = inner.routing_view().with_application_image(image);
    let diagnostics = inner.udp_diagnostics();
    if !inner.prepare_udp_metadata(&routing, &mut metadata, &diagnostics) {
        return Err(io::Error::new(
            ErrorKind::AddrNotAvailable,
            "unmapped capture destination",
        ));
    }
    let hosts_override = diagnostics
        .observe(crate::udp_route::resolve_hosts_override(
            &routing,
            &mut metadata,
        ))
        .await
        .inspect_err(|_| inner.record_udp_route_failure(&metadata, None, &diagnostics))
        .map_err(|_| io::Error::new(ErrorKind::AddrNotAvailable, "UDP hosts override failed"))?;
    let target = diagnostics
        .observe(inner.resolve_proxy_lazy_on(&routing, &mut metadata))
        .await
        .ok_or_else(|| {
            inner.record_udp_route_failure(&metadata, None, &diagnostics);
            io::Error::new(ErrorKind::PermissionDenied, "no UDP route")
        })?;
    let (conn, destination) = crate::udp_route::dial(
        inner,
        &routing,
        &target,
        &mut metadata,
        Some(original_destination),
        hosts_override,
        &diagnostics,
    )
    .await
    .map_err(|error| io::Error::new(error.into_io_error("UDP dial").kind(), "UDP dial failed"))?;
    if !conn.supports_write_quiescence() {
        let _ = conn.close();
        return Err(io::Error::new(
            ErrorKind::Unsupported,
            "UDP outbound does not support write settlement",
        ));
    }
    let conn = relay.0.insert(conn);
    let local_source = conn
        .local_udp_reply_source(destination)
        .map(canonical_socket_addr);
    let expected_source = canonical_socket_addr(destination);
    drop(target);
    drop(routing);

    let (activity, mut updates) = watch::channel(Instant::now());
    let upstream = async {
        let mut len = first;
        loop {
            match conn.write_packet(&outgoing[..len], &destination).await {
                Ok(written) if written == len => {
                    activity.send_replace(Instant::now());
                }
                Err(error) if error.is_per_packet_payload_budget() => {}
                Err(error) => {
                    return Err(io::Error::new(
                        error.into_io_error("UDP write").kind(),
                        "UDP outbound write failed",
                    ))
                }
                Ok(_) => return Err(io::Error::new(ErrorKind::WriteZero, "partial UDP write")),
            }
            match read_packet(&mut inbound, &mut outgoing).await? {
                Some(next) => len = next,
                None => return Ok(()),
            }
        }
    };
    let downstream = async {
        let mut incoming = vec![0; usize::from(u16::MAX)];
        loop {
            let (n, source) = conn.read_packet(&mut incoming).await.map_err(|error| {
                io::Error::new(
                    error.into_io_error("UDP read").kind(),
                    "UDP outbound read failed",
                )
            })?;
            let source = canonical_socket_addr(source);
            // Local evidence includes DIRECT's bound peer or inbound alias.
            // A remotely resolved name can leave only its port comparable.
            let matches = match local_source {
                Some(expected) => source == expected,
                None if source.ip().is_unspecified() => {
                    // Domain replies can carry a wire port even when the
                    // adapter cannot report the source name as an IP.
                    source.port() == expected_source.port()
                }
                None if expected_source.ip().is_unspecified() => {
                    source.port() == expected_source.port()
                }
                None => source == expected_source,
            };
            if !matches {
                continue;
            }
            async {
                replies.write_u16(n as u16).await?;
                replies.write_all(&incoming[..n]).await?;
                replies.flush().await
            }
            .await
            .map_err(|error| io::Error::new(error.kind(), "UDP capture stream write failed"))?;
            activity.send_replace(Instant::now());
        }
    };
    let idle = async {
        loop {
            let deadline = *updates.borrow_and_update() + crate::udp::DEFAULT_UDP_IDLE;
            tokio::select! {
                biased;
                _ = updates.changed() => {}
                () = sleep_until(deadline) => break,
            }
        }
    };
    tokio::select! {
        () = idle => Ok(()),
        result = upstream => result,
        result = downstream => result,
    }
}

async fn read_packet(
    stream: &mut (impl AsyncRead + Unpin),
    buffer: &mut [u8],
) -> io::Result<Option<usize>> {
    read_packet_frame(stream, buffer)
        .await
        .map_err(|error| io::Error::new(error.kind(), "UDP capture stream read failed"))
}

async fn read_packet_frame(
    stream: &mut (impl AsyncRead + Unpin),
    buffer: &mut [u8],
) -> io::Result<Option<usize>> {
    let mut header = [0; 2];
    if stream.read(&mut header[..1]).await? == 0 {
        return Ok(None);
    }
    stream.read_exact(&mut header[1..]).await?;
    let len = usize::from(u16::from_be_bytes(header));
    stream.read_exact(&mut buffer[..len]).await?;
    Ok(Some(len))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn managed_application_ingress_rechecks_candidate_at_publication() {
        let tunnel = Tunnel::new(Arc::new(meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            true,
            true,
        )));
        let deadline = Instant::now() + Duration::from_secs(1);
        let (mut owner, _adapter) =
            ManagedApplicationIngress::prepare(&tunnel, Uuid::new_v4(), deadline, false);
        owner.activate().unwrap();
        owner.revoke();
        let prior = tunnel.inner().managed_application.lock().clone();

        let (mut candidate, transport) =
            ManagedApplicationIngress::prepare(&tunnel, Uuid::new_v4(), deadline, false);
        BEFORE_PUBLICATION_LOCK.with_borrow_mut(|hook| {
            *hook = Some(Box::new(move || drop(transport)));
        });
        let close_result = candidate.activate();

        let (mut candidate, _transport) =
            ManagedApplicationIngress::prepare(&tunnel, Uuid::new_v4(), deadline, false);
        BEFORE_PUBLICATION_LOCK.with_borrow_mut(|hook| {
            *hook = Some(Box::new(|| {
                // advance() moves the paused clock before yielding.
                let mut advance = std::pin::pin!(tokio::time::advance(Duration::from_secs(1)));
                let mut ctx = std::task::Context::from_waker(std::task::Waker::noop());
                let _ = advance.as_mut().poll(&mut ctx);
            }));
        });
        let expiry_result = candidate.activate();
        assert_eq!(Instant::now(), deadline);
        assert_eq!(
            close_result.unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            expiry_result.unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        assert!(prior.ptr_eq(&tunnel.inner().managed_application.lock()));
    }
}
