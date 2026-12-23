//! Own the standalone daemon's ordinary TCP inbounds. Candidate sockets
//! are held separately until the config mutation is committed.

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use meow_common::{AuthConfig, LanAclSlot, TcpKeepaliveConfig};
use meow_config::{ListenerSpec, NamedListener};
use meow_listener::{ListenerTasks, MixedListener, SnifferRuntime};
use meow_tunnel::Tunnel;
use parking_lot::Mutex;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

#[derive(Clone)]
struct BoundListener {
    config: NamedListener,
    socket: Arc<TcpListener>,
    address: SocketAddr,
}

impl BoundListener {
    async fn bind(config: &NamedListener, address: SocketAddr) -> io::Result<Self> {
        let socket = TcpListener::bind(address).await.map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("listener '{}' bind {address}: {e}", config.name),
            )
        })?;
        #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
        if let Some(mark) = config.routing_mark {
            use std::os::fd::AsRawFd;
            meow_common::set_listener_socket_mark(socket.as_raw_fd(), mark).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("listener '{}' routing-mark {mark}: {e}", config.name),
                )
            })?;
        }
        Ok(Self {
            config: config.clone(),
            address: socket.local_addr()?,
            socket: Arc::new(socket),
        })
    }
}

struct RunningListener {
    bound: BoundListener,
    accept: Option<JoinHandle<()>>,
}

pub struct TcpListeners {
    tunnel: Tunnel,
    sniffer: Arc<SnifferRuntime>,
    auth: Arc<AuthConfig>,
    lan_acl_slot: LanAclSlot,
    keepalive: TcpKeepaliveConfig,
    tasks: ListenerTasks,
    running: Mutex<BTreeMap<String, RunningListener>>,
}

impl TcpListeners {
    pub fn new(
        tunnel: Tunnel,
        sniffer: Arc<SnifferRuntime>,
        auth: Arc<AuthConfig>,
        lan_acl_slot: LanAclSlot,
        keepalive: TcpKeepaliveConfig,
    ) -> Self {
        Self {
            tunnel,
            sniffer,
            auth,
            lan_acl_slot,
            keepalive,
            tasks: ListenerTasks::default(),
            running: Mutex::default(),
        }
    }

    pub fn manages(spec: &ListenerSpec) -> bool {
        matches!(
            spec,
            ListenerSpec::Mixed | ListenerSpec::Http | ListenerSpec::Socks5
        )
    }

    pub async fn start_initial(&self, config: &NamedListener) -> io::Result<()> {
        let bound = BoundListener::bind(config, bind_address(config)?).await?;
        let running = self.start(bound);
        self.running.lock().insert(config.name.clone(), running);
        Ok(())
    }

    fn start(&self, bound: BoundListener) -> RunningListener {
        let config = &bound.config;
        let listener = MixedListener::new(self.tunnel.clone(), bound.address, config.name.clone())
            .with_sniffer(Arc::clone(&self.sniffer))
            .with_auth(Arc::clone(&self.auth))
            .with_lan_acl_slot(Arc::clone(&self.lan_acl_slot))
            .with_client_acl(config.client_acl.clone())
            .with_max_connections(config.max_connections)
            .with_tcp_keepalive(self.keepalive)
            .with_route_override(config.route_override.clone())
            .with_routing_mark(config.routing_mark);
        let socket = Arc::clone(&bound.socket);
        let accept = self.tasks.spawn(async move {
            if let Err(err) = listener.accept_on(&socket).await {
                tracing::error!("TCP listener error: {err}");
            }
        });
        RunningListener {
            bound,
            accept: Some(accept),
        }
    }

    pub(crate) fn snapshot(&self) -> Vec<NamedListener> {
        self.running
            .lock()
            .values()
            .map(|running| {
                let mut config = running.bound.config.clone();
                config.port = running.bound.address.port();
                config
            })
            .collect()
    }

    /// Run under CONFIG_MUTATION. Binding needs no locks on the live
    /// sockets. Dropping a candidate releases every socket it opened.
    pub(crate) async fn prepare(
        self: &Arc<Self>,
        before: &[NamedListener],
        desired: &[NamedListener],
    ) -> io::Result<Option<TcpListenerUpdate>> {
        if self.tasks.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "listeners are shutting down",
            ));
        }
        let old: BTreeMap<_, _> = self
            .running
            .lock()
            .iter()
            .map(|(name, running)| (name.clone(), running.bound.clone()))
            .collect();
        let mut entries = BTreeMap::new();
        let mut changed = false;
        for config in desired.iter().filter(|l| Self::manages(&l.spec)) {
            // A socket skipped on startup must not prevent later route
            // reloads that keep its declaration unchanged.
            let running = old.get(&config.name);
            if running.is_none() && before.contains(config) {
                continue;
            }
            let address = bind_address(config)?;
            let reusable = running.filter(|bound| {
                (bound.config.port == config.port || bound.address.port() == config.port)
                    && bound.address.ip() == address.ip()
                    && bound.config.routing_mark == config.routing_mark
            });
            let bound = if let Some(old) = reusable {
                changed |= old.config != *config;
                BoundListener {
                    config: config.clone(),
                    ..old.clone()
                }
            } else {
                // Do not depend on an operating system's bind sharing rules.
                // A wildcard or marked-socket change may need the old socket
                // removed before the kernel can safely bind the replacement.
                if let Some(blocking) = old.values().find(|old| overlaps(old.address, address)) {
                    return Err(io::Error::new(io::ErrorKind::AddrInUse, format!(
                        "listener '{}' bind {address} overlaps running listener '{}' at {} and requires a restart",
                        config.name, blocking.config.name, blocking.address
                    )));
                }
                changed = true;
                BoundListener::bind(config, address).await?
            };
            entries.insert(config.name.clone(), bound);
        }
        Ok(
            (changed || entries.len() != old.len()).then(|| TcpListenerUpdate {
                runtime: Arc::clone(self),
                entries,
            }),
        )
    }

    /// Cancel both current acceptors and connections that outlived an
    /// earlier replacement. No config commit can start new work here.
    pub async fn shutdown(&self) {
        let _mutation = crate::routes::CONFIG_MUTATION.lock().await;
        self.tasks.shutdown().await;
        self.running.lock().clear();
    }
}

impl Drop for TcpListeners {
    fn drop(&mut self) {
        self.tasks.cancel();
    }
}

fn bind_address(config: &NamedListener) -> io::Result<SocketAddr> {
    let ip = config.listen.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "listener '{}' has invalid bind address '{}'",
                config.name, config.listen
            ),
        )
    })?;
    Ok(SocketAddr::new(ip, config.port))
}

fn overlaps(a: SocketAddr, b: SocketAddr) -> bool {
    a.port() == b.port() && (a.ip() == b.ip() || a.ip().is_unspecified() || b.ip().is_unspecified())
}

pub(crate) struct TcpListenerUpdate {
    runtime: Arc<TcpListeners>,
    entries: BTreeMap<String, BoundListener>,
}

impl TcpListenerUpdate {
    /// After admission is settled, stop any acceptors whose config moves.
    /// Hold their sockets until publication so a reused bind has no gap.
    /// The tracker continues to own every accepted connection.
    pub(crate) async fn stop_replaced(&self) {
        let retired = {
            let mut running = self.runtime.running.lock();
            let mut retired = Vec::new();
            for (name, entry) in running.iter_mut() {
                let keep = self
                    .entries
                    .get(name)
                    .is_some_and(|next| next.config == entry.bound.config);
                if !keep {
                    if let Some(task) = entry.accept.take() {
                        task.abort();
                        retired.push(task);
                    }
                }
            }
            retired
        };
        for task in retired {
            let _ = task.await;
        }
    }

    /// Called inside the document's write lock, after any route publish.
    pub(crate) fn publish(self) {
        let mut running = self.runtime.running.lock();
        let mut before = std::mem::take(&mut *running);
        *running = self
            .entries
            .into_iter()
            .map(|(name, bound)| {
                let current = before
                    .remove(&name)
                    .filter(|old| old.accept.is_some())
                    .unwrap_or_else(|| self.runtime.start(bound));
                (name, current)
            })
            .collect();
    }
}
