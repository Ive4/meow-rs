use super::protocol::{FLOW_STREAM, MAX_HOST};
use super::proxy_error;
use crate::quic_wire::Wire;
use bytes::{Buf, BufMut};
use meow_common::{MeowError, ProxyPacketConn, Result};
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

const MAX_PAYLOAD: usize = u16::MAX as usize;
const MAX_PARTIAL: usize = 32;
const PARTIAL_TTL: Duration = Duration::from_secs(2);
const HEADER_LEN: usize = 14;
type Packet = (Vec<u8>, SocketAddr);

struct Outbound {
    host: String,
    port: u16,
    data: Vec<u8>,
    sent: oneshot::Sender<Result<usize>>,
}

pub(super) struct UdpRelay {
    local: SocketAddr,
    target: Option<(String, u16)>,
    send: mpsc::Sender<Outbound>,
    receive: Mutex<mpsc::Receiver<Packet>>,
    stop: CancellationToken,
}

impl UdpRelay {
    pub(super) fn start(mut wire: Wire, id: u32, target: Option<(String, u16)>) -> Self {
        let local = wire.local;
        let (send, outgoing) = mpsc::channel(16);
        let (incoming, receive) = mpsc::channel(16);
        let stop = CancellationToken::new();
        let cancel = stop.clone();
        tokio::spawn(async move {
            let mut relay = Session {
                id,
                next_message: 0,
                partial: HashMap::new(),
            };
            tokio::select! {
                () = cancel.cancelled() => {}
                result = relay.run(&mut wire, outgoing, incoming) => {
                    if let Err(error) = result {
                        tracing::debug!(%error, "Hysteria UDP relay ended");
                    }
                }
            }
            cancel.cancel();
            wire.close().await;
        });
        Self {
            local,
            target,
            send,
            receive: Mutex::new(receive),
            stop,
        }
    }
}

fn closed() -> MeowError {
    io::Error::new(io::ErrorKind::BrokenPipe, "Hysteria UDP session closed").into()
}

#[async_trait::async_trait]
impl ProxyPacketConn for UdpRelay {
    fn supports_write_quiescence(&self) -> bool {
        false
    }

    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let mut receive = self.receive.lock().await;
        let packet = tokio::select! {
            biased;
            () = self.stop.cancelled() => None,
            packet = receive.recv() => packet,
        };
        let (data, source) = packet.ok_or_else(closed)?;
        if data.len() > buf.len() {
            return Err(MeowError::UdpPacketTooLarge {
                packet_len: data.len(),
                buffer_len: buf.len(),
            });
        }
        buf[..data.len()].copy_from_slice(&data);
        Ok((data.len(), source))
    }

    async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> Result<usize> {
        if self.stop.is_cancelled() {
            return Err(closed());
        }
        let (host, port) = self
            .target
            .clone()
            .unwrap_or_else(|| (addr.ip().to_string(), addr.port()));
        if buf.len() > MAX_PAYLOAD || host.is_empty() || host.len() > MAX_HOST || port == 0 {
            return Err(proxy_error("invalid UDP destination or payload length"));
        }
        let (sent, result) = oneshot::channel();
        self.send
            .send(Outbound {
                host,
                port,
                data: buf.to_vec(),
                sent,
            })
            .await
            .map_err(|_| closed())?;
        result.await.map_err(|_| closed())?
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.local)
    }

    fn close(&self) -> Result<()> {
        self.stop.cancel();
        Ok(())
    }

    fn is_closed(&self) -> bool {
        self.stop.is_cancelled()
    }
}

impl Drop for UdpRelay {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

struct Session {
    id: u32,
    next_message: u16,
    partial: HashMap<u16, PartialMessage>,
}

impl Session {
    async fn run(
        &mut self,
        wire: &mut Wire,
        mut outgoing: mpsc::Receiver<Outbound>,
        incoming: mpsc::Sender<Packet>,
    ) -> Result<()> {
        let mut payload = vec![0; MAX_PAYLOAD];
        loop {
            while let Ok(size) = wire.quic.dgram_recv(&mut payload) {
                let Some(fragment) = decode(self.id, &payload[..size]) else {
                    continue;
                };
                let packet = if fragment.count == 1 {
                    Some((fragment.data.to_vec(), fragment.source))
                } else {
                    self.reassemble(&fragment)
                };
                if let Some(packet) = packet {
                    let _ = incoming.try_send(packet);
                }
            }
            // The data stream is the association lease. The server closes
            // it when the relay ends, even though payload uses datagrams.
            if wire.quic.stream_finished(FLOW_STREAM) {
                return Ok(());
            }
            wire.flush().await?;
            tokio::select! {
                incoming = wire.receive() => incoming?,
                packet = outgoing.recv() => {
                    let Some(packet) = packet else { return Ok(()); };
                    let result = self.send(wire, &packet.host, packet.port, &packet.data).await;
                    let _ = packet.sent.send(result);
                    wire.check_open()?;
                }
            }
        }
    }

    async fn send(&mut self, wire: &mut Wire, host: &str, port: u16, data: &[u8]) -> Result<usize> {
        let budget = wire
            .quic
            .dgram_max_writable_len()
            .and_then(|n| n.checked_sub(HEADER_LEN + host.len()))
            .filter(|n| *n > 0)
            .ok_or_else(|| proxy_error("QUIC datagram budget too small"))?;
        let count = data.len().div_ceil(budget).max(1);
        let count = u8::try_from(count).map_err(|_| proxy_error("too many UDP fragments"))?;
        self.next_message = self.next_message.wrapping_add(1).max(1);
        let mut header = Vec::with_capacity(HEADER_LEN + host.len() - 4);
        header.put_u32(self.id);
        header.put_u16(host.len() as u16);
        header.extend_from_slice(host.as_bytes());
        header.put_u16(port);
        header.put_u16(if count > 1 { self.next_message } else { 0 });

        let mut packet = Vec::with_capacity(HEADER_LEN + host.len() + budget.min(data.len()));
        for index in 0..count {
            let offset = usize::from(index) * budget;
            let fragment = &data[offset..data.len().min(offset + budget)];
            packet.extend_from_slice(&header);
            packet.put_u8(index);
            packet.put_u8(count);
            packet.put_u16(fragment.len() as u16);
            packet.extend_from_slice(fragment);
            match wire.quic.dgram_send(&packet) {
                Ok(()) => {}
                Err(quiche::Error::Done) => {
                    wire.flush().await?;
                    wire.quic.dgram_send(&packet).map_err(proxy_error)?;
                }
                Err(err) => return Err(proxy_error(err)),
            }
            packet.clear();
        }
        wire.flush().await?;
        Ok(data.len())
    }

    fn reassemble(&mut self, fragment: &Fragment<'_>) -> Option<Packet> {
        let now = Instant::now();
        self.partial
            .retain(|_, value| now.duration_since(value.created) < PARTIAL_TTL);
        if self.partial.len() >= MAX_PARTIAL && !self.partial.contains_key(&fragment.message) {
            return None;
        }
        let pending = self
            .partial
            .entry(fragment.message)
            .or_insert_with(|| PartialMessage {
                created: now,
                source: fragment.source,
                parts: vec![None; usize::from(fragment.count)],
                remaining: fragment.count,
                bytes: 0,
            });
        if pending.source != fragment.source
            || pending.parts.len() != usize::from(fragment.count)
            || pending.bytes + fragment.data.len() > MAX_PAYLOAD
        {
            self.partial.remove(&fragment.message);
            return None;
        }
        let part = &mut pending.parts[usize::from(fragment.index)];
        if part.is_some() {
            return None;
        }
        *part = Some(fragment.data.to_vec());
        pending.bytes += fragment.data.len();
        pending.remaining -= 1;
        if pending.remaining != 0 {
            return None;
        }
        let pending = self.partial.remove(&fragment.message)?;
        let mut payload = Vec::with_capacity(pending.bytes);
        for part in pending.parts {
            payload.extend(part?);
        }
        Some((payload, pending.source))
    }
}

struct PartialMessage {
    created: Instant,
    source: SocketAddr,
    parts: Vec<Option<Vec<u8>>>,
    remaining: u8,
    bytes: usize,
}

struct Fragment<'a> {
    message: u16,
    index: u8,
    count: u8,
    source: SocketAddr,
    data: &'a [u8],
}

fn decode(id: u32, mut wire: &[u8]) -> Option<Fragment<'_>> {
    if wire.len() < HEADER_LEN || wire.get_u32() != id {
        return None;
    }
    let host_len = usize::from(wire.get_u16());
    if host_len == 0 || host_len > MAX_HOST || wire.len() < host_len + 8 {
        return None;
    }
    let (host, tail) = wire.split_at(host_len);
    wire = tail;
    let ip = std::str::from_utf8(host).ok()?.parse().ok()?;
    let port = wire.get_u16();
    let message = wire.get_u16();
    let index = wire.get_u8();
    let count = wire.get_u8();
    let length = usize::from(wire.get_u16());
    if port == 0 || index >= count || (count > 1 && message == 0) || wire.len() != length {
        return None;
    }
    Some(Fragment {
        message,
        index,
        count,
        source: SocketAddr::new(ip, port),
        data: wire,
    })
}
