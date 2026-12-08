use super::transport::Wire;
use super::{proxy_error, write_address, RelayMode};
use crate::dialer::UdpTarget;
use meow_common::{MeowError, ProxyPacketConn, Result};
use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

const ASSOC_ID: u16 = 1;
const FIRST_PACKET_STREAM: u64 = 6;
const MAX_BYTES: usize = u16::MAX as usize;
const MAX_WIRE_BYTES: usize = MAX_BYTES + 29;
const MAX_PENDING_PACKETS: usize = 32;
const MAX_PENDING_STREAMS: usize = 64;
const FRAGMENT_TTL: Duration = Duration::from_secs(2);

type Datagram = (Vec<u8>, SocketAddr);

struct SendPacket {
    addr: SocketAddr,
    payload: Vec<u8>,
    result: oneshot::Sender<Result<usize>>,
}

pub(super) struct Udp {
    local: SocketAddr,
    tx: mpsc::Sender<SendPacket>,
    rx: Mutex<mpsc::Receiver<Datagram>>,
    closed: CancellationToken,
}

impl Udp {
    pub(super) fn start(
        mut wire: Wire,
        version: u8,
        relay: RelayMode,
        max_payload: usize,
        max_datagram: usize,
    ) -> Self {
        let local = wire.local;
        let (tx, outgoing) = mpsc::channel(16);
        let (incoming, rx) = mpsc::channel(16);
        let closed = CancellationToken::new();
        let cancel = closed.clone();
        tokio::spawn(async move {
            let mut session = Session {
                version,
                relay,
                max_payload,
                max_datagram,
                stream_id: FIRST_PACKET_STREAM,
                packet_id: 0,
                partial_streams: HashMap::new(),
                fragments: HashMap::new(),
            };
            tokio::select! {
                () = cancel.cancelled() => {}
                result = session.pump(&mut wire, outgoing, incoming) => {
                    if let Err(error) = result { tracing::debug!(%error, "TUIC UDP relay ended"); }
                }
            }
            cancel.cancel();
            wire.close().await;
        });
        Self {
            local,
            tx,
            rx: Mutex::new(rx),
            closed,
        }
    }
}

fn closed() -> MeowError {
    io::Error::new(io::ErrorKind::BrokenPipe, "TUIC UDP session closed").into()
}

#[async_trait::async_trait]
impl ProxyPacketConn for Udp {
    fn supports_write_quiescence(&self) -> bool {
        false
    }

    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let mut queue = self.rx.lock().await;
        let datagram = tokio::select! {
            biased;
            () = self.closed.cancelled() => None,
            packet = queue.recv() => packet,
        };
        let (packet, addr) = datagram.ok_or_else(closed)?;
        if packet.len() > buf.len() {
            return Err(MeowError::UdpPacketTooLarge {
                packet_len: packet.len(),
                buffer_len: buf.len(),
            });
        }
        buf[..packet.len()].copy_from_slice(&packet);
        Ok((packet.len(), addr))
    }

    async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> Result<usize> {
        if self.closed.is_cancelled() {
            return Err(closed());
        }
        if buf.len() > MAX_BYTES {
            return Err(proxy_error("UDP packet exceeds the protocol length field"));
        }
        let (result, written) = oneshot::channel();
        self.tx
            .send(SendPacket {
                addr: *addr,
                payload: buf.to_vec(),
                result,
            })
            .await
            .map_err(|_| closed())?;
        written.await.map_err(|_| closed())?
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.local)
    }

    fn close(&self) -> Result<()> {
        self.closed.cancel();
        Ok(())
    }

    fn is_closed(&self) -> bool {
        self.closed.is_cancelled()
    }
}

impl Drop for Udp {
    fn drop(&mut self) {
        self.closed.cancel();
    }
}

struct Session {
    version: u8,
    relay: RelayMode,
    max_payload: usize,
    max_datagram: usize,
    stream_id: u64,
    packet_id: u16,
    partial_streams: HashMap<u64, Vec<u8>>,
    fragments: HashMap<u16, Fragments>,
}

impl Session {
    async fn pump(
        &mut self,
        wire: &mut Wire,
        mut outgoing: mpsc::Receiver<SendPacket>,
        incoming: mpsc::Sender<Datagram>,
    ) -> Result<()> {
        let mut frame = vec![0; MAX_WIRE_BYTES];
        loop {
            while let Ok(size) = wire.quic.dgram_recv(&mut frame) {
                self.receive_frame(&incoming, &frame[..size]);
            }
            self.receive_streams(wire, &incoming, &mut frame)?;
            wire.flush().await?;
            tokio::select! {
                event = wire.receive() => event?,
                packet = outgoing.recv() => {
                    let Some(packet) = packet else { return Ok(()) };
                    let result = self.send(wire, packet.addr, &packet.payload).await;
                    let _ = packet.result.send(result);
                    wire.check_open()?;
                }
            }
        }
    }

    async fn send(&mut self, wire: &mut Wire, addr: SocketAddr, payload: &[u8]) -> Result<usize> {
        let mut address = Vec::new();
        write_address(&mut address, &UdpTarget::Addr(addr))?;
        let packet_id = self.packet_id;
        self.packet_id = self.packet_id.wrapping_add(1);
        if self.relay == RelayMode::Quic {
            let stream_id = self.stream_id;
            self.stream_id += 4;
            let frame = encode(self.version, packet_id, &address, payload, 1, 0);
            if let Err(error) = wire.write_stream(stream_id, &frame, true).await {
                let _ = wire
                    .quic
                    .stream_shutdown(stream_id, quiche::Shutdown::Write, 0);
                return Err(error);
            }
        } else {
            let limit = wire
                .quic
                .dgram_max_writable_len()
                .ok_or_else(|| proxy_error("peer did not enable QUIC datagrams"))?
                .min(self.max_datagram);
            let overhead = if self.version == 4 { 8 } else { 10 };
            let first = payload_limit(limit, overhead + address.len(), self.max_payload)?;
            if self.version == 4 && payload.len() > first {
                return Err(proxy_error(
                    "v4 native UDP packet exceeds the datagram limit",
                ));
            }
            let continuation = payload_limit(limit, overhead + 1, self.max_payload)?;
            let first_len = first.min(payload.len());
            let (first, rest) = payload.split_at(first_len);
            let total = u8::try_from(1 + rest.len().div_ceil(continuation))
                .map_err(|_| proxy_error("UDP packet needs more than 255 fragments"))?;
            let frame = encode(self.version, packet_id, &address, first, total, 0);
            send_datagram(wire, &frame).await?;
            for (id, fragment) in (1..total).zip(rest.chunks(continuation)) {
                let frame = encode(self.version, packet_id, &[0xff], fragment, total, id);
                send_datagram(wire, &frame).await?;
            }
        }
        Ok(payload.len())
    }

    fn receive_frame(&mut self, incoming: &mpsc::Sender<Datagram>, frame: &[u8]) {
        let Some(piece) = decode(self.version, frame) else {
            return;
        };
        let packet = if piece.total == 1 {
            piece.source.map(|addr| (piece.data.to_vec(), addr))
        } else {
            self.reassemble(&piece)
        };
        if let Some(packet) = packet {
            let _ = incoming.try_send(packet);
        }
    }

    fn receive_streams(
        &mut self,
        wire: &mut Wire,
        incoming: &mpsc::Sender<Datagram>,
        buf: &mut [u8],
    ) -> Result<()> {
        // Server-initiated unidirectional streams carry one packet and a FIN.
        let streams: Vec<_> = wire.quic.readable().filter(|id| id % 4 == 3).collect();
        for id in streams {
            let (size, fin) = match wire.quic.stream_recv(id, buf) {
                Ok(value) => value,
                Err(quiche::Error::Done) => continue,
                Err(quiche::Error::StreamReset(_)) => {
                    self.partial_streams.remove(&id);
                    continue;
                }
                Err(error) => return Err(proxy_error(error)),
            };
            if fin && !self.partial_streams.contains_key(&id) {
                self.receive_frame(incoming, &buf[..size]);
                continue;
            }
            if self.partial_streams.len() >= MAX_PENDING_STREAMS
                && !self.partial_streams.contains_key(&id)
            {
                let _ = wire.quic.stream_shutdown(id, quiche::Shutdown::Read, 0);
                continue;
            }
            let pending = self.partial_streams.entry(id).or_default();
            if pending.len() + size > MAX_WIRE_BYTES {
                self.partial_streams.remove(&id);
                let _ = wire.quic.stream_shutdown(id, quiche::Shutdown::Read, 0);
                continue;
            }
            pending.extend_from_slice(&buf[..size]);
            if fin {
                if let Some(packet) = self.partial_streams.remove(&id) {
                    self.receive_frame(incoming, &packet);
                }
            }
        }
        Ok(())
    }

    fn reassemble(&mut self, piece: &Fragment<'_>) -> Option<Datagram> {
        let now = Instant::now();
        self.fragments
            .retain(|_, flow| now.duration_since(flow.started) < FRAGMENT_TTL);
        if self.fragments.len() >= MAX_PENDING_PACKETS && !self.fragments.contains_key(&piece.id) {
            return None;
        }
        let flow = self.fragments.entry(piece.id).or_insert_with(|| Fragments {
            started: now,
            source: None,
            bytes: 0,
            left: piece.total,
            parts: vec![None; usize::from(piece.total)],
        });
        if usize::from(piece.total) != flow.parts.len() || flow.bytes + piece.data.len() > MAX_BYTES
        {
            self.fragments.remove(&piece.id);
            return None;
        }
        let slot = &mut flow.parts[usize::from(piece.index)];
        if slot.is_some() {
            return None;
        }
        *slot = Some(piece.data.to_vec());
        flow.bytes += piece.data.len();
        flow.left -= 1;
        if piece.source.is_some() {
            flow.source = piece.source;
        }
        if flow.left != 0 {
            return None;
        }
        let flow = self.fragments.remove(&piece.id)?;
        let mut payload = Vec::with_capacity(flow.bytes);
        for part in flow.parts {
            payload.extend(part?);
        }
        Some((payload, flow.source?))
    }
}

async fn send_datagram(wire: &mut Wire, frame: &[u8]) -> Result<()> {
    match wire.quic.dgram_send(frame) {
        Ok(()) => {}
        Err(quiche::Error::Done) => {
            wire.flush().await?;
            wire.quic.dgram_send(frame).map_err(proxy_error)?;
        }
        Err(error) => return Err(proxy_error(error)),
    }
    wire.flush().await
}

fn encode(
    version: u8,
    packet_id: u16,
    address: &[u8],
    payload: &[u8],
    total: u8,
    index: u8,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(10 + address.len() + payload.len());
    buf.extend_from_slice(&[version, 2]);
    if version == 4 {
        buf.extend_from_slice(&u32::from(ASSOC_ID).to_be_bytes());
    } else {
        buf.extend_from_slice(&ASSOC_ID.to_be_bytes());
        buf.extend_from_slice(&packet_id.to_be_bytes());
        buf.extend_from_slice(&[total, index]);
    }
    buf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    buf.extend_from_slice(address);
    buf.extend_from_slice(payload);
    buf
}

fn payload_limit(frame: usize, overhead: usize, maximum: usize) -> Result<usize> {
    frame
        .checked_sub(overhead)
        .map(|size| size.min(maximum))
        .filter(|size| *size > 0)
        .ok_or_else(|| proxy_error("QUIC datagram limit is too small for a TUIC packet"))
}

struct Fragment<'a> {
    id: u16,
    total: u8,
    index: u8,
    source: Option<SocketAddr>,
    data: &'a [u8],
}

struct Fragments {
    started: Instant,
    source: Option<SocketAddr>,
    bytes: usize,
    left: u8,
    parts: Vec<Option<Vec<u8>>>,
}

fn decode(version: u8, frame: &[u8]) -> Option<Fragment<'_>> {
    let frame = frame.strip_prefix(&[version, 2])?;
    let (id, total, index, frame) = if version == 4 {
        (
            0,
            1,
            0,
            frame.strip_prefix(&u32::from(ASSOC_ID).to_be_bytes())?,
        )
    } else {
        let frame = frame.strip_prefix(&ASSOC_ID.to_be_bytes())?;
        let ([hi, lo, total, index], frame) = frame.split_first_chunk::<4>()?;
        (u16::from_be_bytes([*hi, *lo]), *total, *index, frame)
    };
    if index >= total {
        return None;
    }
    let (len, frame) = frame.split_first_chunk::<2>()?;
    let (kind, frame) = frame.split_first()?;
    let (source, data) = match (*kind, index) {
        (1, 0) => {
            let (ip, frame) = frame.split_first_chunk::<4>()?;
            let (port, data) = frame.split_first_chunk::<2>()?;
            (
                Some(SocketAddr::from((
                    Ipv4Addr::from(*ip),
                    u16::from_be_bytes(*port),
                ))),
                data,
            )
        }
        (2, 0) => {
            let (ip, frame) = frame.split_first_chunk::<16>()?;
            let (port, data) = frame.split_first_chunk::<2>()?;
            (
                Some(meow_common::canonical_socket_addr(SocketAddr::from((
                    Ipv6Addr::from(*ip),
                    u16::from_be_bytes(*port),
                )))),
                data,
            )
        }
        (0xff, 1..) if version == 5 => (None, frame),
        _ => return None,
    };
    if usize::from(u16::from_be_bytes(*len)) != data.len() {
        return None;
    }
    Some(Fragment {
        id,
        total,
        index,
        source,
        data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_v5_packet_headers() {
        let addr = [1, 127, 0, 0, 1, 0, 53];
        let valid = encode(5, 12, &addr, b"data", 1, 0);
        assert_eq!(decode(5, &valid).unwrap().data, b"data");
        assert!(decode(4, &valid).is_none());
        assert!(decode(5, &valid[..valid.len() - 1]).is_none());
        assert!(decode(5, &encode(5, 12, &addr, b"data", 0, 0)).is_none());
        assert!(decode(5, &encode(5, 12, &addr, b"data", 2, 1)).is_none());
        assert!(decode(5, &encode(5, 12, &[0xff], b"data", 2, 0)).is_none());
    }

    #[test]
    fn reassembles_interleaved_fragments_once_in_packet_order() {
        let mut session = Session {
            version: 5,
            relay: RelayMode::Native,
            max_payload: 1200,
            max_datagram: 1252,
            stream_id: FIRST_PACKET_STREAM,
            packet_id: 0,
            partial_streams: HashMap::new(),
            fragments: HashMap::new(),
        };
        let (tx, mut rx) = mpsc::channel(4);
        let addr = [1, 127, 0, 0, 1, 0, 53];
        for (id, index, data) in [
            (10, 1, b"bb"),
            (11, 0, b"xx"),
            (10, 1, b"bb"),
            (10, 0, b"aa"),
            (11, 1, b"yy"),
        ] {
            let source: &[u8] = if index == 0 { &addr } else { &[0xff] };
            session.receive_frame(&tx, &encode(5, id, source, data, 2, index));
        }
        assert_eq!(
            rx.try_recv().unwrap(),
            (b"aabb".to_vec(), "127.0.0.1:53".parse().unwrap())
        );
        assert_eq!(
            rx.try_recv().unwrap(),
            (b"xxyy".to_vec(), "127.0.0.1:53".parse().unwrap())
        );
        assert!(rx.try_recv().is_err());
        assert!(session.fragments.is_empty());
    }
}
