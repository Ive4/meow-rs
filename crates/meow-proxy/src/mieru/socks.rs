use super::session::Pipe;
use crate::dialer::UdpTarget;
use bytes::{Buf, Bytes, BytesMut};
use meow_common::{MeowError, ProxyPacketConn, Result};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

pub(super) fn request(command: u8, target: &UdpTarget) -> io::Result<Vec<u8>> {
    let mut packet = vec![5, command, 0];
    encode_address(&mut packet, target)?;
    Ok(packet)
}

fn encode_address(packet: &mut Vec<u8>, target: &UdpTarget) -> io::Result<()> {
    match target {
        UdpTarget::Addr(addr) => match addr.ip() {
            IpAddr::V4(ip) => {
                packet.push(1);
                packet.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                packet.push(4);
                packet.extend_from_slice(&ip.octets());
            }
        },
        UdpTarget::Name { host, .. } => {
            let length = u8::try_from(host.len())
                .ok()
                .filter(|length| *length != 0)
                .ok_or_else(|| invalid("invalid Mieru destination host length"))?;
            packet.extend_from_slice(&[3, length]);
            packet.extend_from_slice(host.as_bytes());
        }
    }
    packet.extend_from_slice(&target.port().to_be_bytes());
    Ok(())
}

fn decode_datagram(packet: &[u8]) -> io::Result<(SocketAddr, &[u8])> {
    if !packet.starts_with(&[0, 0, 0]) {
        return Err(invalid("invalid Mieru UDP header"));
    }
    let (ip, end) = match packet.get(3) {
        Some(1) if packet.len() >= 10 => (
            IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[4..8]).unwrap())),
            10,
        ),
        Some(4) if packet.len() >= 22 => (
            IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[4..20]).unwrap(),
            )),
            22,
        ),
        _ => return Err(invalid("invalid Mieru UDP source address")),
    };
    let port = u16::from_be_bytes([packet[end - 2], packet[end - 1]]);
    Ok((SocketAddr::new(ip, port), &packet[end..]))
}

pub(super) struct Relay {
    read: Mutex<PacketReader>,
    write: Mutex<PacketWriter>,
    stop: CancellationToken,
    local: SocketAddr,
}

impl Relay {
    pub(super) fn new(pipe: Pipe, local: SocketAddr) -> Self {
        let stop = pipe.stop_token();
        let (read, write) = tokio::io::split(pipe);
        Self {
            read: Mutex::new(PacketReader {
                io: read,
                buffer: BytesMut::with_capacity(4096),
            }),
            write: Mutex::new(PacketWriter {
                io: write,
                frame: Bytes::new(),
            }),
            stop,
            local,
        }
    }
}

#[async_trait::async_trait]
impl ProxyPacketConn for Relay {
    fn supports_write_quiescence(&self) -> bool {
        false
    }

    async fn read_packet(&self, output: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let mut read = self.read.lock().await;
        let packet = tokio::select! {
            () = self.stop.cancelled() => return Err(closed().into()),
            packet = read.packet() => packet?,
        };
        let (source, payload) = decode_datagram(&packet)?;
        if payload.len() > output.len() {
            return Err(MeowError::UdpPacketTooLarge {
                packet_len: payload.len(),
                buffer_len: output.len(),
            });
        }
        output[..payload.len()].copy_from_slice(payload);
        Ok((payload.len(), source))
    }

    async fn write_packet(&self, payload: &[u8], destination: &SocketAddr) -> Result<usize> {
        if payload.len() > u16::MAX as usize {
            return Err(invalid("Mieru UDP packet is too large").into());
        }
        // One prefix byte and two length bytes surround the SOCKS datagram.
        let mut packet = vec![0; 6];
        encode_address(&mut packet, &UdpTarget::Addr(*destination))?;
        let length = u16::try_from(packet.len() - 3 + payload.len())
            .map_err(|_| invalid("Mieru UDP packet is too large"))?;
        packet[1..3].copy_from_slice(&length.to_be_bytes());
        packet.extend_from_slice(payload);
        packet.push(0xff);
        let mut write = self.write.lock().await;
        tokio::select! {
            () = self.stop.cancelled() => return Err(closed().into()),
            result = async {
                write.flush().await?;
                write.frame = Bytes::from(packet);
                write.flush().await
            } => result?,
        }
        Ok(payload.len())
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

struct PacketReader {
    io: ReadHalf<Pipe>,
    buffer: BytesMut,
}

impl PacketReader {
    async fn packet(&mut self) -> io::Result<Bytes> {
        loop {
            if self.buffer.len() >= 3 {
                if self.buffer[0] != 0 {
                    return Err(invalid("invalid Mieru packet prefix"));
                }
                let len = usize::from(u16::from_be_bytes([self.buffer[1], self.buffer[2]]));
                let size = len + 4;
                if self.buffer.len() >= size {
                    let mut packet = self.buffer.split_to(size);
                    if packet[size - 1] != 0xff {
                        return Err(invalid("invalid Mieru packet suffix"));
                    }
                    packet.advance(3);
                    packet.truncate(len);
                    return Ok(packet.freeze());
                }
            }
            if self.io.read_buf(&mut self.buffer).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }
}

struct PacketWriter {
    io: WriteHalf<Pipe>,
    frame: Bytes,
}

impl PacketWriter {
    async fn flush(&mut self) -> io::Result<()> {
        self.io.write_all_buf(&mut self.frame).await
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "Mieru UDP association closed")
}
