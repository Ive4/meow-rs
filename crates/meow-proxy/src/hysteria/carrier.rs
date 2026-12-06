use super::HysteriaTransport;
use meow_transport::datagram::SocketIo;
use sha2::{Digest, Sha256};
use std::io;
use std::net::SocketAddr;
use std::task::{ready, Context, Poll};
use tokio::io::ReadBuf;

const VIDEO_HEADER: usize = 13;
const SALT_LEN: usize = 16;

pub(super) fn overhead(mode: HysteriaTransport, obfs: bool) -> usize {
    video_overhead(mode) + if obfs { SALT_LEN } else { 0 }
}

fn video_overhead(mode: HysteriaTransport) -> usize {
    if mode == HysteriaTransport::WeChatVideo {
        VIDEO_HEADER
    } else {
        0
    }
}

pub(super) fn wrap(
    socket: Box<dyn SocketIo>,
    mode: HysteriaTransport,
    key: Option<&[u8]>,
) -> Box<dyn SocketIo> {
    if mode == HysteriaTransport::Udp && key.is_none() {
        return socket;
    }
    Box::new(Carrier {
        socket,
        mode,
        key: key.map(<[u8]>::to_vec),
        sequence: rand::random::<u32>() & 0xffff,
        tx: Vec::new(),
        rx: vec![0; 65_535],
    })
}

struct Carrier {
    socket: Box<dyn SocketIo>,
    mode: HysteriaTransport,
    key: Option<Vec<u8>>,
    sequence: u32,
    tx: Vec<u8>,
    rx: Vec<u8>,
}

impl SocketIo for Carrier {
    fn poll_send(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        self.tx.clear();
        if self.mode == HysteriaTransport::WeChatVideo {
            self.tx.extend_from_slice(&[0xa1, 0x08]);
            self.tx.extend_from_slice(&self.sequence.to_be_bytes());
            self.tx
                .extend_from_slice(&[0, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30]);
        }
        if let Some(key) = &self.key {
            let salt: [u8; SALT_LEN] = rand::random();
            self.tx.extend_from_slice(&salt);
            let offset = self.tx.len();
            self.tx.extend_from_slice(data);
            xor_xplus(key, &salt, &mut self.tx[offset..]);
        } else {
            self.tx.extend_from_slice(data);
        }
        let n = ready!(self.socket.poll_send(cx, &self.tx))?;
        if n != self.tx.len() {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        self.sequence = self.sequence.wrapping_add(1);
        Poll::Ready(Ok(data.len()))
    }

    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        for _ in 0..16 {
            let mut received = ReadBuf::new(&mut self.rx);
            ready!(self.socket.poll_recv(cx, &mut received))?;
            let Some(packed) = received.filled_mut().get_mut(video_overhead(self.mode)..) else {
                continue;
            };
            let data = if let Some(key) = &self.key {
                let Some((salt, data)) = packed.split_at_mut_checked(SALT_LEN) else {
                    continue;
                };
                xor_xplus(key, salt, data);
                data
            } else {
                packed
            };
            if data.is_empty() || data.len() > buf.remaining() {
                continue;
            }
            buf.put_slice(data);
            return Poll::Ready(Ok(()));
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr_hint(&self) -> Option<SocketAddr> {
        self.socket.local_addr_hint()
    }
}

fn xor_xplus(key: &[u8], salt: &[u8], data: &mut [u8]) {
    let mut hash = Sha256::new();
    hash.update(key);
    hash.update(salt);
    let mask = hash.finalize();
    for (byte, mask) in data.iter_mut().zip(mask.iter().cycle()) {
        *byte ^= mask;
    }
}
