use super::chain::{ChainAuth, ChainFrames, ChainProfile};
use super::crypto::{append_random, encrypt_auth_header, hmac_sha1, joined, mac_equal, DigestKind};
use super::invalid_data;
use bytes::{Buf, BufMut, BytesMut};
use rand::Rng;
use std::io;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) enum Protocol {
    Origin,
    Sha1V4,
    Aes(AesAuth),
    Chain(ChainAuth),
}

pub(super) struct User {
    pub(super) id: u32,
    pub(super) key: Arc<[u8]>,
}

impl User {
    fn new(param: &str, key: &[u8], digest: Option<DigestKind>) -> io::Result<Self> {
        if !param.contains(':') {
            return Ok(Self {
                id: rand::random(),
                key: Arc::from(key),
            });
        }
        let mut fields = param.split(':');
        let id = fields.next().and_then(|id| id.parse().ok());
        let secret = fields.next().filter(|secret| !secret.is_empty());
        let (Some(id), Some(secret)) = (id, secret) else {
            return Err(invalid_data(
                "ssr: protocol-param must be a numeric uid and key",
            ));
        };
        let key = match digest {
            Some(digest) => Arc::from(digest.digest(secret.as_bytes())),
            None => Arc::from(secret.as_bytes()),
        };
        Ok(Self { id, key })
    }
}

impl Protocol {
    pub(super) fn new(name: &str, param: &str, key: &[u8], overhead: usize) -> io::Result<Self> {
        let (digest, salt) = match name {
            "origin" => return Ok(Self::Origin),
            "auth_sha1_v4" => return Ok(Self::Sha1V4),
            "auth_aes128_md5" => (DigestKind::Md5, "auth_aes128_md5"),
            "auth_aes128_sha1" => (DigestKind::Sha1, "auth_aes128_sha1"),
            "auth_chain_a" | "auth_chain_b" => {
                let user = User::new(param, key, None)?;
                let profile = if name == "auth_chain_b" {
                    ChainProfile::b(key, overhead + 4)
                } else {
                    ChainProfile::A
                };
                return Ok(Self::Chain(ChainAuth::new(
                    user,
                    key,
                    profile,
                    overhead + 4,
                )));
            }
            _ => return Err(invalid_data("unsupported ShadowsocksR protocol")),
        };
        Ok(Self::Aes(AesAuth {
            user: User::new(param, key, Some(digest))?,
            server_key: Arc::from(key),
            digest,
            salt,
        }))
    }

    pub(super) fn start(
        &self,
        target: &[u8],
        stamp: &[u8; 12],
        iv: &[u8],
        key: &[u8],
    ) -> (Vec<u8>, Frames) {
        match self {
            Self::Origin => (target.to_vec(), Frames::Origin),
            Self::Sha1V4 => (sha1_auth(target, stamp, iv, key), Frames::Sha1V4),
            Self::Aes(auth) => (auth.header(target, stamp, iv), Frames::Aes(auth.frames())),
            Self::Chain(auth) => {
                let (header, frames) = auth.start(target, stamp, iv);
                (header, Frames::Chain(Box::new(frames)))
            }
        }
    }

    pub(super) fn encode_udp(&self, packet: &mut Vec<u8>) {
        match self {
            Self::Aes(auth) => {
                packet.put_u32_le(auth.user.id);
                let tag = auth.digest.mac(&auth.user.key, packet);
                packet.extend_from_slice(&tag[..4]);
            }
            Self::Chain(auth) => auth.encode_udp(packet),
            _ => (),
        }
    }

    pub(super) fn decode_udp<'a>(&self, packet: &'a mut [u8]) -> Option<&'a [u8]> {
        match self {
            Self::Aes(auth) => {
                let (data, tag) = packet.split_at_checked(packet.len().checked_sub(4)?)?;
                mac_equal(&auth.digest.mac(&auth.server_key, data)[..4], tag).then_some(data)
            }
            Self::Chain(auth) => auth.decode_udp(packet),
            _ => Some(packet),
        }
    }
}

#[derive(Default)]
pub(super) struct AuthSequence {
    client_id: [u8; 4],
    connection_id: u32,
}

impl AuthSequence {
    pub(super) fn next(&mut self) -> [u8; 12] {
        if self.connection_id == 0 || self.connection_id > 0xff00_0000 {
            self.client_id = rand::random();
            self.connection_id = rand::random::<u32>() & 0x00ff_ffff;
        }
        self.connection_id += 1;
        let mut stamp = [0; 12];
        stamp[..4].copy_from_slice(&unix_time().to_le_bytes());
        stamp[4..8].copy_from_slice(&self.client_id);
        stamp[8..].copy_from_slice(&self.connection_id.to_le_bytes());
        stamp
    }
}

pub(super) fn unix_time() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32
}

pub(super) enum Frames {
    Origin,
    Sha1V4,
    Aes(AesFrames),
    Chain(Box<ChainFrames>),
}

impl Frames {
    pub(super) fn encode(&mut self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Origin => data.to_vec(),
            Self::Sha1V4 => sha1_frame(data),
            Self::Aes(state) => state.encode(data),
            Self::Chain(state) => state.encode(data),
        }
    }

    // Return the next payload. Empty frames are valid peer acknowledgments.
    pub(super) fn decode(&mut self, buf: &mut BytesMut) -> io::Result<Option<BytesMut>> {
        match self {
            Self::Origin => Ok((!buf.is_empty()).then(|| buf.split())),
            Self::Sha1V4 => decode_sha1(buf),
            Self::Aes(state) => state.decode(buf),
            Self::Chain(state) => state.decode(buf),
        }
    }
}

fn sha1_auth(data: &[u8], stamp: &[u8; 12], iv: &[u8], key: &[u8]) -> Vec<u8> {
    let padding = rand::rng().random_range(0..512);
    let padding_len = padding + if padding < 128 { 1 } else { 3 };
    let mut buf = Vec::new();
    buf.put_u16((6 + padding_len + stamp.len() + data.len() + 10) as u16);
    let mut crc = crc32fast::Hasher::new();
    crc.update(&buf);
    crc.update(b"auth_sha1_v4");
    crc.update(key);
    buf.put_u32_le(crc.finalize());
    put_padding(&mut buf, padding, WireOrder::Big);
    buf.extend_from_slice(stamp);
    buf.extend_from_slice(data);
    let tag = hmac_sha1(&joined(iv, key), &buf);
    buf.extend_from_slice(&tag[..10]);
    buf
}

fn sha1_frame(data: &[u8]) -> Vec<u8> {
    let padding = if data.len() > 1200 {
        0
    } else if data.len() > 400 {
        rand::rng().random_range(0..256)
    } else {
        rand::rng().random_range(0..512)
    };
    let padding_len = padding + if padding < 128 { 1 } else { 3 };
    let mut buf = Vec::new();
    buf.put_u16((8 + padding_len + data.len()) as u16);
    buf.put_u16_le(crc32fast::hash(&buf) as u16);
    put_padding(&mut buf, padding, WireOrder::Big);
    buf.extend_from_slice(data);
    buf.put_u32_le(adler2::adler32_slice(&buf));
    buf
}

fn decode_sha1(buf: &mut BytesMut) -> io::Result<Option<BytesMut>> {
    let Some(header) = buf.get(..4) else {
        return Ok(None);
    };
    let length = WireOrder::Big.u16(&header[..2]);
    let crc = crc32fast::hash(&header[..2]) as u16;
    if crc.to_le_bytes() != header[2..] {
        return Err(invalid_data("ssr: invalid auth_sha1_v4 length checksum"));
    }
    let Some(frame) = complete_frame(buf, length)? else {
        return Ok(None);
    };
    let tail = frame.len() - 4;
    if adler2::adler32_slice(&frame[..tail]).to_le_bytes() != frame[tail..] {
        return Err(invalid_data("ssr: invalid auth_sha1_v4 frame checksum"));
    }
    payload(frame, WireOrder::Big).map(Some)
}

pub(super) struct AesAuth {
    user: User,
    server_key: Arc<[u8]>,
    digest: DigestKind,
    salt: &'static str,
}

impl AesAuth {
    fn header(&self, data: &[u8], stamp: &[u8; 12], iv: &[u8]) -> Vec<u8> {
        let padding = rand::rng().random_range(0..1024);
        let length = 35 + padding + data.len();
        let mac_key = joined(iv, &self.server_key);
        let mut buf = Vec::with_capacity(length);
        buf.put_u8(rand::random());
        let check = self.digest.mac(&mac_key, &buf);
        buf.extend_from_slice(&check[..6]);
        buf.put_u32_le(self.user.id);
        buf.extend_from_slice(&encrypt_auth_header(
            stamp,
            length as u16,
            padding as u16,
            &self.user.key,
            self.salt,
        ));
        let check = self.digest.mac(&mac_key, &buf[7..]);
        buf.extend_from_slice(&check[..4]);
        append_random(&mut buf, padding);
        buf.extend_from_slice(data);
        let tag = self.digest.mac(&self.user.key, &buf);
        buf.extend_from_slice(&tag[..4]);
        buf
    }

    fn frames(&self) -> AesFrames {
        AesFrames {
            key: Arc::clone(&self.user.key),
            digest: self.digest,
            send_id: 1,
            recv_id: 1,
        }
    }
}

pub(super) struct AesFrames {
    key: Arc<[u8]>,
    digest: DigestKind,
    send_id: u32,
    recv_id: u32,
}

impl AesFrames {
    fn encode(&mut self, data: &[u8]) -> Vec<u8> {
        let padding = rand::rng().random_range(0..=1451usize.saturating_sub(data.len()));
        let padding_len = padding + if padding < 128 { 1 } else { 3 };
        let tag_key = joined(&self.key, &self.send_id.to_le_bytes());
        self.send_id = self.send_id.wrapping_add(1);
        let mut buf = Vec::new();
        buf.put_u16_le((8 + padding_len + data.len()) as u16);
        buf.extend_from_slice(&self.digest.mac(&tag_key, &buf)[..2]);
        put_padding(&mut buf, padding, WireOrder::Little);
        buf.extend_from_slice(data);
        buf.extend_from_slice(&self.digest.mac(&tag_key, &buf)[..4]);
        buf
    }

    fn decode(&mut self, buf: &mut BytesMut) -> io::Result<Option<BytesMut>> {
        let Some(header) = buf.get(..4) else {
            return Ok(None);
        };
        let length = WireOrder::Little.u16(&header[..2]);
        let tag_key = joined(&self.key, &self.recv_id.to_le_bytes());
        if !mac_equal(&self.digest.mac(&tag_key, &header[..2])[..2], &header[2..]) {
            return Err(invalid_data("ssr: invalid auth_aes128 length MAC"));
        }
        let Some(frame) = complete_frame(buf, length)? else {
            return Ok(None);
        };
        let tail = frame.len() - 4;
        if !mac_equal(
            &self.digest.mac(&tag_key, &frame[..tail])[..4],
            &frame[tail..],
        ) {
            return Err(invalid_data("ssr: invalid auth_aes128 frame MAC"));
        }
        self.recv_id = self.recv_id.wrapping_add(1);
        payload(frame, WireOrder::Little).map(Some)
    }
}

#[derive(Clone, Copy)]
enum WireOrder {
    Big,
    Little,
}

impl WireOrder {
    fn u16(self, bytes: &[u8]) -> usize {
        let raw = [bytes[0], bytes[1]];
        match self {
            Self::Big => u16::from_be_bytes(raw) as usize,
            Self::Little => u16::from_le_bytes(raw) as usize,
        }
    }
}

fn put_padding(buf: &mut Vec<u8>, padding: usize, order: WireOrder) {
    if padding < 128 {
        buf.put_u8((padding + 1) as u8);
    } else {
        buf.put_u8(255);
        let length = (padding + 3) as u16;
        match order {
            WireOrder::Big => buf.put_u16(length),
            WireOrder::Little => buf.put_u16_le(length),
        }
    }
    append_random(buf, padding);
}

fn complete_frame(buf: &mut BytesMut, length: usize) -> io::Result<Option<BytesMut>> {
    if !(9..8192).contains(&length) {
        return Err(invalid_data("ssr: invalid auth frame length"));
    }
    Ok((buf.len() >= length).then(|| buf.split_to(length)))
}

fn payload(mut frame: BytesMut, order: WireOrder) -> io::Result<BytesMut> {
    let (prefix, offset) = match frame[4] {
        255 => (3, order.u16(&frame[5..7])),
        length => (1, length as usize),
    };
    let end = frame.len() - 4;
    let start = 4 + offset;
    if offset < prefix || start > end {
        return Err(invalid_data("ssr: invalid auth frame padding"));
    }
    frame.truncate(end);
    frame.advance(start);
    Ok(frame)
}
