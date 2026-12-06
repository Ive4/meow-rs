use super::crypto::{append_random, encrypt_auth_header, hmac_md5, joined, mac_equal};
use super::invalid_data;
use super::protocol::User;
use base64::prelude::*;
use bytes::{Buf, BufMut, BytesMut};
use shadowsocks::crypto::v1::{openssl_bytes_to_key, Cipher};
use shadowsocks::crypto::CipherKind;
use std::io;
use std::sync::Arc;

pub(super) struct ChainAuth {
    user: User,
    server_key: Arc<[u8]>,
    profile: ChainProfile,
    overhead: usize,
}

impl ChainAuth {
    pub(super) fn new(user: User, key: &[u8], profile: ChainProfile, overhead: usize) -> Self {
        Self {
            user,
            server_key: Arc::from(key),
            profile,
            overhead,
        }
    }

    pub(super) fn start(&self, data: &[u8], stamp: &[u8; 12], iv: &[u8]) -> (Vec<u8>, ChainFrames) {
        let mut header = Vec::new();
        append_random(&mut header, 4);
        let client_hash = hmac_md5(&joined(iv, &self.server_key), &header);
        header.extend_from_slice(&client_hash[..8]);
        header.put_u32_le(self.user.id ^ u32_le(&client_hash[8..]));
        header.extend_from_slice(&encrypt_auth_header(
            stamp,
            self.overhead as u16,
            0,
            &self.user.key,
            self.profile.salt(),
        ));
        let server_hash = hmac_md5(&self.user.key, &header[12..]);
        header.extend_from_slice(&server_hash[..4]);
        let mut frames = ChainFrames {
            key: Arc::clone(&self.user.key),
            profile: self.profile.clone(),
            send: ChainDirection::new(&self.user.key, &client_hash, client_hash),
            recv: ChainDirection::new(&self.user.key, &client_hash, server_hash),
        };
        header.extend_from_slice(&frames.encode(data));
        (header, frames)
    }

    pub(super) fn encode_udp(&self, data: &mut Vec<u8>) {
        let auth: [u8; 3] = rand::random();
        let hash = hmac_md5(&self.server_key, &auth);
        rc4(&self.user.key, &hash).encrypt_packet(data);
        append_random(data, udp_padding(&hash));
        data.extend_from_slice(&auth);
        data.put_u32_le(self.user.id ^ u32_le(&hash));
        data.put_u8(hmac_md5(&self.user.key, data)[0]);
    }

    pub(super) fn decode_udp<'a>(&self, data: &'a mut [u8]) -> Option<&'a [u8]> {
        let (content, tag) = data.split_at_mut_checked(data.len().checked_sub(1)?)?;
        if !mac_equal(&hmac_md5(&self.user.key, content)[..1], tag) {
            return None;
        }
        let auth = content.len().checked_sub(7)?;
        let hash = hmac_md5(&self.server_key, &content[auth..]);
        let payload = &mut content[..auth.checked_sub(udp_padding(&hash))?];
        rc4(&self.user.key, &hash)
            .decrypt_packet(payload)
            .then_some(payload)
    }
}

fn u32_le(data: &[u8]) -> u32 {
    u32::from_le_bytes(data[..4].try_into().expect("fixed-width digest field"))
}

fn udp_padding(hash: &[u8; 16]) -> usize {
    (PaddingRng::new(hash).next() % 127) as usize
}

fn rc4(user_key: &[u8], hash: &[u8; 16]) -> Cipher {
    let mut password = BASE64_STANDARD.encode(user_key);
    BASE64_STANDARD.encode_string(hash, &mut password);
    let mut key = [0; 16];
    openssl_bytes_to_key(password.as_bytes(), &mut key);
    Cipher::new(CipherKind::RC4, &key, &[])
}

pub(super) struct ChainFrames {
    key: Arc<[u8]>,
    profile: ChainProfile,
    send: ChainDirection,
    recv: ChainDirection,
}

struct ChainDirection {
    cipher: Box<Cipher>,
    hash: [u8; 16],
    id: u32,
}

impl ChainDirection {
    fn new(key: &[u8], client_hash: &[u8; 16], hash: [u8; 16]) -> Self {
        Self {
            cipher: Box::new(rc4(key, client_hash)),
            hash,
            id: 1,
        }
    }

    fn mask(&self) -> u16 {
        u16::from_le_bytes([self.hash[14], self.hash[15]])
    }

    fn mac(&self, user_key: &[u8], frame: &[u8]) -> [u8; 16] {
        hmac_md5(&joined(user_key, &self.id.to_le_bytes()), frame)
    }

    fn advance(&mut self, hash: [u8; 16]) {
        self.hash = hash;
        self.id = self.id.wrapping_add(1);
    }
}

impl ChainFrames {
    pub(super) fn encode(&mut self, data: &[u8]) -> Vec<u8> {
        let (padding, before) = self.profile.padding(data.len(), &self.send.hash);
        let mut frame = Vec::with_capacity(4 + padding + data.len());
        frame.put_u16_le(data.len() as u16 ^ self.send.mask());
        append_random(&mut frame, before);
        let offset = frame.len();
        frame.extend_from_slice(data);
        self.send.cipher.encrypt_packet(&mut frame[offset..]);
        append_random(&mut frame, padding - before);
        let tag = self.send.mac(&self.key, &frame);
        self.send.advance(tag);
        frame.extend_from_slice(&tag[..2]);
        frame
    }

    pub(super) fn decode(&mut self, buf: &mut BytesMut) -> io::Result<Option<BytesMut>> {
        let Some(header) = buf.get(..2) else {
            return Ok(None);
        };
        let data_len = (u16::from_le_bytes([header[0], header[1]]) ^ self.recv.mask()) as usize;
        let (padding, before) = self.profile.padding(data_len, &self.recv.hash);
        let len = data_len + padding + 4;
        if len >= 4100 || (self.recv.id == 1 && data_len < 2) {
            return Err(invalid_data("ssr: invalid auth_chain frame length"));
        }
        if buf.len() < len {
            return Ok(None);
        }
        let tag = self.recv.mac(&self.key, &buf[..len - 2]);
        if !mac_equal(&tag[..2], &buf[len - 2..len]) {
            return Err(invalid_data("ssr: invalid auth_chain frame MAC"));
        }
        let mut frame = buf.split_to(len);
        frame.advance(2 + before);
        frame.truncate(data_len);
        if !self.recv.cipher.decrypt_packet(&mut frame) {
            return Err(invalid_data("ssr: auth_chain cipher rejected data"));
        }
        if self.recv.id == 1 {
            // The first server record prefixes the payload with a TCP MSS.
            frame.advance(2);
        }
        self.recv.advance(tag);
        Ok(Some(frame))
    }
}

#[derive(Clone)]
pub(super) enum ChainProfile {
    A,
    B(Arc<ChainSizes>),
}

pub(super) struct ChainSizes {
    primary: Vec<usize>,
    secondary: Vec<usize>,
    overhead: usize,
}

impl ChainProfile {
    pub(super) fn b(key: &[u8], overhead: usize) -> Self {
        let mut seed = [0; 16];
        let len = key.len().min(seed.len());
        seed[..len].copy_from_slice(&key[..len]);
        let mut rng = PaddingRng::new(&seed);
        let primary = size_list(&mut rng, 8, 4);
        let secondary = size_list(&mut rng, 16, 8);
        Self::B(Arc::new(ChainSizes {
            primary,
            secondary,
            overhead,
        }))
    }

    fn salt(&self) -> &'static str {
        match self {
            Self::A => "auth_chain_a",
            Self::B(_) => "auth_chain_b",
        }
    }

    fn padding(&self, len: usize, hash: &[u8; 16]) -> (usize, usize) {
        if len > 1440 || (len == 1440 && matches!(self, Self::B(_))) {
            return (0, 0);
        }
        let mut seed = *hash;
        seed[..2].copy_from_slice(&(len as u16).to_le_bytes());
        let mut rng = PaddingRng::new(&seed);
        for _ in 0..4 {
            rng.next();
        }
        let padding = match self {
            Self::A => default_padding(len, &mut rng),
            Self::B(sizes) => sizes.padding(len, &mut rng),
        };
        let before = if len > 0 && padding > 0 {
            (rng.next() % 8_589_934_609 % padding as u64) as usize
        } else {
            0
        };
        (padding, before)
    }
}

impl ChainSizes {
    fn padding(&self, len: usize, rng: &mut PaddingRng) -> usize {
        let needed = len + self.overhead;
        let index = self.primary.partition_point(|size| *size < needed);
        let selected = index + (rng.next() % self.primary.len() as u64) as usize;
        if let Some(size) = self.primary.get(selected) {
            return size - needed;
        }
        let index = self.secondary.partition_point(|size| *size < needed);
        let selected = index + (rng.next() % self.secondary.len() as u64) as usize;
        if let Some(size) = self.secondary.get(selected) {
            return size - needed;
        }
        if selected < index + self.secondary.len() - 1 {
            return 0;
        }
        default_padding(len, rng)
    }
}

fn size_list(rng: &mut PaddingRng, range: u64, min: u64) -> Vec<usize> {
    let len = rng.next() % range + min;
    let mut sizes: Vec<_> = (0..len)
        .map(|_| (rng.next() % 2340 % 2040 % 1440) as usize)
        .collect();
    sizes.sort_unstable();
    sizes
}

fn default_padding(len: usize, rng: &mut PaddingRng) -> usize {
    let limit = if len > 1300 {
        31
    } else if len > 900 {
        127
    } else if len > 400 {
        521
    } else {
        1021
    };
    (rng.next() % limit) as usize
}

// Xorshift128+ determines padding positions on the wire on both peers.
struct PaddingRng(u64, u64);

impl PaddingRng {
    fn new(seed: &[u8; 16]) -> Self {
        let first = u64::from_le_bytes(seed[..8].try_into().unwrap());
        let second = u64::from_le_bytes(seed[8..].try_into().unwrap());
        Self(first, second)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        let y = self.1;
        self.0 = y;
        x ^= x << 23;
        self.1 = x ^ y ^ (x >> 17) ^ (y >> 26);
        self.1.wrapping_add(y)
    }
}
