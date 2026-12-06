//! Mieru v3.39 record framing for the stream and packet carriers.

use bytes::Bytes;
use chacha20poly1305::aead::{Aead, AeadInPlace, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use sha2::{Digest, Sha256};
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const HEADER_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const SEALED_HEADER: usize = HEADER_LEN + TAG_LEN;
const PACKET_HEADER: usize = NONCE_LEN + SEALED_HEADER;
const KEY_PERIOD_SECS: u64 = 120;

pub(super) const STREAM_PAYLOAD: usize = 32_768;
pub(super) const PACKET_PAYLOAD: usize = 1100;
const SESSION_PAYLOAD: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Kind {
    Open = 2,
    Opened = 3,
    Close = 4,
    Closed = 5,
    ClientData = 6,
    ServerData = 7,
    ClientAck = 8,
    ServerAck = 9,
}

impl Kind {
    fn from_wire(value: u8) -> io::Result<Self> {
        match value {
            2 => Ok(Self::Open),
            3 => Ok(Self::Opened),
            4 => Ok(Self::Close),
            5 => Ok(Self::Closed),
            6 => Ok(Self::ClientData),
            7 => Ok(Self::ServerData),
            8 => Ok(Self::ClientAck),
            9 => Ok(Self::ServerAck),
            _ => Err(invalid("unsupported Mieru record type")),
        }
    }

    fn is_session(self) -> bool {
        matches!(self, Kind::Open | Kind::Opened | Kind::Close | Kind::Closed)
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct Ack {
    pub next: u32,
    pub window: u16,
}

#[derive(Clone)]
pub(super) struct Frame {
    pub kind: Kind,
    pub id: u32,
    pub sequence: u32,
    pub ack: Ack,
    pub status: u8,
    pub payload: Bytes,
}

impl Frame {
    pub(super) fn new(kind: Kind, id: u32, sequence: u32, payload: Bytes) -> Self {
        Self {
            kind,
            id,
            sequence,
            ack: Ack::default(),
            status: 0,
            payload,
        }
    }

    fn header(&self) -> [u8; HEADER_LEN] {
        let mut header = [0; HEADER_LEN];
        header[0] = self.kind as u8;
        header[2..6].copy_from_slice(&minutes().to_be_bytes());
        header[6..10].copy_from_slice(&self.id.to_be_bytes());
        header[10..14].copy_from_slice(&self.sequence.to_be_bytes());
        let length = (self.payload.len() as u16).to_be_bytes();
        if self.kind.is_session() {
            header[14] = self.status;
            header[15..17].copy_from_slice(&length);
        } else {
            header[14..18].copy_from_slice(&self.ack.next.to_be_bytes());
            header[18..20].copy_from_slice(&self.ack.window.to_be_bytes());
            header[22..24].copy_from_slice(&length);
        }
        header
    }
}

struct Header {
    frame: Frame,
    timestamp: u32,
    prefix: usize,
    length: usize,
    suffix: usize,
}

impl Header {
    fn parse(raw: &[u8]) -> io::Result<Self> {
        let kind = Kind::from_wire(raw[0])?;
        let timestamp = u32::from_be_bytes(raw[2..6].try_into().unwrap());
        let id = u32::from_be_bytes(raw[6..10].try_into().unwrap());
        let sequence = u32::from_be_bytes(raw[10..14].try_into().unwrap());
        let mut frame = Frame::new(kind, id, sequence, Bytes::new());
        let (prefix, length, suffix) = if kind.is_session() {
            frame.status = raw[14];
            (0, u16::from_be_bytes([raw[15], raw[16]]), raw[17])
        } else {
            frame.ack = Ack {
                next: u32::from_be_bytes(raw[14..18].try_into().unwrap()),
                window: u16::from_be_bytes([raw[18], raw[19]]),
            };
            (raw[21], u16::from_be_bytes([raw[22], raw[23]]), raw[24])
        };
        let length = usize::from(length);
        if length > STREAM_PAYLOAD || (kind.is_session() && length > SESSION_PAYLOAD) {
            return Err(invalid("invalid Mieru record length"));
        }
        Ok(Self {
            frame,
            timestamp,
            prefix: usize::from(prefix),
            length,
            suffix: usize::from(suffix),
        })
    }

    fn encrypted_length(&self) -> usize {
        if self.length == 0 {
            0
        } else {
            self.length + TAG_LEN
        }
    }
}

pub(super) fn password_hash(username: &str, password: &str) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(password.as_bytes());
    digest.update([0]);
    digest.update(username.as_bytes());
    digest.finalize().into()
}

pub(super) struct Cipher {
    inner: XChaCha20Poly1305,
    username: String,
}

impl Cipher {
    pub(super) fn new(username: &str, password: &[u8; 32]) -> Self {
        let now = seconds();
        let rounded = (now + KEY_PERIOD_SECS / 2) / KEY_PERIOD_SECS * KEY_PERIOD_SECS;
        let salt = Sha256::digest(rounded.to_be_bytes());
        let mut key = [0; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(password, &salt, 64, &mut key);
        Self {
            inner: XChaCha20Poly1305::new((&key).into()),
            username: username.to_string(),
        }
    }

    fn nonce(&self) -> [u8; NONCE_LEN] {
        let mut nonce: [u8; NONCE_LEN] = rand::random();
        let mut hint = Sha256::new();
        hint.update(self.username.as_bytes());
        hint.update(&nonce[..16]);
        nonce[20..].copy_from_slice(&hint.finalize()[..4]);
        nonce
    }

    fn seal(&self, nonce: &[u8; NONCE_LEN], plain: &[u8], output: &mut Vec<u8>) -> io::Result<()> {
        let at = output.len();
        output.extend_from_slice(plain);
        let tag = self
            .inner
            .encrypt_in_place_detached(XNonce::from_slice(nonce), b"", &mut output[at..])
            .map_err(|_| invalid("Mieru record encryption failed"))?;
        output.extend_from_slice(&tag);
        Ok(())
    }

    fn open(&self, nonce: &[u8; NONCE_LEN], data: &[u8]) -> io::Result<Vec<u8>> {
        self.inner
            .decrypt(XNonce::from_slice(nonce), data)
            .map_err(|_| invalid("Mieru record authentication failed"))
    }

    pub(super) async fn send_stream<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        nonce: &mut Option<[u8; NONCE_LEN]>,
        frame: &Frame,
    ) -> io::Result<()> {
        let mut wire = Vec::with_capacity(PACKET_HEADER + frame.payload.len() + TAG_LEN);
        let nonce = match nonce {
            Some(nonce) => {
                increment(nonce);
                nonce
            }
            None => {
                let nonce = nonce.insert(self.nonce());
                wire.extend_from_slice(nonce);
                nonce
            }
        };
        self.seal(nonce, &frame.header(), &mut wire)?;
        if !frame.payload.is_empty() {
            increment(nonce);
            self.seal(nonce, &frame.payload, &mut wire)?;
        }
        writer.write_all(&wire).await
    }

    pub(super) async fn receive_stream<R: AsyncRead + Unpin>(
        &self,
        reader: &mut R,
        nonce: &mut Option<[u8; NONCE_LEN]>,
    ) -> io::Result<Frame> {
        let nonce = match nonce {
            Some(nonce) => {
                increment(nonce);
                nonce
            }
            None => {
                let mut first = [0; NONCE_LEN];
                reader.read_exact(&mut first).await?;
                nonce.insert(first)
            }
        };
        let mut head = [0; SEALED_HEADER];
        reader.read_exact(&mut head).await?;
        let mut header = Header::parse(&self.open(nonce, &head)?)?;
        let mut padding = [0; u8::MAX as usize];
        reader.read_exact(&mut padding[..header.prefix]).await?;
        if header.length != 0 {
            let mut payload = vec![0; header.encrypted_length()];
            reader.read_exact(&mut payload).await?;
            increment(nonce);
            header.frame.payload = Bytes::from(self.open(nonce, &payload)?);
        }
        reader.read_exact(&mut padding[..header.suffix]).await?;
        Ok(header.frame)
    }

    pub(super) fn encode_packet(&self, frame: &Frame) -> io::Result<Vec<u8>> {
        let nonce = self.nonce();
        let mut wire = Vec::with_capacity(PACKET_HEADER + frame.payload.len() + TAG_LEN);
        wire.extend_from_slice(&nonce);
        self.seal(&nonce, &frame.header(), &mut wire)?;
        if !frame.payload.is_empty() {
            self.seal(&nonce, &frame.payload, &mut wire)?;
        }
        Ok(wire)
    }

    pub(super) fn decode_packet(&self, bytes: &[u8]) -> io::Result<Frame> {
        if bytes.len() < PACKET_HEADER {
            return Err(invalid("short Mieru packet"));
        }
        let nonce = bytes[..NONCE_LEN].try_into().unwrap();
        let mut header = Header::parse(&self.open(nonce, &bytes[NONCE_LEN..PACKET_HEADER])?)?;
        if header.timestamp.abs_diff(minutes()) > 1 {
            return Err(invalid("Mieru packet timestamp is out of range"));
        }
        let start = PACKET_HEADER + header.prefix;
        let end = start + header.encrypted_length();
        if bytes.len() != end + header.suffix {
            return Err(invalid("Mieru packet size does not match its header"));
        }
        if header.length != 0 {
            header.frame.payload = Bytes::from(self.open(nonce, &bytes[start..end])?);
        }
        Ok(header.frame)
    }
}

fn increment(nonce: &mut [u8; NONCE_LEN]) {
    for byte in nonce.iter_mut().rev() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
}

fn seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn minutes() -> u32 {
    (seconds() / 60) as u32
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
