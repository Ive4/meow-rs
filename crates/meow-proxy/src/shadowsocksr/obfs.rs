use super::crypto::{append_random, hmac_sha1, joined, mac_equal};
use super::protocol::unix_time;
use super::{invalid_data, SsrOptions};
use bytes::{Buf, BufMut, BytesMut};
use rand::prelude::IndexedRandom;
use rand::Rng;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_HTTP_HEADER: usize = 16 * 1024;
const MAX_TLS_RECORD: usize = 16 * 1024;

pub(super) enum Obfs {
    Plain,
    Http(HttpObfs),
    RandomHead,
    Tls(TlsObfs),
}

pub(super) struct HttpObfs {
    hosts: Vec<String>,
    extra_headers: String,
    port: u16,
    iv_len: usize,
    post: bool,
}

pub(super) struct TlsObfs {
    hosts: Vec<String>,
    client_id: [u8; 32],
}

impl Obfs {
    pub(super) fn new(options: &SsrOptions<'_>, iv_len: usize) -> io::Result<Self> {
        let param = options.obfs_param;
        match options.obfs {
            "plain" => Ok(Self::Plain),
            "random_head" => Ok(Self::RandomHead),
            "http_simple" | "http_post" => {
                let (host, headers) = param.split_once('#').unwrap_or((param, ""));
                let hosts = host_list(if host.is_empty() {
                    options.server
                } else {
                    host
                })?;
                let extra_headers = headers
                    .replace("\r\n", "\n")
                    .replace("\\n", "\n")
                    .replace('\n', "\r\n");
                if extra_headers.len() > MAX_HTTP_HEADER / 2
                    || extra_headers
                        .chars()
                        .any(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'))
                {
                    return Err(invalid_data("ssr: invalid HTTP obfs headers"));
                }
                Ok(Self::Http(HttpObfs {
                    hosts,
                    extra_headers,
                    port: options.port,
                    iv_len,
                    post: options.obfs == "http_post",
                }))
            }
            // Both names use the same handshake in the mihomo client.
            "tls1.2_ticket_auth" | "tls1.2_ticket_fastauth" => {
                let host = if param.is_empty() {
                    options.server
                } else {
                    param
                };
                let mut hosts = host_list(host)?;
                for host in &mut hosts {
                    if meow_common::metadata_ip_literal(host).is_some() {
                        host.clear();
                    }
                }
                Ok(Self::Tls(TlsObfs {
                    hosts,
                    client_id: rand::random(),
                }))
            }
            _ => Err(invalid_data("unsupported ShadowsocksR obfs")),
        }
    }

    pub(super) fn overhead(&self) -> usize {
        if matches!(self, Self::Tls(_)) {
            5
        } else {
            0
        }
    }

    pub(super) async fn first_write<S>(
        &self,
        stream: &mut S,
        data: &[u8],
        key: &[u8],
    ) -> io::Result<ReadObfs>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let read_mode = match self {
            Self::Plain => {
                stream.write_all(data).await?;
                ReadObfs::Raw
            }
            Self::Http(http) => {
                stream.write_all(&http.request(data)).await?;
                ReadObfs::HttpHeader
            }
            Self::RandomHead => {
                let mut nonce = Vec::new();
                append_random(&mut nonce, rand::rng().random_range(4..100));
                nonce.put_u32_le(!crc32fast::hash(&nonce));
                stream.write_all(&nonce).await?;
                stream.flush().await?;
                // The challenge reply is one unframed block with no length field.
                if stream.read(&mut [0; 100]).await? == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                stream.write_all(data).await?;
                ReadObfs::Raw
            }
            Self::Tls(tls) => {
                tls.handshake(stream, key, data).await?;
                ReadObfs::Tls
            }
        };
        stream.flush().await?;
        Ok(read_mode)
    }
}

fn host_list(hosts: &str) -> io::Result<Vec<String>> {
    let hosts: Vec<_> = hosts.split(',').map(str::trim).map(str::to_owned).collect();
    if hosts.iter().any(|host| {
        host.is_empty()
            || host.len() > 253
            || host
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    }) {
        return Err(invalid_data("ssr: invalid obfs host"));
    }
    Ok(hosts)
}

impl HttpObfs {
    fn request(&self, data: &[u8]) -> Vec<u8> {
        use std::io::Write as _;

        let mut rng = rand::rng();
        let host = self.hosts.choose(&mut rng).expect("validated obfs hosts");
        let prefix = (self.iv_len + 30 + rng.random_range(0..=64)).min(data.len());
        let mut wire = Vec::new();
        wire.extend_from_slice(if self.post { b"POST /" } else { b"GET /" });
        for byte in &data[..prefix] {
            write!(&mut wire, "%{byte:02x}").expect("writing to Vec");
        }
        write!(&mut wire, " HTTP/1.1\r\nHost: {host}").expect("writing to Vec");
        if self.port != 80 {
            write!(&mut wire, ":{}", self.port).expect("writing to Vec");
        }
        wire.extend_from_slice(b"\r\n");
        if self.extra_headers.is_empty() {
            wire.extend_from_slice(
                b"User-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: keep-alive\r\n",
            );
            if self.post {
                wire.extend_from_slice(b"Content-Type: multipart/form-data; boundary=");
                for _ in 0..32 {
                    wire.push(rng.sample(rand::distr::Alphanumeric));
                }
                wire.extend_from_slice(b"\r\n");
            }
        } else {
            wire.extend_from_slice(self.extra_headers.trim_end_matches("\r\n").as_bytes());
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"\r\n");
        wire.extend_from_slice(&data[prefix..]);
        wire
    }
}

impl TlsObfs {
    async fn handshake<S>(&self, stream: &mut S, key: &[u8], data: &[u8]) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let key = joined(key, &self.client_id);
        stream.write_all(&self.client_hello(&key)).await?;
        stream.flush().await?;
        Self::read_server_flight(stream, &key).await?;

        let mut wire = vec![0x14, 3, 3, 0, 1, 1, 0x16, 3, 3, 0, 32];
        append_random(&mut wire, 22);
        let tag = hmac_sha1(&key, &wire);
        wire.extend_from_slice(&tag[..10]);
        put_record(&mut wire, 0x17, 3, data);
        stream.write_all(&wire).await
    }

    fn client_hello(&self, key: &[u8]) -> Vec<u8> {
        let mut rng = rand::rng();
        let host = self
            .hosts
            .choose(&mut rng)
            .expect("validated obfs hosts")
            .as_bytes();
        let mut hello = vec![3, 3];
        hello.put_u32(unix_time());
        append_random(&mut hello, 18);
        let tag = hmac_sha1(key, &hello[2..]);
        hello.extend_from_slice(&tag[..10]);
        hello.put_u8(self.client_id.len() as u8);
        hello.extend_from_slice(&self.client_id);

        const CIPHERS: &[u8] = &[0xc0, 0x2b, 0xc0, 0x2f, 0xcc, 0xa9, 0x00, 0x9c, 0x00, 0x2f];
        hello.put_u16(CIPHERS.len() as u16);
        hello.extend_from_slice(CIPHERS);
        hello.extend_from_slice(&[1, 0]); // null compression

        let mut extensions = Vec::new();
        extensions.put_u16(0); // server_name
        extensions.put_u16((host.len() + 5) as u16);
        extensions.put_u16((host.len() + 3) as u16);
        extensions.put_u8(0); // host_name
        extensions.put_u16(host.len() as u16);
        extensions.extend_from_slice(host);
        let ticket_len = 16 * rng.random_range(8..=24);
        extensions.put_u16(0x23); // session_ticket
        extensions.put_u16(ticket_len as u16);
        append_random(&mut extensions, ticket_len);
        hello.put_u16(extensions.len() as u16);
        hello.extend_from_slice(&extensions);

        let mut handshake = vec![1, 0]; // ClientHello, 24-bit length
        handshake.put_u16(hello.len() as u16);
        handshake.extend_from_slice(&hello);
        let mut wire = Vec::new();
        put_record(&mut wire, 0x16, 1, &handshake);
        wire
    }

    async fn read_server_flight<S: AsyncRead + Unpin>(
        stream: &mut S,
        key: &[u8],
    ) -> io::Result<()> {
        let mut transcript = Vec::new();
        let (kind, body) = read_record(stream, &mut transcript).await?;
        if kind != 0x16 || body.first() != Some(&2) || body.len() < 39 {
            return Err(invalid_data("ssr: invalid TLS obfs ServerHello"));
        }
        if !mac_equal(&hmac_sha1(key, &body[6..28])[..10], &body[28..38]) {
            return Err(invalid_data("ssr: invalid TLS obfs server MAC"));
        }
        let (mut kind, mut body) = read_record(stream, &mut transcript).await?;
        if kind == 0x16 && body.first() == Some(&4) {
            (kind, body) = read_record(stream, &mut transcript).await?;
        }
        if kind != 0x14 || body != [1] {
            return Err(invalid_data("ssr: invalid TLS obfs ChangeCipherSpec"));
        }
        let (kind, body) = read_record(stream, &mut transcript).await?;
        if kind != 0x16 || body.len() < 10 {
            return Err(invalid_data("ssr: invalid TLS obfs Finished"));
        }
        let end = transcript.len() - 10;
        if !mac_equal(
            &hmac_sha1(key, &transcript[..end])[..10],
            &transcript[end..],
        ) {
            return Err(invalid_data("ssr: invalid TLS obfs handshake MAC"));
        }
        Ok(())
    }
}

async fn read_record<'a, S: AsyncRead + Unpin>(
    stream: &mut S,
    flight: &'a mut Vec<u8>,
) -> io::Result<(u8, &'a [u8])> {
    let mut header = [0; 5];
    stream.read_exact(&mut header).await?;
    let len = record_length(&header)?;
    flight.extend_from_slice(&header);
    let start = flight.len();
    flight.resize(start + len, 0);
    stream.read_exact(&mut flight[start..]).await?;
    Ok((header[0], &flight[start..]))
}

fn record_length(header: &[u8]) -> io::Result<usize> {
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if header[1..3] != [3, 3] || len > MAX_TLS_RECORD {
        return Err(invalid_data("ssr: invalid TLS obfs record"));
    }
    Ok(len)
}

fn put_record(wire: &mut Vec<u8>, kind: u8, version: u8, data: &[u8]) {
    wire.extend_from_slice(&[kind, 3, version]);
    wire.put_u16(data.len() as u16);
    wire.extend_from_slice(data);
}

pub(super) enum ReadObfs {
    Raw,
    HttpHeader,
    Tls,
}

impl ReadObfs {
    pub(super) fn encode(&self, data: Vec<u8>) -> Vec<u8> {
        if !matches!(self, Self::Tls) {
            return data;
        }
        let mut wire = Vec::with_capacity(data.len() + 5);
        put_record(&mut wire, 0x17, 3, &data);
        wire
    }

    pub(super) fn decode(&mut self, input: &mut BytesMut) -> io::Result<Option<BytesMut>> {
        match self {
            Self::Raw => Ok((!input.is_empty()).then(|| input.split())),
            Self::HttpHeader => {
                let end = input.windows(4).position(|window| window == b"\r\n\r\n");
                match end {
                    Some(end) if end + 4 <= MAX_HTTP_HEADER => {
                        input.advance(end + 4);
                        *self = Self::Raw;
                        Ok(Some(input.split()))
                    }
                    None if input.len() < MAX_HTTP_HEADER => Ok(None),
                    _ => Err(invalid_data("ssr: HTTP obfs response header too large")),
                }
            }
            Self::Tls => {
                let Some(header) = input.get(..5) else {
                    return Ok(None);
                };
                if header[0] != 0x17 {
                    return Err(invalid_data("ssr: expected TLS obfs application data"));
                }
                let len = record_length(header)?;
                if input.len() < 5 + len {
                    return Ok(None);
                }
                let mut record = input.split_to(5 + len);
                record.advance(5);
                Ok(Some(record))
            }
        }
    }
}
