use std::collections::{hash_map::Entry, HashMap};
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};

use meow_transport::kcptun::{comp_stream, KcpConfig, KcpStream};
use shadowsocks::config::{ServerConfig, ServerType};
use shadowsocks::context::{Context, SharedContext};
use shadowsocks::relay::socks5::Address;
use shadowsocks::relay::tcprelay::ProxyServerStream;
use tokio::io::{
    self as aio, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, WriteHalf,
};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{timeout, Duration};

use super::kcptun_ss_wire;

pub const SS_PASSWORD: &str = "kcptun-test-password";
pub const SS_CIPHER: &str = "aes-256-gcm";
pub const TCP_TARGET: u16 = 80;
const TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug)]
pub enum Protocol {
    Raw,
    Snappy,
    Smux,
    Shadowsocks,
    ShadowsocksWire,
}

#[derive(Clone)]
enum StreamHandler {
    Echo,
    Shadowsocks(SharedContext),
    ShadowsocksWire,
}

pub struct Peer {
    addr: SocketAddr,
    task: JoinHandle<io::Result<()>>,
    protocol: Protocol,
    crypt: String,
}

impl Peer {
    pub async fn start(config: KcpConfig, protocol: Protocol) -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = socket.local_addr().unwrap();
        let crypt = config.crypt.clone();
        let task = tokio::spawn(async move {
            let stream = KcpStream::accept_test_peer(socket, &config).await?;
            let handler = match protocol {
                Protocol::Raw => return stream_echo(stream).await,
                Protocol::Snappy => return stream_echo(comp_stream(stream)).await,
                Protocol::Smux => StreamHandler::Echo,
                Protocol::Shadowsocks => {
                    StreamHandler::Shadowsocks(Context::new_shared(ServerType::Server))
                }
                Protocol::ShadowsocksWire => StreamHandler::ShadowsocksWire,
            };
            if config.no_comp {
                serve_smux(stream, handler).await
            } else {
                serve_smux(comp_stream(stream), handler).await
            }
        });
        Self {
            addr,
            task,
            protocol,
            crypt,
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub async fn check<T>(&mut self, client: impl Future<Output = T>) -> T {
        let (protocol, crypt) = (self.protocol, &self.crypt);
        tokio::select! {
            result = &mut self.task => panic!("{protocol:?}/{crypt} peer exited: {result:?}"),
            result = timeout(TIMEOUT, client) => {
                result.unwrap_or_else(|_| panic!("{protocol:?}/{crypt} exchange timed out"))
            }
        }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn stream_echo(mut io: impl AsyncRead + AsyncWrite + Unpin) -> io::Result<()> {
    let mut buf = [0u8; 8192];
    loop {
        let n = io.read(&mut buf).await?;
        if n == 0 {
            return io.shutdown().await;
        }
        io.write_all(&buf[..n]).await?;
        io.flush().await?;
    }
}

// xtaci/smux v1 (archived harness pinned v1.5.57): eight-byte header with
// little-endian length and stream ID. This codec is local to the fixture.
const SYN: u8 = 0;
const FIN: u8 = 1;
const PSH: u8 = 2;
const NOP: u8 = 3;

struct Frame {
    command: u8,
    id: u32,
    payload: Vec<u8>,
}

impl Frame {
    async fn read(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Self> {
        let mut header = [0; 8];
        reader.read_exact(&mut header).await?;
        let [version, command, lo, hi, a, b, c, d] = header;
        let size = u16::from_le_bytes([lo, hi]);
        if version != 1 || (command != PSH && size != 0) {
            return Err(io::Error::other(format!(
                "invalid smux header {header:02x?}"
            )));
        }
        let mut payload = vec![0; usize::from(size)];
        reader.read_exact(&mut payload).await?;
        Ok(Self {
            command,
            id: u32::from_le_bytes([a, b, c, d]),
            payload,
        })
    }

    async fn write(self, writer: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
        let [lo, hi] = u16::try_from(self.payload.len()).unwrap().to_le_bytes();
        let [a, b, c, d] = self.id.to_le_bytes();
        writer
            .write_all(&[1, self.command, lo, hi, a, b, c, d])
            .await?;
        writer.write_all(&self.payload).await?;
        writer.flush().await
    }
}

async fn serve_smux(
    io: impl AsyncRead + AsyncWrite + Unpin,
    handler: StreamHandler,
) -> io::Result<()> {
    let (mut reader, mut writer) = aio::split(io);
    let (tx, mut rx) = mpsc::channel::<Frame>(16);
    let read = async {
        let mut inputs: HashMap<u32, WriteHalf<DuplexStream>> = HashMap::new();
        let mut handlers = JoinSet::new();
        loop {
            let next = Frame::read(&mut reader);
            tokio::pin!(next);
            let frame = loop {
                tokio::select! {
                    frame = &mut next => break frame?,
                    result = handlers.join_next(), if !handlers.is_empty() => {
                        result.unwrap().map_err(io::Error::other)??;
                    }
                }
            };
            match frame.command {
                SYN if frame.id % 2 == 1 => {
                    let Entry::Vacant(slot) = inputs.entry(frame.id) else {
                        return Err::<(), _>(io::Error::other("duplicate smux SYN"));
                    };
                    let (app, mux) = aio::duplex(128 * 1024);
                    let (output, input) = aio::split(mux);
                    slot.insert(input);
                    handlers.spawn(serve_stream(
                        frame.id,
                        app,
                        output,
                        tx.clone(),
                        handler.clone(),
                    ));
                }
                PSH => {
                    let input = inputs
                        .get_mut(&frame.id)
                        .ok_or_else(|| io::Error::other("smux PSH without SYN"))?;
                    input.write_all(&frame.payload).await?;
                }
                FIN => {
                    let mut input = inputs
                        .remove(&frame.id)
                        .ok_or_else(|| io::Error::other("smux FIN without SYN"))?;
                    input.shutdown().await?;
                }
                NOP => {}
                _ => return Err(io::Error::other("unexpected smux command or stream ID")),
            }
        }
    };
    let write = async {
        while let Some(frame) = rx.recv().await {
            frame.write(&mut writer).await?;
        }
        Ok(())
    };
    tokio::try_join!(read, write)?;
    Ok(())
}

async fn serve_stream(
    id: u32,
    app: DuplexStream,
    mut output: aio::ReadHalf<DuplexStream>,
    tx: mpsc::Sender<Frame>,
    handler: StreamHandler,
) -> io::Result<()> {
    let echo = async {
        match handler {
            StreamHandler::Echo => stream_echo(app).await,
            StreamHandler::Shadowsocks(context) => shadowsocks_echo(app, context).await,
            StreamHandler::ShadowsocksWire => kcptun_ss_wire::serve(app).await,
        }
    };
    let forward = async {
        let mut buf = [0u8; 8192];
        loop {
            let n = output.read(&mut buf).await?;
            let command = if n == 0 { FIN } else { PSH };
            tx.send(Frame {
                command,
                id,
                payload: buf[..n].to_vec(),
            })
            .await
            .map_err(io::Error::other)?;
            if n == 0 {
                return Ok(());
            }
        }
    };
    tokio::try_join!(echo, forward)?;
    Ok(())
}

async fn shadowsocks_echo(io: DuplexStream, context: SharedContext) -> io::Result<()> {
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, TCP_TARGET));
    let config = ServerConfig::new(target, SS_PASSWORD, SS_CIPHER.parse().unwrap())
        .map_err(io::Error::other)?;
    let mut stream = ProxyServerStream::from_stream(context, io, config.method(), config.key());
    match stream.handshake().await? {
        Address::SocketAddress(addr) if addr == target => stream_echo(stream).await,
        Address::DomainNameAddress(host, 0) if host == "sp.udp-over-tcp.arpa" => {
            uot_echo(&mut stream).await
        }
        address => Err(io::Error::other(format!(
            "unexpected Shadowsocks target {address}"
        ))),
    }
}

async fn uot_echo(stream: &mut (impl AsyncRead + AsyncWrite + Unpin)) -> io::Result<()> {
    loop {
        let family = match stream.read_u8().await {
            Ok(family) => family,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        };
        let mut header = vec![family];
        let host_len = match family {
            0 => 4,
            1 => 16,
            2 => {
                let len = stream.read_u8().await?;
                header.push(len);
                usize::from(len)
            }
            _ => {
                return Err(io::Error::other(format!(
                    "unknown UoT address family {family}"
                )))
            }
        };
        let host_start = header.len();
        header.resize(host_start + host_len + 4, 0);
        stream.read_exact(&mut header[host_start..]).await?;
        let len = u16::from_be_bytes(header[header.len() - 2..].try_into().unwrap());
        let mut payload = vec![0; usize::from(len)];
        stream.read_exact(&mut payload).await?;
        stream.write_all(&header).await?;
        stream.write_all(&payload).await?;
        stream.flush().await?;
    }
}
