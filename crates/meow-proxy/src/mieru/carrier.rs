use super::wire::{Cipher, Frame};
use crate::dialer::UdpTarget;
use meow_common::{ProxyPacketConn, Result};
use meow_transport::Stream;
use parking_lot::Mutex;
use std::collections::{hash_map::Entry, HashMap};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

const MAX_SESSIONS: usize = 64;
const UNKNOWN_LOCAL: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

struct Shared {
    sessions: Mutex<HashMap<u32, mpsc::Sender<Frame>>>,
    stop: CancellationToken,
}

struct Outgoing {
    frame: Frame,
    written: Option<oneshot::Sender<()>>,
}

pub(super) struct Carrier {
    shared: Arc<Shared>,
    send: mpsc::Sender<Outgoing>,
    pub local: SocketAddr,
    pub packet: bool,
}

impl Carrier {
    fn new(
        packet: bool,
        local: SocketAddr,
        stop: CancellationToken,
    ) -> (Arc<Self>, mpsc::Receiver<Outgoing>) {
        let (send, outgoing) = mpsc::channel(64);
        let shared = Arc::new(Shared {
            sessions: Mutex::new(HashMap::new()),
            stop,
        });
        (
            Arc::new(Self {
                shared,
                send,
                local,
                packet,
            }),
            outgoing,
        )
    }

    pub(super) fn stream(
        socket: Box<dyn Stream>,
        cipher: Cipher,
        stop: CancellationToken,
    ) -> Arc<Self> {
        let (carrier, mut outgoing) = Self::new(false, UNKNOWN_LOCAL, stop);
        let shared = Arc::clone(&carrier.shared);
        let (mut reader, mut writer) = tokio::io::split(socket);
        tokio::spawn(async move {
            let read = async {
                let mut nonce = None;
                loop {
                    let frame = cipher.receive_stream(&mut reader, &mut nonce).await?;
                    shared.deliver(frame, true).await;
                }
            };
            let write = async {
                let mut nonce = None;
                while let Some(Outgoing { frame, written }) = outgoing.recv().await {
                    cipher.send_stream(&mut writer, &mut nonce, &frame).await?;
                    if let Some(written) = written {
                        let _ = written.send(());
                    }
                }
                Ok(())
            };
            let result: Result<()> = tokio::select! {
                () = shared.stop.cancelled() => Ok(()),
                result = read => result,
                result = write => result,
            };
            if let Err(error) = result {
                tracing::debug!(%error, "Mieru TCP carrier closed");
            }
            shared.close();
        });
        carrier
    }

    pub(super) fn datagrams(
        socket: Arc<dyn ProxyPacketConn>,
        remote: UdpTarget,
        cipher: Cipher,
        stop: CancellationToken,
    ) -> Arc<Self> {
        let local = socket.local_addr().unwrap_or(UNKNOWN_LOCAL);
        let (carrier, mut outgoing) = Self::new(true, local, stop);
        let shared = Arc::clone(&carrier.shared);
        tokio::spawn(async move {
            let read = async {
                let mut buffer = vec![0; u16::MAX as usize];
                loop {
                    let (length, source) = socket.read_packet(&mut buffer).await?;
                    if remote.src_matches(source) {
                        if let Ok(frame) = cipher.decode_packet(&buffer[..length]) {
                            shared.deliver(frame, false).await;
                        }
                    }
                }
            };
            let write = async {
                let destination = remote.write_dst();
                while let Some(Outgoing { frame, written }) = outgoing.recv().await {
                    let packet = cipher.encode_packet(&frame)?;
                    let sent = socket.write_packet(&packet, &destination).await?;
                    if sent != packet.len() {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "short Mieru packet write",
                        )
                        .into());
                    }
                    if let Some(written) = written {
                        let _ = written.send(());
                    }
                }
                Ok(())
            };
            let result: Result<()> = tokio::select! {
                () = shared.stop.cancelled() => Ok(()),
                result = read => result,
                result = write => result,
            };
            if let Err(error) = result {
                tracing::debug!(%error, "Mieru UDP carrier closed");
            }
            let _ = socket.close();
            shared.close();
        });
        carrier
    }

    pub(super) fn register(&self) -> io::Result<(Registration, mpsc::Receiver<Frame>)> {
        let mut sessions = self.shared.sessions.lock();
        if self.is_closed() || sessions.len() >= MAX_SESSIONS {
            return Err(io::Error::other(
                "Mieru carrier cannot open another session",
            ));
        }
        let (sender, receiver) = mpsc::channel(32);
        let id = loop {
            let id: u32 = rand::random();
            if id == 0 {
                continue;
            }
            if let Entry::Vacant(entry) = sessions.entry(id) {
                entry.insert(sender);
                break id;
            }
        };
        Ok((
            Registration {
                shared: Arc::clone(&self.shared),
                id,
            },
            receiver,
        ))
    }

    pub(super) fn load(&self) -> usize {
        self.shared.sessions.lock().len()
    }

    pub(super) fn is_closed(&self) -> bool {
        self.shared.stop.is_cancelled()
    }

    pub(super) async fn send(&self, frame: Frame) -> io::Result<()> {
        self.send
            .send(Outgoing {
                frame,
                written: None,
            })
            .await
            .map_err(|_| closed())
    }

    pub(super) async fn finish_session(&self, frame: Frame) {
        let (written, wait) = oneshot::channel();
        let flush = async {
            if self
                .send
                .send(Outgoing {
                    frame,
                    written: Some(written),
                })
                .await
                .is_ok()
            {
                let _ = wait.await;
            }
        };
        let _ = tokio::time::timeout(Duration::from_millis(200), flush).await;
    }
}

impl Drop for Carrier {
    fn drop(&mut self) {
        self.shared.stop.cancel();
    }
}

impl Shared {
    async fn deliver(&self, frame: Frame, reliable: bool) {
        let sender = self.sessions.lock().get(&frame.id).cloned();
        if let Some(sender) = sender {
            if reliable {
                let _ = sender.send(frame).await;
            } else {
                let _ = sender.try_send(frame);
            }
        }
    }

    fn close(&self) {
        self.stop.cancel();
        self.sessions.lock().clear();
    }
}

pub(super) struct Registration {
    shared: Arc<Shared>,
    pub id: u32,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.shared.sessions.lock().remove(&self.id);
    }
}

pub(super) fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "Mieru carrier closed")
}
