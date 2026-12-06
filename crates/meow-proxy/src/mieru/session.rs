use super::carrier::{Carrier, Registration};
use super::wire::{Ack, Frame, Kind, PACKET_PAYLOAD, STREAM_PAYLOAD};
use bytes::{Buf, Bytes, BytesMut};
use meow_common::ProxyConn;
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep_until, Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

const FRONT_BUFFER: usize = 64 * 1024;
const WINDOW: usize = 24;
const INITIAL_RETRY: Duration = Duration::from_millis(150);
const MAX_RETRIES: u32 = 12;
const KEEPALIVE: Duration = Duration::from_secs(10);
pub(super) const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
type Ready = oneshot::Receiver<io::Result<()>>;

pub(super) struct Pipe {
    io: DuplexStream,
    stop: CancellationToken,
}

impl Pipe {
    pub(super) fn open(carrier: Arc<Carrier>, request: Bytes) -> io::Result<(Self, Ready)> {
        let (registration, incoming) = carrier.register()?;
        let (io, relay) = tokio::io::duplex(FRONT_BUFFER);
        let (ready, wait) = oneshot::channel();
        let stop = CancellationToken::new();
        let cancel = stop.clone();
        tokio::spawn(async move {
            let mut session = Session::new(carrier, registration, ready);
            let result = tokio::select! {
                () = cancel.cancelled() => Ok(()),
                result = session.run(incoming, relay, request) => result,
            };
            if !session.peer_closed {
                session
                    .carrier
                    .finish_session(Frame::new(
                        Kind::Close,
                        session.id(),
                        session.next_send,
                        Bytes::new(),
                    ))
                    .await;
            }
            if let Some(ready) = session.ready.take() {
                let _ = ready.send(result.and(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Mieru session ended before the target responded",
                ))));
            } else if let Err(error) = result {
                tracing::debug!(%error, "Mieru session ended");
            }
            cancel.cancel();
        });
        Ok((Self { io, stop }, wait))
    }

    pub(super) fn stop_token(&self) -> CancellationToken {
        self.stop.clone()
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

impl ProxyConn for Pipe {}

impl AsyncRead for Pipe {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Pipe {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

struct Sent {
    frame: Frame,
    due: Instant,
    retries: u32,
}

struct Session {
    carrier: Arc<Carrier>,
    registration: Registration,
    ready: Option<oneshot::Sender<io::Result<()>>>,
    reply: BytesMut,
    next_send: u32,
    next_receive: u32,
    peer_window: usize,
    peer_opened: bool,
    peer_closed: bool,
    sent: BTreeMap<u32, Sent>,
    future: BTreeMap<u32, Frame>,
    output: VecDeque<Bytes>,
}

impl Session {
    fn new(
        carrier: Arc<Carrier>,
        registration: Registration,
        ready: oneshot::Sender<io::Result<()>>,
    ) -> Self {
        Self {
            carrier,
            registration,
            ready: Some(ready),
            reply: BytesMut::new(),
            next_send: 0,
            next_receive: 0,
            peer_window: WINDOW,
            peer_opened: false,
            peer_closed: false,
            sent: BTreeMap::new(),
            future: BTreeMap::new(),
            output: VecDeque::new(),
        }
    }

    fn id(&self) -> u32 {
        self.registration.id
    }

    async fn run(
        &mut self,
        mut incoming: mpsc::Receiver<Frame>,
        relay: DuplexStream,
        request: Bytes,
    ) -> io::Result<()> {
        let (mut input, mut output) = tokio::io::split(relay);
        let chunk = if self.carrier.packet {
            PACKET_PAYLOAD
        } else {
            STREAM_PAYLOAD
        };
        let mut upload = vec![0; chunk];
        let deadline = Instant::now() + REQUEST_TIMEOUT;
        let mut timer = tokio::time::interval(Duration::from_millis(40));
        timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut heartbeat = tokio::time::interval_at(Instant::now() + KEEPALIVE, KEEPALIVE);
        heartbeat.set_missed_tick_behavior(MissedTickBehavior::Skip);
        self.transmit(Kind::Open, request).await?;

        loop {
            if self.peer_closed && self.output.is_empty() {
                return output.shutdown().await;
            }
            let pending = self.output.front().map_or(&[][..], Bytes::as_ref);
            let can_send = !self.peer_closed
                && (!self.carrier.packet
                    || (self.peer_opened && self.sent.len() < self.peer_window.min(WINDOW)));
            let can_receive = self.carrier.packet || self.output.len() < WINDOW;
            tokio::select! {
                read = input.read(&mut upload), if can_send => {
                    let n = read?;
                    if n == 0 {
                        return Ok(());
                    }
                    self.transmit(Kind::ClientData, Bytes::copy_from_slice(&upload[..n])).await?;
                }
                wrote = output.write(pending), if !pending.is_empty() => {
                    let n = wrote?;
                    if n == 0 {
                        return Err(io::ErrorKind::WriteZero.into());
                    }
                    let front = self.output.front_mut().unwrap();
                    front.advance(n);
                    if front.is_empty() {
                        let had_no_credit = self.window() == 0;
                        self.output.pop_front();
                        if self.carrier.packet && !self.peer_closed {
                            self.drain_ordered()?;
                            if had_no_credit && self.window() != 0 {
                                self.acknowledge().await?;
                            }
                        }
                    }
                }
                received = incoming.recv(), if can_receive && !self.peer_closed => {
                    let frame = received.ok_or_else(super::carrier::closed)?;
                    self.receive(frame).await?;
                }
                _ = timer.tick(), if self.carrier.packet && !self.sent.is_empty() => {
                    self.retransmit().await?;
                }
                _ = heartbeat.tick(), if self.carrier.packet && self.peer_opened && !self.peer_closed => {
                    self.acknowledge().await?;
                }
                () = sleep_until(deadline), if self.ready.is_some() => {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "Mieru target handshake timed out"));
                }
            }
        }
    }

    fn window(&self) -> usize {
        WINDOW.saturating_sub(self.output.len() + self.future.len())
    }

    fn ack(&self) -> Ack {
        Ack {
            next: self.next_receive,
            window: self.window() as u16,
        }
    }

    async fn transmit(&mut self, kind: Kind, payload: Bytes) -> io::Result<()> {
        let seq = self.next_send;
        self.next_send = increment(seq)?;
        let mut frame = Frame::new(kind, self.id(), seq, payload);
        frame.ack = self.ack();
        if self.carrier.packet {
            self.carrier.send(frame.clone()).await?;
            self.sent.insert(
                seq,
                Sent {
                    frame,
                    due: Instant::now() + INITIAL_RETRY,
                    retries: 0,
                },
            );
            Ok(())
        } else {
            self.carrier.send(frame).await
        }
    }

    async fn retransmit(&mut self) -> io::Result<()> {
        let now = Instant::now();
        let ack = self.ack();
        for flight in self.sent.values_mut().filter(|sent| sent.due <= now) {
            if flight.retries == MAX_RETRIES {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Mieru packet retry limit reached",
                ));
            }
            flight.frame.ack = ack;
            self.carrier.send(flight.frame.clone()).await?;
            flight.retries += 1;
            flight.due = now + INITIAL_RETRY * flight.retries.min(6);
        }
        Ok(())
    }

    async fn acknowledge(&self) -> io::Result<()> {
        let mut ack = Frame::new(
            Kind::ClientAck,
            self.id(),
            self.next_send.saturating_sub(1),
            Bytes::new(),
        );
        ack.ack = self.ack();
        self.carrier.send(ack).await
    }

    async fn receive(&mut self, frame: Frame) -> io::Result<()> {
        if self.carrier.packet && matches!(frame.kind, Kind::ServerAck | Kind::ServerData) {
            if frame.ack.next > self.next_send {
                return Err(io::Error::other("Mieru peer acknowledged unsent data"));
            }
            self.sent.retain(|sequence, _| *sequence >= frame.ack.next);
            self.peer_window = usize::from(frame.ack.window);
        }
        match frame.kind {
            Kind::ServerAck => Ok(()),
            Kind::Close | Kind::Closed => {
                self.peer_closed = true;
                self.sent.clear();
                if frame.kind == Kind::Close {
                    self.carrier
                        .finish_session(Frame::new(
                            Kind::Closed,
                            self.id(),
                            self.next_send,
                            Bytes::new(),
                        ))
                        .await;
                }
                if frame.status != 0 {
                    return Err(io::Error::other("Mieru peer rejected the session"));
                }
                Ok(())
            }
            Kind::Opened | Kind::ServerData => {
                if self.carrier.packet {
                    let seq = frame.sequence;
                    if seq >= self.next_receive
                        && (seq - self.next_receive) < WINDOW as u32
                        && self.window() != 0
                    {
                        self.future.entry(seq).or_insert(frame);
                    }
                    self.drain_ordered()?;
                    self.acknowledge().await
                } else if frame.sequence == self.next_receive {
                    self.deliver(frame)
                } else {
                    Err(io::Error::other("out-of-order record on Mieru TCP carrier"))
                }
            }
            _ => Err(io::Error::other("unexpected Mieru server record")),
        }
    }

    fn drain_ordered(&mut self) -> io::Result<()> {
        while self.output.len() < WINDOW {
            let Some(frame) = self.future.remove(&self.next_receive) else {
                break;
            };
            self.deliver(frame)?;
        }
        Ok(())
    }

    fn deliver(&mut self, mut frame: Frame) -> io::Result<()> {
        self.next_receive = increment(self.next_receive)?;
        if frame.kind == Kind::Opened {
            if frame.status != 0 {
                return Err(io::Error::other("Mieru peer rejected the session"));
            }
            self.peer_opened = true;
            self.sent.remove(&0);
        }
        if self.ready.is_some() {
            self.reply.extend_from_slice(&frame.payload);
            let Some(length) = reply_length(&self.reply)? else {
                return Ok(());
            };
            self.reply.advance(length);
            frame.payload = self.reply.split().freeze();
            if let Some(ready) = self.ready.take() {
                let _ = ready.send(Ok(()));
            }
        }
        if !frame.payload.is_empty() {
            self.output.push_back(frame.payload);
        }
        Ok(())
    }
}

fn increment(seq: u32) -> io::Result<u32> {
    seq.checked_add(1)
        .ok_or_else(|| io::Error::other("Mieru session sequence exhausted"))
}

fn reply_length(reply: &[u8]) -> io::Result<Option<usize>> {
    if reply.len() < 4 {
        return Ok(None);
    }
    if reply[..3] != [5, 0, 0] {
        return Err(io::Error::other("Mieru peer rejected the target"));
    }
    let length = match reply[3] {
        1 => 10,
        4 => 22,
        3 if reply.len() > 4 => 7 + usize::from(reply[4]),
        3 => return Ok(None),
        _ => return Err(io::Error::other("invalid Mieru target response")),
    };
    Ok((reply.len() >= length).then_some(length))
}
