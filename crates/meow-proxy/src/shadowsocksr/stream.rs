use super::crypto::{CipherConfig, StreamCipher};
use super::obfs::{Obfs, ReadObfs};
use super::protocol::Frames;
use super::Settings;
use bytes::{Buf, Bytes, BytesMut};
use meow_common::ProxyConn;
use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(super) async fn connect<S>(
    mut stream: S,
    settings: &Settings,
    obfs: &Obfs,
    auth: &[u8; 12],
    target: &[u8],
) -> io::Result<SsrStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut wire = settings.cipher.random_iv();
    let mut tx_cipher = settings.cipher.start(&wire);
    let (mut first_frame, frames) =
        settings
            .protocol
            .start(target, auth, &wire, settings.cipher.key());
    tx_cipher.encrypt(&mut first_frame)?;
    wire.extend_from_slice(&first_frame);
    let obfs = obfs
        .first_write(&mut stream, &wire, settings.cipher.key())
        .await?;
    Ok(SsrStream {
        inner: stream,
        obfs,
        frames,
        tx_cipher,
        cipher_setup: settings.cipher.clone(),
        rx_cipher: None,
        wire_in: BytesMut::new(),
        incomplete_iv: BytesMut::new(),
        protocol_in: BytesMut::new(),
        plaintext: BytesMut::new(),
        wire_out: Bytes::new(),
    })
}

pub(super) struct SsrStream<S> {
    inner: S,
    obfs: ReadObfs,
    frames: Frames,
    tx_cipher: StreamCipher,
    cipher_setup: CipherConfig,
    rx_cipher: Option<StreamCipher>,
    wire_in: BytesMut,
    incomplete_iv: BytesMut,
    protocol_in: BytesMut,
    plaintext: BytesMut,
    wire_out: Bytes,
}

impl<S> SsrStream<S> {
    fn decrypt(&mut self, mut encrypted: BytesMut) -> io::Result<()> {
        if self.rx_cipher.is_none() {
            let iv_len = self.cipher_setup.iv_len();
            let needed = iv_len - self.incomplete_iv.len();
            let taken = needed.min(encrypted.len());
            self.incomplete_iv.extend_from_slice(&encrypted[..taken]);
            encrypted.advance(taken);
            if self.incomplete_iv.len() < iv_len {
                return Ok(());
            }
            self.rx_cipher = Some(self.cipher_setup.start(&self.incomplete_iv));
            self.incomplete_iv.clear();
        }
        self.rx_cipher
            .as_mut()
            .expect("cipher initialized above")
            .decrypt(&mut encrypted)?;
        self.protocol_in.unsplit(encrypted);
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for SsrStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // Bound work per poll even when the peer sends only empty records.
        for _ in 0..32 {
            if !this.plaintext.is_empty() {
                let n = this.plaintext.len().min(buf.remaining());
                buf.put_slice(&this.plaintext[..n]);
                this.plaintext.advance(n);
                return Poll::Ready(Ok(()));
            }
            if let Some(plain) = this.frames.decode(&mut this.protocol_in)? {
                this.plaintext = plain;
                continue;
            }
            if let Some(encrypted) = this.obfs.decode(&mut this.wire_in)? {
                this.decrypt(encrypted)?;
                continue;
            }
            let mut chunk = [0; 8192];
            let mut raw = ReadBuf::new(&mut chunk);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut raw))?;
            if raw.filled().is_empty() {
                let clean = this.wire_in.is_empty()
                    && this.incomplete_iv.is_empty()
                    && this.protocol_in.is_empty();
                return Poll::Ready(if clean {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "ssr: incomplete frame",
                    ))
                });
            }
            this.wire_in.extend_from_slice(raw.filled());
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl<S: AsyncWrite + Unpin> SsrStream<S> {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.wire_out.is_empty() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.wire_out))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.wire_out.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SsrStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let max = if matches!(this.frames, Frames::Chain(_)) {
            2800
        } else {
            8100
        };
        let n = data.len().min(max);
        let mut encrypted = this.frames.encode(&data[..n]);
        this.tx_cipher.encrypt(&mut encrypted)?;
        this.wire_out = this.obfs.encode(encrypted).into();
        // This frame is now accepted, including any bytes queued for flush.
        if let Poll::Ready(result) = this.drain(cx) {
            result?;
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + Sync> ProxyConn for SsrStream<S> {}
