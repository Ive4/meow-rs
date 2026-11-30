use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

use crate::vless_peer::{self, Destination};

// Keep the address and UUID in sync with config-bench-vless.yaml.
const LISTEN: &str = "127.0.0.1:17893";
const UUID: [u8; 16] = *b"\x9b\x2e\x0d\x8a\x00\x00\x40\x00\x80\x00\x00\x00\x00\x00\xb1\xe5";
pub const NAME: &str = "rust-vless-loopback";

pub async fn with_peer<T>(
    echo: SocketAddr,
    concurrency: usize,
    workload: impl Future<Output = Result<T>>,
) -> Result<T> {
    let listener = TcpListener::bind(LISTEN)
        .await
        .with_context(|| format!("bind benchmark VLESS fixture at {LISTEN}"))?;
    let connected = Arc::new(AtomicBool::new(false));
    let max_streams = concurrency.saturating_mul(2).max(16);
    eprintln!("[proxied] {NAME} listening at {LISTEN}");
    tokio::select! {
        result = serve(listener, echo, max_streams, Arc::clone(&connected)) => match result? {},
        result = workload => {
            let result = result?;
            ensure!(connected.load(Ordering::Relaxed), "proxied benchmark did not use the VLESS fixture");
            Ok(result)
        }
    }
}

async fn serve(
    listener: TcpListener,
    echo: SocketAddr,
    max_streams: usize,
    connected: Arc<AtomicBool>,
) -> Result<Infallible> {
    let mut children = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept(), if children.len() < max_streams => {
                let (socket, _) = accepted.context("accept benchmark VLESS connection")?;
                children.spawn(relay(socket, echo, Arc::clone(&connected)));
            }
            Some(result) = children.join_next() => result??,
        }
    }
}

async fn relay(mut stream: TcpStream, echo: SocketAddr, connected: Arc<AtomicBool>) -> Result<()> {
    let mut target = tokio::time::timeout(Duration::from_secs(5), async {
        stream.set_nodelay(true)?;
        let request = vless_peer::read_request(&mut stream, &UUID).await?;
        ensure!(
            request == Destination::Tcp(echo) && echo.ip().is_loopback(),
            "benchmark VLESS fixture denied {request:?}, expected {echo}"
        );
        let target = TcpStream::connect(echo).await?;
        target.set_nodelay(true)?;
        stream.write_all(vless_peer::ACCEPT).await?;
        Ok(target)
    })
    .await
    .context("benchmark VLESS handshake timed out")??;
    connected.store(true, Ordering::Relaxed);
    match tokio::io::copy_bidirectional(&mut stream, &mut target).await {
        Ok(_) => Ok(()),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(error).context("benchmark VLESS relay"),
    }
}
