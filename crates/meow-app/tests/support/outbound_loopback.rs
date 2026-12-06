use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::process::{Child, Command};
use tokio::time::{sleep, timeout};

pub(super) const DEADLINE: Duration = Duration::from_secs(8);

pub(super) fn tcp_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

pub(super) fn udp_port() -> u16 {
    // Windows can allocate sequential UDP ports inside a reserved TCP range.
    for _ in 0..1024 {
        let udp = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = udp.local_addr().unwrap();
        if std::net::TcpListener::bind(addr).is_ok() {
            return addr.port();
        }
    }
    panic!("no port available for a local TCP and UDP listener");
}

pub(super) async fn spawn(binary: &Path, home: &Path, yaml: &str, readiness_port: u16) -> Child {
    let config = home.join("config.yaml");
    std::fs::write(&config, yaml).unwrap();
    let mut command = Command::new(binary);
    command.arg("-d").arg(home).arg("-f").arg(config);
    spawn_command(command, home, readiness_port).await
}

pub(super) async fn spawn_command(mut command: Command, home: &Path, readiness_port: u16) -> Child {
    let log = home.join("process.log");
    let stdout = std::fs::File::create(&log).unwrap();
    let stderr = stdout.try_clone().unwrap();
    let program = command
        .as_std()
        .get_program()
        .to_string_lossy()
        .into_owned();
    let mut child = command
        .kill_on_drop(true)
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .unwrap();
    let ready = timeout(DEADLINE, async {
        while child.try_wait().unwrap().is_none() {
            if TcpStream::connect((Ipv4Addr::LOCALHOST, readiness_port))
                .await
                .is_ok()
            {
                return true;
            }
            sleep(Duration::from_millis(25)).await;
        }
        false
    })
    .await;
    assert!(
        matches!(ready, Ok(true)),
        "{} failed to start: {}",
        program,
        std::fs::read_to_string(log).unwrap_or_default()
    );
    child
}

pub(super) async fn echo_origins() -> (SocketAddr, SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let (tcp_addr, udp_addr) = (tcp.local_addr().unwrap(), udp.local_addr().unwrap());
    let accepted = Arc::new(AtomicUsize::new(0));
    let counts = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok((conn, _)) = tcp.accept().await {
            counts.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let (mut reader, mut writer) = conn.into_split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    let datagrams = Arc::new(AtomicUsize::new(0));
    let udp_counts = Arc::clone(&datagrams);
    tokio::spawn(async move {
        let mut buf = vec![0; 8192];
        while let Ok((n, peer)) = udp.recv_from(&mut buf).await {
            udp_counts.fetch_add(1, Ordering::Relaxed);
            udp.send_to(&buf[..n], peer).await.unwrap();
        }
    });
    (tcp_addr, udp_addr, accepted, datagrams)
}

fn udp_header(addr: SocketAddr) -> [u8; 10] {
    let SocketAddr::V4(addr) = addr else {
        panic!("IPv4 loopback expected")
    };
    let [a, b, c, d] = addr.ip().octets();
    let [hi, lo] = addr.port().to_be_bytes();
    [0, 0, 0, 1, a, b, c, d, hi, lo]
}

pub(super) async fn socks_request(
    port: u16,
    command: u8,
    dst: SocketAddr,
) -> (TcpStream, [u8; 10]) {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut auth = [0; 2];
    stream.read_exact(&mut auth).await.unwrap();
    assert_eq!(auth, [5, 0]);
    let mut request = udp_header(dst);
    request[0] = 5;
    request[1] = command;
    stream.write_all(&request).await.unwrap();
    let mut response = [0; 10];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(response[0], 5);
    (stream, response)
}

pub(super) async fn tcp_roundtrip(
    mixed: u16,
    dst: SocketAddr,
    half_close: bool,
) -> std::io::Result<()> {
    let (stream, reply) = socks_request(mixed, 1, dst).await;
    if reply[1] != 0 {
        return Err(std::io::Error::other(format!(
            "SOCKS5 CONNECT failed: {reply:?}"
        )));
    }
    let payload: Vec<_> = (0..160_000).map(|index| (index % 251) as u8).collect();
    let (mut reader, mut writer) = stream.into_split();
    let upload = async {
        writer.write_all(&payload).await?;
        if half_close {
            writer.shutdown().await?;
        }
        Ok(())
    };
    let download = async {
        let echoed = if half_close {
            let mut echoed = Vec::new();
            reader.read_to_end(&mut echoed).await?;
            echoed
        } else {
            let mut echoed = vec![0; payload.len()];
            reader.read_exact(&mut echoed).await?;
            echoed
        };
        if echoed != payload {
            return Err(std::io::Error::other(format!(
                "TCP echo differs ({} bytes received, {} expected)",
                echoed.len(),
                payload.len()
            )));
        }
        Ok(())
    };
    tokio::try_join!(upload, download)?;
    Ok(())
}

pub(super) async fn udp_roundtrip(mixed: u16, dst: SocketAddr, payload_len: usize) {
    let association = "0.0.0.0:0".parse().unwrap();
    let (_control, reply) = socks_request(mixed, 3, association).await;
    assert_eq!(reply[..4], [5, 0, 0, 1]);
    let relay = SocketAddr::from((
        Ipv4Addr::LOCALHOST,
        u16::from_be_bytes([reply[8], reply[9]]),
    ));
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut frame = udp_header(dst).to_vec();
    frame.extend((0..payload_len).map(|i| (i % 251) as u8));
    let mut echoed = vec![0; frame.len() + 1];
    for sequence in [0, 1, 2] {
        frame[10] = sequence;
        socket.send_to(&frame, relay).await.unwrap();
        let (size, source) = socket.recv_from(&mut echoed).await.unwrap();
        assert_eq!(source, relay);
        assert_eq!(&echoed[..size], frame);
    }
}
