#![cfg(feature = "listener-http")]

mod common;

use common::direct_tunnel;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn loopback_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (accepted, connected) = tokio::join!(listener.accept(), TcpStream::connect(addr));
    (accepted.unwrap().0, connected.unwrap())
}

async fn assert_bad_request(request: &[u8]) {
    let (server_stream, mut client_stream) = loopback_pair().await;
    let tunnel = direct_tunnel();
    let src: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let handle = tokio::spawn(async move {
        meow_listener::http_proxy::handle_http(
            &tunnel,
            server_stream,
            src,
            None,
            None,
            "test",
            0,
            None,
        )
        .await;
    });

    client_stream.write_all(request).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(1),
        client_stream.read_to_end(&mut response),
    )
    .await
    .expect("proxy did not reject malformed headers promptly")
    .unwrap();
    assert!(
        response.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
        "unexpected response: {:?}",
        String::from_utf8_lossy(&response)
    );
    handle.await.unwrap();
}

#[tokio::test]
async fn bare_lf_header_is_rejected_instead_of_normalized() {
    assert_bad_request(b"GET http://127.0.0.1:9/ HTTP/1.1\r\nX-A: 1\nContent-Length: 0\r\n\r\n")
        .await;
}

#[tokio::test]
async fn bare_cr_header_is_rejected() {
    assert_bad_request(b"GET http://127.0.0.1:9/ HTTP/1.1\r\nX-A: 1\rContent-Length: 0\r\n\r\n")
        .await;
}

#[tokio::test]
async fn conflicting_content_length_and_transfer_encoding_are_rejected() {
    assert_bad_request(
        b"POST http://127.0.0.1:9/ HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\n",
    )
    .await;
    assert_bad_request(
        b"POST http://127.0.0.1:9/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
    )
    .await;
}

#[tokio::test]
async fn transfer_encoding_on_http_1_0_is_rejected() {
    assert_bad_request(b"POST http://127.0.0.1:9/ HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n")
        .await;
}

/// RFC 9110 §5.4: a duplicated `Host` field makes the authority ambiguous.
/// Origin-form requests were already refused on the hostname gate (a dup
/// leaves no authority to route); absolute-form requests forwarded the
/// pair verbatim — both forms now reject the same way (issue #869).
#[tokio::test]
async fn duplicate_host_headers_are_rejected() {
    assert_bad_request(
        b"GET http://127.0.0.1:9/ HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n",
    )
    .await;
    assert_bad_request(b"GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n").await;
}

/// The streaming validator runs per socket read, so a head delivered one byte
/// at a time must reach the same verdict as one delivered in a single write.
#[tokio::test]
async fn bare_lf_is_rejected_when_the_head_arrives_one_byte_per_write() {
    let (server_stream, mut client_stream) = loopback_pair().await;
    let tunnel = direct_tunnel();
    let src: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let handle = tokio::spawn(async move {
        meow_listener::http_proxy::handle_http(
            &tunnel,
            server_stream,
            src,
            None,
            None,
            "test",
            0,
            None,
        )
        .await;
    });

    let request = b"GET http://127.0.0.1:9/ HTTP/1.1\r\nX-A: 1\nContent-Length: 0\r\n\r\n";
    let writer = tokio::spawn(async move {
        for byte in request {
            // A rejection mid-stream closes the connection, so a short write
            // here is the success path, not a failure.
            if client_stream.write_all(&[*byte]).await.is_err() {
                break;
            }
        }
        let mut response = Vec::new();
        let _ = client_stream.read_to_end(&mut response).await;
        response
    });

    let response = tokio::time::timeout(Duration::from_secs(2), writer)
        .await
        .expect("proxy did not reject the dribbled head promptly")
        .unwrap();
    assert!(
        response.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
        "unexpected response: {:?}",
        String::from_utf8_lossy(&response)
    );
    handle.await.unwrap();
}

/// The inverse property: a body containing a bare LF must not be mistaken for a
/// malformed header when it arrives in a later read than the head.
#[tokio::test]
async fn body_line_feeds_in_a_later_read_are_not_header_errors() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let (captured_tx, captured_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let read = stream.read(&mut chunk).await.unwrap();
            assert_ne!(read, 0, "origin saw EOF before the request completed");
            request.extend_from_slice(&chunk[..read]);
            if request
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .is_some_and(|end| request.len() >= end + 4 + 3)
            {
                break;
            }
        }
        captured_tx.send(request).unwrap();
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    });

    let (server_stream, mut client_stream) = loopback_pair().await;
    let tunnel = direct_tunnel();
    let src: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let handle = tokio::spawn(async move {
        meow_listener::http_proxy::handle_http(
            &tunnel,
            server_stream,
            src,
            None,
            None,
            "test",
            0,
            None,
        )
        .await;
    });

    let head = format!(
        "POST http://{origin_addr}/upload HTTP/1.1\r\nHost: {origin_addr}\r\nContent-Length: 3\r\n\r\n"
    );
    client_stream.write_all(head.as_bytes()).await.unwrap();
    client_stream.flush().await.unwrap();
    // Force a separate read on the listener side before the body lands.
    tokio::time::sleep(Duration::from_millis(50)).await;
    client_stream.write_all(b"a\nb").await.unwrap();
    client_stream.shutdown().await.unwrap();

    let captured = tokio::time::timeout(Duration::from_secs(2), captured_rx)
        .await
        .expect("origin did not receive the request")
        .unwrap();
    assert!(captured.ends_with(b"Content-Length: 3\r\nConnection: close\r\n\r\na\nb"));

    let mut response = Vec::new();
    client_stream.read_to_end(&mut response).await.unwrap();
    assert!(response.starts_with(b"HTTP/1.1 204 No Content\r\n"));
    handle.await.unwrap();
}

#[tokio::test]
async fn valid_obs_text_is_preserved_and_body_line_feeds_are_not_header_errors() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let (captured_tx, captured_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let read = stream.read(&mut chunk).await.unwrap();
            assert_ne!(read, 0, "origin saw EOF before the request completed");
            request.extend_from_slice(&chunk[..read]);
            if request
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .is_some_and(|end| request.len() >= end + 4 + 3)
            {
                break;
            }
        }
        captured_tx.send(request).unwrap();
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    });

    let (server_stream, mut client_stream) = loopback_pair().await;
    let tunnel = direct_tunnel();
    let src: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let handle = tokio::spawn(async move {
        meow_listener::http_proxy::handle_http(
            &tunnel,
            server_stream,
            src,
            None,
            None,
            "test",
            0,
            None,
        )
        .await;
    });

    let mut request =
        format!("POST http://{origin_addr}/upload HTTP/1.1\r\nHost: {origin_addr}\r\nX-Word: caf")
            .into_bytes();
    request.extend_from_slice(b"\xe9\r\nContent-Length: 3\r\n\r\na\nb");
    client_stream.write_all(&request).await.unwrap();
    client_stream.shutdown().await.unwrap();

    let captured = tokio::time::timeout(Duration::from_secs(1), captured_rx)
        .await
        .expect("origin did not receive the request")
        .unwrap();
    let expected_prefix =
        format!("POST /upload HTTP/1.1\r\nHost: {origin_addr}\r\nX-Word: caf").into_bytes();
    assert!(captured.starts_with(&expected_prefix));
    assert!(captured.ends_with(b"\xe9\r\nContent-Length: 3\r\nConnection: close\r\n\r\na\nb"));

    let mut response = Vec::new();
    client_stream.read_to_end(&mut response).await.unwrap();
    assert!(response.starts_with(b"HTTP/1.1 204 No Content\r\n"));
    handle.await.unwrap();
}

#[tokio::test]
async fn explicit_http_rewrite_redirect() {
    tokio::time::timeout(Duration::from_secs(6), async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = origin.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            for expected in ["/untouched", "/old"] {
                let (mut socket, _) = origin.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(socket.read_u8().await.unwrap());
                }
                assert!(head.starts_with(format!("GET {expected} HTTP/1.1\r\n").as_bytes()));
                socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\norigin")
                    .await.unwrap();
                socket.shutdown().await.unwrap();
            }
        });
        let pattern = format!(r"^http://127\.0\.0\.1:{}/old$", addr.port());
        let raw = meow_config::parse_raw_yaml(&format!(
            r#"
http-actions:
  - {{action: redirect, match: '{pattern}', status: 308, location: 'https://rewrite.example/first'}}
  - {{action: redirect, match: '{pattern}', status: 302, location: 'http://rewrite.example/second'}}
"#
        ))
        .unwrap();
        let tunnel = direct_tunnel();
        tunnel.set_http_actions(meow_config::resolve_http_actions(&raw).await.unwrap());

        for (request, expected) in [
            (
                format!("GET http://{addr}/old HTTP/1.1\r\nHost: {addr}\r\n\r\n"),
                "HTTP/1.1 308 Permanent Redirect\r\nLocation: https://rewrite.example/first\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ),
            (
                format!("GET http://{addr}/untouched HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
                "HTTP/1.1 200 OK\r\n",
            ),
            (
                format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\nGET /old HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
                "HTTP/1.1 200",
            ),
        ] {
            let (server, mut client) = loopback_pair().await;
            let tunnel = tunnel.clone();
            let handler = tokio::spawn(async move {
                meow_listener::http_proxy::handle_http(
                    &tunnel, server, "127.0.0.1:1".parse().unwrap(), None, None, "test", 0, None,
                ).await;
            });
            client.write_all(request.as_bytes()).await.unwrap();
            client.shutdown().await.unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).await.unwrap();
            assert!(response.starts_with(expected), "{response:?}");
            if expected.starts_with("HTTP/1.1 200") {
                assert!(response.ends_with("\r\n\r\norigin"), "{response:?}");
            }
            handler.await.unwrap();
        }

        origin.await.unwrap();
    })
    .await
    .expect("explicit HTTP actions and origin forwarding must finish promptly");
}

#[tokio::test]
async fn http_map_local_first_match() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        std::fs::create_dir(&home).unwrap();
        meow_common::set_home_dir(home.clone());
        let expected = b"\0local\xffpayload";
        std::fs::write(home.join("response.bin"), expected).unwrap();
        std::fs::write(dir.path().join("outside.bin"), b"outside the profile").unwrap();

        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = origin.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (mut stream, _) = origin.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.unwrap());
            }
            assert!(head.starts_with(b"GET /untouched HTTP/1.1\r\n"));
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\norigin")
                .await.unwrap();
        });

        let prefix = format!(r"^http://127\.0\.0\.1:{}/", addr.port());
        let yaml = format!(
            r#"
http-actions:
  - {{match: '{prefix}redirect$', action: redirect, location: 'https://local.example/new'}}
  - {{match: '{prefix}(file|redirect)$', action: map-local, file: response.bin, status: 201, content-type: application/x-fixture}}
  - {{match: '{prefix}file$', action: redirect, location: 'https://local.example/wrong'}}
  - {{match: '{prefix}stub$', action: map-local, body: 'offline fixture', status: 202}}
"#
        );

        let raw = meow_config::parse_raw_yaml(&yaml).expect("Map Local parses in the shared table");
        let tunnel = direct_tunnel();
        tunnel.set_http_actions(meow_config::resolve_http_actions(&raw).await.unwrap());

        for (method, path, status, body) in [
            ("GET", "/file", 201, expected.as_slice()),
            ("HEAD", "/file", 201, b""),
            ("GET", "/stub", 202, b"offline fixture"),
            ("GET", "/redirect", 302, b""),
            ("GET", "/untouched", 200, b"origin"),
        ] {
            let (server, mut client) = loopback_pair().await;
            let tunnel = tunnel.clone();
            let handler = tokio::spawn(async move {
                meow_listener::http_proxy::handle_http(
                    &tunnel, server, "127.0.0.1:1".parse().unwrap(), None, None, "test", 0, None,
                ).await;
            });
            client.write_all(format!(
                "{method} http://{addr}{path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
            ).as_bytes()).await.unwrap();
            client.shutdown().await.unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            let split = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            let head = std::str::from_utf8(&response[..split]).unwrap();
            assert!(head.starts_with(&format!("HTTP/1.1 {status} ")), "{head}");
            assert_eq!(&response[split + 4..], body, "{method} {path}");
            if path == "/file" {
                assert!(head.contains("Content-Type: application/x-fixture"), "{head}");
                assert!(head.contains(&format!("Content-Length: {}", expected.len())), "{head}");
            }
            if path == "/redirect" {
                assert!(head.contains("Location: https://local.example/new"), "{head}");
            }
            handler.await.unwrap();
        }
        origin.await.unwrap();

        for (file, expected) in [("missing.bin", "cannot read"), ("../outside.bin", "escapes")] {
            let invalid = meow_config::parse_raw_yaml(&yaml.replace("response.bin", file)).unwrap();
            let result = meow_config::resolve_http_actions(&invalid).await;
            assert!(matches!(result, Err(ref err) if format!("{err:#}").contains(expected)));
        }
    })
    .await
    .expect("Map Local wire requests and the controlled origin must finish");
}
