use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use meow_proxy::mux::{address, h2mux, request::Request, smux, yamux};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::vless_peer::{self, Destination};

#[tokio::test]
async fn vless_and_sing_mux_prefix_vectors() {
    let mut request = &b"\x00abcdefghijklmnop\x00\x01\x12\x34\x01\x7f\x00\x00\x01!"[..];
    assert_eq!(
        vless_peer::read_request(&mut request, b"abcdefghijklmnop")
            .await
            .unwrap(),
        Destination::Tcp(([127, 0, 0, 1], 0x1234).into())
    );
    assert_eq!(request, b"!");

    for (protocol, wire) in [(0, b"\x00\x00"), (1, b"\x00\x01"), (2, b"\x00\x02")] {
        assert_eq!(&Request::new(0, protocol, false).encode(), wire);
    }
    let mut wire = b"\x01\x02\x01\x01\x00".to_vec();
    wire.extend_from_slice(&[0x5a; 256]);
    wire.extend_from_slice(b"!");
    let (decoded, consumed) = Request::decode(&wire).unwrap();
    assert_eq!(decoded, Request::new(1, 2, true));
    assert_eq!(&wire[consumed..], b"!");
    assert_eq!(
        address::encode_stream_request("127.0.0.1", 0x1234).unwrap(),
        b"\x00\x00\x01\x7f\x00\x00\x01\x12\x34"
    );
}

async fn exchange(client: impl Future<Output = ()>, peer: impl Future<Output = ()>) {
    tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(client, peer) })
        .await
        .expect("pinned wire exchange stalled");
}

#[tokio::test]
async fn smux_v1_syn_and_psh_vectors() {
    let (io, mut wire) = tokio::io::duplex(4096);
    exchange(
        async {
            let session = Arc::new(smux::Session::client(io).unwrap());
            let mut stream = session.open_stream().await.unwrap();
            stream.write_u8(b'?').await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), b'!');
        },
        async {
            let mut frames = [0; 17];
            wire.read_exact(&mut frames).await.unwrap();
            assert_eq!(
                &frames,
                b"\x01\x00\x00\x00\x01\x00\x00\x00\x01\x02\x01\x00\x01\x00\x00\x00?"
            );
            wire.write_all(b"\x01\x02\x01\x00\x01\x00\x00\x00!")
                .await
                .unwrap();
        },
    )
    .await;
}

#[tokio::test]
async fn yamux_data_syn_and_ack_vectors() {
    let (io, mut wire) = tokio::io::duplex(4096);
    exchange(
        async {
            let session = yamux::Session::client(io).unwrap();
            let mut stream = session.open_stream().await.unwrap();
            stream.write_u8(b'?').await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), b'!');
        },
        async {
            let mut header = [0; 12];
            wire.read_exact(&mut header).await.unwrap();
            if header.starts_with(b"\x00\x02\x00\x01\x00\x00\x00\x00") {
                header[3] = 2;
                wire.write_all(&header).await.unwrap();
                wire.read_exact(&mut header).await.unwrap();
            }
            assert_eq!(&header, b"\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x01");
            assert_eq!(wire.read_u8().await.unwrap(), b'?');
            wire.write_all(b"\x00\x00\x00\x02\x00\x00\x00\x01\x00\x00\x00\x01!")
                .await
                .unwrap();
        },
    )
    .await;
}

#[tokio::test]
async fn h2mux_preface_and_status_200_vector() {
    let (io, mut wire) = tokio::io::duplex(4096);
    exchange(
        async {
            let session = h2mux::Session::client(io).await.unwrap();
            let mut stream = session.open_stream().await.unwrap();
            stream.write_u8(b'?').await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), b'!');
        },
        async {
            let mut preface = [0; 24];
            wire.read_exact(&mut preface).await.unwrap();
            assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
            let (settings, _) = read_h2_frame(&mut wire).await;
            assert_eq!(&settings[3..], b"\x04\x00\x00\x00\x00\x00");
            wire.write_all(b"\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x04\x01\x00\x00\x00\x00")
                .await
                .unwrap();

            let mut headers = false;
            for _ in 0..8 {
                let (header, data) = read_h2_frame(&mut wire).await;
                match header[3] {
                    1 => {
                        assert_eq!(&header[4..], b"\x04\x00\x00\x00\x01");
                        headers = true;
                    }
                    0 => {
                        assert!(headers, "H2Mux DATA arrived before CONNECT HEADERS");
                        assert_eq!(&header[4..], b"\x00\x00\x00\x00\x01");
                        assert_eq!(data, b"?");
                        wire.write_all(b"\x00\x00\x01\x01\x04\x00\x00\x00\x01\x88\x00\x00\x01\x00\x01\x00\x00\x00\x01!")
                            .await
                            .unwrap();
                        return;
                    }
                    4 | 8 => {}
                    frame => panic!("unexpected H2Mux frame type {frame}"),
                }
            }
            panic!("missing H2Mux DATA");
        },
    )
    .await;
}

async fn read_h2_frame(wire: &mut tokio::io::DuplexStream) -> ([u8; 9], Vec<u8>) {
    let mut header = [0; 9];
    wire.read_exact(&mut header).await.unwrap();
    let size = u32::from_be_bytes([0, header[0], header[1], header[2]]);
    assert!(size <= 16_384);
    let mut data = vec![0; size as usize];
    wire.read_exact(&mut data).await.unwrap();
    (header, data)
}
