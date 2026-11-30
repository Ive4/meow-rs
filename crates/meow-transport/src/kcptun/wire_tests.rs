use std::net::Ipv4Addr;

use tokio::io::AsyncReadExt;
use tokio::net::UdpSocket;
use tokio::time::{timeout, Duration};

use super::crypt::{Crypt, MTU_LIMIT};
use super::{KcpConfig, KcpStream};

const KEY: &str = "kcptun-vector-key";

fn hex(bytes: &str) -> Vec<u8> {
    assert_eq!(bytes.len() % 2, 0);
    (0..bytes.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&bytes[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn opens_pinned_kcp_go_crypt_envelopes() {
    // The archived harness pins kcp-go v5.6.72. These packets were
    // assembled from its envelope layout with fixed nonces, OpenSSL
    // (AES/CAST5/3DES), Nettle (Blowfish/Twofish/Salsa20), the existing
    // x/crypto TEA/XTEA block vectors, and Python's PBKDF2 and CRC32.
    let fixtures = [
        ("aes", "6bc604e890b84293d32caa50c36d38d92f4619aad00033cfd0e030d7885af8a9c716ef0c734a15"),
        ("aes-256", "6bc604e890b84293d32caa50c36d38d92f4619aad00033cfd0e030d7885af8a9c716ef0c734a15"),
        ("aes-128", "ebe8e690a266c036f0e91d3816c6b21052779561eb2b6bae5c7dd80d898949d4906ba2c1b05a4f"),
        ("aes-192", "2c7a937cf4ffeddbc8f430efdfcbffb8ad586066199c22d630a31f21ace355aefc9cf74c1b3386"),
        ("aes-128-gcm", "000102030405060708090a0b8d7c3ae36bfc8ca4726b682aa2aa54996ecc521470dfed596d8a0acacb72d37f04db45"),
        ("salsa20", "0001020304050607737556d7a8b22d54a85af26d265fda58705d2d96d8a72b020ce810cf7f1989"),
        ("blowfish", "1ec0f5a67095ce96d10fddf52421ab61228d22536081928d3022b27fe4374fbb3516b54ad0d893"),
        ("twofish", "ed78954dc4714ae43624f4ea15d81b43692f0ca54f8c71dc679727f180db663ee35e114b968feb"),
        ("cast5", "63e031762f06bfd427d45f57ff3dfa7655d87365e7b356d8852ba0f305678c7d413288a5e0b970"),
        ("3des", "316a2c196bc5899ad6d7aa4cecc10547aeff97f09548ce3eaa7e29fd5ab1daee048ef070820c37"),
        ("xtea", "324c9fe5ff9d17d9348137ff92fc947e33ab82fedc01f5775de6ac7cf8170077c896bed9e01f15"),
        ("tea", "3d98b99ae021e497188d4ae76782159b24fac3aba010755da779226fe26a077766a8c2e4928957"),
        ("xor", "c2ddcc1afe1926d1d17590cdd65fc2d27648fe4a63630b99fc9053cf1a3c1d523cda9d5ea3664a"),
        ("none", "000102030405060708090a0b0c0d0e0f69defde46b637074756e00ff7769726520766563746f72"),
        ("null", "6b637074756e00ff7769726520766563746f72"),
    ];
    for (name, wire) in fixtures {
        let mut packet = hex(wire);
        let crypt = Crypt::new(name, KEY.as_bytes()).unwrap();
        crypt
            .open(&mut packet)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(packet, b"kcptun\x00\xffwire vector", "{name}");
    }
}

#[tokio::test]
async fn pinned_kcp_wire_ack_and_fec_recovery() {
    // A 2+1 FEC block containing KCP PUSH #0 ("first") and #1 ("second").
    // Only #1 and the parity are sent; the systematic GF(256) parity row
    // [3, 2] over lengths (including the u16 itself) and padded segments
    // independently encodes the missing #0. Both carry an AES envelope.
    let push1 = hex("6bc604e890b84293d32caa50c36d38d988a6b7a0ba6343bb548e1028bb00a8dd58827bca35ec64a9a359565d19f5a9fb3091fd9130045cbb85ba");
    let parity = hex("6bc604e890b84293d32caa50c36d38d9ba08e7dfb96343bb578e5128bb00a8dd59cd8a3d48b7f87cd4d22dec8c291390c988721fe97c0d9cc82a");
    let ack1 = hex("00000000f1001a00443322115200000248000000010000000000000000000000");

    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    client.connect(peer.local_addr().unwrap()).await.unwrap();
    peer.connect(client.local_addr().unwrap()).await.unwrap();
    let cfg = KcpConfig {
        key: KEY.into(),
        crypt: "aes".into(),
        data_shard: 2,
        parity_shard: 1,
        ack_nodelay: true,
        ..KcpConfig::default()
    };
    let mut stream = KcpStream::connect(Box::new(client), 0x1122_3344, &cfg).unwrap();
    timeout(Duration::from_secs(5), async {
        let peer_exchange = async {
            peer.send(&push1).await.unwrap();
            let mut wire = [0; MTU_LIMIT];
            let n = peer.recv(&mut wire).await.unwrap();
            let mut packet = wire[..n].to_vec();
            Crypt::new("aes", KEY.as_bytes())
                .unwrap()
                .open(&mut packet)
                .unwrap();
            assert_eq!(packet, ack1, "ACK for the out-of-order PUSH");
            peer.send(&parity).await.unwrap();
        };
        let mut received = [0; 11];
        let (read, ()) = tokio::join!(stream.read_exact(&mut received), peer_exchange);
        read.unwrap();
        assert_eq!(&received, b"firstsecond");
    })
    .await
    .expect("KCP must ACK PUSH #1 and recover missing PUSH #0 from parity");
}
