use std::net::Ipv4Addr;

use aes_gcm::aead::Aead;
use aes_gcm::aes::cipher::{BlockEncrypt, KeyInit};
use aes_gcm::{aes::Aes256, Aes128Gcm};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::{timeout, Duration};

use super::crypt::{Crypt, MTU_LIMIT};
use super::{comp_stream, KcpConfig, KcpStream};

const KEY: &str = "kcptun-vector-key";
const CONV: u32 = 0x1122_3344;
const DEADLINE: Duration = Duration::from_secs(5);
const SESSION_KEY: &str = "740c9ef1b6c5793a823d08a6692a6a1742b05eae0bb0b47f5b356d51a1e2f554";

fn hex(bytes: &str) -> Vec<u8> {
    assert_eq!(bytes.len() % 2, 0);
    (0..bytes.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&bytes[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn pinned_kcp_go_crypt_envelopes_match_both_directions() {
    // kcp-go v5.6.72 envelopes with fixed nonces, OpenSSL, Nettle,
    // x/crypto TEA/XTEA block vectors, and Python PBKDF2 and CRC32.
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
    let payload = b"kcptun\x00\xffwire vector";
    for (name, wire) in fixtures {
        let wire = hex(wire);
        let crypt = Crypt::new(name, KEY.as_bytes()).unwrap();
        let mut packet = wire.clone();
        crypt
            .open(&mut packet)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(packet, payload, "open {name}");

        let mut packet = vec![0; crypt.header_size()];
        packet.extend_from_slice(payload);
        crypt.seal_with_nonce(&mut packet, |nonce| {
            for (byte, value) in nonce.iter_mut().zip(0u8..) {
                *byte = value;
            }
        });
        assert_eq!(packet, wire, "seal {name}");
    }
}

async fn wire_pair(cfg: &KcpConfig) -> (KcpStream, UdpSocket) {
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    client.connect(peer.local_addr().unwrap()).await.unwrap();
    peer.connect(client.local_addr().unwrap()).await.unwrap();
    (
        KcpStream::connect(Box::new(client), CONV, cfg).unwrap(),
        peer,
    )
}

async fn recv_wire(peer: &UdpSocket) -> Vec<u8> {
    let mut packet = vec![0; MTU_LIMIT];
    let n = timeout(DEADLINE, peer.recv(&mut packet))
        .await
        .expect("expected a KCP datagram")
        .unwrap();
    packet.truncate(n);
    packet
}

fn ieee_checksum(bytes: &[u8]) -> [u8; 4] {
    let mut crc = u32::MAX;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let polynomial = if crc & 1 == 1 { 0xedb8_8320 } else { 0 };
            crc = (crc >> 1) ^ polynomial;
        }
    }
    (!crc).to_le_bytes()
}

fn open_aes_wire(packet: &[u8]) -> Vec<u8> {
    // kcp-go v5.6.72 wraps the nonce, CRC32 and payload in AES-256-CFB.
    let aes = Aes256::new_from_slice(&hex(SESSION_KEY)).unwrap();
    let mut previous: [u8; 16] = hex("a7734f9c12ac1b01a415f2c1fc78e66b").try_into().unwrap();
    let mut clear = Vec::with_capacity(packet.len());
    for chunk in packet.chunks(16) {
        let mut mask = previous.into();
        aes.encrypt_block(&mut mask);
        clear.extend(chunk.iter().zip(&mask).map(|(&byte, &key)| byte ^ key));
        previous[..chunk.len()].copy_from_slice(chunk);
    }
    let payload = clear.split_off(20);
    assert_eq!(&clear[16..], &ieee_checksum(&payload), "wire CRC32");
    payload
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

    let cfg = KcpConfig {
        key: KEY.into(),
        crypt: "aes".into(),
        data_shard: 2,
        parity_shard: 1,
        ack_nodelay: true,
        ..KcpConfig::default()
    };
    let (mut stream, peer) = wire_pair(&cfg).await;
    timeout(DEADLINE, async {
        let peer_exchange = async {
            peer.send(&push1).await.unwrap();
            let packet = open_aes_wire(&recv_wire(&peer).await);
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

#[tokio::test]
async fn outbound_aes_and_fec_match_pinned_wire() {
    let cfg = KcpConfig {
        key: KEY.into(),
        crypt: "aes".into(),
        data_shard: 2,
        parity_shard: 1,
        mtu: 100,
        ..KcpConfig::default()
    };
    let (mut stream, peer) = wire_pair(&cfg).await;
    let mut payload: Vec<u8> = (0..48).collect();
    payload.extend_from_slice(b"\x80\xffend");
    stream.write_all(&payload).await.unwrap();
    stream.flush().await.unwrap();

    let mut first = open_aes_wire(&recv_wire(&peer).await);
    let mut second = open_aes_wire(&recv_wire(&peer).await);
    let mut parity = open_aes_wire(&recv_wire(&peer).await);

    // Remove only the timestamp contributions after checking each wire CRC.
    // reedsolomon v1.12.0's systematic Vandermonde row [3, 2] uses GF(256)/0x11d.
    const TIMESTAMP: std::ops::Range<usize> = 16..20;
    let double = |byte: u8| (byte << 1) ^ if byte & 0x80 == 0 { 0 } else { 0x1d };
    for ((p, &a), &b) in parity[TIMESTAMP]
        .iter_mut()
        .zip(&first[TIMESTAMP])
        .zip(&second[TIMESTAMP])
    {
        *p ^= a ^ double(a) ^ double(b);
    }
    first[TIMESTAMP].fill(0);
    second[TIMESTAMP].fill(0);

    assert_eq!(first, hex(concat!(
        "00000000f1004a00443322115100000200000000000000000000000030000000",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
    )), "first data shard");
    assert_eq!(
        second,
        hex("01000000f1001f0044332211510000020000000001000000000000000500000080ff656e64",),
        "second data shard"
    );
    assert_eq!(parity, hex(concat!(
        "02000000f200e00044332211510000020000000002000000000000005a000000",
        "1de0ccd9c40f0a09181b1e1d14171211303336353c3f3a39282b2e2d24272221606366656c6f6a69787b7e7d74777271",
    )), "generated parity shard");
}

#[tokio::test]
async fn outbound_gcm_matches_pinned_wire() {
    let cfg = KcpConfig {
        key: KEY.into(),
        crypt: "aes-128-gcm".into(),
        data_shard: 0,
        parity_shard: 0,
        ..KcpConfig::default()
    };
    let (mut stream, peer) = wire_pair(&cfg).await;
    stream.write_all(b"\x80\xffend").await.unwrap();
    stream.flush().await.unwrap();

    let packet = recv_wire(&peer).await;
    let (nonce, body) = packet.split_at(12);
    let cipher = Aes128Gcm::new_from_slice(&hex(SESSION_KEY)[..16]).unwrap();
    let mut clear = cipher.decrypt(nonce.into(), body).expect("wire GCM tag");
    clear[8..12].fill(0);
    assert_eq!(
        clear,
        hex("44332211510000020000000000000000000000000500000080ff656e64")
    );
}

// golang/snappy v1.0.0 writer and Google Snappy 1.2.2 framing.
const SNAPPY_PUSHES: [(&[u8], &str); 2] = [
    (
        b"\x00hello\xff",
        concat!(
            "443322115100000200000000000000000000000019000000",
            "ff060000734e61507059010b0000452ae30c0068656c6c6fff",
        ),
    ),
    (
        b"\xfepin\x01",
        concat!(
            "44332211510000020000000001000000000000000d000000",
            "01090000bad6a77ffe70696e01",
        ),
    ),
];

fn check_snappy_pushes(mut datagram: &[u8], expected: &[Vec<u8>], wanted: usize) -> bool {
    const HEADER_LEN: usize = 24;
    assert!(!datagram.is_empty(), "empty KCP datagram");
    let mut found = false;
    while !datagram.is_empty() {
        let (header, body) = datagram
            .split_at_checked(HEADER_LEN)
            .expect("KCP PUSH header");
        let seq = u32::from_le_bytes(header[12..16].try_into().unwrap()) as usize;
        let pinned = expected
            .get(seq)
            .unwrap_or_else(|| panic!("unexpected KCP PUSH sequence {seq}"));
        let len = u32::from_le_bytes(header[20..24].try_into().unwrap()) as usize;
        let (payload, remaining) = body
            .split_at_checked(len)
            .expect("complete KCP PUSH payload");

        assert_eq!(&header[..8], &pinned[..8], "KCP PUSH {seq} header");
        assert_eq!(
            &header[12..],
            &pinned[12..HEADER_LEN],
            "KCP PUSH {seq} header"
        );
        assert_eq!(
            payload,
            &pinned[HEADER_LEN..],
            "Snappy frame in KCP PUSH {seq}"
        );
        found |= seq == wanted;
        datagram = remaining;
    }
    found
}

#[test]
fn snappy_pushes_allow_retransmission_in_the_same_datagram() {
    let expected = SNAPPY_PUSHES.map(|(_, framed)| hex(framed));
    assert!(check_snappy_pushes(&expected[0], &expected[..1], 0));

    let mut retransmit = expected[0].clone();
    retransmit[8..12].copy_from_slice(&201u32.to_le_bytes());
    assert!(!check_snappy_pushes(&retransmit, &expected, 1));
    let datagram = [retransmit.as_slice(), expected[1].as_slice()].concat();
    assert!(check_snappy_pushes(&datagram, &expected, 1));
}

#[test]
#[should_panic(expected = "Snappy frame in KCP PUSH 0")]
fn snappy_pushes_reject_a_changed_checksum_on_retransmission() {
    let expected = SNAPPY_PUSHES.map(|(_, framed)| hex(framed));
    let mut retransmit = expected[0].clone();
    let checksum = retransmit.len() - SNAPPY_PUSHES[0].0.len() - size_of::<u32>();
    retransmit[checksum] ^= 1;
    let datagram = [expected[1].as_slice(), retransmit.as_slice()].concat();
    check_snappy_pushes(&datagram, &expected, 1);
}

#[tokio::test]
async fn comp_stream_matches_pinned_snappy_records() {
    let cfg = KcpConfig {
        crypt: "null".into(),
        data_shard: 0,
        parity_shard: 0,
        ..KcpConfig::default()
    };
    let (stream, peer) = wire_pair(&cfg).await;
    let mut stream = comp_stream(stream);

    let expected = SNAPPY_PUSHES.map(|(_, framed)| hex(framed));
    let mut datagram = [0; MTU_LIMIT];
    for (seq, (plain, _)) in SNAPPY_PUSHES.iter().enumerate() {
        timeout(DEADLINE, async {
            stream.write_all(plain).await.unwrap();
            stream.flush().await.unwrap();
            loop {
                let len = peer.recv(&mut datagram).await.unwrap();
                if check_snappy_pushes(&datagram[..len], &expected[..=seq], seq) {
                    break;
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("expected KCP PUSH {seq}"));
    }

    let compressed = hex(concat!(
        "443322115100000249000000000000000000000018000000",
        "ff060000734e61507059000a0000014c4655400071fa0100",
    ));
    peer.send(&compressed).await.unwrap();
    let mut decoded = [0; 64];
    timeout(DEADLINE, stream.read_exact(&mut decoded))
        .await
        .expect("expected the pinned compressed Snappy chunk")
        .unwrap();
    assert_eq!(decoded, [b'q'; 64]);
}
