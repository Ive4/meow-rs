use std::io;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::Aes256Gcm;
use ring::{aead::AES_256_GCM, hkdf};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

pub(super) const EXCHANGES: [(&[u8], &[u8]); 2] = [
    (b"\x00request\xff", b"\xfffixed reply\x00"),
    (b"kcptun follow-up", b"next pinned reply"),
];

// go-shadowsocks2 v0.1.5 core/cipher.go and shadowaead/{cipher,stream}.go.
// Python's MD5/HKDF and OpenSSL AES-GCM produced these fixed records.
const MASTER_KEY: &str = "9423b5c7125e00ea7efd1cc89cd388b9fc3d6fec33a453899c2ef51fa661cce4";
const REPLIES: [&str; 2] = [
    concat!(
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
        "c5122d2e7d13922bc1ccd03f4fb7527c318f8ebdeba1923b2d71d27c2f6166a33db60be3c37e0dad3ae7eaf7d6d7c2",
    ),
    "b3814a46923ebeef913da03f6e66e7465109c5616e1d7d4505baf4a04ea58844a94a54a49082a96ccfb715827d25956f2e6873",
];

pub(super) async fn serve(mut stream: DuplexStream) -> io::Result<()> {
    let mut client_salt = [0; 32];
    stream.read_exact(&mut client_salt).await?;
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA1_FOR_LEGACY_USE_ONLY, &client_salt);
    let mut key = [0; 32];
    salt.extract(&hex::decode(MASTER_KEY).unwrap())
        .expand(&[b"ss-subkey"], &AES_256_GCM)
        .unwrap()
        .fill(&mut key)
        .unwrap();
    let cipher = Aes256Gcm::new_from_slice(&key).unwrap();

    // The first request coalesces the SOCKS address for 127.0.0.1:80 with its data.
    let initial = [b"\x01\x7f\x00\x00\x01\x00\x50", EXCHANGES[0].0].concat();
    let requests = [initial.as_slice(), EXCHANGES[1].0];
    for ((plain, reply), length_nonce) in requests.into_iter().zip(REPLIES).zip([0, 2]) {
        let length = u16::try_from(plain.len()).unwrap().to_be_bytes();
        verify_part(&mut stream, &cipher, length_nonce, &length).await?;
        verify_part(&mut stream, &cipher, length_nonce + 1, plain).await?;
        stream.write_all(&hex::decode(reply).unwrap()).await?;
        stream.flush().await?;
    }
    stream.shutdown().await
}

async fn verify_part(
    stream: &mut DuplexStream,
    cipher: &Aes256Gcm,
    counter: u8,
    expected: &[u8],
) -> io::Result<()> {
    let mut wire = vec![0; expected.len() + 16];
    stream.read_exact(&mut wire).await?;
    let mut nonce = [0; 12];
    nonce[0] = counter;
    let clear = cipher
        .decrypt((&nonce).into(), wire.as_slice())
        .map_err(|_| io::Error::other(format!("Shadowsocks GCM tag for nonce {counter}")))?;
    if clear != expected {
        return Err(io::Error::other(format!(
            "Shadowsocks record at nonce {counter} has bytes {clear:02x?}, expected {expected:02x?}"
        )));
    }
    Ok(())
}
