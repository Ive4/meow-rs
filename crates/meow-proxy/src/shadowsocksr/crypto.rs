use super::invalid_data;
use aes::cipher::{BlockEncrypt, KeyInit};
use base64::prelude::*;
use chacha20::cipher::{KeyIvInit, StreamCipher as ChaChaStream};
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use sha1::Sha1;
use shadowsocks::crypto::v1::{openssl_bytes_to_key, Cipher};
use shadowsocks::crypto::CipherKind;
use std::io;
use subtle::ConstantTimeEq;

#[derive(Clone, Copy)]
enum CipherMethod {
    Shadowsocks(CipherKind),
    ChaCha20,
    ChaCha20Ietf,
    XChaCha20,
}

#[derive(Clone)]
pub(super) struct CipherConfig {
    method: CipherMethod,
    key: Vec<u8>,
}

impl CipherConfig {
    pub(super) fn new(name: &str, password: &str) -> io::Result<Self> {
        use CipherKind::*;
        let method = match name.to_ascii_lowercase().as_str() {
            "none" | "dummy" => CipherMethod::Shadowsocks(NONE),
            "rc4-md5" => CipherMethod::Shadowsocks(SS_RC4_MD5),
            "aes-128-ctr" => CipherMethod::Shadowsocks(AES_128_CTR),
            "aes-192-ctr" => CipherMethod::Shadowsocks(AES_192_CTR),
            "aes-256-ctr" => CipherMethod::Shadowsocks(AES_256_CTR),
            "aes-128-cfb" => CipherMethod::Shadowsocks(AES_128_CFB128),
            "aes-192-cfb" => CipherMethod::Shadowsocks(AES_192_CFB128),
            "aes-256-cfb" => CipherMethod::Shadowsocks(AES_256_CFB128),
            "chacha20-ietf" => CipherMethod::ChaCha20Ietf,
            "chacha20" => CipherMethod::ChaCha20,
            "xchacha20" => CipherMethod::XChaCha20,
            _ => return Err(invalid_data("unsupported ShadowsocksR stream cipher")),
        };
        if password.is_empty() {
            return Err(invalid_data("ShadowsocksR password is empty"));
        }
        let len = match method {
            CipherMethod::Shadowsocks(NONE) => 16,
            CipherMethod::Shadowsocks(kind) => kind.key_len(),
            CipherMethod::ChaCha20 | CipherMethod::ChaCha20Ietf | CipherMethod::XChaCha20 => 32,
        };
        let mut key = vec![0; len];
        openssl_bytes_to_key(password.as_bytes(), &mut key);
        Ok(Self { method, key })
    }

    pub(super) fn key(&self) -> &[u8] {
        &self.key
    }

    pub(super) fn iv_len(&self) -> usize {
        match self.method {
            CipherMethod::Shadowsocks(kind) => kind.iv_len(),
            CipherMethod::ChaCha20 => 8,
            CipherMethod::ChaCha20Ietf => 12,
            CipherMethod::XChaCha20 => 24,
        }
    }

    pub(super) fn random_iv(&self) -> Vec<u8> {
        let mut iv = Vec::new();
        append_random(&mut iv, self.iv_len());
        iv
    }

    pub(super) fn start(&self, iv: &[u8]) -> StreamCipher {
        match self.method {
            CipherMethod::Shadowsocks(kind) => {
                StreamCipher::Shadowsocks(Box::new(Cipher::new(kind, &self.key, iv)))
            }
            CipherMethod::ChaCha20 => StreamCipher::ChaCha(Box::new(
                chacha20::ChaCha20Legacy::new_from_slices(&self.key, iv)
                    .expect("validated ChaCha20 key and IV lengths"),
            )),
            CipherMethod::ChaCha20Ietf => StreamCipher::ChaCha(Box::new(
                chacha20::ChaCha20::new_from_slices(&self.key, iv)
                    .expect("validated ChaCha20-IETF key and IV lengths"),
            )),
            CipherMethod::XChaCha20 => StreamCipher::ChaCha(Box::new(
                chacha20::XChaCha20::new_from_slices(&self.key, iv)
                    .expect("validated XChaCha20 key and IV lengths"),
            )),
        }
    }
}

pub(super) enum StreamCipher {
    Shadowsocks(Box<Cipher>),
    ChaCha(Box<dyn ChaChaStream + Send + Sync>),
}

impl StreamCipher {
    pub(super) fn encrypt(&mut self, bytes: &mut [u8]) -> io::Result<()> {
        match self {
            Self::Shadowsocks(cipher) => cipher.encrypt_packet(bytes),
            Self::ChaCha(cipher) => cipher
                .try_apply_keystream(bytes)
                .map_err(cipher_exhausted)?,
        }
        Ok(())
    }

    pub(super) fn decrypt(&mut self, bytes: &mut [u8]) -> io::Result<()> {
        match self {
            Self::Shadowsocks(cipher) => {
                if !cipher.decrypt_packet(bytes) {
                    return Err(invalid_data("ssr: cipher rejected data"));
                }
                Ok(())
            }
            _ => self.encrypt(bytes),
        }
    }
}

fn cipher_exhausted(_: chacha20::cipher::StreamCipherError) -> io::Error {
    invalid_data("ssr: stream cipher exhausted")
}

pub(super) fn append_random(buf: &mut Vec<u8>, n: usize) {
    let start = buf.len();
    buf.resize(start + n, 0);
    rand::fill(&mut buf[start..]);
}

pub(super) fn joined(left: &[u8], right: &[u8]) -> Vec<u8> {
    [left, right].concat()
}

pub(super) fn mac_equal(expected: &[u8], got: &[u8]) -> bool {
    bool::from(expected.ct_eq(got))
}

pub(super) fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac = <Hmac<Md5> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

pub(super) fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

#[derive(Clone, Copy)]
pub(super) enum DigestKind {
    Md5,
    Sha1,
}

impl DigestKind {
    pub(super) fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Md5 => Md5::digest(data).to_vec(),
            Self::Sha1 => Sha1::digest(data).to_vec(),
        }
    }

    pub(super) fn mac(self, key: &[u8], data: &[u8]) -> [u8; 20] {
        match self {
            Self::Md5 => {
                let mut tag = [0; 20];
                tag[..16].copy_from_slice(&hmac_md5(key, data));
                tag
            }
            Self::Sha1 => hmac_sha1(key, data),
        }
    }
}

pub(super) fn encrypt_auth_header(
    stamp: &[u8; 12],
    length: u16,
    padding: u16,
    key: &[u8],
    salt: &str,
) -> [u8; 16] {
    let mut password = BASE64_STANDARD.encode(key);
    password.push_str(salt);
    let mut aes_key = [0; 16];
    openssl_bytes_to_key(password.as_bytes(), &mut aes_key);
    let mut block = aes::cipher::Block::<aes::Aes128>::default();
    block[..12].copy_from_slice(stamp);
    block[12..14].copy_from_slice(&length.to_le_bytes());
    block[14..].copy_from_slice(&padding.to_le_bytes());
    // SSR encrypts one AES-CBC block with a zero IV.
    aes::Aes128::new(&aes_key.into()).encrypt_block(&mut block);
    block.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chacha_streams_match_mihomo_cipher_bytes() {
        // github.com/metacubex/chacha v0.1.5, using the pinned Go client's
        // nonce lengths and MD5 key derivation.
        let cases = [
            ("chacha20", "GjfjTAKpq3yGE+TaG4KYAyFO0I+1lL2FnyYzOZiVXS6/eTcsfxtVxPYok7ypwfGUUe8DCwfBu9nw1LlQ3SVTKX8VwVNKBM6bMzDrnfNN3/rVRcLLNouFRW5KOoXuT738Yw=="),
            ("chacha20-ietf", "qUkLGRQ0DzqvCCoaxrtG0vEUZCTRWAKN5aMZyWDGTlg7TOMQgv79ScVIWzEqNzf2nBQdiIuxGd7ctsgAzwkkrmulJ3Wazhc7Dp3Et+Y6LKUih4VWW+HcZdqEhMjVOd2pXg=="),
            ("xchacha20", "80NOu/B/bh64yyplh6Z0g3ZkS8K+W+fhAFJjnLnEqjnaTrXXfa2cZAgUxyB9n7b+Pvorg7v0rei7sMCII7kAO0f1a6/ey0ojJzqO9neqnl2Szv41/LqaVCs2jDgJJcuRgQ=="),
        ];
        for (name, expected) in cases {
            let setup = CipherConfig::new(name, "ssr-vector").unwrap();
            let iv: Vec<_> = (0..setup.iv_len() as u8).collect();
            let plain: Vec<_> = (0..97).collect();
            let mut data = plain.clone();
            let mut sender = setup.start(&iv);
            for chunk in data.chunks_mut(11) {
                sender.encrypt(chunk).unwrap();
            }
            assert_eq!(BASE64_STANDARD.encode(&data), expected, "{name}");
            let mut receiver = setup.start(&iv);
            for chunk in data.chunks_mut(7) {
                receiver.decrypt(chunk).unwrap();
            }
            assert_eq!(data, plain, "{name}");
        }
    }
}
