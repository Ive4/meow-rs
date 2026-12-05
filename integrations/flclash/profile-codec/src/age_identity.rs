use age::{DecryptError, Identity};
use age_core::format::{FileKey, Stanza, FILE_KEY_BYTES};
use anyhow::{anyhow, ensure, Result};
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use bech32::{primitives::decode::CheckedHrpstring, Bech32};
use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::XWingRejectNonContrib, Deserializable, HpkeError,
    Kem, OpModeR,
};
use zeroize::Zeroizing;

const HYBRID_HRP: &str = "AGE-SECRET-KEY-PQ-";
const HYBRID_TAG: &str = "mlkem768x25519";
const HYBRID_INFO: &[u8] = b"age-encryption.org/mlkem768x25519";
const HYBRID_KEY_WORDS: usize = (32_usize * 8).div_ceil(5);
const POLY1305_TAG_BYTES: usize = 16;

pub(super) fn parse(line: &str) -> Result<Box<dyn Identity>> {
    if line.starts_with("AGE-SECRET-KEY-PQ-1") {
        return Ok(Box::new(HybridIdentity::parse(line)?));
    }
    let identity = line
        .parse::<age::x25519::Identity>()
        .map_err(anyhow::Error::msg)?;
    Ok(Box::new(identity))
}

struct HybridIdentity(<XWingRejectNonContrib as Kem>::PrivateKey);

impl HybridIdentity {
    fn parse(line: &str) -> Result<Self> {
        let invalid = || anyhow!("Invalid age hybrid secret key");
        let encoded = CheckedHrpstring::new::<Bech32>(line).map_err(|_| invalid())?;
        let words = encoded.data_part_ascii_no_checksum();
        // Q and S encode the last seed bit followed by four zero padding bits.
        ensure!(
            encoded.hrp().as_str() == HYBRID_HRP
                && words.len() == HYBRID_KEY_WORDS
                && matches!(words.last(), Some(b'Q' | b'S')),
            "Invalid age hybrid secret key"
        );
        let secret = Zeroizing::new(encoded.byte_iter().collect::<Vec<_>>());
        let key = <XWingRejectNonContrib as Kem>::PrivateKey::from_bytes(&secret)
            .map_err(|_| invalid())?;
        Ok(Self(key))
    }
}

impl Identity for HybridIdentity {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, DecryptError>> {
        if stanza.tag != HYBRID_TAG {
            return None;
        }
        let [encapped_key] = stanza.args.as_slice() else {
            return Some(Err(DecryptError::InvalidHeader));
        };
        if stanza.body.len() != FILE_KEY_BYTES + POLY1305_TAG_BYTES {
            return Some(Err(DecryptError::InvalidHeader));
        }
        let Some(encapped_key) = STANDARD_NO_PAD
            .decode(encapped_key)
            .ok()
            .and_then(|key| <XWingRejectNonContrib as Kem>::EncappedKey::from_bytes(&key).ok())
        else {
            return Some(Err(DecryptError::InvalidHeader));
        };
        match hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, XWingRejectNonContrib>(
            &OpModeR::Base,
            &self.0,
            &encapped_key,
            HYBRID_INFO,
            &stanza.body,
            b"",
        ) {
            Ok(key) => {
                let key = Zeroizing::new(key);
                Some(Ok(FileKey::init_with_mut(|file_key| {
                    file_key.copy_from_slice(&key);
                })))
            }
            Err(HpkeError::OpenError) => None,
            Err(_) => Some(Err(DecryptError::InvalidHeader)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_age_rejects_a_non_contributory_hybrid_share() {
        let identity = parse(include_str!("../../tests/fixtures/age/hybrid.key").trim()).unwrap();
        let stanza = Stanza {
            tag: HYBRID_TAG.into(),
            args: vec![STANDARD_NO_PAD.encode([0; 1120])],
            body: vec![0; FILE_KEY_BYTES + POLY1305_TAG_BYTES],
        };
        assert!(matches!(
            identity.unwrap_stanza(&stanza),
            Some(Err(DecryptError::InvalidHeader))
        ));
    }
}
