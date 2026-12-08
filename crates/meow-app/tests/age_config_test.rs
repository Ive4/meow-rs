#![cfg(feature = "age")]
#![allow(deprecated, reason = "verify decryption of classic X25519 age files")]

use age::armor::{ArmoredWriter, Format};
use age::secrecy::ExposeSecret;
use base64::Engine;
use std::io::Write;
use std::process::{Command, Output};

fn encrypt(yaml: &str, recipient: &dyn age::Recipient, format: Format) -> Vec<u8> {
    let mut ciphertext = Vec::new();
    let armored = ArmoredWriter::wrap_output(&mut ciphertext, format).unwrap();
    let encryptor = age::Encryptor::with_recipients(std::iter::once(recipient)).unwrap();
    let mut writer = encryptor.wrap_output(armored).unwrap();
    writer.write_all(yaml.as_bytes()).unwrap();
    writer.finish().unwrap().finish().unwrap();
    ciphertext
}

fn meow(directory: &tempfile::TempDir) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_meow"));
    command
        .env_remove("CLASH_AGE_SECRET_KEY")
        .arg("-d")
        .arg(directory.path())
        .arg("-t");
    command
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn cli_opens_binary_config_and_rejects_missing_or_wrong_key() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.age");
    let key = age::x25519::Identity::generate();
    let ciphertext = encrypt("mode: direct\n", &key.to_public(), Format::Binary);
    std::fs::write(&path, &ciphertext).unwrap();

    let key = key.to_string();
    assert_success(
        &meow(&directory)
            .arg("-f")
            .arg(&path)
            .args(["--age-secret-key", key.expose_secret()])
            .output()
            .unwrap(),
    );

    let wrong = age::x25519::Identity::generate().to_string();
    for (key, expected) in [
        (None, "requires an age secret key"),
        (Some(wrong.expose_secret()), "age decryption failed"),
    ] {
        let mut command = meow(&directory);
        command.arg("-f").arg(&path);
        if let Some(key) = key {
            command.args(["--age-secret-key", key]);
        }
        let output = command.output().unwrap();
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{output:?}");
        assert!(error.contains(expected), "{error}");
        assert!(!error.contains(wrong.expose_secret()));
    }
    assert_eq!(std::fs::read(path).unwrap(), ciphertext);
}

#[test]
fn cli_opens_armored_post_quantum_config_string_with_environment_key() {
    let directory = tempfile::tempdir().unwrap();
    let key = age::pq::Identity::generate();
    let ciphertext = encrypt("mode: direct\n", &key.to_public(), Format::AsciiArmor);
    let config = base64::engine::general_purpose::STANDARD.encode(ciphertext);
    assert_success(
        &meow(&directory)
            .env("CLASH_AGE_SECRET_KEY", key.to_string().expose_secret())
            .args(["--config-string", &config])
            .output()
            .unwrap(),
    );
}

#[test]
fn cli_uses_provider_identity_for_local_payload() {
    let directory = tempfile::tempdir().unwrap();
    let key = age::x25519::Identity::generate();
    let ciphertext = encrypt(
        "proxies:\n  - {name: node, type: direct}\n",
        &key.to_public(),
        Format::AsciiArmor,
    );
    std::fs::write(directory.path().join("local.age"), &ciphertext).unwrap();
    let key = key.to_string();
    let config = format!(
        "strict: true\nproxy-providers:\n  local:\n    type: file\n    path: ./local.age\n    age-secret-key: {}\n",
        key.expose_secret(),
    );
    std::fs::write(directory.path().join("config.yaml"), config).unwrap();
    assert_success(&meow(&directory).output().unwrap());
}
