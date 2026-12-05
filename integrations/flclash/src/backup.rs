use base64::{engine::general_purpose::STANDARD, Engine};
use flclash_profile_codec::backup_envelope::{decrypt, encrypt};
use serde_json::{json, Value};
use std::io::{Read, Write};

pub const MAX_EXPANDED: usize = 128 * 1024 * 1024;
pub const MAX_WIRE: usize = 180 * 1024 * 1024;
type Result<T> = std::result::Result<T, &'static str>;

pub fn handle(input: &[u8]) -> Vec<u8> {
    let result = std::panic::catch_unwind(|| dispatch(input));
    let value = match result {
        Ok(Ok(data)) => json!({"data": STANDARD.encode(data)}),
        Ok(Err(error)) => json!({"error": error}),
        Err(_) => json!({"error": "internal"}),
    };
    serde_json::to_vec(&value).unwrap_or_else(|_| b"{\"error\":\"internal\"}".to_vec())
}

fn dispatch(input: &[u8]) -> Result<Vec<u8>> {
    if input.len() > MAX_WIRE {
        return Err("tooLarge");
    }
    let request: Value = serde_json::from_slice(input).map_err(|_| "invalidBackup")?;
    if request["version"] != 1 {
        return Err("invalidBackup");
    }
    let data = STANDARD
        .decode(request["data"].as_str().ok_or("invalidBackup")?)
        .map_err(|_| "invalidBackup")?;
    let password = request["password"].as_str().unwrap_or("");
    match request["operation"].as_str() {
        Some("compress") => {
            if data.len() > MAX_EXPANDED {
                return Err("tooLarge");
            }
            let mut stream = xz2::write::XzEncoder::new(Vec::new(), 6);
            stream.write_all(&data).map_err(|_| "internal")?;
            stream.finish().map_err(|_| "internal")
        }
        Some("decompress") => {
            if data.len() > MAX_EXPANDED + 1024 * 1024 {
                return Err("tooLarge");
            }
            let stream = xz2::stream::Stream::new_stream_decoder(32 * 1024 * 1024, 0)
                .map_err(|_| "invalidBackup")?;
            let reader = xz2::read::XzDecoder::new_stream(&data[..], stream);
            let mut output = Vec::new();
            reader
                .take(MAX_EXPANDED as u64 + 1)
                .read_to_end(&mut output)
                .map_err(|_| "invalidBackup")?;
            if output.len() > MAX_EXPANDED {
                return Err("tooLarge");
            }
            Ok(output)
        }
        Some("encrypt") => encrypt(&data, password),
        Some("decrypt") => decrypt(&data, password),
        _ => Err("invalidBackup"),
    }
}

pub fn serve() -> std::io::Result<()> {
    let mut input = Vec::new();
    std::io::stdin()
        .take(MAX_WIRE as u64 + 1)
        .read_to_end(&mut input)?;
    std::io::stdout().write_all(&handle(&input))
}
