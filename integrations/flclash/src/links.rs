use crate::{
    profile,
    protocol::{self, MethodError},
};
pub use flclash_profile_codec::links::{decode, decode_many, encode};
use serde_json::{json, Value};
use std::path::Path;

pub fn invoke(method: &str, arguments: &Value) -> protocol::Result<Value> {
    match method {
        "encodeShareLinks" => Ok(json!(protocol::list(arguments)?
            .iter()
            .map(|value| encode(value).unwrap_or_default())
            .collect::<Vec<_>>())),
        "decodeShareLinks" => Ok(json!(protocol::list(arguments)?
            .iter()
            .map(|value| value
                .as_str()
                .and_then(|text| decode_many(text).ok())
                .unwrap_or_default())
            .collect::<Vec<_>>())),
        "convertProxies" => {
            let bytes = profile::read_bytes(Path::new(protocol::string(arguments)?))?;
            Ok(json!(decode_many(
                std::str::from_utf8(&bytes).map_err(anyhow::Error::from)?
            )?))
        }
        _ => Err(MethodError::new(
            "not_implemented",
            "Unknown share-link method",
        )),
    }
}
