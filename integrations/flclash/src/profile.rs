use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

pub use flclash_profile_codec::{decrypt_bytes, parse, MAX_PROFILE_BYTES};

const BULK: &[&str] = &["proxies", "proxy-groups", "rules", "sub-rules"];

pub fn read(path: &str) -> Result<Value> {
    let bytes = read_bytes(Path::new(path))?;
    let plain = decrypt_bytes(&bytes, "")?;
    parse(std::str::from_utf8(&plain).context("Profile is not UTF-8")?)
}

pub fn read_bytes(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    fs::File::open(path)
        .with_context(|| format!("Read {}", path.display()))?
        .take(MAX_PROFILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_PROFILE_BYTES {
        bail!("Profile exceeds 128 MiB");
    }
    Ok(bytes)
}

pub fn base(path: &str) -> Result<Value> {
    let bytes = read_bytes(Path::new(path))?;
    let plain = decrypt_bytes(&bytes, "")?;
    let mut config = parse(std::str::from_utf8(&plain)?)?;
    let rules = array(&config, "rules")?;
    let mut result = json!({
        "digest": hex::encode(Sha256::digest(&bytes)),
        "proxies": array(&config, "proxies")?.len(),
        "proxy-groups": array(&config, "proxy-groups")?.len(),
        "rules": rules.len(),
        "match-rules": rules.iter().filter(|r| r.as_str().is_some_and(|r| r.split(',').next().unwrap_or("").trim().eq_ignore_ascii_case("MATCH"))).collect::<Vec<_>>(),
    });
    for key in BULK {
        config.as_object_mut().unwrap().remove(*key);
    }
    result["config"] = config;
    Ok(result)
}

pub fn outbounds(path: &str) -> Result<Value> {
    let config = read(path)?;
    let entries = |key| -> Result<Vec<Value>> {
        array(&config, key)?.iter().map(|p| {
            Ok(json!({"name": p["name"].as_str().context("Outbound has no name")?, "type": p["type"].as_str().context("Outbound has no type")?}))
        }).collect()
    };
    Ok(json!({"proxies": entries("proxies")?, "proxy-groups": entries("proxy-groups")?}))
}

pub fn merge(base: &Value, home: &Path) -> Result<Value> {
    if base.is_null() {
        return read(&home.join("config.yaml").to_string_lossy());
    }
    if let Some(fusion) = crate::fusion::decode(base)? {
        return fusion.build();
    }
    let path = base["path"].as_str().context("Missing profile path")?;
    merge_overlay(
        path,
        base["overlay"]
            .as_str()
            .context("Missing profile overlay")?,
    )
}

pub(crate) fn merge_overlay(path: &str, overlay: &str) -> Result<Value> {
    let profile = read(path)?;
    let mut overlay = parse(overlay)?;
    let mut rules = array(&overlay, "rules")?;
    rules.extend(array(&profile, "rules")?);
    for key in &["proxies", "proxy-groups", "sub-rules"] {
        if let Some(value) = profile.get(*key) {
            overlay[*key] = value.clone();
        }
    }
    overlay["rules"] = Value::Array(rules);
    Ok(overlay)
}

pub fn patch(target: &mut Value, changes: &Value) {
    if let (Some(target), Some(changes)) = (target.as_object_mut(), changes.as_object()) {
        for (key, value) in changes {
            if value.is_null() {
                continue;
            }
            if value.is_object() {
                let item = target.entry(key).or_insert_with(|| json!({}));
                if !item.is_object() {
                    *item = json!({});
                }
                patch(item, value);
            } else {
                target.insert(key.clone(), value.clone());
            }
        }
    }
}

pub struct StagedFile {
    temporary: PathBuf,
    target: PathBuf,
}

impl StagedFile {
    pub fn bytes(path: &Path, bytes: &[u8]) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let temporary = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
        let staged = Self {
            temporary,
            target: path.into(),
        };
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staged.temporary)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o644))?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(staged)
    }

    pub fn document(path: &Path, value: &Value) -> Result<Self> {
        Self::bytes(path, serde_saphyr::to_string(value)?.as_bytes())
    }

    pub(crate) fn temporary_path(&self) -> &Path {
        &self.temporary
    }

    pub(crate) fn commit_new(&self) -> Result<bool> {
        match fs::hard_link(&self.temporary, &self.target) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(error) => Err(error).with_context(|| format!("Commit {}", self.target.display())),
        }
    }

    pub fn commit(self) -> Result<()> {
        fs::rename(&self.temporary, &self.target)
            .with_context(|| format!("Commit {}", self.target.display()))?;
        Ok(())
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.temporary);
    }
}

pub fn write(path: &Path, value: &Value) -> Result<()> {
    StagedFile::document(path, value)?.commit()
}

pub fn spill_path(home: &Path, extension: &str) -> Result<PathBuf> {
    if home.as_os_str().is_empty() {
        bail!("Core has not been initialized");
    }
    let dir = home.join("responses");
    fs::create_dir_all(&dir)?;
    crate::ownership::reclaim_path(home, &dir)?;
    Ok(dir.join(format!("{}.{}", uuid::Uuid::new_v4(), extension)))
}

pub fn runtime_document(config: &Value, listening: bool, mobile: bool) -> Result<Value> {
    let mut config = config.clone();
    if !config.is_object() {
        bail!("A config must be a mapping");
    }
    config["strict"] = json!(true);
    config["logbook"] = json!({"enable": false});
    if let Some(auto) = config.get("geo-auto-update").cloned() {
        ensure_object(&mut config, "geodata")["auto-update"] = auto;
    }
    if let Some(interval) = config.get("geo-update-interval").cloned() {
        ensure_object(&mut config, "geodata")["auto-update-interval"] = interval;
    }
    if mobile || !listening {
        config["tun"] = json!({"enable": false});
    }
    if !listening {
        for key in [
            "port",
            "socks-port",
            "mixed-port",
            "redir-port",
            "tproxy-port",
            "listeners",
            "tunnels",
            "external-controller",
        ] {
            config.as_object_mut().unwrap().remove(key);
        }
        if let Some(dns) = config["dns"].as_object_mut() {
            dns.remove("listen");
        }
    }
    if let Some(dns) = config["dns"].as_object_mut() {
        if dns.get("listen").and_then(Value::as_str) == Some("") {
            dns.remove("listen");
        }
    }
    if config["external-controller"].as_str() == Some("") {
        config
            .as_object_mut()
            .unwrap()
            .remove("external-controller");
    }
    if let Some(tun) = config["tun"].as_object_mut() {
        normalize_tun_device(tun, cfg!(target_os = "macos"));
    }
    Ok(config)
}

pub(crate) fn normalize_geodata_paths(config: &mut Value, home: &Path) {
    if config
        .get("geodata")
        .is_some_and(|geo| !geo.is_object() && !geo.is_null())
    {
        return;
    }
    for (key, candidates) in [
        (
            "mmdb-path",
            &["GEOIP.metadb", "Country.mmdb", "geoip.db"][..],
        ),
        ("asn-path", &["ASN.mmdb", "GeoLite2-ASN.mmdb"][..]),
        ("geosite-path", &["GEOSITE.dat", "geosite.mrs"][..]),
    ] {
        let path = match config["geodata"].get(key) {
            Some(Value::String(path)) if !path.is_empty() => PathBuf::from(path),
            None | Some(Value::Null) => geodata_path(home, candidates),
            Some(_) => continue,
        };
        let path = if path.is_absolute() {
            path
        } else {
            home.join(path)
        };
        ensure_object(config, "geodata")[key] = json!(path);
    }
    if config["geodata"]
        .get("url")
        .is_none_or(|url| url.is_object() || url.is_null())
        && config["geodata"]["url"]
            .get("mmdb")
            .is_none_or(Value::is_null)
        && config["geox-url"].get("mmdb").is_none_or(Value::is_null)
    {
        ensure_object(&mut config["geodata"], "url")["mmdb"] = json!(
            "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.metadb"
        );
    }
}

fn geodata_path(home: &Path, candidates: &[&str]) -> PathBuf {
    let files: Vec<_> = fs::read_dir(home)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.path().is_file())
        .collect();
    for candidate in candidates {
        if let Some(entry) = files.iter().find(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .eq_ignore_ascii_case(candidate)
        }) {
            return entry.path();
        }
    }
    home.join(candidates[0])
}

fn normalize_tun_device(tun: &mut serde_json::Map<String, Value>, macos: bool) {
    let Some(device) = tun.get("device").and_then(Value::as_str) else {
        return;
    };
    let valid_macos_name = device
        .strip_prefix("utun")
        .is_some_and(|index| index.parse::<u32>().is_ok());
    if device.is_empty() || (macos && !valid_macos_name) {
        tun.remove("device");
    }
}

fn ensure_object<'a>(value: &'a mut Value, key: &str) -> &'a mut Value {
    if !value[key].is_object() {
        value[key] = json!({});
    }
    &mut value[key]
}

pub fn array(value: &Value, key: &str) -> Result<Vec<Value>> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(array)) => Ok(array.clone()),
        _ => bail!("{key} must be a list"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geodata_paths_prefer_existing_flclash_assets_and_respect_explicit_paths() {
        let home = tempfile::tempdir().unwrap();
        for name in [
            "GEOIP.metadb",
            "Country.mmdb",
            "ASN.mmdb",
            "GEOSITE.dat",
            "GEOIP.dat",
        ] {
            fs::write(home.path().join(name), []).unwrap();
        }
        let mut config = json!({});
        normalize_geodata_paths(&mut config, home.path());
        for (key, name) in [
            ("mmdb-path", "GEOIP.metadb"),
            ("asn-path", "ASN.mmdb"),
            ("geosite-path", "GEOSITE.dat"),
        ] {
            assert_eq!(config["geodata"][key], json!(home.path().join(name)));
        }
        assert!(config["geodata"]["url"]["mmdb"]
            .as_str()
            .unwrap()
            .ends_with("/geoip.metadb"));
        let mut config = json!({"geodata":{"mmdb-path":"custom.mmdb","url":{"mmdb":"custom-url"}}});
        normalize_geodata_paths(&mut config, home.path());
        assert_eq!(
            config["geodata"]["mmdb-path"],
            json!(home.path().join("custom.mmdb"))
        );
        assert_eq!(config["geodata"]["url"]["mmdb"], "custom-url");
        fs::remove_file(home.path().join("GEOIP.metadb")).unwrap();
        let mut config = json!({});
        normalize_geodata_paths(&mut config, home.path());
        assert_eq!(
            config["geodata"]["mmdb-path"],
            json!(home.path().join("Country.mmdb"))
        );
        fs::remove_file(home.path().join("Country.mmdb")).unwrap();
        let mut config = json!({});
        normalize_geodata_paths(&mut config, home.path());
        assert_eq!(
            config["geodata"]["mmdb-path"],
            json!(home.path().join("GEOIP.metadb"))
        );
    }

    #[test]
    fn null_geodata_fields_use_flclash_defaults() {
        let home = tempfile::tempdir().unwrap();
        for mut config in [
            json!({"geodata":null}),
            json!({"geodata":{"mmdb-path":null,"url":null}}),
            json!({"geodata":{"url":{"mmdb":null}},"geox-url":{"mmdb":null}}),
        ] {
            normalize_geodata_paths(&mut config, home.path());
            assert_eq!(
                config["geodata"]["mmdb-path"],
                json!(home.path().join("GEOIP.metadb"))
            );
            assert!(config["geodata"]["url"]["mmdb"]
                .as_str()
                .unwrap()
                .ends_with("/geoip.metadb"));
        }
    }

    #[test]
    fn geodata_path_defaults_do_not_repair_invalid_explicit_fields() {
        let home = tempfile::tempdir().unwrap();
        for value in [json!(false), json!("invalid")] {
            let mut config = json!({"geodata":value});
            normalize_geodata_paths(&mut config, home.path());
            assert_eq!(config["geodata"], value);
        }
        for value in [json!(false), json!(1), json!("")] {
            let mut config = json!({"geodata":{"mmdb-path":value,"url":{"mmdb":value}}});
            normalize_geodata_paths(&mut config, home.path());
            assert_eq!(config["geodata"]["mmdb-path"], value);
            assert_eq!(config["geodata"]["url"]["mmdb"], value);
        }
        for value in [json!(false), json!("invalid")] {
            let mut config = json!({"geodata":{"url":value}});
            normalize_geodata_paths(&mut config, home.path());
            assert_eq!(config["geodata"]["url"], value);
        }
    }

    #[test]
    fn tun_device_names_use_platform_defaults_only_when_required() {
        for (macos, device, expected) in [
            (true, "FlClash", None),
            (true, "FlClashX", None),
            (true, "custom-tun", None),
            (true, "", None),
            (true, "utun", None),
            (true, "utun7-1", None),
            (true, "utun0", Some("utun0")),
            (true, "utun7", Some("utun7")),
            (false, "FlClashX", Some("FlClashX")),
            (false, "custom-tun", Some("custom-tun")),
            (false, "", None),
        ] {
            let mut tun = json!({"enable":true,"device":device,"auto-route":true});
            normalize_tun_device(tun.as_object_mut().unwrap(), macos);
            assert_eq!(tun.get("device").and_then(Value::as_str), expected);
            assert_eq!(tun["enable"], true);
            assert_eq!(tun["auto-route"], true);
        }
    }
}
