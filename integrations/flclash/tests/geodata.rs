use flclash::{core::Core, extras, profile};
use maxminddb::Reader;
use meow_common::{Metadata, RuleMatchHelper};
use meow_rules::{country_index::CountryIndex, parse_rule, ParserContext};
use serde_json::{json, Value};
use std::{collections::HashSet, net::IpAddr, path::PathBuf, sync::Arc};

fn asset(name: &str) -> std::path::PathBuf {
    PathBuf::from(
        std::env::var_os("FLCLASH_TEST_GEODATA_DIR")
            .expect("Set FLCLASH_TEST_GEODATA_DIR to FlClash's assets/data directory"),
    )
    .join(name)
}

fn encode(value: &Value, bytes: &mut Vec<u8>) {
    match value {
        Value::String(text) => {
            assert!(text.len() < 29);
            bytes.push(0x40 | text.len() as u8);
            bytes.extend_from_slice(text.as_bytes());
        }
        Value::Number(number) => bytes.extend_from_slice(&[0xc1, number.as_u64().unwrap() as u8]),
        Value::Array(items) => {
            bytes.extend_from_slice(&[items.len() as u8, 4]);
            for item in items {
                encode(item, bytes);
            }
        }
        Value::Object(items) => {
            bytes.push(0xe0 | items.len() as u8);
            for (key, value) in items {
                encode(&json!(key), bytes);
                encode(value, bytes);
            }
        }
        _ => panic!("unsupported fixture value"),
    }
}

fn database(kind: &str, left: Value, right: Value) -> Reader<Vec<u8>> {
    let mut data = Vec::new();
    encode(&left, &mut data);
    let pointer = 17 + data.len() as u32;
    let mut bytes = vec![
        0,
        0,
        17,
        (pointer >> 16) as u8,
        (pointer >> 8) as u8,
        pointer as u8,
    ];
    bytes.extend_from_slice(&[0; 16]);
    bytes.extend_from_slice(&data);
    encode(&right, &mut bytes);
    bytes.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
    encode(
        &json!({"binary_format_major_version":2,"binary_format_minor_version":0,"build_epoch":1,"database_type":kind,"description":{},"ip_version":4,"languages":[],"node_count":1,"record_size":24}),
        &mut bytes,
    );
    Reader::from_source(bytes).unwrap()
}

#[test]
fn geoip_record_formats_preserve_overlapping_service_tags_and_full_names() {
    for (kind, left, right, allowed) in [
        (
            "GeoLite2-Country",
            json!({"country":{"iso_code":"CN"}}),
            json!({"country":{"iso_code":"US"}}),
            vec!["cn", "US"],
        ),
        ("sing-geoip", json!("cn"), json!("us"), vec!["cn", "US"]),
        (
            "Meta-geoip0",
            json!(["cn", "netflix", "long-tag-one"]),
            json!("us"),
            vec!["cn", "US", "netflix", "long-tag-one", "long-tag-other"],
        ),
    ] {
        let reader = database(kind, left, right);
        let index = Arc::new(
            CountryIndex::build(&reader, &allowed.iter().map(|s| s.to_string()).collect()).unwrap(),
        );
        assert!(
            index.ranges_for("CN").contains("1.1.1.1".parse().unwrap()),
            "{kind}"
        );
        assert!(
            !index
                .ranges_for("CN")
                .contains("200.1.1.1".parse().unwrap()),
            "{kind}"
        );
        assert!(
            index
                .ranges_for("US")
                .contains("200.1.1.1".parse().unwrap()),
            "{kind}"
        );
        assert!(Arc::ptr_eq(
            &index.ranges_for("cn"),
            &index.ranges_for("CN")
        ));
        if kind == "Meta-geoip0" {
            assert!(index
                .ranges_for("long-tag-one")
                .contains("1.1.1.1".parse().unwrap()));
            assert!(index.ranges_for("long-tag-other").is_empty());
            let context = ParserContext {
                geoip: Some(index),
                ..Default::default()
            };
            for (line, src, dst, matches, resolve) in [
                ("GEOIP,NETFLIX,DIRECT", "200.1.1.1", "1.1.1.1", true, true),
                (
                    "GEOIP,NETFLIX,DIRECT,no-resolve",
                    "200.1.1.1",
                    "1.1.1.1",
                    true,
                    false,
                ),
                (
                    "GEOIP,NETFLIX,DIRECT,src",
                    "1.1.1.1",
                    "200.1.1.1",
                    true,
                    false,
                ),
                (
                    "SRC-GEOIP,NETFLIX,DIRECT",
                    "200.1.1.1",
                    "1.1.1.1",
                    false,
                    false,
                ),
                (
                    "AND,((GEOIP,NETFLIX),(NETWORK,TCP)),DIRECT",
                    "200.1.1.1",
                    "1.1.1.1",
                    true,
                    true,
                ),
            ] {
                let rule = parse_rule(line, &context).unwrap();
                let metadata = Metadata {
                    src_ip: Some(src.parse().unwrap()),
                    dst_ip: Some(dst.parse().unwrap()),
                    ..Default::default()
                };
                assert_eq!(
                    rule.match_metadata(&metadata, &RuleMatchHelper),
                    matches,
                    "{line}"
                );
                assert_eq!(rule.should_resolve_ip(), resolve, "{line}");
            }
        }
    }
}

#[test]
#[ignore = "requires FlClash's bundled geodata files"]
fn bundled_metadb_requires_meta_records_and_keeps_netflix_and_country_ranges() {
    let reader = Reader::open_readfile(asset("GEOIP.metadb")).unwrap();
    assert_eq!(reader.metadata.database_type, "Meta-geoip0");
    let allowed: HashSet<String> = ["CN", "US", "NETFLIX"]
        .into_iter()
        .map(str::to_string)
        .collect();
    let index = CountryIndex::build(&reader, &allowed).unwrap();
    for (country, ip) in [("CN", "223.5.5.5"), ("US", "8.8.8.8")] {
        assert!(
            index.ranges_for(country).contains(ip.parse().unwrap()),
            "{country}: {ip}"
        );
    }
    let mut netflix = None;
    let mut overlap = None;
    for record in reader.networks(Default::default()).unwrap() {
        let record = record.unwrap();
        let codes = record.decode::<Vec<&str>>().ok().flatten();
        if let Some(codes) = codes.filter(|codes| codes.contains(&"netflix")) {
            let ip = record.network().unwrap().network();
            assert!(record
                .decode_path::<&str>(&[
                    maxminddb::PathElement::Key("country"),
                    maxminddb::PathElement::Key("iso_code")
                ])
                .ok()
                .flatten()
                .is_none());
            assert!(index.ranges_for("NETFLIX").contains(ip));
            netflix = Some(ip);
            if let Some(country) = codes.iter().find(|code| matches!(**code, "cn" | "us")) {
                assert!(index.ranges_for(country).contains(ip));
                overlap = Some((ip, country.to_string()));
                break;
            }
        }
    }
    assert!(
        netflix.is_some(),
        "bundled database must contain Netflix ranges"
    );
    assert!(overlap.is_some(), "service and country tags must overlap");
    eprintln!("bundled Meta-geoip0 Netflix/country overlap: {overlap:?}");
}

#[test]
#[ignore = "requires FlClash's bundled geodata files"]
fn fallback_filter_understands_meta_sing_and_country_records() {
    for reader in [
        database("Meta-geoip0", json!(["cn", "netflix"]), json!("us")),
        database("sing-geoip", json!("cn"), json!("us")),
        database(
            "GeoLite2-Country",
            json!({"country":{"iso_code":"CN"}}),
            json!({"country":{"iso_code":"US"}}),
        ),
        Reader::open_readfile(asset("GEOIP.metadb")).unwrap(),
    ] {
        let bundled = reader.metadata.node_count > 1;
        let filter = meow_dns::FallbackFilter {
            geoip_enabled: true,
            geoip_code: "CN".into(),
            ipcidr: vec![],
            domain: Default::default(),
            geoip_reader: Some(Arc::new(reader)),
        };
        let (cn, foreign) = if bundled {
            ("223.5.5.5", "8.8.8.8")
        } else {
            ("1.1.1.1", "200.1.1.1")
        };
        assert!(!filter.ip_gated(&[cn.parse().unwrap()]));
        assert!(filter.ip_gated(&[foreign.parse().unwrap()]));
    }
}

async fn invoke(core: &Core, method: &str, arguments: Value) -> Value {
    serde_json::from_slice(
        &core
            .invoke(
                &serde_json::to_vec(&json!({"id":"geodata","method":method,"arguments":arguments}))
                    .unwrap(),
                core.next_sequence(),
            )
            .await,
    )
    .unwrap()
}

#[tokio::test]
#[ignore = "requires FlClash's bundled geodata files"]
async fn bundled_geodata_loads_and_reloads_without_country_alias_or_profile_rewrite() {
    let home = tempfile::tempdir().unwrap();
    std::fs::copy(asset("GEOIP.metadb"), home.path().join("GEOIP.metadb")).unwrap();
    std::fs::copy(asset("GEOSITE.dat"), home.path().join("GEOSITE.dat")).unwrap();
    let bytes = std::fs::read(asset("GEOIP.metadb")).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/geoip.metadb", listener.local_addr().unwrap());
    let update_bytes = bytes.clone();
    let server = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 4096];
        let received = stream.read(&mut request).await.unwrap();
        assert!(
            received > 0,
            "the update client closed before sending a request"
        );
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    update_bytes.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        stream.write_all(&update_bytes).await.unwrap();
    });
    let core = Core::new();
    assert_eq!(
        invoke(
            &core,
            "initClash",
            json!({"home-dir":home.path(),"version":35})
        )
        .await["result"],
        true
    );
    let reader = Reader::open_readfile(asset("GEOIP.metadb")).unwrap();
    let netflix: IpAddr = reader
        .networks(Default::default())
        .unwrap()
        .filter_map(Result::ok)
        .find(|record| {
            record
                .decode::<Vec<&str>>()
                .ok()
                .flatten()
                .is_some_and(|codes| codes.contains(&"netflix"))
        })
        .unwrap()
        .network()
        .unwrap()
        .network();
    for rules in [
        json!([
            "GEOIP,NETFLIX,REJECT,no-resolve",
            "GEOIP,CN,DIRECT",
            "MATCH,REJECT"
        ]),
        json!([
            "AND,((GEOIP,NETFLIX),(NETWORK,TCP)),REJECT",
            "GEOIP,CN,DIRECT",
            "GEOSITE,cn,DIRECT",
            "MATCH,REJECT"
        ]),
    ] {
        let document = json!({"dns":{"enable":true,"nameserver":["rcode://refused"],"fallback":["rcode://refused"]},"geodata-mode":false,"geox-url":{"mmdb":url},"skip-cert-verify":false,"rules":rules});
        let path = home.path().join("profile.yaml");
        profile::write(&path, &document).unwrap();
        let mut overlay = document.clone();
        overlay["rules"] = json!([]);
        let response = invoke(
            &core,
            "setupConfig",
            json!({"base":{"path":path,"overlay":serde_saphyr::to_string(&overlay).unwrap()}}),
        )
        .await;
        assert_eq!(response["result"], "", "{response}");
        let engine = core.active().unwrap();
        for (ip, expected) in [
            (netflix, "REJECT"),
            ("223.5.5.5".parse().unwrap(), "DIRECT"),
        ] {
            let metadata = Metadata {
                dst_ip: Some(ip),
                ..Default::default()
            };
            let route = engine
                .state
                .tunnel
                .inner()
                .resolve_proxy(&metadata)
                .await
                .unwrap();
            assert_eq!(route.adapter.name(), expected, "{ip}");
        }
        assert_eq!(core.document().await, document);
        assert_eq!(
            profile::read(&home.path().join("config.yaml").to_string_lossy()).unwrap(),
            document
        );
        assert!(!home.path().join("Country.mmdb").exists());
        assert_eq!(
            engine
                .state
                .raw_config
                .read()
                .geodata
                .as_ref()
                .unwrap()
                .mmdb_path
                .as_deref(),
            home.path().join("GEOIP.metadb").to_str()
        );
    }
    let before = core.document().await;
    let resolver = core.active().unwrap().state.tunnel.resolver();
    let response = invoke(&core, "updateGeoData", json!("MMDB")).await;
    assert_eq!(response["result"], "", "{response}");
    server.await.unwrap();
    assert_eq!(
        std::fs::read(home.path().join("GEOIP.metadb")).unwrap(),
        bytes
    );
    assert!(!home.path().join("Country.mmdb").exists());
    assert_eq!(core.document().await, before);
    let engine = core.active().unwrap();
    assert!(!Arc::ptr_eq(&resolver, &engine.state.tunnel.resolver()));
    for (ip, expected) in [
        (netflix, "REJECT"),
        ("223.5.5.5".parse().unwrap(), "DIRECT"),
    ] {
        let metadata = Metadata {
            dst_ip: Some(ip),
            ..Default::default()
        };
        let route = engine
            .state
            .tunnel
            .inner()
            .resolve_proxy(&metadata)
            .await
            .unwrap();
        assert_eq!(route.adapter.name(), expected, "updated {ip}");
    }
    let error = extras::validate(&json!({"geodata-mode":true})).unwrap_err();
    assert_eq!(error.details["path"], "geodata-mode");
    assert!(Reader::open_readfile(asset("GEOIP.dat")).is_err());
    core.shutdown().await;
}
