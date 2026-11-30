use meow_config::{parse_raw_yaml, rebuild_from_raw_with_cache_dir, RebuildResult};

const PAYLOAD: &str = r#"
proxies:
  - {name: HK, type: socks5, server: 127.0.0.1, port: 1081, dialer-proxy: front}
"#;

fn build_result(yaml: &str) -> anyhow::Result<RebuildResult> {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("nodes.yaml"), PAYLOAD).unwrap();
    let raw = parse_raw_yaml(yaml).unwrap();
    rebuild_from_raw_with_cache_dir(&raw, Some(dir.path()), None)
}

fn build(yaml: &str) -> RebuildResult {
    build_result(yaml).unwrap()
}

fn assert_dialer(config: &RebuildResult, provider: &str, expected: &str) {
    let proxies = config.proxy_providers[provider].proxies();
    assert_eq!(
        proxies[0].app_route_dialer().unwrap().0,
        expected,
        "{provider}"
    );
}

#[test]
fn provider_source_scope_survives_without_authored_groups() {
    for tail in [
        "rules: ['MATCH,flclash-70-front']",
        "proxy-groups: [{name: flclash-70-GLOBAL, type: select, proxies: [DIRECT, REJECT, flclash-70-front]}]\nrules: ['MATCH,flclash-70-GLOBAL']",
    ] {
        let config = build(&format!(
            r#"
strict: true
dns: {{enable: false}}
proxies:
  - {{name: flclash-70-front, type: socks5, server: 127.0.0.1, port: 1080}}
proxy-providers:
  flclash-70-feed:
    type: file
    path: ./nodes.yaml
    source-name-prefix: flclash-70-
    override: {{additional-prefix: flclash-70-}}
{tail}
"#
        ));
        assert_dialer(&config, "flclash-70-feed", "flclash-70-front");
    }
}

#[test]
fn provider_source_scope_is_independent_of_unrelated_literal_groups() {
    let config = build(
        r#"
strict: true
dns: {enable: false}
proxies:
  - {name: front, type: socks5, server: 127.0.0.1, port: 1080}
  - {name: flclash-70-front, type: socks5, server: 127.0.0.1, port: 1082}
proxy-providers:
  flclash-70-literal:
    type: file
    path: ./nodes.yaml
    source-name-prefix: ''
    override: {additional-prefix: flclash-70-native-}
  flclash-70-explicit:
    type: file
    path: ./nodes.yaml
    source-name-prefix: flclash-70-
    override: {additional-prefix: flclash-70-explicit-}
  flclash-70-legacy-native:
    type: file
    path: ./nodes.yaml
    override: {additional-prefix: flclash-70-legacy-native-}
  flclash-70-legacy:
    type: file
    path: ./nodes.yaml
    override: {additional-prefix: flclash-70-legacy-}
proxy-groups:
  - {name: Native, type: select, use: [flclash-70-literal, flclash-70-legacy-native], source-name-prefix: ''}
  - {name: flclash-70-Qualified, type: select, use: [flclash-70-explicit, flclash-70-legacy], source-name-prefix: flclash-70-}
rules: ['MATCH,flclash-70-Qualified']
"#,
    );
    assert_dialer(&config, "flclash-70-literal", "front");
    assert_dialer(&config, "flclash-70-legacy-native", "front");
    assert_dialer(&config, "flclash-70-explicit", "flclash-70-front");
    assert_dialer(&config, "flclash-70-legacy", "flclash-70-front");
}

#[test]
fn provider_source_scope_does_not_infer_scope_from_native_names() {
    let config = build(
        r#"
strict: true
dns: {enable: false}
proxies:
  - {name: front, type: socks5, server: 127.0.0.1, port: 1080}
  - {name: flclash-70-front, type: socks5, server: 127.0.0.1, port: 1082}
proxy-providers:
  flclash-70-feed:
    type: file
    path: ./nodes.yaml
    override: {additional-prefix: flclash-70-}
rules: ['MATCH,front']
"#,
    );
    assert_dialer(&config, "flclash-70-feed", "front");
}

#[test]
fn provider_source_scope_rejects_a_foreign_explicit_prefix() {
    let error = build_result(
        r#"
strict: true
dns: {enable: false}
proxy-providers:
  flclash-70-feed:
    type: file
    path: ./nodes.yaml
    source-name-prefix: flclash-71-
    override: {additional-prefix: flclash-70-}
rules: ['MATCH,DIRECT']
"#,
    )
    .err()
    .expect("a provider must not claim a different qualified source");
    assert!(
        error.to_string().contains("source-name-prefix"),
        "{error:#}"
    );
}
