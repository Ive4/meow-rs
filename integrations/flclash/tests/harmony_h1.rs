use flclash::{ipc, ohos};
use serde_json::{json, Value};
use std::{
    ffi::{c_char, c_int, c_void, CStr, CString},
    path::Path,
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream},
};

fn error_string(value: *mut c_char) -> Option<String> {
    if value.is_null() {
        return None;
    }
    // SAFETY: The bridge returns an owned NUL-terminated result. Release it once here.
    unsafe {
        let result = CStr::from_ptr(value).to_string_lossy().into_owned();
        ohos::FlClashFree(value);
        Some(result)
    }
}

async fn invoke(peer: &mut TcpStream, id: &str, method: &str, arguments: Value) -> Value {
    let call = json!({"id":id,"method":method,"arguments":arguments}).to_string();
    ipc::write_frame(peer, call.as_bytes()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let frame = ipc::read_frame(peer).await.unwrap();
            let reply: Value = serde_json::from_slice(&frame).unwrap();
            if reply["id"] == id {
                assert!(reply["error"].is_null(), "{method}: {reply}");
                return reply;
            }
        }
    })
    .await
    .unwrap()
}

unsafe extern "C" fn already_stopped(_: *const c_void) -> c_int {
    1
}
unsafe extern "C" fn starting(_: *const c_void) -> c_int {
    0
}

async fn run_h1(
    settings: CString,
    listener: &TcpListener,
    token: &str,
    home: &Path,
) -> (tokio::task::JoinHandle<Option<String>>, TcpStream) {
    let runner = tokio::task::spawn_blocking(move || {
        // SAFETY: The settings are live, and the constant callback ignores its context.
        error_string(unsafe {
            ohos::FlClashRunH1(settings.as_ptr(), Some(starting), std::ptr::null())
        })
    });
    let (mut peer, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ipc::read_frame(&mut peer).await.unwrap(), token.as_bytes());
    assert_eq!(
        invoke(&mut peer, "init", "initClash", json!({"home-dir":home})).await["result"],
        true
    );
    assert_eq!(
        invoke(&mut peer, "listen", "startListener", Value::Null).await["result"],
        true
    );
    (runner, peer)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn harmony_core_h1_cancels_before_dial_and_replaces_the_whole_prepared_config() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let token = "a1".repeat(32);
    let settings = CString::new(
        json!({"address":listener.local_addr().unwrap().to_string(),"token":token}).to_string(),
    )
    .unwrap();
    let reopen_settings = settings.clone();
    let cancelled_settings = settings.clone();
    ohos::FlClashStopCore();
    let early = tokio::task::spawn_blocking(move || {
        // SAFETY: The settings are live, and the constant callback ignores its context.
        error_string(unsafe {
            ohos::FlClashRunH1(
                cancelled_settings.as_ptr(),
                Some(already_stopped),
                std::ptr::null(),
            )
        })
    });
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), early)
            .await
            .unwrap()
            .unwrap(),
        None
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err()
    );

    let home = tempfile::tempdir().unwrap();
    let (runner, mut peer) = run_h1(settings, &listener, &token, home.path()).await;

    let options = CString::new(r#"{"address":"198.18.0.1/30","mtu":1500}"#).unwrap();
    let (mismatch, active) = tokio::task::spawn_blocking(move || {
        // SAFETY: These settings remain live, and the invalid fd cannot open a device.
        let mismatch =
            error_string(unsafe { ohos::FlClashStartTun(-1, options.as_ptr()) }).unwrap();
        (mismatch, ohos::FlClashTunActiveH1())
    })
    .await
    .unwrap();
    assert!(mismatch.contains("does not match"), "{mismatch}");
    assert_eq!(active, 0);

    for (name, idle) in [("TRUE", 7), ("1.00", 0)] {
        let yaml = format!("tcp-idle-timeout: {idle}\nmixed-port: 0\ntun: {{enable: false}}\ndns: {{enable: false}}\nrule-providers:\n  \"{name}\": {{type: inline, behavior: domain, payload: [example.invalid]}}\nrules: ['RULE-SET,{name},DIRECT', 'MATCH,REJECT']\n");
        let prepared = home.path().join("profile-prepared.yaml");
        std::fs::write(&prepared, &yaml).unwrap();
        assert_eq!(
            invoke(&mut peer, "3", "validateConfig", json!(prepared)).await["result"],
            ""
        );
        assert_eq!(
            invoke(
                &mut peer,
                "4",
                "setupConfig",
                json!({"base":{"sources":[],"overlay":yaml}})
            )
            .await["result"],
            ""
        );
        let core = flclash::shared_core();
        assert_eq!(
            core.active()
                .unwrap()
                .state
                .tunnel
                .inner()
                .tcp_idle_timeout(),
            (idle != 0).then(|| Duration::from_secs(idle)),
            "H1 TCP relay policy after setup of {name}"
        );
        let active = core.document().await;
        assert_eq!(
            active["rule-providers"]
                .as_object()
                .unwrap()
                .keys()
                .collect::<Vec<_>>(),
            [name]
        );
        assert_eq!(active["rules"][0], format!("RULE-SET,{name},DIRECT"));
    }
    ohos::FlClashStopCore();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), runner)
            .await
            .unwrap()
            .unwrap(),
        None
    );
    assert_eq!(flclash::shared_core().document().await, json!({}));
    ohos::FlClashStopCore();

    let active_path = home.path().join("config.yaml");
    let previous = std::fs::read(&active_path).unwrap();
    for (geo, stop_by_eof) in [(false, false), (false, true), (true, false), (true, true)] {
        let previous_ua = meow_common::global_ua();
        let (mut worker, mut peer) =
            run_h1(reopen_settings.clone(), &listener, &token, home.path()).await;
        let provider = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = provider.local_addr().unwrap();
        let overlay = if geo {
            json!({
                "proxies": [], "mixed-port": 0, "tun": {"enable":false}, "dns": {"enable":false},
                "global-ua": "H1 Geo fixture",
                "geodata": {"proxy":"DIRECT"},
                "geox-url": {"mmdb":format!("http://{address}/Country.mmdb")},
                "rules": ["GEOIP,US,DIRECT", "MATCH,DIRECT"],
            })
        } else {
            json!({
            "proxies": [], "mixed-port": 0, "tun": {"enable":false}, "dns": {"enable":false},
            "rule-providers": {"slow": {
                "type":"http", "behavior":"domain", "path":"slow.yaml",
                "url":format!("http://{}/rules.yaml", provider.local_addr().unwrap()),
            }},
            "rules": ["RULE-SET,slow,DIRECT", "MATCH,REJECT"],
            })
        }
        .to_string();
        let request = json!({"id":"blocked","method":"setupConfig",
            "arguments":{"base":{"sources":[],"overlay":overlay}}})
        .to_string();
        ipc::write_frame(&mut peer, request.as_bytes())
            .await
            .unwrap();
        let (mut upstream, _) = tokio::time::timeout(Duration::from_secs(5), provider.accept())
            .await
            .unwrap()
            .unwrap();
        let mut verb = [0; 4];
        tokio::time::timeout(Duration::from_secs(5), upstream.read_exact(&mut verb))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&verb, b"GET ");

        if stop_by_eof {
            drop(peer);
        } else {
            ohos::FlClashStopCore();
        }
        let finished = tokio::time::timeout(Duration::from_secs(1), &mut worker).await;
        drop(upstream);
        let result = match finished {
            Ok(result) => result.unwrap(),
            Err(_) => {
                let _ = worker.await;
                panic!("H1 did not cancel configuration preparation on geo={geo}, stop_by_eof={stop_by_eof}");
            }
        };
        assert!(result.is_none() || stop_by_eof, "{result:?}");
        assert_eq!(flclash::shared_core().document().await, json!({}));
        assert_eq!(std::fs::read(&active_path).unwrap(), previous);
        assert!(!home.path().join("slow.yaml").exists());
        assert!(!home.path().join("Country.mmdb").exists());
        if geo {
            assert_eq!(meow_common::global_ua(), previous_ua);
        }
    }

    for idle in [Some(0), None] {
        let (worker, mut peer) =
            run_h1(reopen_settings.clone(), &listener, &token, home.path()).await;
        let mut overlay = json!({
            "proxies": [], "mixed-port": 0, "tun": {"enable":false}, "dns": {"enable":false},
            "rules": ["MATCH,DIRECT"],
        });
        if let Some(idle) = idle {
            overlay["tcp-idle-timeout"] = json!(idle);
        }
        assert_eq!(
            invoke(
                &mut peer,
                "startup",
                "setupConfig",
                json!({
                    "base":{"sources":[],"overlay":overlay.to_string()}
                })
            )
            .await["result"],
            ""
        );
        assert_eq!(
            flclash::shared_core()
                .active()
                .unwrap()
                .state
                .tunnel
                .inner()
                .tcp_idle_timeout(),
            None,
            "H1 startup must keep the idle bound disabled for {idle:?}"
        );
        ohos::FlClashStopCore();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), worker)
                .await
                .unwrap()
                .unwrap(),
            None
        );
    }
}
