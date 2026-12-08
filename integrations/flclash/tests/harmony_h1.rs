use flclash::{ipc, ohos};
use serde_json::{json, Value};
use std::{
    ffi::{c_char, c_int, c_void, CStr, CString},
    time::Duration,
};
use tokio::net::{TcpListener, TcpStream};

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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn harmony_core_h1_cancels_before_dial_and_replaces_the_whole_prepared_config() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let token = "a1".repeat(32);
    let settings = CString::new(
        json!({"address":listener.local_addr().unwrap().to_string(),"token":token}).to_string(),
    )
    .unwrap();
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
    let home = tempfile::tempdir().unwrap();
    assert_eq!(
        invoke(&mut peer, "1", "initClash", json!({"home-dir":home.path()})).await["result"],
        true
    );
    assert_eq!(
        invoke(&mut peer, "2", "startListener", Value::Null).await["result"],
        true
    );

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

    for name in ["TRUE", "1.00"] {
        let yaml = format!("mixed-port: 0\ntun: {{enable: false}}\ndns: {{enable: false}}\nrule-providers:\n  \"{name}\": {{type: inline, behavior: domain, payload: [example.invalid]}}\nrules: ['RULE-SET,{name},DIRECT', 'MATCH,REJECT']\n");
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
        let active = flclash::shared_core().document().await;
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
}
