pub const ENGINE: &str = "meow-rs";
pub const ENGINE_VERSION: &str = match option_env!("FLCLASH_ENGINE_VERSION") {
    Some(version) => version,
    None => meow_common::FORK_VERSION,
};

pub mod backup;
pub mod core;
pub mod direct_dns;
pub mod dns_http3;
pub mod engine;
pub mod events;
pub mod extras;
mod fusion;
pub mod ipc;
mod legacy_defaults;
pub mod links;
pub mod mobile;
pub mod mobile_tun;
pub mod ohos;
pub mod ownership;
pub mod probe;
pub mod profile;
pub mod protocol;
mod provider_cache;
pub mod service_checks;
pub mod socket_policy;
pub mod tun_routes;

use std::sync::{Arc, OnceLock};

static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
static RUNTIME_INIT: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

pub fn try_runtime() -> anyhow::Result<&'static tokio::runtime::Runtime> {
    if let Some(rt) = RUNTIME.get() {
        return Ok(rt);
    }
    let _guard = RUNTIME_INIT.lock();
    if let Some(rt) = RUNTIME.get() {
        return Ok(rt);
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| anyhow::anyhow!("Core runtime initialization failed: {err}"))?;
    let _ = RUNTIME.set(rt);
    RUNTIME
        .get()
        .ok_or_else(|| anyhow::anyhow!("Core runtime initialization missing"))
}

pub fn runtime() -> &'static tokio::runtime::Runtime {
    #[allow(
        clippy::expect_used,
        reason = "legacy FFI wrappers inside catch_unwind retain the infallible signature"
    )]
    try_runtime().expect("Core runtime")
}

pub fn shared_core() -> Arc<core::Core> {
    static CORE: OnceLock<Arc<core::Core>> = OnceLock::new();
    Arc::clone(CORE.get_or_init(|| {
        let _runtime = runtime().enter();
        if cfg!(any(target_os = "android", target_env = "ohos")) {
            mobile::prepare();
        }
        core::Core::new()
    }))
}
