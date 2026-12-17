use crate::{
    engine::Engine,
    events::Events,
    extras, probe, profile,
    protocol::{self, Call, MethodError, Response},
    provider_cache::ProviderCache,
};
use anyhow::Context;
use futures::FutureExt;
use meow_api::log_stream::{LogBroadcastLayer, LogMessage};
use meow_common::{
    adapter::{unique_group_member, VerifiedSelectionError},
    AdapterType, Proxy,
};
use parking_lot::{Mutex as SyncMutex, RwLock};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::sync::{broadcast, Mutex};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::prelude::*;

pub(crate) const REWRITE_REVISION: &str = "x-flclash-rewrite-revision";
const REWRITE_METADATA: [&str; 3] = [
    REWRITE_REVISION,
    extras::REWRITE_PROVIDER_FILES,
    extras::REQUIRE_PROVIDER_PAYLOADS,
];

pub struct Core {
    pub events: Arc<Events>,
    pub engine: RwLock<Option<Arc<Engine>>>,
    pub home: RwLock<PathBuf>,
    pub logs: broadcast::Sender<LogMessage>,
    state: Mutex<State>,
    route: SyncMutex<Route>,
    sequence: AtomicU64,
    traffic: SyncMutex<Traffic>,
    pub updates: SyncMutex<HashSet<String>>,
    test_url: RwLock<String>,
    skip_certificates: std::sync::atomic::AtomicBool,
    geo_schedule: SyncMutex<GeoSchedule>,
    mode: RunMode,
    #[cfg(windows)]
    windows_tun_session: Option<uuid::Uuid>,
}

#[cfg(all(test, windows))]
mod windows_tun_tests {
    use super::*;

    #[tokio::test]
    async fn a_bound_tun_session_routes_a_plain_subscription_when_listening() {
        let session = uuid::Uuid::new_v4();
        let core = Core::new_ephemeral_rewrite_with_windows_tun(session).unwrap();
        let original = json!({"mode": "rule", "mixed-port": 17890, "rules": ["MATCH,DIRECT"]});

        let running = core.effective(&original, true, false).unwrap();
        assert_eq!(
            running["tun"],
            json!({"enable": true, "auto-route": true, "device": format!("FlClashX-{session}")})
        );
        assert_eq!(running["mixed-port"], 17890);
        assert!(original.get("tun").is_none());

        let stopped = core.effective(&original, false, false).unwrap();
        assert_eq!(stopped["tun"], json!({"enable": false}));
        assert!(stopped.get("mixed-port").is_none());
    }

    #[tokio::test]
    async fn a_bound_tun_session_keeps_explicit_route_options_and_owns_the_adapter_name() {
        let session = uuid::Uuid::new_v4();
        let core = Core::new_ephemeral_rewrite_with_windows_tun(session).unwrap();
        let configured = json!({"tun": {
            "enable": false, "device": "profile-adapter", "auto-route": false, "mtu": 1280
        }});

        let running = core.effective(&configured, true, false).unwrap();
        assert_eq!(running["tun"]["enable"], true);
        assert_eq!(running["tun"]["device"], format!("FlClashX-{session}"));
        assert_eq!(running["tun"]["auto-route"], false);
        assert_eq!(running["tun"]["mtu"], 1280);
    }

    #[tokio::test]
    async fn an_unbound_rewrite_session_cannot_enable_tun_from_a_subscription() {
        let core = Core::new_ephemeral_rewrite();
        let configured = json!({"tun": {"enable": true}});
        let error = core.effective(&configured, true, false).unwrap_err();
        assert_eq!(
            error.downcast_ref::<MethodError>().unwrap().code,
            "permission_denied"
        );
        assert_eq!(
            core.effective(&configured, false, false).unwrap()["tun"]["enable"],
            false
        );
    }
}

#[derive(PartialEq, Eq)]
enum RunMode {
    Durable,
    Ephemeral,
    RewriteValidation,
}

struct GeoSchedule {
    enabled: bool,
    interval: Duration,
    deadline: std::time::Instant,
}

pub(crate) struct State {
    pub(crate) document: Value,
    previous_activation: Option<PreviousActivation>,
    provider_cache: Option<ProviderCache>,
    listening: bool,
    initialized: bool,
}

struct PreviousActivation {
    document: Value,
    selections: HashMap<String, String>,
}

enum ConfigPersistence {
    Commit,
    Recover,
}

#[derive(Default)]
struct Route {
    epoch: u64,
    version: u64,
    running: bool,
    watching: bool,
    watch_sequence: u64,
    fingerprint: String,
    providers: HashMap<String, String>,
}

#[derive(Clone, Copy)]
enum RouteUpdate {
    Observed,
    Reset,
    Listener(bool),
}

impl Route {
    fn snapshot(&self) -> Value {
        json!({"core-epoch":self.epoch,"route-version":self.version,"running":self.running})
    }
}

#[derive(Default)]
struct Traffic {
    prior: [(u64, u64); 2],
    speed: [(u64, u64); 2],
    offset: [(u64, u64); 2],
}

impl Core {
    pub fn new() -> Arc<Self> {
        Self::with_mode(
            RunMode::Durable,
            #[cfg(windows)]
            None,
        )
    }

    pub fn new_ephemeral_rewrite() -> Arc<Self> {
        Self::with_mode(
            RunMode::Ephemeral,
            #[cfg(windows)]
            None,
        )
    }

    #[cfg(windows)]
    pub fn new_ephemeral_rewrite_with_windows_tun(
        session: uuid::Uuid,
    ) -> anyhow::Result<Arc<Self>> {
        anyhow::ensure!(
            !session.is_nil(),
            "The Windows TUN session must be non-empty"
        );
        Ok(Self::with_mode(RunMode::Ephemeral, Some(session)))
    }

    pub fn new_rewrite_validator() -> Arc<Self> {
        meow_config::set_external_plugins_allowed(false);
        Self::with_mode(
            RunMode::RewriteValidation,
            #[cfg(windows)]
            None,
        )
    }

    fn ephemeral_rewrite(&self) -> bool {
        self.mode != RunMode::Durable
    }

    fn with_mode(
        mode: RunMode,
        #[cfg(windows)] windows_tun_session: Option<uuid::Uuid>,
    ) -> Arc<Self> {
        let _ = meow_config::proxy_provider::set_provider_age_codec(
            meow_config::proxy_provider::ProviderAgeCodec {
                validate: flclash_profile_codec::valid_age_identity,
                decrypt: |bytes, secret| flclash_profile_codec::decrypt_bytes(bytes, secret).ok(),
            },
        );
        let (logs, mut receiver) = broadcast::channel(256);
        let _ = tracing_subscriber::registry()
            .with(LogBroadcastLayer { tx: logs.clone() })
            .try_init();
        let core = Arc::new(Self {
            events: Arc::new(Events::default()),
            engine: RwLock::new(None),
            home: RwLock::new(PathBuf::new()),
            logs,
            state: Mutex::new(State {
                document: json!({}),
                previous_activation: None,
                provider_cache: None,
                listening: false,
                initialized: false,
            }),
            route: SyncMutex::new(Route::default()),
            sequence: AtomicU64::new(0),
            traffic: SyncMutex::new(Traffic::default()),
            updates: SyncMutex::new(HashSet::new()),
            test_url: RwLock::new("https://www.gstatic.com/generate_204".into()),
            skip_certificates: std::sync::atomic::AtomicBool::new(false),
            geo_schedule: SyncMutex::new(GeoSchedule {
                enabled: false,
                interval: Duration::from_secs(24 * 3600),
                deadline: std::time::Instant::now(),
            }),
            mode,
            #[cfg(windows)]
            windows_tun_session,
        });
        let weak = Arc::downgrade(&core);
        tokio::spawn(async move {
            loop {
                match receiver.recv().await {
                    Ok(log) => {
                        let Some(core) = weak.upgrade() else {
                            break;
                        };
                        if core.events.logs.load(Ordering::Relaxed) {
                            core.events
                                .push("log", serde_json::to_value(log).unwrap_or(Value::Null));
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                }
            }
        });
        let weak = Arc::downgrade(&core);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            let mut announced = HashMap::<String, (u64, u64)>::new();
            let mut dns_seen = HashSet::new();
            loop {
                interval.tick().await;
                let Some(core) = weak.upgrade() else {
                    break;
                };
                let engine = core.engine.read().clone();
                let Some(engine) = engine else {
                    announced.clear();
                    dns_seen.clear();
                    continue;
                };
                let counts = traffic_counts(&engine);
                {
                    let mut traffic = core.traffic.lock();
                    for (index, now) in counts.into_iter().enumerate() {
                        traffic.speed[index] = (
                            now.0.saturating_sub(traffic.prior[index].0),
                            now.1.saturating_sub(traffic.prior[index].1),
                        );
                        traffic.prior[index] = now;
                    }
                }
                if core.events.enabled.load(Ordering::Acquire) || core.route.lock().watching {
                    core.refresh_route(&engine, RouteUpdate::Observed);
                }
                let geo_due = {
                    let mut schedule = core.geo_schedule.lock();
                    if schedule.enabled && std::time::Instant::now() >= schedule.deadline {
                        schedule.deadline = std::time::Instant::now() + schedule.interval;
                        true
                    } else {
                        false
                    }
                };
                if geo_due {
                    let weak = Arc::downgrade(&core);
                    tokio::spawn(async move {
                        let Some(core) = weak.upgrade() else {
                            return;
                        };
                        for kind in ["MMDB", "ASN", "GEOSITE"] {
                            if let Err(error) = extras::geo(&core, &json!(kind)).await {
                                tracing::warn!("Scheduled {kind} update failed: {error}");
                            }
                        }
                    });
                }
                if !core.events.enabled.load(Ordering::Acquire) {
                    announced.clear();
                    dns_seen.clear();
                    continue;
                }
                let mut connections = engine.state.tunnel.statistics().active_connections();
                connections.extend(
                    engine
                        .state
                        .tunnel
                        .statistics()
                        .recently_closed()
                        .into_iter()
                        .map(|detail| detail.info),
                );
                let mut present = HashSet::new();
                let mut traffic = Vec::new();
                for connection in connections {
                    let Ok(mut value) = serde_json::to_value(connection) else {
                        continue;
                    };
                    extras::normalize_tracker(&mut value);
                    let Some(id) = value["id"].as_str() else {
                        continue;
                    };
                    if !present.insert(id.to_owned()) {
                        continue;
                    }
                    let count = (
                        value["upload"].as_u64().unwrap_or(0),
                        value["download"].as_u64().unwrap_or(0),
                    );
                    match announced.insert(id.to_owned(), count) {
                        None => core.events.push("request", value),
                        Some(previous) if previous != count => {
                            traffic.push(json!({"id":id,"upload":count.0,"download":count.1}))
                        }
                        _ => {}
                    }
                }
                announced.retain(|id, _| present.contains(id));
                if !traffic.is_empty() {
                    core.events.push("requestTraffic", json!(traffic));
                }
                let mut current_dns = HashSet::new();
                for record in engine.state.tunnel.resolver().dns_results(None, 4096) {
                    let key = format!("{}:{:?}", record.name, record.ips);
                    if current_dns.insert(key.clone()) && !dns_seen.contains(&key) {
                        core.events.push("dns", json!({"domain":record.name,"type":if record.ips.first().is_some_and(|ip|ip.is_ipv6()) {"AAAA"} else {"A"},"initiator":null,"upstream":record.source,"answers":record.ips,"cached":true,"delay":0,"time":extras::now_rfc3339()}));
                    }
                }
                dns_seen = current_dns;
            }
        });
        core
    }

    pub fn stamp(&self) -> Value {
        let route = self.route.lock();
        json!({"core-epoch":route.epoch,"route-version":route.version})
    }

    pub fn route_changed(&self, reset: bool) {
        let change = if reset {
            RouteUpdate::Reset
        } else {
            RouteUpdate::Observed
        };
        self.publish_route(&mut self.route.lock(), change);
    }

    fn publish_route(&self, route: &mut Route, change: RouteUpdate) {
        if let RouteUpdate::Listener(running) = change {
            route.running = running;
        }
        if !matches!(change, RouteUpdate::Observed) {
            route.epoch += 1;
        }
        route.version += 1;
        if route.watching {
            self.events.push("routeChanged", route.snapshot());
        }
    }

    fn refresh_route(&self, engine: &Engine, change: RouteUpdate) {
        let fingerprint = extras::route_fingerprint(engine);
        let providers = extras::provider_fingerprints(engine);
        let mut route = self.route.lock();
        for (name, fingerprint) in &providers {
            if route.providers.get(name) != Some(fingerprint) {
                self.events.push("loaded", json!(name));
            }
        }
        route.providers = providers;
        if matches!(change, RouteUpdate::Observed) && route.fingerprint == fingerprint {
            return;
        }
        route.fingerprint = fingerprint;
        self.publish_route(&mut route, change);
    }

    pub fn active(&self) -> protocol::Result<Arc<Engine>> {
        self.engine
            .read()
            .clone()
            .ok_or_else(|| MethodError::new("not_initialized", "No configuration has been applied"))
    }

    pub async fn prepare_mobile_tunnel(&self) -> protocol::Result<Arc<Engine>> {
        let mut state = self.state.lock().await;
        if !state.initialized || !state.listening {
            return Err(MethodError::new(
                "not_initialized",
                "No active listener intent",
            ));
        }
        if let Some(engine) = self.engine.read().clone() {
            return Ok(engine);
        }
        // HarmonyOS attaches TUN before setupConfig; its initial policy must not pass traffic.
        let document = json!({"mode":"rule","rules":["MATCH,REJECT"],"dns":{"enable":true,"nameserver":["rcode://refused"]},"tun":{"enable":false}});
        let home = self.home.read().clone();
        let engine = Engine::create(&document, &home, self.logs.clone()).await?;
        state.document = document;
        *self.engine.write() = Some(Arc::clone(&engine));
        self.refresh_route(&engine, RouteUpdate::Reset);
        Ok(engine)
    }

    pub fn next_sequence(&self) -> u64 {
        self.sequence.fetch_add(1, Ordering::AcqRel) + 1
    }

    #[cfg(unix)]
    pub async fn attach_mobile_tunnel(
        &self,
        fd: std::os::fd::RawFd,
        options: crate::mobile_tun::TunOptions,
        owners: Arc<dyn crate::mobile_tun::OwnerResolver>,
    ) -> protocol::Result<()> {
        let state = self.state.lock().await;
        if !state.initialized || !state.listening {
            return Err(MethodError::new(
                "not_initialized",
                "No active listener intent",
            ));
        }
        crate::tun_routes::validate_mobile(&state.document, options.os_routes.as_ref())?;
        let engine = self.active()?;
        crate::mobile_tun::start(fd, engine.state.tunnel.clone(), options, owners).await?;
        Ok(())
    }

    pub async fn document(&self) -> Value {
        self.state.lock().await.document.clone()
    }

    pub async fn reload_current(&self) -> protocol::Result<()> {
        let mut state = self.state.lock().await;
        self.reload_current_locked(&mut state).await
    }

    pub(crate) async fn reload_current_locked(&self, state: &mut State) -> protocol::Result<()> {
        let document = state.document.clone();
        self.apply(state, document, None, ConfigPersistence::Commit, None)
            .await
    }

    pub async fn reload_provider(&self, name: &str, rule: bool) -> protocol::Result<()> {
        let state = self.state.lock().await;
        self.reload_provider_locked(&state, name, rule).await
    }

    pub(crate) async fn reload_provider_locked(
        &self,
        state: &State,
        name: &str,
        rule: bool,
    ) -> protocol::Result<()> {
        let engine = self.active()?;
        let home = self.home.read().clone();
        let effective = self.effective(
            &state.document,
            state.listening,
            cfg!(any(target_os = "android", target_env = "ohos")),
        )?;
        let old = if !rule {
            let raw = meow_config::parse_raw_yaml(
                &serde_saphyr::to_string(&effective).map_err(anyhow::Error::from)?,
            )?;
            let definition = raw
                .proxy_providers
                .as_ref()
                .and_then(|providers| providers.get(name))
                .context("Provider definition is missing")?;
            let candidate = meow_config::proxy_provider::ProxyProvider::new(
                name,
                definition,
                Some(&home),
                meow_config::effective_ipv6(raw.ipv6),
                true,
                engine.state.provider_dialer_registry.clone(),
            )
            .map_err(anyhow::Error::msg)?;
            if definition.provider_type == "http" {
                let mut local = definition.clone();
                local.provider_type = "file".into();
                local.path = Some(
                    extras::provider_path(self, &effective["proxy-providers"][name], name)?
                        .to_string_lossy()
                        .into(),
                );
                local.url = None;
                local.proxy = None;
                let source = meow_config::proxy_provider::ProxyProvider::new(
                    name,
                    &local,
                    Some(&home),
                    meow_config::effective_ipv6(raw.ipv6),
                    true,
                    engine.state.provider_dialer_registry.clone(),
                )
                .map_err(anyhow::Error::msg)?;
                source.acquire_initial().await?;
                *candidate.slot.write() = source.proxies();
            } else {
                candidate.acquire_initial().await?;
            }
            engine
                .state
                .proxy_providers
                .insert(name.to_owned(), Arc::new(candidate))
        } else {
            None
        };
        let result = async {
            engine.reload(&effective).await?;
            if state.listening {
                engine.stop_listeners().await;
                engine.start_listeners(&effective).await?;
            }
            Ok::<(), anyhow::Error>(())
        }
        .await;
        if let Err(error) = result {
            if !rule {
                if let Some(old) = old {
                    engine.state.proxy_providers.insert(name.to_owned(), old);
                } else {
                    engine.state.proxy_providers.remove(name);
                }
            }
            return Err(error.into());
        }
        self.refresh_route(&engine, RouteUpdate::Reset);
        Ok(())
    }

    pub async fn rebuild_current(&self) -> protocol::Result<()> {
        self.reload_current().await
    }

    pub async fn invoke(&self, input: &[u8], sequence: u64) -> Vec<u8> {
        self.invoke_with_cancellation(input, sequence, None).await
    }

    pub(crate) async fn invoke_with_cancellation(
        &self,
        input: &[u8],
        sequence: u64,
        h1_stop: Option<&CancellationToken>,
    ) -> Vec<u8> {
        self.sequence.fetch_max(sequence, Ordering::AcqRel);
        let call: Call = match serde_json::from_slice(input) {
            Ok(call) => call,
            Err(error) => {
                return protocol::encode(Response {
                    id: None,
                    result: Value::Null,
                    error: Some(MethodError::new("invalid_arguments", error)),
                    file: None,
                });
            }
        };
        // Box `dispatch` so repeated `Core::invoke` awaits in debug builds do
        // not stack multiple full-engine futures onto a 2 MiB thread stack.
        let result =
            match std::panic::AssertUnwindSafe(Box::pin(self.dispatch(&call, sequence, h1_stop)))
                .catch_unwind()
                .await
            {
                Ok(result) => result,
                Err(_) => Err(MethodError::new(
                    "internal_error",
                    format!("Internal panic in {}", call.method),
                )),
            };
        let (result, error) = match result {
            Ok(value) => (value, None),
            Err(error)
                if error.code == "core_error"
                    && protocol::message_method(&call.method)
                    && call.arguments.get("rewrite").is_none() =>
            {
                (json!(error.message), None)
            }
            Err(error) => (Value::Null, Some(error)),
        };
        let response = Response {
            id: call.id.clone(),
            result,
            error,
            file: None,
        };
        let bytes = protocol::encode(response);
        if self.ephemeral_rewrite() {
            if bytes.len() <= protocol::MAX_FRAME {
                return bytes;
            }
            return protocol::encode(Response {
                id: call.id,
                result: Value::Null,
                error: Some(
                    MethodError::new(
                        "invalid_arguments",
                        "Response exceeds the in-memory IPC limit",
                    )
                    .details(json!({"path":"content"})),
                ),
                file: None,
            });
        }
        if bytes.len() <= protocol::SPILL_THRESHOLD {
            return bytes;
        }
        let home = self.home.read().clone();
        let spill = profile::spill_path(&home, "json").and_then(|path| {
            profile::StagedFile::bytes(&path, &bytes)?.commit()?;
            Ok(path)
        });
        match spill {
            Ok(path) => protocol::encode(Response {
                id: call.id,
                result: Value::Null,
                error: None,
                file: Some(path.to_string_lossy().into()),
            }),
            Err(error) => protocol::encode(Response {
                id: call.id,
                result: Value::Null,
                error: Some(MethodError::new("response_spill_error", error)),
                file: None,
            }),
        }
    }

    async fn apply(
        &self,
        state: &mut State,
        mut document: Value,
        fusion: Option<&crate::fusion::Base>,
        persistence: ConfigPersistence,
        h1_stop: Option<&CancellationToken>,
    ) -> protocol::Result<()> {
        if h1_stop.is_some_and(CancellationToken::is_cancelled) {
            return Err(h1_setup_cancelled());
        }
        if !state.initialized {
            return Err(MethodError::new("core_error", "not initialized"));
        }
        if let Err(error) = extras::validate(&document) {
            let Some(base) = fusion.filter(|base| base.has_multiple_sources()) else {
                return Err(error);
            };
            let Some(mut recovered) = base.try_without_invalid_sources()? else {
                return Err(error);
            };
            for key in ["skip-cert-verify", "delay-test-timeout"] {
                if let Some(value) = document.get(key) {
                    recovered[key] = value.clone();
                }
            }
            extras::validate(&recovered)?;
            document = recovered;
        }
        #[cfg(any(target_os = "android", target_env = "ohos"))]
        crate::mobile_tun::validate_routes(&document).await?;
        let rewrite = document.get(REWRITE_REVISION).is_some();
        if rewrite {
            extras::validate_rewrite_activation(&document)?;
        }
        let home = self.home.read().clone();
        let mobile = cfg!(any(target_os = "android", target_env = "ohos"));
        let providers = if rewrite {
            let effective = self.effective(&document, state.listening, mobile)?;
            Some(extras::stage_rewrite_providers(self, &mut document, effective).await?)
        } else {
            let preflight = extras::preflight_providers(self, &document);
            if let Some(stop) = h1_stop {
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => return Err(h1_setup_cancelled()),
                    result = preflight => result?,
                }
            } else {
                preflight.await?;
            }
            None
        };
        if h1_stop.is_some_and(CancellationToken::is_cancelled) {
            return Err(h1_setup_cancelled());
        }
        // Once candidate activation starts, finish publication or rollback.
        let effective = self.effective(&document, state.listening, mobile)?;
        let staged = match persistence {
            ConfigPersistence::Commit => self.stage_config(&home.join("config.yaml"), &document)?,
            ConfigPersistence::Recover => None,
        };
        let current = self.engine.read().clone();
        let selections = current
            .as_ref()
            .filter(|_| state.document.get(REWRITE_REVISION).is_some())
            .map(|engine| manual_selections(engine, &state.document));
        let mut created = None;
        let result = async {
            let engine = if let Some(engine) = &current {
                engine.reload_candidate(&effective).await?;
                engine.stop_listeners().await;
                Arc::clone(engine)
            } else {
                let engine = Engine::create_with_storage(
                    &effective,
                    &home,
                    self.logs.clone(),
                    self.ephemeral_rewrite(),
                    h1_stop,
                )
                .await?;
                created = Some(Arc::clone(&engine));
                engine
            };
            if state.listening {
                engine.start_listeners(&effective).await?;
            }
            if let Some(staged) = staged {
                staged.commit()?;
            }
            Ok::<Arc<Engine>, anyhow::Error>(engine)
        }
        .await;
        let engine = match result {
            Ok(engine) => engine,
            Err(error) => {
                if let Some(engine) = created {
                    engine.shutdown().await;
                }
                if let Some(engine) = &current {
                    let rollback = async {
                        engine.stop_listeners().await;
                        let prior = self.effective(&state.document, state.listening, mobile)?;
                        engine.reload(&prior).await?;
                        for (group, name) in selections.iter().flatten() {
                            let proxy = engine.proxy(group)?;
                            let selection = proxy
                                .selection()
                                .context("Prior group is no longer selectable")?;
                            selection.set(name).await.map_err(anyhow::Error::from)?;
                        }
                        if state.listening {
                            engine.start_listeners(&prior).await?;
                        }
                        Ok::<(), anyhow::Error>(())
                    }
                    .await;
                    if let Err(rollback) = rollback {
                        self.invalidate_engine(state).await;
                        return Err(MethodError::new(
                            "config_rollback_failed",
                            format!("Apply failed: {error:#}; rollback failed: {rollback:#}"),
                        ));
                    }
                    self.route_changed(true);
                }
                return Err(error.into());
            }
        };
        if let Some(providers) = providers {
            providers.keep(state.provider_cache.as_mut());
            engine.resume_provider_refresh();
        }
        *self.engine.write() = Some(Arc::clone(&engine));
        state.document = document;
        {
            let enabled = state.document["geo-auto-update"]
                .as_bool()
                .or_else(|| state.document["geodata"]["auto-update"].as_bool())
                .unwrap_or(false);
            let hours = state.document["geo-update-interval"]
                .as_u64()
                .or_else(|| state.document["geodata"]["auto-update-interval"].as_u64())
                .unwrap_or(24)
                .clamp(1, 87600);
            let interval = Duration::from_secs(hours * 3600);
            let mut schedule = self.geo_schedule.lock();
            if schedule.enabled != enabled || schedule.interval != interval {
                schedule.deadline = std::time::Instant::now() + interval;
            }
            schedule.enabled = enabled;
            schedule.interval = interval;
        }
        crate::ownership::schedule(&home);
        self.refresh_route(&engine, RouteUpdate::Reset);
        Ok(())
    }

    async fn apply_rewrite(&self, request: &Value, update_only: bool) -> protocol::Result<Value> {
        let mut state = self.state.lock().await;
        if !state.initialized {
            return Err(MethodError::new(
                "not_initialized",
                "Core has not been initialized",
            ));
        }
        let path = self.home.read().join("config.yaml");
        let engine = self.engine.read().clone();
        if !update_only && request["recover"] == true {
            if self.ephemeral_rewrite() {
                return Err(MethodError::new(
                    "unsupported_config",
                    "Core has no durable runtime config",
                ));
            }
            if engine.is_none() {
                if let Some(document) = persisted_rewrite_config(&path)? {
                    if state.listening {
                        return Err(MethodError::new(
                            "version_conflict",
                            "Recover before starting listeners",
                        ));
                    }
                    Box::pin(self.apply(
                        &mut state,
                        document,
                        None,
                        ConfigPersistence::Recover,
                        None,
                    ))
                    .await?;
                }
            }
            return Ok(json!(true));
        }

        let expected = match request.get("expected") {
            Some(Value::Null) => None,
            Some(value) => Some(rewrite_revision(value)?),
            None => {
                return Err(MethodError::new(
                    "invalid_arguments",
                    "Missing expected revision",
                ));
            }
        };
        let revision = rewrite_revision(&request["revision"])?;
        let running = state.document[REWRITE_REVISION]
            .as_str()
            .filter(|_| engine.is_some());
        let retain_previous = request["retainPrevious"] == true;
        if retain_previous && (self.mode != RunMode::Ephemeral || update_only || running.is_none())
        {
            return Err(MethodError::new(
                "unsupported_config",
                "A running desktop rewrite is required for provisional activation",
            ));
        }
        if expected != running
            || expected.is_some_and(|prior| (prior.len(), prior) >= (revision.len(), revision))
            || (!self.ephemeral_rewrite()
                && engine.is_none()
                && persisted_rewrite_config(&path)?.is_some())
        {
            return Err(MethodError::new(
                "version_conflict",
                "Running revision changed or needs recovery",
            )
            .details(json!({"path":"expected"})));
        }

        let mut candidate = request["document"].clone();
        protocol::object(&candidate)?;
        if has_rewrite_metadata(&candidate) {
            return Err(MethodError::new(
                "invalid_arguments",
                "Candidate contains a runtime revision",
            ));
        }
        let mode_only = engine.is_some()
            && expected.is_some()
            && candidate["mode"] != state.document["mode"]
            && same_except_mode(&candidate, &state.document);
        if update_only && !mode_only {
            return Err(MethodError::new(
                "invalid_arguments",
                "Live update requires a mode-only change",
            )
            .details(json!({"path":"mode"})));
        }
        let previous =
            engine
                .as_ref()
                .filter(|_| retain_previous)
                .map(|engine| PreviousActivation {
                    document: state.document.clone(),
                    selections: manual_selections(engine, &state.document),
                });
        candidate[REWRITE_REVISION] = json!(revision);
        let effect = match engine.filter(|_| mode_only) {
            Some(engine) => {
                if let Some(files) = state.document.get(extras::REWRITE_PROVIDER_FILES) {
                    candidate[extras::REWRITE_PROVIDER_FILES] = files.clone();
                }
                self.apply_mode(&mut state, &engine, &path, candidate)
                    .await?;
                "liveUpdate"
            }
            None => {
                Box::pin(self.apply(&mut state, candidate, None, ConfigPersistence::Commit, None))
                    .await?;
                "reload"
            }
        };
        state.previous_activation = previous;
        Ok(json!({"runningRevision":revision,"effect":effect}))
    }

    async fn rollback_rewrite_activation(&self, request: &Value) -> protocol::Result<Value> {
        if self.mode != RunMode::Ephemeral {
            return Err(MethodError::new(
                "unsupported_config",
                "Only the desktop rewrite can roll back a provisional activation",
            ));
        }
        let revision = rewrite_revision(&request["revision"])?;
        let mut state = self.state.lock().await;
        if state.document[REWRITE_REVISION] != revision || state.previous_activation.is_none() {
            return Err(MethodError::new(
                "version_conflict",
                "The provisional activation changed",
            ));
        }
        let previous = state
            .previous_activation
            .take()
            .expect("matched provisional activation");
        let result = async {
            Box::pin(self.apply(
                &mut state,
                previous.document,
                None,
                ConfigPersistence::Recover,
                None,
            ))
            .await?;
            let engine = self.active()?;
            for (group, member) in previous.selections {
                let proxy = engine.proxy(&group)?;
                let selection = proxy
                    .selection()
                    .context("Prior group is no longer selectable")?;
                selection.set(&member).await.map_err(anyhow::Error::from)?;
            }
            self.refresh_route(&engine, RouteUpdate::Reset);
            Ok::<_, MethodError>(())
        }
        .await;
        if let Err(error) = result {
            self.invalidate_engine(&mut state).await;
            return Err(MethodError::new(
                "config_rollback_failed",
                error.to_string(),
            ));
        }
        Ok(json!(true))
    }

    async fn apply_mode(
        &self,
        state: &mut State,
        engine: &Engine,
        path: &Path,
        candidate: Value,
    ) -> protocol::Result<()> {
        let mode = match &candidate["mode"] {
            Value::Null => "rule",
            mode => protocol::string(mode)?,
        };
        let before = engine.state.tunnel.mode();
        let staged = self.stage_config(path, &candidate)?;
        engine
            .api("PATCH", "/configs", json!({"mode":mode}))
            .await?;
        if let Err(error) = staged.map(profile::StagedFile::commit).transpose() {
            if let Err(rollback) = engine
                .api("PATCH", "/configs", json!({"mode":before}))
                .await
            {
                self.invalidate_engine(state).await;
                return Err(MethodError::new(
                    "config_rollback_failed",
                    format!("{error:#}; {rollback:#}"),
                ));
            }
            return Err(error.into());
        }
        state.document = candidate;
        crate::ownership::schedule(&self.home.read());
        self.refresh_route(engine, RouteUpdate::Observed);
        Ok(())
    }

    async fn set_rewrite_mode(&self, request: &Value) -> protocol::Result<Value> {
        let fields = protocol::object(request)?;
        let revision = rewrite_revision(&request["revision"])?;
        let mode = protocol::string(&request["mode"])?;
        if fields.len() != 2 || !matches!(mode, "rule" | "global" | "direct") {
            return Err(MethodError::new(
                "invalid_arguments",
                "Invalid outbound mode",
            ));
        }
        let mut state = self.state.lock().await;
        if !state.listening || state.document[REWRITE_REVISION] != revision {
            return Err(MethodError::new(
                "version_conflict",
                "Listener revision changed",
            ));
        }
        let engine = self.active()?;
        if engine.state.tunnel.mode().to_string() != mode {
            let mut candidate = state.document.clone();
            candidate["mode"] = json!(mode);
            let path = self.home.read().join("config.yaml");
            self.apply_mode(&mut state, &engine, &path, candidate)
                .await?;
            state.previous_activation = None;
        }
        Ok(json!(engine.state.tunnel.mode().to_string()))
    }

    fn stage_config(
        &self,
        path: &Path,
        document: &Value,
    ) -> protocol::Result<Option<profile::StagedFile>> {
        if self.ephemeral_rewrite() {
            Ok(None)
        } else {
            Ok(Some(profile::StagedFile::document(path, document)?))
        }
    }

    pub(crate) async fn invalidate_engine(&self, state: &mut State) {
        let stale = self.engine.write().take();
        if let Some(stale) = stale {
            stale.shutdown().await;
        }
        state.listening = false;
        self.publish_route(&mut self.route.lock(), RouteUpdate::Listener(false));
    }

    pub(crate) async fn invalidate_current_engine(&self) {
        let mut state = self.state.lock().await;
        self.invalidate_engine(&mut state).await;
    }

    async fn rewrite_snapshot(&self) -> Value {
        let state = self.state.lock().await;
        let engine = self.engine.read().clone();
        let (revision, status, mode, selections, nodes, traffic) = match engine {
            Some(engine) => {
                let selections = engine.selections();
                let selected: Vec<_> = state.document["proxy-groups"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|group| {
                        let scoped = group["name"].as_str()?;
                        let (source, name) = scoped.strip_prefix("flclash-")?.split_once('-')?;
                        if source.is_empty() || !source.bytes().all(|byte| byte.is_ascii_digit()) {
                            return None;
                        }
                        let prefix = &scoped[..scoped.len() - name.len()];
                        let selected = selections.get(scoped)?;
                        Some(json!({"group":{"sourceId":source,"name":name},
                            "name":selected.strip_prefix(prefix).unwrap_or(selected)}))
                    })
                    .collect();
                let nodes = state.document["proxies"].as_array().map_or(0, Vec::len)
                    + engine
                        .state
                        .proxy_providers
                        .iter()
                        .map(|provider| provider.proxies().len())
                        .sum::<usize>();
                let traffic = self.traffic.lock();
                let (up, down) = traffic_counts(&engine)[0];
                let (upload_rate, download_rate) = traffic.speed[0];
                (
                    state.document[REWRITE_REVISION].as_str(),
                    "ready",
                    engine.state.tunnel.mode().to_string(),
                    selected,
                    nodes,
                    (
                        up.saturating_sub(traffic.offset[0].0),
                        down.saturating_sub(traffic.offset[0].1),
                        upload_rate,
                        download_rate,
                    ),
                )
            }
            None => (
                None,
                if state.document.get(REWRITE_REVISION).is_some() {
                    "failed"
                } else {
                    "stopped"
                },
                "rule".into(),
                Vec::new(),
                0,
                (0, 0, 0, 0),
            ),
        };
        json!({
            "runningRevision":revision,
            "observation":{"status":status,"mode":mode,"selectedNodes":selections,
                "nodeCount":u32::try_from(nodes).unwrap_or(u32::MAX),
                "traffic":{"uploadBytes":traffic.0.to_string(),"downloadBytes":traffic.1.to_string(),
                    "uploadRate":traffic.2.to_string(),"downloadRate":traffic.3.to_string()}
            }
        })
    }

    fn effective(&self, document: &Value, listening: bool, mobile: bool) -> anyhow::Result<Value> {
        let mut effective = profile::runtime_document(document, listening, mobile)?;
        #[cfg(windows)]
        if self.mode == RunMode::Ephemeral && listening && !mobile {
            if let Some(session) = self.windows_tun_session {
                if effective["tun"].is_null() {
                    effective["tun"] = json!({});
                }
                let tun = effective["tun"].as_object_mut().ok_or_else(|| {
                    MethodError::new("invalid_arguments", "TUN configuration must be a mapping")
                        .details(json!({"path":"tun"}))
                })?;
                tun.insert("enable".into(), json!(true));
                tun.insert("device".into(), json!(format!("FlClashX-{session}")));
                tun.entry("auto-route").or_insert(json!(true));
            } else if effective["tun"]["enable"] == true {
                return Err(MethodError::new(
                    "permission_denied",
                    "TUN requires a Windows takeover session",
                )
                .details(json!({"path":"tun"}))
                .into());
            }
        }
        if document.get(REWRITE_REVISION).is_some() {
            if effective["mode"].is_null() {
                effective["mode"] = json!("rule");
            }
            if self.mode == RunMode::Ephemeral && effective["connection-notes"].is_null() {
                // Meow keeps a closed flow in its history ring only when notes are enabled.
                effective["connection-notes"] = json!(true);
            }
            extras::bind_rewrite_provider_files(&mut effective);
            effective[extras::REQUIRE_PROVIDER_PAYLOADS] = json!(true);
        }
        extras::runtime_options(&mut effective)?;
        if document["skip-cert-verify"]
            .as_bool()
            .unwrap_or_else(|| self.skip_certificates.load(Ordering::Acquire))
        {
            extras::skip_certificates(&mut effective);
        }
        #[cfg(any(target_os = "android", target_env = "ohos"))]
        crate::mobile::patch_system_dns(&mut effective);
        Ok(effective)
    }

    async fn dispatch(
        &self,
        call: &Call,
        sequence: u64,
        h1_stop: Option<&CancellationToken>,
    ) -> protocol::Result<Value> {
        if self.mode == RunMode::RewriteValidation
            && !matches!(
                call.method.as_str(),
                "initClash" | "buildProfile" | "validateRewriteActivation" | "shutdown"
            )
        {
            return Err(MethodError::new(
                "unsupported_config",
                "Validation Core is read-only",
            ));
        }
        let a = &call.arguments;
        match call.method.as_str() {
            "initClash" => {
                let home = PathBuf::from(protocol::field(a, "home-dir")?);
                if !home.is_absolute() {
                    return Err(MethodError::new(
                        "invalid_arguments",
                        "Core home must be absolute",
                    ));
                }
                let mut state = self.state.lock().await;
                if !self.home.read().as_os_str().is_empty() && *self.home.read() != home {
                    return Err(MethodError::new(
                        "invalid_arguments",
                        "Core is already initialized with a different home",
                    ));
                }
                if !state.initialized {
                    if self.mode == RunMode::Ephemeral && state.provider_cache.is_none() {
                        state.provider_cache = Some(ProviderCache::acquire(&home)?);
                    }
                    if !self.ephemeral_rewrite() {
                        let responses = home.join("responses");
                        if responses.is_dir() {
                            for entry in std::fs::read_dir(&responses)
                                .map_err(anyhow::Error::from)?
                                .flatten()
                            {
                                if entry.file_type().is_ok_and(|kind| kind.is_file()) {
                                    let _ = std::fs::remove_file(entry.path());
                                }
                            }
                        }
                        std::fs::create_dir_all(&responses).map_err(anyhow::Error::from)?;
                        crate::ownership::reclaim_path(&home, &responses)
                            .map_err(anyhow::Error::from)?;
                    }
                    *self.home.write() = home;
                    state.initialized = true;
                }
                Ok(if self.ephemeral_rewrite() {
                    json!({"runtime-storage":"memory"})
                } else {
                    json!(true)
                })
            }
            "getIsInit" => Ok(json!(self.state.lock().await.initialized)),
            "forceGc" => {
                extras::trim_memory();
                Ok(json!(true))
            }
            "shutdown" => {
                self.shutdown().await;
                Ok(json!(true))
            }
            "getConfig" => Ok(profile::read(protocol::string(a)?)?),
            "getProfileBase" => Ok(profile::base(protocol::string(a)?)?),
            "getProfileOutbounds" => Ok(profile::outbounds(protocol::string(a)?)?),
            "validateConfig" => {
                let document = profile::read(protocol::string(a)?)?;
                extras::validate(&document)?;
                Ok(json!(""))
            }
            "validateProxies" => Ok(json!(protocol::list(a)?
                .iter()
                .map(extras::validate_proxy_message)
                .collect::<Vec<_>>())),
            "validateFilters" => Ok(json!(protocol::list(a)?
                .iter()
                .map(extras::validate_filter_message)
                .collect::<Vec<_>>())),
            "buildProfile" => {
                if let Some(rewrite) = a.get("rewrite") {
                    return crate::fusion::build_rewrite(
                        rewrite,
                        self.mode == RunMode::RewriteValidation,
                    );
                }
                if self.ephemeral_rewrite() {
                    return Err(MethodError::new(
                        "unsupported_config",
                        "Use revisioned build for this Core",
                    ));
                }
                let home = self.home.read().clone();
                let document = profile::merge(a, &home)?;
                let path = profile::spill_path(&home, "yaml")?;
                profile::write(&path, &document)?;
                Ok(json!(path))
            }
            "validateRewriteActivation" => {
                if self.mode != RunMode::RewriteValidation {
                    return Err(MethodError::new(
                        "unsupported_config",
                        "Activation validation requires a validation-only Core",
                    ));
                }
                let mut document = a["document"].clone();
                if has_rewrite_metadata(&document) {
                    return Err(MethodError::new(
                        "invalid_arguments",
                        "Candidate contains a runtime revision",
                    ));
                }
                extras::validate_offline_resources(&document)?;
                extras::validate(&document)?;
                extras::validate_rewrite_activation(&document)?;
                let home = self.home.read().clone();
                if home.as_os_str().is_empty() {
                    return Err(MethodError::new(
                        "not_initialized",
                        "Core has not been initialized",
                    ));
                }
                document[REWRITE_REVISION] = json!(rewrite_revision(&a["revision"])?);
                let mobile = cfg!(any(target_os = "android", target_env = "ohos"));
                let effective = self.effective(&document, false, mobile)?;
                crate::engine::validate_offline_config(&effective, &home).await?;
                Ok(json!(true))
            }
            "setupConfig" => {
                if let Some(rewrite) = a.get("rewrite") {
                    return Box::pin(self.apply_rewrite(rewrite, false)).await;
                }
                if self.ephemeral_rewrite() {
                    return Err(MethodError::new(
                        "unsupported_config",
                        "Use revisioned setup for this Core",
                    ));
                }
                let mut state = self.state.lock().await;
                if !state.initialized {
                    return Err(MethodError::new("core_error", "not initialized"));
                }
                let home = self.home.read().clone();
                if state.document.get(REWRITE_REVISION).is_some()
                    || (self.engine.read().is_none()
                        && persisted_rewrite_config(&home.join("config.yaml"))
                            .unwrap_or(None)
                            .is_some())
                {
                    return Err(MethodError::new(
                        "version_conflict",
                        "Use revisioned setup for this Core",
                    ));
                }
                let fusion = crate::fusion::decode(&a["base"])?;
                let mut document = match &fusion {
                    Some(base) => base.build()?,
                    None => profile::merge(&a["base"], &home)?,
                };
                if has_rewrite_metadata(&document) {
                    return Err(MethodError::new(
                        "invalid_arguments",
                        "Runtime revision metadata is Core-owned",
                    ));
                }
                let skip = a["skip-cert-verify"].as_bool().unwrap_or(false);
                let url = match a.get("test-url") {
                    None => "https://www.gstatic.com/generate_204",
                    Some(value) => protocol::string(value)?,
                };
                document["skip-cert-verify"] = json!(skip);
                let positive_timeout = |value: &Value| value.as_u64().filter(|value| *value > 0);
                if let Some(timeout) = positive_timeout(&a["delay-test-timeout"])
                    .or_else(|| positive_timeout(&document["delay-test-timeout"]))
                    .or_else(|| positive_timeout(&state.document["delay-test-timeout"]))
                {
                    document["delay-test-timeout"] = json!(timeout);
                }
                Box::pin(self.apply(
                    &mut state,
                    document,
                    fusion.as_ref(),
                    ConfigPersistence::Commit,
                    h1_stop,
                ))
                .await?;
                self.skip_certificates.store(skip, Ordering::Release);
                if !url.is_empty() {
                    *self.test_url.write() = url.to_owned();
                }
                if let Some(selected) = a["selected-map"].as_object() {
                    let engine = self.active()?;
                    for (group, name) in selected {
                        let Some(name) = name.as_str() else {
                            continue;
                        };
                        if let Ok(proxy) = engine.proxy(group) {
                            if let Some(selection) = proxy.selection() {
                                if let Err(error) = selection.set(name).await {
                                    tracing::warn!("Selection restore failed for {group}: {error}");
                                }
                            }
                        }
                    }
                    self.refresh_route(&engine, RouteUpdate::Observed);
                }
                Ok(json!(""))
            }
            "rollbackRewriteActivation" => Box::pin(self.rollback_rewrite_activation(a)).await,
            "updateConfig" => {
                if let Some(rewrite) = a.get("rewrite") {
                    return Box::pin(self.apply_rewrite(rewrite, true)).await;
                }
                protocol::object(a)?;
                if has_rewrite_metadata(a) {
                    return Err(MethodError::new(
                        "invalid_arguments",
                        "Runtime revision metadata is Core-owned",
                    ));
                }
                let mut state = self.state.lock().await;
                if state.document.get(REWRITE_REVISION).is_some() {
                    return Err(MethodError::new(
                        "version_conflict",
                        "Use revisioned update for this Core",
                    ));
                }
                self.active()?;
                let mut document = state.document.clone();
                profile::patch(&mut document, a);
                Box::pin(self.apply(&mut state, document, None, ConfigPersistence::Commit, None))
                    .await?;
                if let Some(skip) = a["skip-cert-verify"].as_bool() {
                    self.skip_certificates.store(skip, Ordering::Release);
                }
                Ok(json!(""))
            }
            "getConfigSnapshot" => Ok(self.rewrite_snapshot().await),
            "setRewriteMode" if self.mode == RunMode::Ephemeral => self.set_rewrite_mode(a).await,
            "getSubscriptionProxy" if self.mode == RunMode::Ephemeral => {
                let revision = rewrite_revision(&a["revision"])?;
                let state = self.state.lock().await;
                if !state.listening || state.document[REWRITE_REVISION] != revision {
                    return Err(MethodError::new(
                        "version_conflict",
                        "Listener revision changed",
                    ));
                }
                Ok(self.active()?.subscription_proxy().await)
            }
            "startListener" | "stopListener" => {
                let mut state = self.state.lock().await;
                if !state.initialized {
                    return Err(MethodError::new("not_initialized", "not initialized"));
                }
                let running = call.method == "startListener";
                if state.listening == running {
                    return Ok(json!(true));
                }
                let Some(engine) = self.engine.read().clone() else {
                    state.listening = running;
                    self.publish_route(&mut self.route.lock(), RouteUpdate::Listener(running));
                    return Ok(json!(true));
                };
                let mobile = cfg!(any(target_os = "android", target_env = "ohos"));
                let effective = self.effective(&state.document, running, mobile)?;
                engine.stop_listeners().await;
                let result = async {
                    engine.reload(&effective).await?;
                    if running {
                        engine.start_listeners(&effective).await?;
                    }
                    Ok::<(), anyhow::Error>(())
                }
                .await;
                if let Err(error) = result {
                    engine.stop_listeners().await;
                    let prior = self.effective(&state.document, state.listening, mobile)?;
                    let restored = async {
                        engine.reload(&prior).await?;
                        if state.listening {
                            engine.start_listeners(&prior).await?;
                        }
                        Ok::<(), anyhow::Error>(())
                    }
                    .await;
                    if let Err(restore) = restored {
                        self.invalidate_engine(&mut state).await;
                        return Err(MethodError::new(
                            "listener_rollback_failed",
                            format!("{error:#}; rollback: {restore:#}"),
                        ));
                    }
                    return Err(error.into());
                }
                state.listening = running;
                engine.state.tunnel.resolver().reset_connections();
                self.refresh_route(&engine, RouteUpdate::Listener(running));
                Ok(json!(true))
            }
            "getProxies" => {
                let state = self.state.lock().await;
                let Some(engine) = self.engine.read().clone() else {
                    return Ok(json!({"proxies":{},"all":[]}));
                };
                let mut data = engine.api("GET", "/proxies", Value::Null).await?;
                let document = &state.document;
                let mut names = Vec::new();
                if data["proxies"]["GLOBAL"].is_object() {
                    names.push("GLOBAL".to_owned());
                    let configured = document["proxy-groups"]
                        .as_array()
                        .is_some_and(|groups| groups.iter().any(|group| group["name"] == "GLOBAL"));
                    if !configured {
                        data["proxies"]["GLOBAL"]["hidden"] = json!(true);
                    }
                }
                if let Some(groups) = document["proxy-groups"].as_array() {
                    for group in groups {
                        if let Some(name) = group["name"].as_str() {
                            if name != "GLOBAL" && data["proxies"][name].is_object() {
                                names.push(name.to_owned());
                            }
                        }
                    }
                }
                if let Some(proxies) = data["proxies"].as_object_mut() {
                    let mut missing_members = Vec::new();
                    for (name, group) in engine.state.tunnel.route_snapshot().proxies.iter() {
                        let Some(entry) = proxies
                            .get_mut(name.as_str())
                            .and_then(Value::as_object_mut)
                        else {
                            continue;
                        };
                        if let Some(members) = group.member_proxies() {
                            let mut first_by_name = HashMap::new();
                            let mut ambiguous = Vec::new();
                            let (member_names, member_delays): (Vec<_>, Vec<_>) = members
                                .iter()
                                .map(|member| {
                                    let name = member.name();
                                    let first = first_by_name.entry(name).or_insert(Some(member));
                                    if first.is_some_and(|first| !Arc::ptr_eq(first, member)) {
                                        ambiguous.push(name);
                                        *first = None;
                                    }
                                    let delay = member.last_delay();
                                    (name, (delay > 0).then_some(delay))
                                })
                                .unzip();
                            if group.adapter_type() != AdapterType::AppRoute
                                && entry
                                    .get("now")
                                    .and_then(Value::as_str)
                                    .is_some_and(|name| !first_by_name.contains_key(name))
                            {
                                entry.remove("now");
                            }
                            entry.insert("all".into(), json!(member_names));
                            entry.insert("memberDelays".into(), json!(member_delays));
                            entry.insert("ambiguousMembers".into(), json!(ambiguous));
                            missing_members.extend(
                                members
                                    .into_iter()
                                    .filter(|proxy| !proxies.contains_key(proxy.name())),
                            );
                        }
                    }
                    for provider in engine.state.proxy_providers.iter() {
                        for proxy in provider.proxies() {
                            proxies.entry(proxy.name().to_owned()).or_insert_with(|| json!({"name":proxy.name(),"type":proxy.adapter_type().to_string(),"provider-name":provider.name}));
                        }
                    }
                    for proxy in missing_members {
                        proxies.entry(proxy.name().to_owned()).or_insert_with(|| {
                            let provider = proxy.app_route_node().and_then(|node| node.provider.as_deref());
                            json!({"name":proxy.name(),"type":proxy.adapter_type().to_string(),"provider-name":provider})
                        });
                    }
                }
                data["all"] = json!(names);
                Ok(data)
            }
            "changeProxy" => {
                let _state = self.state.lock().await;
                let engine = self.active()?;
                let group = protocol::field(a, "group-name")?;
                let name = protocol::field(a, "proxy-name")?;
                let result = async {
                    let proxy = engine.proxy(group)?;
                    let before = proxy.current();
                    let selection = proxy.selection().context("Group is not selectable")?;
                    selection.set(name).await.map_err(anyhow::Error::from)?;
                    Ok::<bool, anyhow::Error>(before.as_deref() != Some(name))
                }
                .await;
                match result {
                    Ok(changed) => {
                        self.refresh_route(&engine, RouteUpdate::Observed);
                        Ok(json!({"message":"","changed":changed}))
                    }
                    Err(error) => Ok(json!({"message":error.to_string(),"changed":false})),
                }
            }
            "changeProxyVerified" => {
                let group = protocol::field(a, "group-name")?;
                let name = protocol::field(a, "proxy-name")?;
                self.change_proxy_verified(group, name).await
            }
            "getTraffic" | "getTotalTraffic" => {
                let proxy_only = a.as_bool().ok_or_else(|| {
                    MethodError::new("invalid_arguments", "Expected statistics boolean")
                })?;
                let Some(engine) = self.engine.read().clone() else {
                    return Ok(json!({"up":0,"down":0}));
                };
                let index = usize::from(proxy_only);
                let traffic = self.traffic.lock();
                let (up, down) = if call.method == "getTraffic" {
                    traffic.speed[index]
                } else {
                    let now = traffic_counts(&engine)[index];
                    (
                        now.0.saturating_sub(traffic.offset[index].0),
                        now.1.saturating_sub(traffic.offset[index].1),
                    )
                };
                Ok(json!({"up":up,"down":down}))
            }
            "resetTraffic" => {
                let engine = self.active()?;
                let counts = traffic_counts(&engine);
                let mut traffic = self.traffic.lock();
                traffic.offset = counts;
                traffic.prior = counts;
                traffic.speed = [(0, 0); 2];
                Ok(json!(true))
            }
            "getConnections" => {
                let engine = self.active()?;
                let mut result = engine.api("GET", "/connections", Value::Null).await?;
                if let Some(connections) = result["connections"].as_array_mut() {
                    for connection in connections {
                        extras::normalize_tracker(connection);
                        if self.mode == RunMode::Ephemeral {
                            let diagnostic = connection["id"]
                                .as_str()
                                .and_then(|id| uuid::Uuid::parse_str(id).ok())
                                .and_then(|id| {
                                    engine.state.tunnel.statistics().connection_detail(id)
                                })
                                .and_then(|detail| detail.diagnostic);
                            if let Some(diagnostic) = diagnostic {
                                connection["diagnostic"] = json!(diagnostic);
                            }
                        }
                    }
                }
                Ok(result)
            }
            "getRecentConnections" if self.mode == RunMode::Ephemeral => {
                let engine = self.active()?;
                let stats = engine.state.tunnel.statistics();
                let connections: Vec<_> = stats
                    .recently_closed()
                    .into_iter()
                    .map(|connection| {
                        let info = connection.info;
                        json!({
                            "id": info.id,
                            "start": info.start,
                            "upload": info.counters.upload_bytes(),
                            "download": info.counters.download_bytes(),
                            "chains": info.chains.iter().map(AsRef::as_ref).collect::<Vec<&str>>(),
                            "rule": info.rule,
                            "rulePayload": info.rule_payload,
                            "diagnostic": connection.diagnostic,
                            "metadata": {
                                "network": info.metadata.network,
                                "host": info.metadata.host,
                                "destinationIP": info.metadata.dst_ip,
                                "destinationPort": info.metadata.dst_port.to_string(),
                                "processPath": info.metadata.process_path,
                            },
                        })
                    })
                    .collect();
                let (upload, download) = stats.snapshot();
                Ok(json!({"uploadTotal":upload,"downloadTotal":download,"connections":connections}))
            }
            "getConnectionCount" => Ok(json!(self
                .active()?
                .state
                .tunnel
                .statistics()
                .active_connection_count())),
            "closeConnections" => {
                let engine = self.active()?;
                engine.state.tunnel.statistics().close_all_connections();
                engine.state.tunnel.close_all_udp_sessions();
                Ok(json!(true))
            }
            "resetConnections" => {
                self.active()?.state.tunnel.resolver().reset_connections();
                Ok(json!(true))
            }
            "closeConnection" => {
                let engine = self.active()?;
                let id = protocol::string(a)?
                    .parse()
                    .map_err(|e| MethodError::new("invalid_arguments", e))?;
                let closed = engine
                    .state
                    .tunnel
                    .statistics()
                    .close_connection_if_active(id);
                Ok(json!(closed))
            }
            "getDnsCacheObservations" => {
                let _state = self.state.lock().await;
                let engine = self.active()?;
                let observed_at = extras::now_rfc3339();
                let include_metadata =
                    a.get("includeCacheMetadata").and_then(Value::as_bool) == Some(true);
                let entries = engine
                    .state
                    .tunnel
                    .resolver()
                    .dns_results(None, 1024)
                    .into_iter()
                    .map(|entry| {
                        let mut row = json!({"domain":entry.name,"answers":entry.ips});
                        if include_metadata {
                            row["ttlSeconds"] =
                                json!(u32::try_from(entry.ttl.as_secs()).unwrap_or(u32::MAX));
                            if let Some(upstream) = entry.source {
                                row["upstream"] = json!(upstream);
                            }
                        }
                        row
                    })
                    .collect::<Vec<_>>();
                Ok(json!({"observedAt":observed_at,"entries":entries}))
            }
            "clearDnsCache" => {
                let _state = self.state.lock().await;
                self.active()?.state.tunnel.resolver().clear_cache();
                Ok(json!(true))
            }
            "startLog" | "stopLog" => {
                self.events
                    .logs
                    .store(call.method == "startLog", Ordering::Release);
                Ok(json!(true))
            }
            "getMemoryStats" => Ok(extras::memory_stats().await),
            "watchRoute" => {
                let watch = a.as_bool().ok_or_else(|| {
                    MethodError::new("invalid_arguments", "Expected watch boolean")
                })?;
                if watch {
                    if let Ok(engine) = self.active() {
                        self.refresh_route(&engine, RouteUpdate::Observed);
                    }
                }
                let mut route = self.route.lock();
                if sequence >= route.watch_sequence {
                    route.watch_sequence = sequence;
                    route.watching = watch;
                }
                Ok(route.snapshot())
            }
            "checkRoutes" => {
                let engine = self.active()?;
                let mut result = self.stamp();
                let mut held = Vec::new();
                let mut exits = HashMap::new();
                for route in protocol::list(&a["routes"])? {
                    let route = protocol::list(route)?;
                    let mut valid = !route.is_empty();
                    for hit in route {
                        let host = protocol::field(hit, "host")?;
                        let proxy = hit["proxy"].as_str().unwrap_or("");
                        let expected = protocol::field(hit, "exit")?;
                        let key = (host.to_owned(), proxy.to_owned());
                        if !exits.contains_key(&key) {
                            exits.insert(
                                key.clone(),
                                probe::exit(&engine, host, proxy).await.unwrap_or_default(),
                            );
                        }
                        if exits[&key] != expected {
                            valid = false;
                            break;
                        }
                    }
                    held.push(valid);
                }
                result["held"] = json!(held);
                Ok(result)
            }
            "probe" => {
                let mut stamp = self.stamp();
                let arguments = self.probe_arguments(a);
                let result = match probe::run(self.active()?, &arguments).await {
                    Ok(result) => result,
                    Err(error) => {
                        json!({"status-code":0,"delay":0,"body":"","url":a["url"],"chains":[],"rule":"","rule-payload":"","error":probe::error_kind(&error),"message":format!("{error:#}")})
                    }
                };
                profile::patch(&mut stamp, &result);
                Ok(stamp)
            }
            "asyncTestDelay" => self.test_delay(a, None).await,
            "testGroupMemberDelay" => {
                let group = protocol::field(a, "group-name")?;
                self.test_delay(a, Some(group)).await
            }
            "getExternalProviders" | "getExternalProvider" => {
                let state = self.state.lock().await;
                let name = if call.method == "getExternalProvider" {
                    Some(protocol::string(a)?)
                } else {
                    None
                };
                extras::provider_records(self, &state.document, name).await
            }
            "updateExternalProvider" | "sideLoadExternalProvider" => {
                let upload = call.method == "sideLoadExternalProvider";
                let name = if upload {
                    protocol::field(a, "providerName")?
                } else {
                    protocol::string(a)?
                };
                let _claim = extras::UpdateClaim::provider(self, name)?;
                let mut state = self.state.lock().await;
                let data = if upload {
                    Some(protocol::field(a, "data")?)
                } else {
                    None
                };
                extras::update_provider(self, &mut state, name, data).await
            }
            "getProxyDefinition" => {
                let state = self.state.lock().await;
                extras::proxy_definition(self, &state.document, protocol::string(a)?)
            }
            "clearEffect" => {
                extras::clear_effect(self, a).await?;
                Ok(json!(""))
            }
            "convertProxies" | "encodeShareLinks" | "decodeShareLinks" => {
                crate::links::invoke(&call.method, a)
            }
            "decryptConfig" => Ok(json!(extras::decrypt(a)?)),
            "outboundIp" | "serviceCheck" => {
                crate::service_checks::invoke(self, &call.method, a).await
            }
            "dumpRuleSet" | "compileRuleSet" => extras::rule_set(self, &call.method, a).await,
            "updateGeoData" => extras::geo(self, a).await,
            "updateDns" => {
                #[cfg(any(target_os = "android", target_env = "ohos"))]
                {
                    if let Some(value) = a.as_str() {
                        crate::mobile::set_system_dns(value);
                    }
                    if self.engine.read().is_some() {
                        self.reload_current().await?;
                    }
                }
                let Some(engine) = self.engine.read().clone() else {
                    return Ok(json!(true));
                };
                engine.state.tunnel.resolver().reset_connections();
                engine.state.tunnel.resolver().clear_cache();
                Ok(json!(true))
            }
            "crash" => {
                std::process::abort();
            }
            _ => Err(MethodError::new(
                "not_implemented",
                format!("Unknown method: {}", call.method),
            )),
        }
    }

    async fn change_proxy_verified(&self, group_name: &str, name: &str) -> protocol::Result<Value> {
        let _state = self.state.lock().await;
        let engine = self.active()?;
        let group = route_group(&engine, group_name)?;
        let selection = group.selection().ok_or_else(|| {
            MethodError::new(
                "invalid_arguments",
                format!("Proxy {group_name:?} is not a selectable group"),
            )
        })?;
        let changed = selection
            .set_verified(name)
            .await
            .map_err(|error| match error {
                VerifiedSelectionError::AmbiguousMember => MethodError::new(
                    "unsupported_config",
                    format!("Proxy {name:?} names multiple members of group {group_name:?}"),
                ),
                VerifiedSelectionError::MemberNotFound => MethodError::new(
                    "invalid_arguments",
                    format!("Proxy {name:?} is not a member of {group_name:?}"),
                ),
                VerifiedSelectionError::MemberChanged
                | VerifiedSelectionError::MemberUnavailable => MethodError::new(
                    "selection_not_applied",
                    format!("Proxy {name:?} did not become active in group {group_name:?}"),
                ),
            })?;
        self.refresh_route(&engine, RouteUpdate::Observed);
        Ok(json!({"message":"","changed":changed}))
    }

    async fn test_delay(
        &self,
        arguments: &Value,
        group_name: Option<&str>,
    ) -> protocol::Result<Value> {
        let fallback = self.test_url.read().clone();
        let url = arguments["test-url"]
            .as_str()
            .filter(|url| !url.is_empty())
            .unwrap_or(&fallback);
        let name = protocol::field(arguments, "proxy-name")?;
        let engine = self.active()?;
        let member = if let Some(group) = group_name {
            Some(resolve_group_member(&engine, group, name)?)
        } else {
            None
        };
        let configured = match &member {
            Some(member) => engine.configured_member_delay_timeout(member, url),
            None => engine.configured_delay_timeout(name, url),
        };
        let timeout = configured.unwrap_or_else(|| {
            arguments["timeout"]
                .as_u64()
                .filter(|timeout| *timeout > 0)
                .unwrap_or_else(|| engine.state.raw_config.read().default_delay_timeout())
        });
        let arguments = self
            .probe_arguments(&json!({"url":url,"proxy-name":name,"timeout":timeout,"max-body":0}));
        let result = match member {
            Some(member) => probe::member_delay(engine, &arguments, member).await,
            None => probe::delay(engine, &arguments).await,
        };
        let value = match result {
            Err(error) if error.to_string().contains("queue timed out") => return Ok(Value::Null),
            Ok(result) => result["delay"].as_i64().unwrap_or(1).clamp(1, 65_535),
            Err(error) if probe::error_kind(&error) == "timeout" => -1,
            Err(_) => -2,
        };
        Ok(json!({"url":url,"name":name,"value":value}))
    }

    pub fn probe_arguments(&self, arguments: &Value) -> Value {
        let mut arguments = arguments.clone();
        if !arguments.is_object() {
            arguments = json!({});
        }
        arguments["skip-cert-verify"] = json!(self.skip_certificates.load(Ordering::Acquire));
        arguments
    }

    pub async fn shutdown(&self) {
        let mut state = self.state.lock().await;
        self.events.logs.store(false, Ordering::Release);
        {
            let mut route = self.route.lock();
            route.watch_sequence = self.next_sequence();
            route.watching = false;
        }
        let engine = self.engine.write().take();
        if let Some(engine) = engine {
            engine.shutdown().await;
        }
        state.initialized = false;
        self.geo_schedule.lock().enabled = false;
        if state.listening {
            self.publish_route(&mut self.route.lock(), RouteUpdate::Listener(false));
        }
        state.listening = false;
        state.document = json!({});
        state.previous_activation = None;
        self.events.clear();
        *self.traffic.lock() = Traffic::default();
    }
}

fn h1_setup_cancelled() -> MethodError {
    MethodError::new("cancelled", "H1 configuration preparation cancelled")
}

fn rewrite_revision(value: &Value) -> protocol::Result<&str> {
    value
        .as_str()
        .filter(|text| {
            !text.is_empty()
                && text.bytes().all(|byte| byte.is_ascii_digit())
                && (*text == "0" || !text.starts_with('0'))
        })
        .ok_or_else(|| {
            MethodError::new("invalid_arguments", "Expected a canonical decimal revision")
        })
}

fn has_rewrite_metadata(document: &Value) -> bool {
    REWRITE_METADATA
        .into_iter()
        .any(|key| document.get(key).is_some())
}

fn persisted_rewrite_config(path: &Path) -> protocol::Result<Option<Value>> {
    match std::fs::metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(anyhow::Error::from(error).into()),
    }
    let document = profile::read(&path.to_string_lossy())?;
    if let Some(revision) = document.get(REWRITE_REVISION) {
        rewrite_revision(revision)?;
        Ok(Some(document))
    } else {
        Ok(None)
    }
}

fn same_except_mode(candidate: &Value, current: &Value) -> bool {
    let authored_without_mode = |document: &Value| {
        let mut document = document.as_object().unwrap().clone();
        document.shift_remove("mode");
        for key in REWRITE_METADATA {
            document.shift_remove(key);
        }
        Value::Object(document).to_string()
    };
    authored_without_mode(candidate) == authored_without_mode(current)
}

fn manual_selections(engine: &Engine, document: &Value) -> HashMap<String, String> {
    let mut selections = engine.selections();
    selections.retain(|name, _| {
        name == "GLOBAL"
            || document["proxy-groups"].as_array().is_some_and(|groups| {
                groups
                    .iter()
                    .any(|group| group["name"] == *name && group["type"] == "select")
            })
    });
    selections
}

fn route_group(engine: &Engine, group_name: &str) -> protocol::Result<Arc<dyn Proxy>> {
    engine.state.tunnel.proxy(group_name).ok_or_else(|| {
        MethodError::new("invalid_arguments", format!("Unknown group {group_name:?}"))
    })
}

fn resolve_group_member(
    engine: &Engine,
    group_name: &str,
    name: &str,
) -> protocol::Result<Arc<dyn Proxy>> {
    let group = route_group(engine, group_name)?;
    let members = group.member_proxies().ok_or_else(|| {
        MethodError::new(
            "invalid_arguments",
            format!("Proxy {group_name:?} is not a group"),
        )
    })?;
    unique_group_member(&members, name)
        .cloned()
        .map_err(|error| {
            let message = if error == VerifiedSelectionError::AmbiguousMember {
                format!("Proxy {name:?} names multiple members of group {group_name:?}")
            } else {
                format!("Proxy {name:?} is not a member of {group_name:?}")
            };
            MethodError::new("invalid_arguments", message)
        })
}

fn traffic_counts(engine: &Engine) -> [(u64, u64); 2] {
    let (up, down) = engine.state.tunnel.statistics().snapshot();
    let mut proxied = (0u64, 0u64);
    for (name, (up, down)) in engine.state.tunnel.statistics().proxy_traffic() {
        if !matches!(name.as_ref(), "DIRECT" | "COMPATIBLE") {
            proxied.0 += up.max(0) as u64;
            proxied.1 += down.max(0) as u64;
        }
    }
    [(up.max(0) as u64, down.max(0) as u64), proxied]
}
