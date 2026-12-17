use anyhow::{anyhow, bail, Context, Result};
use axum::{
    body::{to_bytes, Body},
    extract::{DefaultBodyLimit, State},
    http::{header, Method, Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    Json, Router,
};
use base64::Engine as _;
use dashmap::DashMap;
use hmac::{Hmac, Mac};
use meow_api::{
    log_stream::LogMessage,
    routes::{AppState, DnsServerHandle},
};
use meow_common::Proxy;
use meow_config::{ListenerSpec, NamedListener};
use meow_listener::{ListenerTasks, ShadowsocksListener, SnifferRuntime, SsObfsMode};
#[cfg(not(any(target_os = "android", target_env = "ohos")))]
use meow_listener::{TunListener, TunReady};
use meow_tunnel::{ProcessLookupMode, Tunnel};
use parking_lot::RwLock;
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    io::ErrorKind,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{broadcast, Mutex},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use zeroize::Zeroizing;

const SUBSCRIPTION_PROXY_HELLO: &[u8] = b"\0FCLASH-SUB\x01";

async fn bind_mixed_port(address: SocketAddr) -> Result<TcpListener> {
    match TcpListener::bind(address).await {
        Ok(socket) => Ok(socket),
        Err(error) if error.kind() == ErrorKind::AddrInUse => {
            let port = address.port();
            let mut suggested_port = None;
            for candidate in (1..=10)
                .filter_map(|offset| port.checked_add(offset))
                .chain([7891, 17890])
                .filter(|candidate| *candidate != port)
            {
                if TcpListener::bind(SocketAddr::new(address.ip(), candidate))
                    .await
                    .is_ok()
                {
                    suggested_port = Some(candidate);
                    break;
                }
            }
            Err(crate::protocol::MethodError::new("port_in_use", "Local proxy port is already in use")
                .details(json!({"path":"mixedPort","portConflict":{"port":port,"suggestedPort":suggested_port}}))
                .into())
        }
        Err(error) => Err(error.into()),
    }
}

pub struct Engine {
    pub state: Arc<AppState>,
    pub router: Router,
    home: PathBuf,
    tasks: Mutex<Tasks>,
    ephemeral_rewrite: bool,
    interface_binding: RwLock<Option<meow_common::OutboundIfaceGuard>>,
    socket_policy: RwLock<Option<crate::socket_policy::PolicyGuard>>,
    dns_http3: RwLock<Option<crate::dns_http3::PolicyGuard>>,
}

#[derive(Default)]
struct Tasks(
    Vec<JoinHandle<()>>,
    ListenerTasks,
    Option<Arc<BoundSubscriptionProxy>>,
);

struct BoundSubscriptionProxy {
    address: SocketAddr,
    mixed: bool,
    key: Zeroizing<[u8; 32]>,
    authentication: Option<ProxyCredentials>,
}

struct ProxyCredentials {
    user: String,
    password: Zeroizing<String>,
}

impl BoundSubscriptionProxy {
    fn bound(
        address: SocketAddr,
        mixed: bool,
        auth: &meow_common::AuthConfig,
        raw: &meow_config::raw::RawConfig,
    ) -> Option<Arc<Self>> {
        if !(address.ip() == Ipv4Addr::LOCALHOST || address.ip() == Ipv6Addr::LOCALHOST) {
            return None;
        }
        let authentication = if auth.credentials.is_empty() || auth.should_skip(&address.ip()) {
            None
        } else {
            let (user, password) = raw
                .authentication
                .as_deref()?
                .iter()
                .filter_map(|entry| entry.split_once(':'))
                .find(|(user, password)| auth.credentials.verify(user, password))?;
            Some(ProxyCredentials {
                user: user.to_owned(),
                password: Zeroizing::new(password.to_owned()),
            })
        };
        Some(Arc::new(Self {
            address,
            mixed,
            key: Zeroizing::new(rand::random()),
            authentication,
        }))
    }

    async fn prove(&self, stream: &mut TcpStream) -> bool {
        tokio::time::timeout(meow_listener::DEFAULT_HANDSHAKE_TIMEOUT, async {
            let mut hello = [0; SUBSCRIPTION_PROXY_HELLO.len()];
            let mut nonce = [0; 16];
            if stream.read_exact(&mut hello).await.is_err() || hello != SUBSCRIPTION_PROXY_HELLO {
                return false;
            }
            if stream.read_exact(&mut nonce).await.is_err() {
                return false;
            }
            let mut proof = Hmac::<sha2::Sha256>::new_from_slice(self.key.as_ref())
                .expect("HMAC accepts any key length");
            proof.update(SUBSCRIPTION_PROXY_HELLO);
            proof.update(&nonce);
            stream
                .write_all(&proof.finalize().into_bytes())
                .await
                .is_ok()
        })
        .await
        .unwrap_or(false)
    }
}

impl Tasks {
    async fn stop(mut self) {
        for task in &self.0 {
            task.abort();
        }
        for task in std::mem::take(&mut self.0) {
            let _ = task.await;
        }
        self.1.shutdown().await;
    }
}

impl Drop for Tasks {
    fn drop(&mut self) {
        self.1.cancel();
        for task in &self.0 {
            task.abort();
        }
    }
}

fn process_lookup_mode(document: &Value) -> Result<ProcessLookupMode> {
    match document.get("find-process-mode").and_then(Value::as_str) {
        None | Some("strict") => Ok(ProcessLookupMode::Strict),
        Some("off") => Ok(ProcessLookupMode::Off),
        Some("always") => Ok(ProcessLookupMode::Always),
        Some(value) => bail!("Invalid find-process-mode: {value}"),
    }
}

impl Engine {
    pub async fn create(
        document: &Value,
        home: &Path,
        logs: broadcast::Sender<LogMessage>,
    ) -> Result<Arc<Self>> {
        Self::create_with_storage(document, home, logs, false, None).await
    }

    pub(crate) async fn create_with_storage(
        document: &Value,
        home: &Path,
        logs: broadcast::Sender<LogMessage>,
        ephemeral_rewrite: bool,
        h1_stop: Option<&CancellationToken>,
    ) -> Result<Arc<Self>> {
        let process_lookup = process_lookup_mode(document)?;
        crate::direct_dns::validate(document)?;
        meow_common::home_dir::set_home_dir(home.to_owned());
        meow_config::set_external_plugins_allowed(false);
        crate::ownership::schedule(home);
        let socket_policy = crate::socket_policy::install(document)?;
        let dns_http3 = crate::dns_http3::install(document)?;
        let interface_binding = outbound_binding(document)?;
        let raw = meow_config::parse_raw_yaml(&engine_yaml(document.clone(), home)?)?;
        let managed_providers = raw.flclash_require_provider_payloads == Some(true);
        let config = if let Some(stop) = h1_stop {
            let previous_ua = meow_common::global_ua();
            let geo_cache = meow_config::geodata::StartupGeoCache::default();
            let build = tokio::select! {
                biased;
                _ = stop.cancelled() => None,
                result = meow_config::build_config_with_geo_cache(raw, Some(home), Some(&geo_cache)) => Some(result),
            };
            let Some(config) = build else {
                // Network waits can be dropped. Geo file publication outlives its
                // waiting future and must finish before another generation can start.
                geo_cache.cancel_and_drain().await;
                meow_common::set_global_ua(previous_ua.as_deref());
                bail!("H1 engine preparation cancelled");
            };
            config?
        } else {
            meow_config::build_config(raw, Some(home)).await?
        };
        let tunnel = Tunnel::new_with_slot(Arc::clone(&config.dns.resolver_slot));
        tunnel.set_http_actions(Arc::clone(&config.http_actions));
        tunnel.set_dialer_registry(config.provider_dialer_registry.clone());
        tunnel.set_mode(config.general.mode);
        tunnel.set_connection_notes(config.general.connection_notes);
        tunnel.set_tcp_idle_timeout(config.general.tcp_idle_timeout);
        tunnel.set_process_lookup_mode(process_lookup);
        tunnel.update_routing_with_local_applications(
            config.proxies,
            config.rules,
            config.sub_rules,
            config.dialer_registry,
            config.local_application_rules,
        );
        tunnel.spawn_background_tasks();
        if config.dns.enabled || cfg!(any(target_os = "android", target_env = "ohos")) {
            meow_common::set_host_resolver(Arc::new(
                meow_dns::ResolverHostHook::new_with_proxy_resolver(
                    Arc::clone(&config.dns.resolver),
                    config.dns.proxy_resolver.clone(),
                ),
            ));
        }
        let proxy_providers = Arc::new(
            config
                .proxy_providers
                .into_iter()
                .collect::<DashMap<_, _>>(),
        );
        let rule_providers = Arc::new(RwLock::new(config.rule_providers));
        let rule_refresh =
            Arc::new(meow_config::rule_provider_refresh::RefreshSupervisor::default());
        let proxy_refresh = Arc::new(
            meow_config::proxy_provider_refresh::ProxyProviderRefreshSupervisor::default(),
        );
        if !managed_providers {
            meow_config::proxy_provider::spawn_deferred_initial_fetches(&proxy_providers);
            rule_refresh.reconcile(&rule_providers);
            proxy_refresh.reconcile(&proxy_providers, config.raw.proxy_providers.as_ref());
        }
        tunnel.reconcile_health_checks(&meow_config::extract_health_check_specs(
            config.raw.proxy_groups.as_deref().unwrap_or(&[]),
            config.raw.default_delay_timeout(),
        ));
        let state = Arc::new(AppState {
            tunnel,
            secret: None,
            config_path: (!ephemeral_rewrite)
                .then(|| home.join("config.yaml").to_string_lossy().into()),
            raw_config: Arc::new(RwLock::new(config.raw)),
            disk_baseline: Default::default(),
            log_tx: logs,
            ntp_reconcile: None,
            proxy_providers,
            rule_providers,
            rule_provider_refresh: rule_refresh,
            proxy_provider_refresh: proxy_refresh,
            listeners: config.listeners.named,
            external_ui: config
                .api
                .external_ui
                .filter(|dir| dir.is_dir())
                .map(|root| meow_api::ExternalUiConfig {
                    root,
                    default_subdir: config
                        .api
                        .external_ui_name
                        .filter(|s| !s.is_empty())
                        .filter(|s| meow_config::validate_external_ui_name(Some(s)).is_ok()),
                }),
            traffic_feed: Default::default(),
            dns_server: Arc::new(RwLock::new(None)),
            provider_dialer_registry: config.provider_dialer_registry,
            ui_storage: Default::default(),
            cors: config.api.cors,
            listener_gate: None,
        });
        if let Some(binding) = &interface_binding {
            binding.commit();
        }
        let router = if ephemeral_rewrite {
            meow_api::routes::create_embedded_router(Arc::clone(&state), home.to_owned())
                .layer(DefaultBodyLimit::max(crate::protocol::MAX_FRAME * 2))
        } else {
            meow_api::routes::create_router(Arc::clone(&state))
        };
        Ok(Arc::new(Self {
            router,
            state,
            home: home.to_owned(),
            tasks: Mutex::new(Tasks::default()),
            ephemeral_rewrite,
            interface_binding: RwLock::new(interface_binding),
            socket_policy: RwLock::new(Some(socket_policy)),
            dns_http3: RwLock::new(Some(dns_http3)),
        }))
    }

    pub async fn api(&self, method: &str, path: &str, body: Value) -> Result<Value> {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json");
        if let Some(secret) = &self.state.secret {
            request = request.header("authorization", format!("Bearer {secret}"));
        }
        let bytes = if body.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(&body)?
        };
        let response = self
            .router
            .clone()
            .oneshot(request.body(Body::from(bytes))?)
            .await?;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 64 * 1024 * 1024).await?;
        if !status.is_success() {
            bail!(
                "meow-rs {method} {path}: {}",
                String::from_utf8_lossy(&bytes)
            );
        }
        if bytes.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&bytes).context("Decode meow-rs response")
    }

    pub async fn reload(&self, document: &Value) -> Result<()> {
        self.reload_candidate(document).await?;
        if document[crate::extras::REQUIRE_PROVIDER_PAYLOADS] == true {
            self.resume_provider_refresh();
        }
        Ok(())
    }

    pub(crate) async fn reload_candidate(&self, document: &Value) -> Result<()> {
        let process_lookup = process_lookup_mode(document)?;
        crate::direct_dns::validate(document)?;
        let socket_policy = crate::socket_policy::install(document)?;
        let dns_http3 = crate::dns_http3::install(document)?;
        let interface_binding = outbound_binding(document)?;
        let home = &self.home;
        let mut routing = document.clone();
        routing["tun"] = json!({"enable": false});
        let yaml = engine_yaml(routing, home)?;
        let same_process_home = meow_common::home_dir::meow_home_dir()
            .and_then(|root| std::fs::canonicalize(root).ok())
            .zip(std::fs::canonicalize(home).ok())
            .is_some_and(|(root, cur)| root == cur);
        if self.state.config_path.is_none() || !same_process_home {
            let payload = base64::engine::general_purpose::STANDARD.encode(yaml);
            self.api("PUT", "/configs", json!({"payload":payload}))
                .await?;
        } else {
            let staged =
                crate::profile::StagedFile::bytes(&home.join("reload.yaml"), yaml.as_bytes())?;
            self.api("PUT", "/configs", json!({"path":staged.temporary_path()}))
                .await?;
        }
        self.state.tunnel.set_process_lookup_mode(process_lookup);
        crate::ownership::schedule(home);
        if let Some(binding) = &interface_binding {
            binding.commit();
        }
        *self.interface_binding.write() = interface_binding;
        *self.socket_policy.write() = Some(socket_policy);
        *self.dns_http3.write() = Some(dns_http3);
        Ok(())
    }

    pub(crate) fn resume_provider_refresh(&self) {
        let state = &self.state;
        meow_config::proxy_provider::spawn_deferred_initial_fetches(&state.proxy_providers);
        state.rule_provider_refresh.reconcile(&state.rule_providers);
        state.proxy_provider_refresh.reconcile(
            &state.proxy_providers,
            state.raw_config.read().proxy_providers.as_ref(),
        );
    }

    pub async fn start_listeners(&self, document: &Value) -> Result<()> {
        let mut raw = meow_config::parse_raw_yaml(&serde_saphyr::to_string(document)?)?;
        let named = meow_config::resolve_named_listeners(&raw)?;
        let auth = listener_auth(&raw)?;
        let strict = raw.strict.replace(true);
        let sniffer_config = meow_config::sniffer_config_from_raw(&raw)?;
        raw.strict = strict;
        let mut staged = Tasks::default();
        let result = async {
            let sniffer = Arc::new(
                SnifferRuntime::new(sniffer_config).with_address_rule_lookup(
                    meow_config::sniffer_rule_set_lookup(Arc::clone(&self.state.rule_providers)),
                ),
            );
            for listener in named {
                match Self::bind_listener(
                    &self.state.tunnel,
                    listener,
                    Arc::clone(&sniffer),
                    Arc::clone(&auth),
                    &raw,
                    &mut staged,
                    self.ephemeral_rewrite && document.get(crate::core::REWRITE_REVISION).is_some(),
                )
                .await
                {
                    Ok(task) => staged.0.push(task),
                    Err(error) => return Err(error),
                }
            }
            if let Some(address) = raw
                .dns
                .as_ref()
                .filter(|dns| dns.enable == Some(true))
                .and_then(|dns| dns.listen.as_deref())
                .filter(|s| !s.is_empty())
            {
                let address = address.parse()?;
                if self.state.dns_server.read().is_none() {
                    let server = meow_dns::DnsServer::new(self.state.tunnel.resolver(), address);
                    let resolver_slot = server.resolver_slot();
                    let bound = server.bind().await?;
                    let socket = bound.socket_weak();
                    let task = tokio::spawn(async move {
                        if let Err(error) = bound.run().await {
                            tracing::error!("DNS listener failed: {error}");
                        }
                    });
                    *self.state.dns_server.write() = Some(DnsServerHandle {
                        listen: address,
                        task,
                        resolver_slot,
                        socket: Some(socket),
                    });
                }
            }
            if let Some(address) = raw.external_controller.as_deref().filter(|s| !s.is_empty()) {
                anyhow::ensure!(
                    raw.secret.as_ref().is_some_and(|secret| !secret.is_empty()),
                    "External controller requires a secret"
                );
                let managed = document.get(crate::core::REWRITE_REVISION).is_some();
                let socket = if managed {
                    TcpListener::bind(controller_loopback(address)?).await?
                } else {
                    TcpListener::bind(address).await?
                };
                let state = &self.state;
                let external = Arc::new(AppState {
                    tunnel: state.tunnel.clone(),
                    secret: raw.secret.clone(),
                    config_path: if managed {
                        None
                    } else {
                        state.config_path.clone()
                    },
                    raw_config: Arc::clone(&state.raw_config),
                    disk_baseline: Arc::clone(&state.disk_baseline),
                    log_tx: state.log_tx.clone(),
                    proxy_providers: Arc::clone(&state.proxy_providers),
                    rule_providers: Arc::clone(&state.rule_providers),
                    provider_dialer_registry: state.provider_dialer_registry.clone(),
                    rule_provider_refresh: Arc::clone(&state.rule_provider_refresh),
                    proxy_provider_refresh: Arc::clone(&state.proxy_provider_refresh),
                    listeners: state.listeners.clone(),
                    external_ui: state.external_ui.clone(),
                    traffic_feed: Default::default(),
                    dns_server: Arc::clone(&state.dns_server),
                    ntp_reconcile: None,
                    ui_storage: state.ui_storage.clone(),
                    cors: state.cors.clone(),
                    listener_gate: state.listener_gate,
                });
                let secret = external.secret.clone().unwrap_or_default();
                let router = meow_api::routes::create_router(external).layer(
                    middleware::from_fn_with_state(
                        (secret, managed),
                        reject_controller_config_mutation,
                    ),
                );
                staged.0.push(tokio::spawn(async move {
                    if let Err(error) = axum::serve(socket, router).await {
                        tracing::error!("Controller failed: {error}");
                    }
                }));
            }
            #[cfg(not(any(target_os = "android", target_env = "ohos")))]
            {
                self.start_tun(&raw).await?;
            }
            Ok::<(), anyhow::Error>(())
        }
        .await;
        if let Err(error) = result {
            staged.stop().await;
            self.stop_listeners().await;
            return Err(error);
        }
        *self.tasks.lock().await = staged;
        *self.state.raw_config.write() = raw;
        Ok(())
    }

    pub(crate) async fn subscription_proxy(&self) -> Value {
        self.tasks.lock().await.2.as_ref().map_or(
            Value::Null,
            |proxy| {
                let authentication = proxy.authentication.as_ref().map(|entry| {
                    json!({"user": entry.user, "password": entry.password.as_str()})
                });
                json!({"address": proxy.address, "key": proxy.key.as_ref(), "authentication": authentication})
            },
        )
    }

    async fn bind_listener(
        tunnel: &Tunnel,
        listener: NamedListener,
        sniffer: Arc<SnifferRuntime>,
        auth: Arc<meow_common::AuthConfig>,
        raw: &meow_config::raw::RawConfig,
        staged: &mut Tasks,
        revisioned: bool,
    ) -> Result<JoinHandle<()>> {
        let address = SocketAddr::new(listener.listen.parse()?, listener.port);
        let scope = staged.1.clone();
        if let ListenerSpec::TProxy {
            sni,
            firewall,
            udp,
            udp_timeout,
            transparent,
        } = listener.spec
        {
            let socket = meow_listener::tproxy::bind_tcp(address, transparent)
                .map_err(|error| anyhow!("{error}"))?;
            let bound = socket.local_addr()?;
            let proxy = meow_listener::TProxyListener::new(
                tunnel.clone(),
                bound,
                sni,
                raw.routing_mark,
                listener.name,
            )
            .with_sniffer(sniffer)
            .with_max_connections(listener.max_connections)
            .with_firewall(firewall)
            .with_udp(udp, std::time::Duration::from_secs(udp_timeout))
            .with_transparent(transparent)
            .with_route_override(listener.route_override);
            let proxy = proxy.prepare(bound).await.map_err(|e| anyhow!("{e}"))?;
            return Ok(scope.spawn(async move {
                if let Err(error) = proxy.run_on(socket).await {
                    tracing::error!("Transparent listener failed: {error}");
                }
            }));
        }
        let socket = if revisioned
            && listener.name == "mixed"
            && matches!(listener.spec, ListenerSpec::Mixed)
        {
            bind_mixed_port(address).await?
        } else {
            TcpListener::bind(address).await?
        };
        let tunnel = tunnel.clone();
        match listener.spec {
            ListenerSpec::Shadowsocks(ref spec) => {
                let obfs = spec.simple_obfs.as_ref().map(|obfs| match obfs.mode {
                    meow_config::ObfsMode::Http => SsObfsMode::Http,
                    meow_config::ObfsMode::Tls => SsObfsMode::Tls,
                });
                let proxy = ShadowsocksListener::new(
                    tunnel,
                    address,
                    listener.name.clone(),
                    &spec.cipher,
                    &spec.password,
                    spec.udp,
                    obfs,
                )
                .map_err(|e| anyhow!("{e}"))?
                .with_max_connections(listener.max_connections);
                let udp = proxy
                    .bind_udp(socket.local_addr()?)
                    .await
                    .map_err(|e| anyhow!("{e}"))?;
                Ok(scope.spawn(async move {
                    if let Err(error) = proxy.run_on_udp(socket, udp).await {
                        tracing::error!("Shadowsocks listener failed: {error}");
                    }
                }))
            }
            ListenerSpec::Mixed | ListenerSpec::Http | ListenerSpec::Socks5 => {
                let address = socket.local_addr()?;
                let mixed = matches!(listener.spec, ListenerSpec::Mixed);
                let subscription =
                    if revisioned && (mixed || matches!(listener.spec, ListenerSpec::Http)) {
                        BoundSubscriptionProxy::bound(address, mixed, &auth, raw)
                    } else {
                        None
                    };
                if let Some(proxy) = subscription.as_ref().filter(|proxy| {
                    staged
                        .2
                        .as_ref()
                        .is_none_or(|current| proxy.mixed && !current.mixed)
                }) {
                    staged.2 = Some(proxy.clone());
                }
                let clients = scope.clone();
                Ok(scope.spawn(async move {
                    let slots = Arc::new(tokio::sync::Semaphore::new(
                        if listener.max_connections == 0 {
                            tokio::sync::Semaphore::MAX_PERMITS
                        } else {
                            listener
                                .max_connections
                                .min(tokio::sync::Semaphore::MAX_PERMITS)
                        },
                    ));
                    let mut backoff = meow_common::ErrorBackoff::new();
                    loop {
                        let Ok(permit) = Arc::clone(&slots).acquire_owned().await else {
                            break;
                        };
                        let (stream, source) = match socket.accept().await {
                            Ok(connection) => {
                                backoff.succeeded();
                                connection
                            }
                            Err(error) => {
                                drop(permit);
                                if backoff.failed(&error).await {
                                    tracing::error!("Proxy listener accept failed: {error}");
                                }
                                continue;
                            }
                        };
                        let tunnel = tunnel.clone();
                        let sniffer = Arc::clone(&sniffer);
                        let auth = Arc::clone(&auth);
                        let listener = listener.clone();
                        let subscription = subscription.clone();
                        clients.spawn(async move {
                            let _permit = permit;
                            let mut stream = stream;
                            let socks = if mixed || subscription.is_some() {
                                let mut peek = [0; 1];
                                match tokio::time::timeout(
                                    meow_listener::DEFAULT_HANDSHAKE_TIMEOUT,
                                    stream.peek(&mut peek),
                                )
                                .await
                                {
                                    Ok(Ok(1))
                                        if peek[0] == SUBSCRIPTION_PROXY_HELLO[0]
                                            && subscription.is_some() =>
                                    {
                                        if !source.ip().is_loopback()
                                            || !subscription
                                                .expect("eligible listener")
                                                .prove(&mut stream)
                                                .await
                                        {
                                            return;
                                        }
                                        false
                                    }
                                    Ok(Ok(1)) => mixed && peek[0] == 5,
                                    _ => return,
                                }
                            } else {
                                matches!(listener.spec, ListenerSpec::Socks5)
                            };
                            if !socks {
                                meow_listener::http_proxy::handle_http(
                                    &tunnel,
                                    stream,
                                    source,
                                    Some(&sniffer),
                                    Some(&auth),
                                    &listener.name,
                                    listener.port,
                                    listener.route_override.as_ref(),
                                )
                                .await;
                            } else {
                                meow_listener::socks5::handle_socks5(
                                    &tunnel,
                                    stream,
                                    source,
                                    Some(&sniffer),
                                    Some(&auth),
                                    &listener.name,
                                    listener.port,
                                    listener.route_override.as_ref(),
                                    listener.routing_mark,
                                )
                                .await;
                            }
                        });
                    }
                }))
            }
            _ => bail!("Unsupported listener for FlClash: {}", listener.name),
        }
    }

    #[cfg(not(any(target_os = "android", target_env = "ohos")))]
    async fn start_tun(&self, raw: &meow_config::raw::RawConfig) -> Result<()> {
        let tun = meow_config::parse_tun_config(
            raw.tun.as_ref(),
            raw.max_connections,
            raw.fake_ip_range(),
        )?;
        if !tun.enable {
            return Ok(());
        }
        let config = meow_api::tun_config_to_listener_config(&tun);
        let lists = crate::tun_routes::RouteLists::parse(
            &serde_json::to_value(raw.tun.as_ref()).context("TUN route configuration")?,
        )?;
        let route_plan = lists.desktop_plan(
            &config.default_routes(self.state.tunnel.resolver().fake_ip_v4_net()),
            config.inet6_address.is_some(),
        )?;
        let (ready, receiver) = tokio::sync::oneshot::channel();
        let mut listener = TunListener::new(self.state.tunnel.clone(), config, "FlClash".into())
            .with_readiness_signal(ready);
        if let Some(routes) = route_plan {
            listener = listener.with_route_plan(routes)?;
        }
        #[cfg(target_os = "windows")]
        listener
            .prepare_outbound_binding()
            .map_err(tun_outbound_binding_error)?;
        let task = tokio::spawn(async move {
            if let Err(error) = listener.run().await {
                tracing::error!("TUN listener failed: {error}");
            }
        });
        let response = tokio::time::timeout(meow_api::TUN_STARTUP_TIMEOUT, receiver).await;
        match response {
            Ok(Ok(TunReady::Ready {
                core_done,
                udp_flows,
            })) => {
                self.state
                    .tunnel
                    .set_tun_handle(meow_tunnel::TunHandle {
                        task,
                        owner: meow_tunnel::TunOwner::TopLevel,
                        core_done: Some(core_done),
                        udp_flows,
                    })
                    .await;
                Ok(())
            }
            other => {
                task.abort();
                let _ = task.await;
                let message = match other {
                    Ok(Ok(TunReady::Failed(message))) => message,
                    Ok(Err(error)) => error.to_string(),
                    Err(error) => error.to_string(),
                    Ok(Ok(TunReady::Ready { .. })) => unreachable!(),
                };
                bail!("TUN did not start: {message}")
            }
        }
    }

    pub async fn stop_listeners(&self) {
        let tasks = std::mem::take(&mut *self.tasks.lock().await);
        tasks.stop().await;
        let dns = self.state.dns_server.write().take();
        if let Some(dns) = dns {
            dns.task.abort();
            let _ = dns.task.await;
        }
        if !cfg!(any(target_os = "android", target_env = "ohos")) {
            self.state.tunnel.stop_tun().await;
        }
    }

    pub fn proxy(&self, name: &str) -> Result<Arc<dyn Proxy>> {
        if let Some(proxy) = self.state.tunnel.proxy(name) {
            return Ok(proxy);
        }
        for provider in self.state.proxy_providers.iter() {
            if let Some(proxy) = provider
                .proxies()
                .into_iter()
                .find(|proxy| proxy.name() == name)
            {
                return Ok(proxy);
            }
        }
        bail!("Proxy {name:?} is not part of the applied configuration")
    }

    pub fn configured_delay_timeout(&self, name: &str, url: &str) -> Option<u64> {
        self.matching_delay_timeout(url, |proxy| proxy.name() == name)
    }

    pub(crate) fn configured_member_delay_timeout(
        &self,
        member: &Arc<dyn Proxy>,
        url: &str,
    ) -> Option<u64> {
        self.matching_delay_timeout(url, |proxy| Arc::ptr_eq(proxy, member))
    }

    fn matching_delay_timeout(
        &self,
        url: &str,
        matches_member: impl Fn(&Arc<dyn Proxy>) -> bool,
    ) -> Option<u64> {
        let url = url.trim();
        let provider_timeout = self
            .state
            .proxy_providers
            .iter()
            .filter_map(|provider| {
                let health = provider.health_check.as_ref()?;
                let timeout = health.timeout.filter(|timeout| *timeout > 0)?;
                (health.url.trim() == url && provider.proxies().iter().any(&matches_member))
                    .then_some(timeout)
            })
            .max();
        let raw = self.state.raw_config.read();
        let group_timeout = raw
            .proxy_groups
            .iter()
            .flatten()
            .filter_map(|group| {
                let timeout = group.timeout.filter(|timeout| *timeout > 0)?;
                if !group.checks_members() {
                    return None;
                }
                let proxy = self.state.tunnel.proxy(&group.name)?;
                (proxy.test_url().map(str::trim) == Some(url)
                    && proxy.member_proxies()?.iter().any(&matches_member))
                .then_some(timeout)
            })
            .max();
        provider_timeout.max(group_timeout)
    }

    pub fn selections(&self) -> HashMap<String, String> {
        self.state
            .tunnel
            .route_snapshot()
            .proxies
            .iter()
            .filter_map(|(name, proxy)| proxy.current().map(|p| (name.to_string(), p)))
            .collect()
    }

    pub async fn shutdown(&self) {
        self.stop_listeners().await;
        self.state.tunnel.stop_tun().await;
        self.state.tunnel.statistics().close_all_connections();
        self.state.tunnel.close_all_udp_sessions();
        self.state.tunnel.reconcile_health_checks(&[]);
        self.state.proxy_providers.clear();
        self.state.rule_providers.write().clear();
        self.state
            .rule_provider_refresh
            .reconcile(&self.state.rule_providers);
        self.state
            .proxy_provider_refresh
            .reconcile(&self.state.proxy_providers, None);
        self.interface_binding.write().take();
        self.socket_policy.write().take();
        self.dns_http3.write().take();
    }
}

async fn reject_controller_config_mutation(
    State((secret, managed)): State<(String, bool)>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let path = request.uri().path();
    let method = request.method();
    let configuration_write = match path {
        "/configs" => matches!(*method, Method::PUT | Method::PATCH),
        "/rules" | "/api/config/save" | "/api/subscriptions" | "/api/proxy-groups" if managed => {
            !matches!(*method, Method::GET | Method::HEAD)
        }
        _ if managed
            && (path.starts_with("/rules/") || path.starts_with("/api/subscriptions/")) =>
        {
            !matches!(*method, Method::GET | Method::HEAD)
        }
        _ if managed && path.starts_with("/api/proxy-groups/") => {
            let group_route = path.trim_start_matches("/api/proxy-groups/");
            matches!(*method, Method::PUT | Method::DELETE) && !group_route.contains('/')
        }
        _ => false,
    };
    if !configuration_write {
        return next.run(request).await;
    }
    let token = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    if !token.is_some_and(|token| {
        token.len() == secret.len() && bool::from(token.as_bytes().ct_eq(secret.as_bytes()))
    }) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"message":"Unauthorized"})),
        )
            .into_response();
    }
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [(header::ALLOW, "GET")],
        Json(json!({
            "code":"unsupported_config_mutation",
            "message":"Apply configuration through FlClash; external-controller configuration writes are not supported.",
        })),
    )
        .into_response()
}

#[cfg(target_os = "windows")]
fn tun_outbound_binding_error(error: std::io::Error) -> anyhow::Error {
    if error
        .get_ref()
        .is_some_and(|cause| cause.is::<meow_listener::MissingIpv4DefaultRoute>())
    {
        return crate::protocol::MethodError::new("tun_default_route_missing", error)
            .details(json!({"path":"tunDefaultRoute"}))
            .into();
    }
    anyhow!(error).context("Bind Windows TUN outbound interface")
}

pub(crate) async fn validate_offline_config(document: &Value, home: &Path) -> Result<()> {
    // meow's one-shot validation mode prevents ECH, DNS and geodata fetches.
    meow_config::set_offline_validate(true);
    meow_common::home_dir::set_home_dir(home.to_owned());
    let raw = meow_config::parse_raw_yaml(&engine_yaml(document.clone(), home)?)?;
    meow_config::build_config(raw, None).await?;
    Ok(())
}

fn engine_yaml(mut document: Value, home: &Path) -> Result<String> {
    crate::profile::normalize_geodata_paths(&mut document, home);
    let yaml = serde_saphyr::to_string(&document)?;
    anyhow::ensure!(
        yaml.len() as u64 <= crate::profile::MAX_PROFILE_BYTES,
        "Runtime config exceeds 128 MiB"
    );
    Ok(yaml)
}

pub(crate) fn controller_loopback(address: &str) -> Result<std::net::SocketAddr> {
    let address = address
        .strip_prefix("localhost:")
        .map(|port| format!("127.0.0.1:{port}"))
        .unwrap_or_else(|| address.to_owned());
    let address: std::net::SocketAddr = address.parse().context("Invalid controller address")?;
    anyhow::ensure!(
        address.ip().is_loopback(),
        "External controller must listen on loopback"
    );
    Ok(address)
}

fn outbound_binding(document: &Value) -> Result<Option<meow_common::OutboundIfaceGuard>> {
    if cfg!(any(target_os = "android", target_env = "ohos")) {
        return Ok(None);
    }
    document["interface-name"]
        .as_str()
        .filter(|name| !name.is_empty())
        .map(meow_common::install_outbound_interface)
        .transpose()
        .context("Bind outbound interface")
}

pub fn listener_auth(raw: &meow_config::raw::RawConfig) -> Result<Arc<meow_common::AuthConfig>> {
    let parsed = meow_config::auth::parse_auth_config(
        raw.authentication.as_deref(),
        raw.skip_auth_prefixes.as_deref(),
    )
    .map_err(|error| anyhow!(error))?;
    let prefixes = raw
        .skip_auth_prefixes
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(|prefix| prefix.parse())
        .collect::<std::result::Result<_, _>>()?;
    Ok(Arc::new(meow_common::AuthConfig::new(
        parsed.credentials,
        prefixes,
    )))
}
