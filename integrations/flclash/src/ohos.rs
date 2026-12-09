use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::{HashMap, VecDeque},
    ffi::{c_char, c_int, c_uint, c_void, CStr, CString},
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, LazyLock,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
};
use tokio_util::sync::CancellationToken;

const OWNER_LIMIT: usize = 64;
const OWNER_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Clone, Debug, Serialize)]
pub struct OwnerRequest {
    pub id: u32,
    pub protocol: String,
    pub local: String,
    pub remote: String,
}

#[derive(Default)]
struct OwnerState {
    next: u32,
    pending: HashMap<u32, PendingReply>,
    queue: VecDeque<OwnerRequest>,
}

struct PendingReply {
    sender: oneshot::Sender<crate::mobile_tun::Owner>,
    deadline: tokio::time::Instant,
}

#[derive(Default)]
pub struct OwnerBroker {
    state: Mutex<OwnerState>,
    tcp_only: bool,
    closed: AtomicBool,
}

struct PendingOwner<'a> {
    broker: &'a OwnerBroker,
    id: u32,
}
impl Drop for PendingOwner<'_> {
    fn drop(&mut self) {
        let mut state = self.broker.state.lock();
        state.pending.remove(&self.id);
        state.queue.retain(|request| request.id != self.id);
    }
}

impl OwnerBroker {
    fn h2() -> Self {
        Self {
            tcp_only: true,
            ..Self::default()
        }
    }

    pub fn take(&self) -> Vec<OwnerRequest> {
        let mut state = self.state.lock();
        if self.closed.load(Ordering::Acquire) {
            return Vec::new();
        }
        let requests = std::mem::take(&mut state.queue);
        let time = tokio::time::Instant::now();
        requests
            .into_iter()
            .filter(|request| {
                state
                    .pending
                    .get(&request.id)
                    .is_some_and(|reply| time < reply.deadline)
            })
            .collect()
    }

    pub fn answer(&self, id: u32, uid: i32, bundle: String) {
        let mut state = self.state.lock();
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        if let Some(reply) = state.pending.remove(&id) {
            if uid >= 0
                && tokio::time::Instant::now() < reply.deadline
                && (!self.tcp_only || !bundle.is_empty())
            {
                let _ = reply.sender.send(crate::mobile_tun::Owner {
                    uid: uid as u32,
                    package: bundle,
                });
            }
        }
    }

    pub fn clear(&self) {
        let mut state = self.state.lock();
        state.pending.clear();
        state.queue.clear();
    }

    fn close(&self) {
        let mut state = self.state.lock();
        self.closed.store(true, Ordering::Release);
        state.pending.clear();
        state.queue.clear();
    }

    pub async fn lookup(
        &self,
        protocol: u8,
        source: SocketAddr,
        target: SocketAddr,
    ) -> Option<crate::mobile_tun::Owner> {
        if !matches!(protocol, 6 | 17)
            || source.port() == 0
            || target.port() == 0
            || (self.tcp_only && (protocol != 6 || source.is_ipv4() != target.is_ipv4()))
        {
            return None;
        }
        let deadline = tokio::time::Instant::now() + OWNER_TIMEOUT;
        let (pending, receiver) = {
            let mut state = self.state.lock();
            if self.closed.load(Ordering::Acquire)
                || state.pending.len() >= OWNER_LIMIT
                || state.queue.len() >= OWNER_LIMIT
            {
                return None;
            }
            loop {
                state.next = state.next.wrapping_add(1).max(1);
                if !state.pending.contains_key(&state.next) {
                    break;
                }
            }
            let id = state.next;
            let (sender, receiver) = oneshot::channel();
            state.pending.insert(id, PendingReply { sender, deadline });
            state.queue.push_back(OwnerRequest {
                id,
                protocol: if protocol == 6 { "tcp" } else { "udp" }.into(),
                local: source.to_string(),
                remote: target.to_string(),
            });
            (PendingOwner { broker: self, id }, receiver)
        };
        let result = tokio::time::timeout_at(deadline, receiver)
            .await
            .ok()
            .and_then(std::result::Result::ok);
        drop(pending);
        result
    }
}

#[async_trait]
impl crate::mobile_tun::OwnerResolver for OwnerBroker {
    async fn resolve(
        &self,
        protocol: u8,
        source: SocketAddr,
        target: SocketAddr,
    ) -> Option<crate::mobile_tun::Owner> {
        self.lookup(protocol, source, target).await
    }
}

static OWNERS: LazyLock<Arc<OwnerBroker>> = LazyLock::new(|| Arc::new(OwnerBroker::default()));
static CONTROLLER: RwLock<Option<Arc<Controller>>> = RwLock::new(None);

#[cfg(target_env = "ohos")]
struct ProtectedProcessNetwork;

#[cfg(target_env = "ohos")]
impl meow_common::socket_protect::SocketProtector for ProtectedProcessNetwork {
    fn protect(&self, _fd: i32) -> std::io::Result<()> {
        // The VPN Extension awaits VpnConnection.protectProcessNet before FlClashRun.
        Ok(())
    }
}

#[cfg(target_env = "ohos")]
#[async_trait]
impl meow_common::socket_protect::HostResolver for ProtectedProcessNetwork {
    async fn resolve(&self, host: &str) -> std::io::Result<std::net::IpAddr> {
        self.resolve_all(host)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "No addresses for hostname")
            })
    }

    async fn resolve_all(&self, host: &str) -> std::io::Result<Vec<std::net::IpAddr>> {
        Ok(tokio::net::lookup_host((host, 0))
            .await?
            .map(|address| address.ip())
            .collect())
    }
}

#[derive(Deserialize)]
pub struct RunSettings {
    pub address: String,
    pub token: String,
    #[serde(default)]
    pub control: String,
}

impl RunSettings {
    pub fn validate(&self) -> Result<SocketAddr> {
        let address: SocketAddr = self.address.parse()?;
        if address.ip() != Ipv4Addr::LOCALHOST || address.port() == 0 {
            bail!("Invalid Core loopback endpoint");
        }
        if self.token.len() != 64 || !self.token.bytes().all(|c| c.is_ascii_hexdigit()) {
            bail!("Invalid Core authentication token");
        }
        if !self.control.is_empty() && !Path::new(&self.control).is_absolute() {
            bail!("Core control path must be absolute");
        }
        Ok(address)
    }
}

struct Controller {
    h1: bool,
    h2_owners: Mutex<Option<(String, Arc<OwnerBroker>)>>,
    cancel: CancellationToken,
    connected: AtomicBool,
    lightweight: AtomicBool,
    endpoint: SocketAddr,
    token: String,
    control: String,
    metadata: Mutex<()>,
}

impl Controller {
    fn owner_broker(&self, generation: &str) -> Option<Arc<OwnerBroker>> {
        if self.cancel.is_cancelled() || !self.connected.load(Ordering::Acquire) {
            return None;
        }
        let owners = self.h2_owners.lock();
        let (current, broker) = owners.as_ref()?;
        (current == generation && !broker.closed.load(Ordering::Acquire)).then(|| broker.clone())
    }

    fn close_owners(&self) {
        if let Some((_, broker)) = self.h2_owners.lock().as_ref() {
            broker.close();
        }
    }

    fn metadata_path(&self) -> Option<PathBuf> {
        if self.control.is_empty() {
            return None;
        }
        Some(
            Path::new(&self.control)
                .parent()?
                .join(".ohos-core-host.json"),
        )
    }

    fn remove_metadata(&self) {
        let _guard = self.metadata.lock();
        let Some(path) = self.metadata_path() else {
            return;
        };
        let Ok(bytes) = std::fs::read(&path) else {
            return;
        };
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            return;
        };
        if value["token"].as_str() == Some(&self.token)
            && value["address"].as_str() == Some(&self.endpoint.to_string())
        {
            let _ = std::fs::remove_file(path);
        }
    }

    fn enter_lightweight(&self, raw: &str) -> Result<()> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Request {
            running_since: Option<i64>,
            tunnel_status: String,
        }
        let request: Request = serde_json::from_str(raw)?;
        if self.cancel.is_cancelled() || !self.connected.load(Ordering::Acquire) {
            bail!("Core is not connected");
        }
        let path = self
            .metadata_path()
            .context("Core has no lightweight control path")?;
        let value = json!({"address":self.endpoint.to_string(), "token":self.token, "control":self.control,
            "runningSince":request.running_since, "tunnelStatus":request.tunnel_status});
        let _guard = self.metadata.lock();
        let temp = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let result = (|| -> Result<()> {
            use std::io::Write;
            let mut file = options.open(&temp)?;
            file.write_all(&serde_json::to_vec(&value)?)?;
            file.sync_all()?;
            std::fs::rename(&temp, &path)?;
            self.lightweight.store(true, Ordering::Release);
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(temp);
        }
        result
    }
}

pub fn token_matches(left: &[u8], right: &[u8]) -> bool {
    if left.len() != 64 || right.len() != 64 {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |difference, (left, right)| difference | (left ^ right))
        == 0
}

async fn authenticate(stream: &mut TcpStream, token: &str) -> Result<()> {
    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    if u32::from_le_bytes(header) != 64 {
        bail!("Invalid Core authentication frame");
    }
    let mut received = [0; 64];
    stream.read_exact(&mut received).await?;
    if !token_matches(&received, token.as_bytes()) {
        bail!("Core authentication failed");
    }
    crate::ipc::write_frame(stream, token.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

pub async fn run(raw: &str) -> Result<()> {
    run_with_startup_check(raw, None::<fn() -> bool>).await
}

async fn run_with_startup_check(raw: &str, cancelled: Option<impl FnOnce() -> bool>) -> Result<()> {
    crate::mobile::prepare();
    let settings: RunSettings = serde_json::from_str(raw)?;
    let endpoint = settings.validate()?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let h1 = cancelled.is_some();
    if h1 && !settings.control.is_empty() {
        bail!("H1 does not support lightweight reattachment");
    }
    let controller = Arc::new(Controller {
        h1,
        h2_owners: Mutex::new(None),
        cancel: CancellationToken::new(),
        connected: AtomicBool::new(false),
        lightweight: AtomicBool::new(false),
        endpoint: listener.local_addr()?,
        token: settings.token,
        control: settings.control,
        metadata: Mutex::new(()),
    });
    {
        let mut current = CONTROLLER.write();
        if current.is_some() {
            bail!("An embedded Core controller is already running");
        }
        *current = Some(controller.clone());
    }
    // The host sets its flag before requesting FlClashStopCore. Once the controller
    // is published, either this check or FlClashStopCore must see the cancellation.
    if cancelled.is_some_and(|cancelled| cancelled()) {
        controller.cancel.cancel();
    }
    #[cfg(target_env = "ohos")]
    {
        use meow_common::socket_protect::{set_bootstrap_host_resolver, set_socket_protector};
        set_socket_protector(Arc::new(ProtectedProcessNetwork));
        set_bootstrap_host_resolver(Arc::new(ProtectedProcessNetwork));
    }
    let result = run_controller(controller.clone(), listener, endpoint).await;
    controller.connected.store(false, Ordering::Release);
    controller.cancel.cancel();
    controller.close_owners();
    #[cfg(unix)]
    {
        let _ = crate::mobile_tun::stop().await;
    }
    OWNERS.clear();
    crate::shared_core().shutdown().await;
    #[cfg(target_env = "ohos")]
    {
        use meow_common::socket_protect::{clear_bootstrap_host_resolver, clear_socket_protector};
        clear_bootstrap_host_resolver();
        clear_socket_protector();
    }
    controller.remove_metadata();
    let mut current = CONTROLLER.write();
    if current
        .as_ref()
        .is_some_and(|current| Arc::ptr_eq(current, &controller))
    {
        *current = None;
    }
    result
}

async fn run_controller(
    controller: Arc<Controller>,
    listener: TcpListener,
    endpoint: SocketAddr,
) -> Result<()> {
    let mut stream = tokio::select! {
        biased;
        _ = controller.cancel.cancelled() => return Ok(()),
        result = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(endpoint)) => result??,
    };
    tokio::select! {
        _ = controller.cancel.cancelled() => return Ok(()),
        result = tokio::time::timeout(Duration::from_secs(10), crate::ipc::write_frame(&mut stream, controller.token.as_bytes())) => result??,
    }
    loop {
        controller.connected.store(true, Ordering::Release);
        let result = if controller.h1 {
            crate::ipc::serve_embedded(
                crate::shared_core(),
                stream,
                controller.cancel.child_token(),
            )
            .await
        } else {
            crate::ipc::serve(
                crate::shared_core(),
                stream,
                controller.cancel.child_token(),
            )
            .await
        };
        controller.connected.store(false, Ordering::Release);
        if controller.cancel.is_cancelled() || !controller.lightweight.load(Ordering::Acquire) {
            return result;
        }
        loop {
            let (mut candidate, peer) = tokio::select! {
                _ = controller.cancel.cancelled() => return Ok(()),
                accepted = listener.accept() => accepted?,
            };
            if peer.ip() != Ipv4Addr::LOCALHOST {
                continue;
            }
            let authenticated = tokio::select! {
                _ = controller.cancel.cancelled() => return Ok(()),
                result = tokio::time::timeout(Duration::from_secs(3), authenticate(&mut candidate, &controller.token)) => matches!(result, Ok(Ok(()))),
            };
            if !authenticated {
                continue;
            }
            controller.lightweight.store(false, Ordering::Release);
            controller.remove_metadata();
            stream = candidate;
            break;
        }
    }
}

#[derive(Deserialize)]
struct TunSettings {
    #[serde(default)]
    address: String,
    #[serde(default, rename = "dns")]
    dns: String,
}

/// Resolver used by the H1 TUN ABI and portable packet-session fixtures.
pub fn h1_owners() -> Arc<dyn crate::mobile_tun::OwnerResolver> {
    struct NoOwner;
    #[async_trait]
    impl crate::mobile_tun::OwnerResolver for NoOwner {
        async fn resolve(
            &self,
            _: u8,
            _: SocketAddr,
            _: SocketAddr,
        ) -> Option<crate::mobile_tun::Owner> {
            None
        }
    }
    Arc::new(NoOwner)
}

pub async fn start_tun(fd: i32, raw: &str) -> Result<()> {
    start_tun_with_session(fd, raw, false, None).await
}

async fn start_tun_with_session(
    fd: i32,
    raw: &str,
    h1: bool,
    generation: Option<&str>,
) -> Result<()> {
    let controller = CONTROLLER.read().clone().context("Core is not running")?;
    if controller.cancel.is_cancelled() || !controller.connected.load(Ordering::Acquire) {
        bail!("Core is not connected");
    }
    if controller.h1 != h1 {
        bail!("TUN ABI does not match the running Core session");
    }
    let settings: TunSettings = serde_json::from_str(raw)?;
    let options = crate::mobile_tun::TunOptions::parse(&settings.address, &settings.dns, raw)?;
    #[cfg(unix)]
    {
        let core = crate::shared_core();
        core.prepare_mobile_tunnel().await?;
        if controller.cancel.is_cancelled() || !controller.connected.load(Ordering::Acquire) {
            bail!("Core is not connected");
        }
        let scoped = if let Some(generation) = generation {
            let mut scoped = controller.h2_owners.lock();
            if scoped.is_some() {
                bail!("Application owners already attached");
            }
            let broker = Arc::new(OwnerBroker::h2());
            *scoped = Some((generation.to_owned(), broker.clone()));
            Some(broker)
        } else {
            None
        };
        let owners: Arc<dyn crate::mobile_tun::OwnerResolver> = if let Some(broker) = &scoped {
            broker.clone()
        } else if h1 {
            h1_owners()
        } else {
            OWNERS.clone()
        };
        if let Err(error) = core.attach_mobile_tunnel(fd, options, owners).await {
            if let Some(broker) = scoped {
                broker.close();
            }
            return Err(error.into());
        }
        if let Some(broker) = scoped {
            if broker.closed.load(Ordering::Acquire) || controller.cancel.is_cancelled() {
                broker.close();
                crate::mobile_tun::stop().await?;
                bail!("Application owners stopped before activation");
            }
        }
        crate::shared_core().route_changed(false);
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (fd, options, generation);
        bail!("fd-driven TUN requires Unix");
    }
}

fn string_result(value: impl AsRef<str>) -> *mut c_char {
    CString::new(value.as_ref().replace('\0', " "))
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

fn ffi_result(action: impl FnOnce() -> Result<()>) -> *mut c_char {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(action)) {
        Ok(Ok(())) => std::ptr::null_mut(),
        Ok(Err(error)) => string_result(error.to_string()),
        Err(_) => string_result("Embedded Core operation panicked"),
    }
}

unsafe fn input<'a>(value: *const c_char) -> Result<&'a str> {
    if value.is_null() {
        bail!("Missing Core bridge argument");
    }
    Ok(CStr::from_ptr(value).to_str()?)
}

/// # Safety
/// A non-null `settings` pointer must name a NUL-terminated C string that
/// remains readable and unmodified for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn FlClashRun(settings: *const c_char) -> *mut c_char {
    ffi_result(|| crate::try_runtime()?.block_on(run(input(settings)?)))
}

/// # Safety
/// `settings` must be a live NUL-terminated UTF-8 string. The callback and its
/// context must be callable synchronously until this blocking function returns.
#[no_mangle]
pub unsafe extern "C" fn FlClashRunH1(
    settings: *const c_char,
    cancelled: Option<unsafe extern "C" fn(*const c_void) -> c_int>,
    context: *const c_void,
) -> *mut c_char {
    ffi_result(|| {
        let cancelled = cancelled.context("Missing H1 cancellation callback")?;
        // SAFETY: The caller retains the NUL-terminated JSON for the blocking call.
        let settings = unsafe { input(settings)? };
        crate::try_runtime()?.block_on(run_with_startup_check(
            settings,
            Some(|| {
                // SAFETY: The host retains the callback and context while this call is on its stack.
                unsafe { cancelled(context) != 0 }
            }),
        ))
    })
}

/// # Safety
/// The caller must own any non-null `value` returned by this library for
/// release here. The string must have its original length.
#[no_mangle]
pub unsafe extern "C" fn FlClashFree(value: *mut c_char) {
    if !value.is_null() {
        drop(CString::from_raw(value));
    }
}

/// # Safety
/// For a non-null `request` and an accepted `length`, the buffer must hold
/// at least `length` readable bytes and remain immutable during the call.
#[no_mangle]
pub unsafe extern "C" fn FlClashBackupCodec(request: *const c_char, length: c_int) -> *mut c_char {
    let result = std::panic::catch_unwind(|| {
        if request.is_null() || length <= 0 || length as usize > crate::backup::MAX_WIRE {
            return b"{\"error\":\"tooLarge\"}".to_vec();
        }
        crate::backup::handle(std::slice::from_raw_parts(
            request.cast::<u8>(),
            length as usize,
        ))
    })
    .unwrap_or_else(|_| b"{\"error\":\"internal\"}".to_vec());
    string_result(String::from_utf8_lossy(&result))
}

/// # Safety
/// A non-null `settings` pointer must name a NUL-terminated C string that
/// remains readable and unmodified for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn FlClashStartTun(fd: c_int, settings: *const c_char) -> *mut c_char {
    ffi_result(|| crate::try_runtime()?.block_on(start_tun(fd, input(settings)?)))
}

/// # Safety
/// `fd` must be a live borrowed descriptor. `settings` must be a live
/// NUL-terminated UTF-8 string. Meow owns only its own duplicate of `fd`.
#[no_mangle]
pub unsafe extern "C" fn FlClashStartTunH1(fd: c_int, settings: *const c_char) -> *mut c_char {
    ffi_result(|| {
        // SAFETY: The caller keeps the input string and borrowed descriptor live.
        let settings = unsafe { input(settings)? };
        crate::try_runtime()?.block_on(start_tun_with_session(fd, settings, true, None))
    })
}

/// # Safety
/// The descriptor must be live and borrowed. Both strings must be live UTF-8
/// and NUL-terminated for this call. The generation is copied by Meow.
#[no_mangle]
pub unsafe extern "C" fn FlClashStartTunH2(
    fd: c_int,
    settings: *const c_char,
    generation: *const c_char,
) -> *mut c_char {
    ffi_result(|| {
        let settings = unsafe { input(settings)? };
        let generation = unsafe { input(generation)? };
        if generation.len() != 32 || !generation.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            bail!("Invalid VPN generation");
        }
        crate::try_runtime()?.block_on(start_tun_with_session(fd, settings, true, Some(generation)))
    })
}

/// # Safety
/// The generation must be live UTF-8 and NUL-terminated. The result is owned
/// by the caller and must be released through FlClashFree.
#[no_mangle]
pub unsafe extern "C" fn FlClashTakeOwnersH2(generation: *const c_char) -> *mut c_char {
    std::panic::catch_unwind(|| {
        let requests = unsafe { input(generation) }
            .ok()
            .and_then(|generation| CONTROLLER.read().as_ref()?.owner_broker(generation))
            .map_or_else(Vec::new, |broker| broker.take());
        string_result(serde_json::to_string(&requests).unwrap_or_else(|_| "[]".into()))
    })
    .unwrap_or_else(|_| string_result("[]"))
}

/// # Safety
/// Both strings must be live UTF-8 and NUL-terminated for this call.
/// A negative UID represents an unknown owner.
#[no_mangle]
pub unsafe extern "C" fn FlClashResolveOwnerH2(
    generation: *const c_char,
    id: c_uint,
    uid: c_int,
    bundle: *const c_char,
) {
    let _ = std::panic::catch_unwind(|| {
        let Some(broker) = unsafe { input(generation) }
            .ok()
            .and_then(|generation| CONTROLLER.read().as_ref()?.owner_broker(generation))
        else {
            return;
        };
        broker.answer(id, uid, unsafe { input(bundle) }.unwrap_or("").into());
    });
}

#[no_mangle]
pub extern "C" fn FlClashTunActiveH1() -> c_int {
    std::panic::catch_unwind(|| {
        #[cfg(unix)]
        if CONTROLLER.read().as_ref().is_some_and(|controller| {
            controller.h1
                && !controller.cancel.is_cancelled()
                && controller.connected.load(Ordering::Acquire)
        }) {
            return c_int::from(crate::runtime().block_on(crate::mobile_tun::is_active()));
        }
        0
    })
    .unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn FlClashStopTun() {
    let error = ffi_result(|| {
        if let Some(controller) = CONTROLLER.read().as_ref() {
            controller.close_owners();
        }
        #[cfg(unix)]
        crate::try_runtime()?.block_on(crate::mobile_tun::stop())?;
        OWNERS.clear();
        Ok(())
    });
    if !error.is_null() {
        unsafe {
            drop(CString::from_raw(error));
        }
    }
}

#[no_mangle]
pub extern "C" fn FlClashStopCore() {
    let _ = std::panic::catch_unwind(|| {
        if let Some(controller) = CONTROLLER.read().clone() {
            controller.cancel.cancel();
        }
    });
}

#[no_mangle]
pub extern "C" fn FlClashTrimMemory() {
    let _ = std::panic::catch_unwind(|| {
        crate::runtime().spawn_blocking(crate::mobile::trim_memory);
    });
}

/// # Safety
/// A non-null `settings` pointer must name a NUL-terminated C string that
/// remains readable and unmodified for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn FlClashEnterLightweight(settings: *const c_char) -> *mut c_char {
    ffi_result(|| {
        CONTROLLER
            .read()
            .clone()
            .context("Core is not running")?
            .enter_lightweight(input(settings)?)
    })
}

#[no_mangle]
pub extern "C" fn FlClashTakeOwners() -> *mut c_char {
    std::panic::catch_unwind(|| {
        string_result(serde_json::to_string(&OWNERS.take()).unwrap_or_else(|_| "[]".into()))
    })
    .unwrap_or_else(|_| string_result("[]"))
}

/// # Safety
/// A non-null `bundle` pointer must name a NUL-terminated C string that
/// remains readable and unmodified for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn FlClashResolveOwner(id: c_uint, uid: c_int, bundle: *const c_char) {
    let _ = std::panic::catch_unwind(|| OWNERS.answer(id, uid, input(bundle).unwrap_or("").into()));
}

#[cfg(test)]
mod h2_tests {
    use super::*;
    use crate::mobile_tun::{metadata, OwnerResolver};
    use meow_common::{DnsMode, Network, ProcessLookupMode, TunnelMode};

    #[tokio::test]
    async fn harmony_owner_rejects_stale_identity() {
        let broker = Arc::new(OwnerBroker::h2());
        let local = "[fd00::1]:42000".parse().unwrap();
        let remote = "[fd00::2]:443".parse().unwrap();
        let waiting = {
            let broker = Arc::clone(&broker);
            tokio::spawn(
                async move { metadata(Network::Tcp, local, remote, broker.as_ref()).await },
            )
        };
        tokio::task::yield_now().await;
        let requests = broker.take();
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        assert_eq!(request.local, "[fd00::1]:42000");
        assert_eq!(request.remote, "[fd00::2]:443");
        broker.answer(request.id, 42, "test.bundle".into());
        let result = waiting.await.unwrap();
        assert_eq!(result.uid, Some(42));
        assert_eq!(result.process.as_str(), "test.bundle");
        assert!(broker.resolve(17, local, remote).await.is_none());
        assert!(broker.take().is_empty());
        let waiting = {
            let broker = Arc::clone(&broker);
            tokio::spawn(async move { broker.resolve(6, local, remote).await })
        };
        tokio::task::yield_now().await;
        let old = broker.take().pop().unwrap();
        assert!(waiting.await.unwrap().is_none());
        broker.answer(old.id, 42, "test.stale".into());
        assert!(broker.take().is_empty());
    }
    #[tokio::test]
    async fn harmony_application_outbound_preserves_policy() {
        crate::mobile::prepare();
        let mut resolver = meow_dns::Resolver::new(
            Vec::new(),
            Vec::new(),
            DnsMode::FakeIp,
            Arc::default(),
            false,
            true,
        );
        let pool = Arc::new(
            meow_dns::fakeip::Pool::new(
                "198.18.0.0/16".parse().unwrap(),
                Arc::new(meow_dns::fakeip::MemoryStore::new(16)),
            )
            .unwrap(),
        );
        let original = SocketAddr::new(pool.lookup("fixture.invalid"), 443);
        resolver.set_fakeip_v4(pool);
        let tunnel = meow_tunnel::Tunnel::new(Arc::new(resolver));
        tunnel.set_mode(TunnelMode::Rule);
        tunnel.set_process_lookup_mode(ProcessLookupMode::Off);
        let config = meow_config::parse_raw_yaml(
            r#"
proxies:
  - {name: Node, type: socks5, server: 192.0.2.5, port: 1080}
  - {name: Other, type: socks5, server: 192.0.2.6, port: 1080}
proxy-groups:
  - {name: Group, type: select, proxies: [Other]}
  - {name: generated-node, type: select, hidden: true, empty-fallback: REJECT, proxies: [Node]}
  - {name: generated-group, type: select, hidden: true, empty-fallback: PASS, proxies: [Group]}
rules:
  - 'AND,((IN-TYPE,TUN),(NETWORK,tcp),(PROCESS-NAME-REGEX,(?-i:^test\.node$))),generated-node'
  - 'AND,((IN-TYPE,TUN),(NETWORK,tcp),(PROCESS-NAME-REGEX,(?-i:^test\.node$))),REJECT'
  - 'AND,((IN-TYPE,TUN),(NETWORK,tcp),(PROCESS-NAME-REGEX,(?-i:^test\.group$))),generated-group'
  - 'AND,((IN-TYPE,TUN),(NETWORK,tcp),(PROCESS-NAME-REGEX,(?-i:^test\.group$))),REJECT'
  - 'AND,((IN-TYPE,TUN),(NETWORK,tcp),(PROCESS-NAME-REGEX,(?-i:^test\.missing$))),REJECT'
  - 'DOMAIN,fixture.invalid,DIRECT'
  - MATCH,REJECT
"#,
        )
        .unwrap();
        let state = meow_config::rebuild_from_raw(&config).unwrap();
        tunnel.update_routing(
            state.proxies,
            state.rules,
            state.sub_rules,
            state.dialer_registry,
        );
        let local = "192.0.2.3:55001".parse().unwrap();
        let broker = Arc::new(OwnerBroker::h2());
        for (network, bundle, expected) in [
            (Network::Tcp, "test.node", "Node"),
            (Network::Tcp, "test.group", "Other"),
            (Network::Tcp, "test.missing", "REJECT"),
            (Network::Tcp, "", "DIRECT"),
            (Network::Tcp, "test.NODE", "DIRECT"),
            (Network::Udp, "test.node", "DIRECT"),
        ] {
            let result = {
                let broker = broker.clone();
                tokio::spawn(
                    async move { metadata(network, local, original, broker.as_ref()).await },
                )
            };
            tokio::task::yield_now().await;
            if network == Network::Tcp {
                let request = broker.take().pop().unwrap();
                assert_eq!(request.remote, original.to_string());
                assert_eq!(request.local, "192.0.2.3:55001");
                broker.answer(request.id, 42, bundle.into());
            } else {
                assert!(broker.take().is_empty());
            }
            let mut flow = result.await.unwrap();
            assert_eq!(flow.dst_ip, Some(original.ip()));
            let preview = tunnel.inner().preview_route(flow.clone()).await.unwrap();
            let outbound = preview
                .outbound
                .as_deref()
                .unwrap_or(preview.policy.as_str());
            assert_eq!(outbound, expected, "{network:?} {bundle}");
            assert_ne!(
                tunnel.inner().pre_handle_metadata(&mut flow),
                meow_tunnel::PreHandleVerdict::Drop
            );
            let route = tunnel.inner().resolve_proxy_flow(&mut flow).await.unwrap();
            assert_eq!(route.adapter.name(), preview.policy.as_str());
            assert_eq!(flow.host.as_str(), "fixture.invalid");
        }
    }
}
