# FlClash Core binary integration

The [FlClash compatibility crate](../integrations/flclash/Cargo.toml) builds
against the engine in this repository. Its [release workflow](../.github/workflows/flclash-core.yml)
publishes the executables and native libraries consumed by FlClash. The
compatibility crate carries the [FlClash license](../integrations/flclash/LICENSE).

## Select the Release asset

Pin a published fork tag and the SHA-256 of every asset the caller uses.
Use `https://github.com/Ive4/meow-rs/releases/download/<tag>/<asset>`.
New builds use [fork versions](RELEASING.md#fork-versions) such as
`v0.30.0-f3`. The download example uses the published `v0.30.0-f.2`.

| Platform | Target | Release assets |
| --- | --- | --- |
| Windows | `x86_64-pc-windows-msvc` or `aarch64-pc-windows-msvc` | `FlClashCore-<target>.exe` |
| Linux | `x86_64-unknown-linux-gnu` or `aarch64-unknown-linux-gnu` | `FlClashCore-<target>` |
| macOS | `x86_64-apple-darwin` or `aarch64-apple-darwin` | `FlClashCore-<target>` |
| Android `armeabi-v7a` | `armv7-linux-androideabi` | `libflclash_rust-<target>.so` and `libc++_shared-<target>.so` |
| Android `arm64-v8a` | `aarch64-linux-android` | same pair |
| Android `x86_64` | `x86_64-linux-android` | same pair |
| HarmonyOS `arm64-v8a` | `aarch64-unknown-linux-ohos` | same pair |
| HarmonyOS `x86_64` | `x86_64-unknown-linux-ohos` | same pair |

Package mobile assets as `libflclash_rust.so` and `libc++_shared.so` in the
matching ABI directory. Android builds target API 24 with NDK r28c.
HarmonyOS builds use the OpenHarmony API 26 native SDK.
For desktop, install the executable with the name expected by the launcher.
The Flutter launcher uses `FlClashCoreRust` and Tauri uses `FlClashCore`
with the `.exe` extension on Windows.

Verify the released bytes before loading, signing or renaming them:

```sh
tag=v0.30.0-f.2
asset=libflclash_rust-aarch64-linux-android.so
gh release download "$tag" --repo Ive4/meow-rs --pattern "$asset" --pattern SHA256SUMS
awk -v asset="$asset" '$2 == asset { print }' SHA256SUMS | sha256sum -c -
llvm-nm -D --defined-only "$asset" | grep Java_com_follow_clash_core_rust_Mobile_startTun
```

Repeat checksum verification for the matching C++ runtime. Application
builds should pin the checksum in their own source tree. A missing asset,
wrong architecture, mismatched checksum or missing required export fails
the build.

## Android JNI

Load the library with `System.loadLibrary("flclash_rust")`. Native methods
are static on `com.follow.clash.core.rust.Mobile`. Match the package, class,
method signatures, and callback method names to
[the JNI exports](../integrations/flclash/src/mobile.rs).

| Call | Contract |
| --- | --- |
| `quickSetup(String init, String setup, ResultHandler result)` | Initialize the Core home and apply the profile. Wait for the callback before starting the listener. |
| `invokeMethod(String request, ResultHandler result)` | Send the FlClash JSON method envelope. Use the result callback to correlate replies. |
| `setEventListener(ResultHandler handler)` | Register a callback for Core event envelopes. Dispatch UI work to the UI thread. |
| `startTun(int fd, TunHandler handler, String stack, String address, String dns, String options) → boolean` | Pass a nonnegative fd detached from the Android descriptor wrapper. Ownership transfers even if setup fails. Rust registers the duplicate before retiring the active TUN, so a rejected descriptor leaves the active generation available. |
| `stopTun()` | Stop and join the TUN generation. Serialize start and stop in the service. |
| `startListener()` and `stopListener()` | Control listeners when the service has no TUN. |
| `backupCodec(byte[] request) → byte[]` | Synchronous UTF-8 JSON codec. Run on a worker. |

Implement `TunHandler.protect(int fd) → boolean` with
`VpnService.protect(fd)`. The fd passed to the callback belongs to the
outbound dialer. Expose `resolveUid(int protocol, String local, String remote)`
and `resolvePackage(int uid)` for connection owner lookup. Keep the callbacks
available through TUN stop and preserve their JVM names through shrinking.

### Android VPN fixture

Use an isolated Android x86_64 emulator and a Core built with the release
profile for `x86_64-linux-android`. The fixture uses the existing JNI class and
Android `VpnService` APIs. Run its echo server on the emulator host.

```bash
python3 integrations/flclash/tests/support/android_vpn/echo_peer.py
```

Build the fixture APK with JDK 21 and Android SDK 36 on Windows. Pass the
Core release library and the matching NDK `libc++_shared.so`.

```powershell
./integrations/flclash/tests/support/android_vpn/build-fixture.ps1 `
    -CoreLibrary path/to/libflclash_rust-x86_64-linux-android.so `
    -SharedRuntime path/to/libc++_shared-x86_64-linux-android.so `
    -OutputDirectory path/to/fixture-output -TestKey path/to/fixture-signing.p12
```

Install `fixture.apk`, open the app, and start the checks. Cancel the first
VPN prompt to verify that the fixture reports a declined authorization.
Start the checks again and allow the VPN. The app reports each result and
ends with `PASS android_tun_fd_and_protection`. The VPN route captures only
the emulator host alias at `10.0.2.2` for the fixture application. The echo
peer listens on host loopback at port 17720.

## HarmonyOS C ABI

Open the target library using `dlopen` with `RTLD_NOW | RTLD_LOCAL`.
In Rust, use `libloading` with the same `extern "C"` signatures and retain
the library handle until shutdown and the last call have returned.
For the full implementation, see [the C exports](../integrations/flclash/src/ohos.rs).

```c
char *FlClashRun(const char *settings);
char *FlClashRunH1(const char *settings, int (*cancelled)(const void *), const void *context);
char *FlClashStartTun(int fd, const char *settings);
char *FlClashStartTunH1(int fd, const char *settings);
int FlClashTunActiveH1(void);
void FlClashStopTun(void);
void FlClashStopCore(void);
void FlClashTrimMemory(void);
char *FlClashEnterLightweight(const char *settings);
char *FlClashTakeOwners(void);
void FlClashResolveOwner(unsigned int id, int uid, const char *bundle);
char *FlClashBackupCodec(const char *request, int length);
void FlClashFree(char *value);
```

- Await `VpnConnection.protectProcessNet()` in the VPN Extension before
  calling `FlClashRun`. The Core uses that process-wide exemption for outbound
  sockets and bootstrap DNS. Call `FlClashRun` from a worker because it blocks
  until shutdown. Pass a UTF-8, NUL-terminated JSON object with `address`
  (`127.0.0.1:<port>`), `token` (64 hex digits), and optionally `control`
  (an absolute path used for lightweight reattachment).
- Pass the Extension's fd to `FlClashStartTun`. The Core duplicates it.
  Keep the original descriptor owned by the Extension and wait for
  `FlClashStopTun` before disposing of the VPN. Signal `FlClashStopCore` and
  wait for `FlClashRun` to return before releasing the library.
- `FlClashRun`, `FlClashStartTun` and `FlClashEnterLightweight` return NULL on
  success or a UTF-8 error string. `FlClashTakeOwners` and `FlClashBackupCodec`
  return JSON. Copy each non-NULL result before freeing it with `FlClashFree`.
  Keep input pointers valid for the duration of the call.
- For owner lookup, resolve each `{id, protocol, local, remote}` from
  `FlClashTakeOwners` through NetworkKit and return the result with the same
  id. A negative uid denotes an unknown owner.
- For a Harmony session without owner lookups, resolve all three H1 exports
  before starting. Use `FlClashRunH1` and `FlClashStartTunH1` together. H1 TCP
  and UDP proceed without the ownership broker. The existing run and TUN
  functions retain their owner lookup behavior.
- The `FlClashRunH1` callback returns nonzero if startup has been cancelled.
  Keep its context alive for the blocking run call. On stop, set the flag before
  calling `FlClashStopCore`. The callback is checked after the controller becomes
  visible to `FlClashStopCore` and before the first connection. The Harmony H1
  host applies its initial configuration before creating and attaching the system
  VPN. An H1 stop or disconnect cancels provider preparation and the first
  engine build. An in-flight Geo cache write remains owned through publication
  or cleanup. The core waits for it before returning from the old session.
  The initial engine installs the configured TCP idle timeout. The live reload
  path retains its rebuild and rollback behavior.
  `FlClashTunActiveH1` returns
  nonzero while the H1 packet loop is active. The H1 exports use the same error
  ownership and descriptor borrowing rules as the original exports.

## Desktop and verification

Start the executable with the private IPC address as the first argument.
The host listens and owns the child. Use the four-byte little-endian
length prefix and the FlClash JSON envelope from [ipc.rs](../integrations/flclash/src/ipc.rs)
and [protocol.rs](../integrations/flclash/src/protocol.rs).
Running `--version` prints the engine version. `--backup-codec` accepts
one JSON request on stdin and writes a JSON result when stdin closes.
Its version-1 operations are `compress`, `decompress`, `encrypt` and
`decrypt`. See [backup.rs](../integrations/flclash/src/backup.rs) for the
byte limits and base64 fields shared with Android and HarmonyOS.

Run the portable contract tests from the bridge directory:

```sh
cd integrations/flclash
RUST_MIN_STACK=16777216 cargo test --locked --test process_ipc --test methods_features -- --test-threads=1
```

The release matrix inspects each mobile ELF's exports. A device test is
needed to prove VPN authorization, native fd ownership and socket protection.
For the opt-in bundled geodata tests, set `FLCLASH_TEST_GEODATA_DIR` to
FlClash's `assets/data` directory and run
`cargo test --locked --test geodata -- --ignored --test-threads=1`.

## Native desktop application capture

The native host prepares a `ManagedApplicationIngress` against its current
`Tunnel`, using the activation attempt's UUID and a monotonic deadline.
It retains the owner and installs the returned transport in
`ManagedApplicationListener`. The listener takes an OS peer verifier and
accepts streams supplied by the native host. The adapter verifies each
flow's original socket tuple and image using platform evidence. Restricted
scope requires an image, and all-apps scope may supply unknown ownership.
The owner activates once after setup and revokes on failed activation,
scope change, protection, transport loss, shutdown, or core transfer. The
host bounds its accepts and drains its flow tasks during native teardown.
UDP flow tasks close the outbound and wait for its accepted writes to
quiesce before returning. Aborting a task still requests outbound close.
The managed relay admits only outbound associations that implement write
settlement. A TrustTunnel HTTP/2 association discards closed datagrams that
have not started writing, including when the peer has no send credit.
If a partial frame cannot finish within the two-second close deadline, the
relay retires that CONNECT stream.
TrustTunnel HTTP/3 still serves ordinary UDP associations and does not
advertise managed UDP write settlement.

The private, ordered flow stream starts with `MAF1`, the 16 raw UUID bytes,
and a byte of protocol (`6` for TCP or `17` for UDP). The source endpoint
comes first, followed by the destination. Each endpoint carries a family
byte (`4` or `6`), raw address bytes, and a big-endian `u16` port. A
big-endian `u32` bounds the UTF-8 image bytes at 128 KiB, with length zero
for unknown ownership. Scoped IPv6 addresses need an ingress that can
retain their zones and are rejected here. IPv4 and unscoped IPv6 are
supported. After the header, TCP carries the original byte stream. UDP
carries bidirectional big-endian `u16` lengths and payloads for this one
tuple. The adapter restores the original destination as the source of UDP
replies. The relay filters foreign senders using the outbound's known reply
endpoint or the original literal route when possible. A domain reply can
still supply a source port, which must match the original flow. A truncated
header or datagram ends its stream.

The UUID fences activation attempts. The owner-authorized IPC peer and
its matching in-process transport capability provide authentication.
Neither YAML nor the controller API can create this listener. Only an
admitted flow with a verified image can match the private managed table
under `IN-TYPE,MANAGED-APPLICATION`. The image stays outside ordinary
subscription metadata. Managed flows suppress routing logs and connection
notes that could carry capture endpoints. Managed route, dial and relay
failures log the attempt UUID, failure stage and error kind. Shared
configuration and session warnings can still record endpoint-free details.
This is an embedding
contract for native hosts. The existing command-line and mixed listeners
remain ordinary ingress.

The Windows Clash of Rust candidate connects Meow to its fixed SCM service
over local, SYSTEM-owned named pipes. The service supplies the pipe instance
to the child it launched. Meow checks the server process against SCM and
requires acknowledgements for the same generation before admitting private
flows. The control pipe revokes the session on EOF or heartbeat expiry.
Each TCP flow carries the Winsock redirect records and frames directional
EOF independently across the pipe. The direct adapter applies the records
before connecting its outbound TCP socket. Resolver sockets opened by the
flow and adapters without explicit record support cannot consume the records.
The host qualifies the WFP driver, adapter paths, and signed package before
exposing the feature.

The Linux and macOS Clash of Rust bridge listens on the single private
`AF_UNIX` `SOCK_STREAM` socket named in `MEOW_CLASH_CAPTURE_SOCKET`. Meow
requires an absolute, normalized path, checks that ancestors are safe and the
parent directory is a non-symlink `0700` directory owned by the effective user,
rejects pre-existing targets, and publishes a `0600` socket atomically via
`renameat2(RENAME_NOREPLACE)` (Linux) or `renamex_np(RENAME_EXCL)` (macOS).
Meow unlinks only its own `(dev, ino)` socket when the session ends or the
bridge drops. Peer authentication uses `SO_PEERCRED` on Linux and
`LOCAL_PEERCRED` + `LOCAL_PEERPID` on macOS: the first accepted stream is the
control channel and must belong to `root` or the effective user (and match
`MEOW_CLASH_CAPTURE_PEER_PID` when set); subsequent flow connections must match
that control peer's exact `(uid, gid, pid)` both on accept and inside
`ManagedApplicationListener`, bounded to 64 concurrent handlers. Control uses
the same `CWP1` prepare packet, generation echo + `ACT1` activation handshake,
5-second heartbeat loop, and 12-hour lease ceiling as Windows, while each flow
stream carries the `MAF1` header directly over the Unix stream socket (using
native `shutdown(SHUT_WR)` half-close for TCP and length-prefixed frames for
UDP).
