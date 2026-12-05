# FlClash patches for meow-rs

This branch starts at upstream tag [v0.28.0](https://github.com/meow-rs/meow-rs/releases/tag/v0.28.0),
commit 80816302e7ad8f868fdf1619a11bf3c8121696dd. The input is the tracked crates.io vendor tree from
FlClashX commit 1f808e07816c6f2a0a3267170bdb484a9d25f3ea. Paths in the second column are relative
to that application checkout. The crate directories and Cargo feature definitions follow upstream.
The branch now includes upstream `main` through `ba5e20a0` and uses the upstream 0.30.0 package version.

| Fork crate | FlClash source | MIT notice | Reason for carrying the patch |
| --- | --- | --- | --- |
| meow-anytls | core/rust/vendor/meow-anytls | crates/meow-anytls/LICENSE | Preserve the host's TCP keepalive policy when AnyTLS configures the connected socket. [Original notes](crates/meow-anytls/FLCLASH_PATCHES.md) |
| meow-api | core/rust/vendor/meow-api | LICENSE | Rebind DIRECT DNS to candidate proxies and replace the GeoIP fallback reader on same-path data reload. [Original notes](crates/meow-api/FLCLASH-PATCHES.md) |
| meow-common | core/rust/vendor/meow-common | LICENSE | Apply scoped TCP keepalive before connect, scope DNS transport bootstrap to the dial hostname, and carry process-regex kinds and health-check timeouts. [Original notes](crates/meow-common/FLCLASH_PATCHES.md) |
| meow-config | core/rust/vendor/meow-config | LICENSE | Preserve separate DIRECT DNS, DNS protocol preferences, source-scoped provider names and group filters, and configured health-check timeouts. [Original notes](crates/meow-config/FLCLASH-PATCHES.md) |
| meow-dns | core/rust/vendor/meow-dns | LICENSE | Retain preferred DoH, bootstrap protocol fidelity, the DIRECT resolver and merged observations, and bundled GeoIP fallback formats. [Original notes](crates/meow-dns/FLCLASH-PATCHES.md) |
| meow-listener | core/rust/vendor/meow-listener | LICENSE | Join generation-owned listener tasks, propagate process metadata, preserve transactional explicit TUN routes, and scope Windows DNS to the virtual adapter. [Original notes](crates/meow-listener/FLCLASH-PATCHES.md) |
| meow-proxy | core/rust/vendor/meow-proxy | LICENSE | Apply DIRECT DNS to TCP and UDP domain dials, preserve UDP address bookkeeping, and let URL-test selection replace an unmeasured candidate. [Original notes](crates/meow-proxy/FLCLASH-PATCHES.md) |
| meow-rules | core/rust/vendor/meow-rules | LICENSE | Match TUN inbounds and process regexes, and decode bundled GeoIP MMDB formats. [Original notes](crates/meow-rules/FLCLASH-PATCHES.md) |
| meow-transport | core/rust/vendor/meow-transport | LICENSE | Advertise REALITY client version 1.8.2 and preserve the payload-decryption regression. [Original notes](crates/meow-transport/FLCLASH-PATCHES.md) |
| meow-tunnel | core/rust/vendor/meow-tunnel | LICENSE | Apply process-discovery policy, retain identity in connection metadata and rule dispatch, and honor configured health-check timeouts for group members and dialer chains. [Original notes](crates/meow-tunnel/FLCLASH_PATCHES.md) |

The transport and listener fixtures carried in source stay with their crates. Registry packaging
metadata and per-crate registry locks stay in the source application checkout. The fork uses its
upstream workspace manifests and lock, with the two dependency declarations needed by the patches:
portable socket2 in meow-common and tokio-util with rt in meow-listener.
The standalone meow-app supplies the same configured health-check timeout at startup and subscription
refresh that meow-api supplies on reload.

The follow-up FlClashX patches in `f357b3d7`, `f3635f44`, and `379fd321` cover plain HTTP
connection history, Windows process-name lookup when the image path is inaccessible, packaged Wintun
verification, and an outbound-binding preflight with a typed missing-default-route error.
The desktop route-list calculation from `core/rust/src/tun_routes.rs` is part of the kernel's
TUN configuration. The `tun` section and named TUN listeners both accept `route-address` and
`route-exclude-address`. Embedders can pass the parsed config to `meow_api::new_tun_listener`.

meow-lwip and meow-trie travel with the same Git revision. They have no additional FlClash
patch. The upstream [lwIP package manifest](crates/meow-lwip/Cargo.toml) records the MIT/Apache-2.0
Rust notice and BSD-3-Clause C sources. The workspace MIT notice also covers meow-trie.

From the fork checkout, run `sh scripts/check-flclash-patchset.sh` with Git and Python 3.11 or
later on PATH. Pass the application Cargo manifest as the optional first argument to also check
that the application uses one exact-revision Git source for every meow dependency in its manifest
overrides and lockfile. Run the application Cargo integration suite separately for behavioral
coverage.
