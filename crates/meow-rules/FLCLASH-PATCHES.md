# FlClash TUN inbound rule compatibility

Source: the exact crates.io meow-rules 0.28.0 package, upstream revision
80816302e7ad8f868fdf1619a11bf3c8121696dd, under the included MIT license.

`src/in_type.rs` accepts `IN-TYPE,TUN` and matches only `Metadata.conn_type == ConnType::Tun`.
Desktop TUN and the mobile packet bridge already produce this connection type. FlClash uses it in per-application
HTTP/SOCKS mode, the default TUN bypass, and follow-rule exceptions. Internal `Tunnel`, HTTP, SOCKS and TProxy
connections must remain distinct. Unknown inbound types still fail validation.

Regressions live in `core/rust/tests/application_proxy_rules.rs`, including nested AND/NOT, PASS continuation,
actual Core reload/persistence/rollback and route decisions for TUN, HTTP and SOCKS metadata. Check the same behavior
in the next upstream version before removing this override.

## Bundled GeoIP MMDB formats

`src/country_index.rs` also reads `sing-geoip` scalar codes and `Meta-geoip0` scalar/array codes, matching Mihomo's
MMDB reader. FlClash bundles `GEOIP.metadb`; its overlapping service tags such as `netflix` are not GeoIP2
`country.iso_code` records. The offset cache retains every allowed tag for a network, and complete tag names avoid
collisions in the eight-byte key prefilter. GeoIP2 records keep their existing field-path decoder.

`core/rust/tests/geodata.rs` covers synthetic GeoIP2/sing/Meta records, the real bundled Netflix/country overlap,
source/no-resolve and nested rules, and Core setup/reload without rewriting the saved profile. Recheck these cases
before removing the override after an upstream update.
