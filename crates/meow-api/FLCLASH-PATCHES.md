# FlClash direct DNS generation references

Based on crates.io meow-api 0.28.0, upstream revision
80816302e7ad8f868fdf1619a11bf3c8121696dd, under the included MIT license.

The existing DNS runtime-reference scan also checks `direct-nameserver`. A routed direct nameserver captures
candidate proxy adapters and must rebuild when that registry changes, even when the DNS URL list stays equal.
The existing candidate construction, commit and failed-reload rollback remain the only owners of the transition.

An enabled DNS GeoIP fallback gate also captures an MMDB snapshot. With configured fallback servers and GeoIP
filtering (including its default-on value), reload rebuilds the resolver even when raw DNS inputs compare equal:
a same-path MMDB update must not leave the previous GeoIP reader live. Existing resolver publication, fake-IP
pool inheritance and failed-candidate handling remain unchanged. `core/rust/tests/geodata.rs` exercises a real
loopback MMDB update and asserts resolver replacement without changing the saved profile or creating Country.mmdb.
