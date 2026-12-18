# Native desktop application capture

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
This is an embedding contract for native hosts. The existing command-line
and mixed listeners remain ordinary ingress.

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
