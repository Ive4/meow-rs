# Meow's Mio patch

This copy is based on the [Mio 1.2.4 crate](https://crates.io/crates/mio/1.2.4)
at commit `79d1417c94e3a45c8bdd796e5422e22e8c488086`. The standalone Meow and
FlClash workspaces use the same copy through their Cargo patches.

On Windows, the selector keeps pending AFD registrations and continues to drain
IOCP when a socket update fails because of a known memory, resource or quota
shortage. This includes `ERROR_NO_SYSTEM_RESOURCES` (1450) and
`ERROR_COMMITMENT_LIMIT` (1455). When there are no events to deliver, the
selector briefly waits and reports `Interrupted` to Tokio. The same retry path
handles resource errors from IOCP. Each episode starts with a warning that
records the operation and the original Windows error. A closed or invalid
completion port is reported to the caller with the original error.

On Unix, a wait that returns `EAGAIN`, `ENOMEM` or `ENOBUFS` follows the
same warning and retry behavior. The poller keeps its registrations and the next
poll can still deliver pending events. Signal interruptions retain their
original `EINTR` path. Errors such as a bad descriptor or invalid argument
retain their original errno for the caller.

On Windows or Unix, run the fault-injection tests with
`cargo test --manifest-path vendor/mio/Cargo.toml --locked --features os-poll,net,os-ext --lib`.
