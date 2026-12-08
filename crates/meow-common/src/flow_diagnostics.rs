//! Scope endpoint-bearing diagnostics to the flow that owns the endpoints.

use crate::conn_notes::ConnNotes;
use std::{future::Future, sync::LazyLock};
use tracing::{instrument::WithSubscriber, Dispatch};

tokio::task_local! {
    static SHARED: Dispatch;
}

/// Run private routing without emitting endpoints through ordinary logs or notes.
pub async fn private_routing<F: Future>(flow: F) -> F::Output {
    // Register the no-op dispatcher so first use in a private flow cannot
    // cache "never" for a callsite also used by ordinary traffic.
    static PRIVATE: LazyLock<Dispatch> =
        LazyLock::new(|| Dispatch::new(tracing::subscriber::NoSubscriber::new()));
    SHARED
        .scope(
            shared_dispatch(),
            ConnNotes::without(flow).with_subscriber(PRIVATE.clone()),
        )
        .await
}

/// Dispatcher for reviewed endpoint-free configuration and shared-worker events.
/// Keep flow-specific work and error text in the private scope.
pub fn shared_dispatch() -> Dispatch {
    SHARED
        .try_with(Clone::clone)
        .unwrap_or_else(|_| tracing::dispatcher::get_default(Clone::clone))
}
