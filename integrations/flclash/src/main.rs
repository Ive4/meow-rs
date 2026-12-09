use anyhow::{Context, Result};
use flclash::{core::Core, ipc};
use tokio_util::sync::CancellationToken;

fn main() {
    if let Err(error) = run() {
        eprintln!("FlClashCore: {error:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let address = std::env::args()
        .nth(1)
        .context("Expected Core IPC address")?;
    if address == "--backup-codec" {
        flclash::backup::serve()?;
        return Ok(());
    }
    if matches!(address.as_str(), "--version" | "-V") {
        println!("{} {}", flclash::ENGINE, flclash::ENGINE_VERSION);
        return Ok(());
    }
    let mut arguments = std::env::args().skip(2);
    let mode = arguments.next();
    flclash::try_runtime()?.block_on(async {
        let (core, connection) = match mode.as_deref() {
            Some("--validate-rewrite") => {
                (Core::new_rewrite_validator(), ipc::connect(&address).await?)
            }
            Some("--ephemeral-rewrite") => match ephemeral_startup(arguments)? {
                EphemeralStartup::Standard => {
                    (Core::new_ephemeral_rewrite(), ipc::connect(&address).await?)
                }
                #[cfg(windows)]
                EphemeralStartup::WindowsTun { session, host_pid } => {
                    let connection = ipc::connect_windows_tun(&address, host_pid).await?;
                    meow_listener::tun::require_packaged_wintun()
                        .context("Verify the packaged Windows TUN driver")?;
                    meow_config::set_external_plugins_allowed(false);
                    (
                        Core::new_ephemeral_rewrite_with_windows_tun(session)?,
                        connection,
                    )
                }
            },
            _ => (Core::new(), ipc::connect(&address).await?),
        };
        let cancel = CancellationToken::new();
        let termination = cancel.clone();
        let signal = tokio::spawn(async move {
            #[cfg(unix)]
            {
                if let Ok(mut term) =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                {
                    tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
                } else {
                    let _ = tokio::signal::ctrl_c().await;
                }
            }
            #[cfg(not(unix))]
            let _ = tokio::signal::ctrl_c().await;
            termination.cancel();
        });
        let result = ipc::serve(core.clone(), connection, cancel).await;
        signal.abort();
        core.shutdown().await;
        match result {
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::UnexpectedEof) =>
            {
                Ok(())
            }
            result => result,
        }
    })
}

enum EphemeralStartup {
    Standard,
    #[cfg(windows)]
    WindowsTun {
        session: uuid::Uuid,
        host_pid: std::num::NonZeroU32,
    },
}

fn ephemeral_startup(mut arguments: impl Iterator<Item = String>) -> Result<EphemeralStartup> {
    let Some(option) = arguments.next() else {
        return Ok(EphemeralStartup::Standard);
    };
    #[cfg(windows)]
    if option == "--windows-tun-session" {
        let session = arguments
            .next()
            .context("Expected UUID after --windows-tun-session")?;
        let session =
            uuid::Uuid::parse_str(&session).context("Invalid Windows TUN session UUID")?;
        anyhow::ensure!(
            !session.is_nil(),
            "The Windows TUN session must be non-empty"
        );
        anyhow::ensure!(
            arguments.next().as_deref() == Some("--windows-tun-host-pid"),
            "Expected --windows-tun-host-pid"
        );
        let host_pid = arguments
            .next()
            .context("Expected the Windows TUN host PID")?
            .parse()
            .context("Invalid Windows TUN host PID")?;
        anyhow::ensure!(
            arguments.next().is_none(),
            "Unexpected Windows TUN startup arguments"
        );
        return Ok(EphemeralStartup::WindowsTun { session, host_pid });
    }
    anyhow::bail!("Unsupported ephemeral Core startup option: {option}");
}
