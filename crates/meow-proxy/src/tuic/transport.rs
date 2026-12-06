use super::{proxy_error, Credentials, TuicOptions};
use crate::dialer::PacketConnSocket;
use crate::quic_tls::{client_context, parse_sha256_pin};
use crate::quic_wire::{Tcp, WireOptions, IDLE_TIMEOUT, MAX_DATAGRAM};
use boring::ssl::SslRef;
use foreign_types::ForeignTypeRef;
use meow_common::Result;
use meow_transport::datagram::SocketIo;
use parking_lot::Mutex;
use std::net::SocketAddr;

pub(super) use crate::quic_wire::Wire;

const TCP_STREAM: u64 = 0;
const AUTH_STREAM: u64 = 2;

pub(super) fn config(options: &TuicOptions) -> Result<quiche::Config> {
    let pin = parse_sha256_pin(&options.fingerprint).map_err(proxy_error)?;
    let ssl = client_context(options.skip_cert_verify, pin).map_err(proxy_error)?;
    let mut config = quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, ssl)
        .map_err(proxy_error)?;
    let alpn: Vec<&[u8]> = options.alpn.iter().map(String::as_bytes).collect();
    config.set_application_protos(&alpn).map_err(proxy_error)?;
    config.set_max_idle_timeout(IDLE_TIMEOUT.as_millis() as u64);
    config.set_initial_max_data(options.connection_window);
    config.set_max_connection_window(options.connection_window);
    config.set_initial_max_stream_data_bidi_local(options.stream_window);
    config.set_initial_max_stream_data_bidi_remote(options.stream_window);
    config.set_initial_max_stream_data_uni(options.stream_window);
    config.set_max_stream_window(options.stream_window);
    config.set_initial_max_streams_bidi(options.max_streams);
    config.set_initial_max_streams_uni(options.max_streams);
    config.enable_dgram(true, 128, 128);
    let congestion = match options.congestion.as_str() {
        "cubic" => quiche::CongestionControlAlgorithm::CUBIC,
        "new_reno" => quiche::CongestionControlAlgorithm::Reno,
        "bbr" => quiche::CongestionControlAlgorithm::Bbr2Gcongestion,
        _ => return Err(proxy_error("unknown congestion-controller")),
    };
    config.set_cc_algorithm(congestion);
    if let Some(window) = options.congestion_window {
        config.set_initial_congestion_window_packets(window);
    }
    Ok(config)
}

pub(super) fn connect(
    socket: PacketConnSocket,
    peer: SocketAddr,
    config: &Mutex<quiche::Config>,
    options: &TuicOptions,
    through_proxy: bool,
) -> Result<Wire> {
    // The proxy endpoint's hint leaves room for the front hop's framing.
    let mtu = through_proxy.then(|| socket.mtu_hint()).flatten();
    let server_name = options.sni.as_deref().unwrap_or(&options.server);
    let sni = (!options.disable_sni && meow_common::metadata_ip_literal(server_name).is_none())
        .then_some(server_name);
    Wire::new(
        Box::new(socket),
        peer,
        &mut config.lock(),
        &WireOptions {
            protocol: "tuic",
            authentication_errors: &[0xffff_fff1, 0xffff_fff2],
            sni,
            verify_name: options.name_cert_verify.as_deref().unwrap_or(server_name),
            heartbeat: options.heartbeat,
            max_datagram: mtu.unwrap_or(MAX_DATAGRAM),
            discover_mtu: !options.disable_mtu_discovery && mtu.is_none(),
        },
    )
}

pub(super) async fn authenticate(wire: &mut Wire, credentials: &Credentials) -> Result<()> {
    wire.establish().await?;
    let mut message = vec![credentials.version(), 0];
    match credentials {
        Credentials::Token(token) => {
            message.extend_from_slice(blake3::hash(token.as_bytes()).as_bytes());
        }
        Credentials::User { uuid, password } => {
            let mut proof = [0; 32];
            let ssl: &mut SslRef = wire.quic.as_mut();
            // SAFETY: BoringSSL takes these byte strings as pointer/length
            // pairs. They remain live for the call and it writes exactly
            // proof.len() bytes. The protocol label is a raw UUID.
            let ok = unsafe {
                boring_sys::SSL_export_keying_material(
                    ssl.as_ptr(),
                    proof.as_mut_ptr(),
                    proof.len(),
                    uuid.as_ptr().cast(),
                    uuid.len(),
                    password.as_bytes().as_ptr(),
                    password.len(),
                    1,
                )
            };
            if ok != 1 {
                return Err(proxy_error("TLS exporter failed"));
            }
            message.extend_from_slice(uuid);
            message.extend_from_slice(&proof);
        }
    }
    wire.write_stream(AUTH_STREAM, &message, true).await
}

pub(super) async fn read_connect_response(wire: &mut Wire) -> Result<()> {
    let mut response = [0; 3];
    wire.read_stream_exact(TCP_STREAM, &mut response).await?;
    if response != [4, 0xff, 0] {
        return Err(proxy_error("v4 CONNECT rejected"));
    }
    Ok(())
}

pub(super) fn start_tcp(wire: Wire, read_response: bool) -> Tcp {
    let setup: Option<crate::quic_wire::TcpSetup> = if read_response {
        Some(|wire| Box::pin(read_connect_response(wire)))
    } else {
        None
    };
    Tcp::start(wire, TCP_STREAM, setup)
}
