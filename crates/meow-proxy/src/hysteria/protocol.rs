use super::{proxy_error, HysteriaOptions};
use crate::quic_wire::Wire;
use bytes::{Buf, BufMut};
use meow_common::Result;
use std::num::NonZeroU64;

const VERSION: u8 = 3;
const CONTROL_STREAM: u64 = 0;
pub(super) const FLOW_STREAM: u64 = 4;
pub(super) const MAX_HOST: usize = 255;

pub(super) async fn authenticate(wire: &mut Wire, options: &HysteriaOptions) -> Result<()> {
    let auth_len = u16::try_from(options.auth.len())
        .map_err(|_| proxy_error("authentication payload exceeds 65535 bytes"))?;
    wire.establish().await?;
    let mut hello = Vec::with_capacity(19 + usize::from(auth_len));
    hello.put_u8(VERSION);
    hello.put_u64(options.upload.get());
    hello.put_u64(options.download.get());
    hello.put_u16(auth_len);
    hello.extend_from_slice(&options.auth);
    wire.write_stream(CONTROL_STREAM, &hello, false).await?;

    let mut response = [0; 19];
    wire.read_stream_exact(CONTROL_STREAM, &mut response)
        .await?;
    let mut fields = response.as_slice();
    let ok = fields.get_u8() == 1;
    let _server_send_bps = fields.get_u64();
    let server_recv_bps = fields.get_u64();
    let message_length = fields.get_u16();
    if !ok {
        return Err(proxy_error("server rejected authentication"));
    }
    discard_message(wire, CONTROL_STREAM, message_length).await?;
    let rate = NonZeroU64::new(server_recv_bps)
        .ok_or_else(|| proxy_error("server returned an invalid upload rate"))?;
    wire.limit_upload(rate.min(options.upload));
    Ok(())
}

pub(super) fn request(udp: bool, host: &str, port: u16) -> Result<Vec<u8>> {
    if (!udp && (host.is_empty() || port == 0)) || host.len() > MAX_HOST {
        return Err(proxy_error("invalid relay destination"));
    }
    let mut frame = Vec::with_capacity(5 + host.len());
    frame.put_u8(u8::from(udp));
    frame.put_u16(host.len() as u16);
    frame.extend_from_slice(host.as_bytes());
    frame.put_u16(port);
    Ok(frame)
}

pub(super) async fn read_response(wire: &mut Wire) -> Result<u32> {
    let mut header = [0; 7];
    wire.read_stream_exact(FLOW_STREAM, &mut header).await?;
    let mut fields = header.as_slice();
    let ok = fields.get_u8() == 1;
    let session_id = fields.get_u32();
    let message_length = fields.get_u16();
    if !ok {
        return Err(proxy_error("server rejected relay request"));
    }
    discard_message(wire, FLOW_STREAM, message_length).await?;
    Ok(session_id)
}

async fn discard_message(wire: &mut Wire, stream: u64, length: u16) -> Result<()> {
    let mut left = usize::from(length);
    let mut buffer = [0u8; 1024];
    while left != 0 {
        let chunk = left.min(buffer.len());
        wire.read_stream_exact(stream, &mut buffer[..chunk]).await?;
        left -= chunk;
    }
    Ok(())
}
