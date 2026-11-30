use std::collections::HashMap;

use anyhow::{bail, ensure, Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use super::{check_stream, relay, Activity, Origins, PIPE_SIZE};

const SYN: u8 = 0;
const FIN: u8 = 1;
const PSH: u8 = 2;
const NOP: u8 = 3;

struct Frame {
    command: u8,
    stream: u32,
    data: Vec<u8>,
}

impl Frame {
    async fn read(io: &mut (impl AsyncRead + Unpin)) -> Result<Self> {
        let mut header = [0; 8];
        io.read_exact(&mut header)
            .await
            .context("SMUX frame header")?;
        ensure!(header[0] == 1, "expected SMUX v1, frame: {header:02x?}");
        let size = usize::from(u16::from_le_bytes([header[2], header[3]]));
        ensure!(size <= PIPE_SIZE, "oversized SMUX frame: {size}");
        let stream = u32::from_le_bytes(header[4..].try_into()?);
        let mut data = vec![0; size];
        io.read_exact(&mut data).await?;
        Ok(Self {
            command: header[1],
            stream,
            data,
        })
    }

    async fn write(self, io: &mut (impl AsyncWrite + Unpin)) -> Result<()> {
        let size = (self.data.len() as u16).to_le_bytes();
        let mut wire = Vec::with_capacity(8 + self.data.len());
        wire.extend_from_slice(&[1, self.command, size[0], size[1]]);
        wire.extend_from_slice(&self.stream.to_le_bytes());
        wire.extend_from_slice(&self.data);
        io.write_all(&wire).await?;
        Ok(())
    }
}

pub(super) async fn serve(
    io: impl AsyncRead + AsyncWrite + Unpin,
    origins: Origins,
    activity: &Activity,
) -> Result<()> {
    let (read, mut write) = tokio::io::split(io);
    let (out, mut outgoing) = mpsc::channel::<Frame>(8);
    let send = async {
        while let Some(frame) = outgoing.recv().await {
            frame.write(&mut write).await?;
        }
        Ok(())
    };
    tokio::try_join!(receive_frames(read, out, origins, activity), send)?;
    Ok(())
}

async fn receive_frames(
    mut read: impl AsyncRead + Unpin,
    out: mpsc::Sender<Frame>,
    origins: Origins,
    activity: &Activity,
) -> Result<()> {
    let mut tasks = JoinSet::new();
    let mut streams = HashMap::new();
    let mut first_stream = None;
    loop {
        let next = Frame::read(&mut read);
        tokio::pin!(next);
        let frame = loop {
            tokio::select! {
                frame = &mut next => break frame?,
                Some(result) = tasks.join_next() => check_stream(result)?,
            }
        };
        let id = frame.stream;
        match frame.command {
            SYN => {
                ensure!(
                    id % 2 == 1 && frame.data.is_empty() && !streams.contains_key(&id),
                    "invalid SMUX SYN on stream {id}"
                );
                ensure!(streams.len() < 16, "too many fixture SMUX streams");
                first_stream.get_or_insert(id);
                let (transport, stream) = tokio::io::duplex(PIPE_SIZE);
                let (reader, writer) = tokio::io::split(transport);
                let sender = out.clone();
                let task = tasks.spawn(async move {
                    tokio::try_join!(relay(stream, origins), send_replies(reader, id, sender))?;
                    Ok(())
                });
                streams.insert(id, (writer, task));
            }
            PSH => {
                let (writer, _) = streams.get_mut(&id).context("SMUX PSH before SYN")?;
                writer.write_all(&frame.data).await?;
            }
            FIN => {
                ensure!(frame.data.is_empty(), "SMUX FIN carried data");
                if let Some((_, task)) = streams.remove(&id) {
                    task.abort();
                }
                if first_stream == Some(id) {
                    activity.first_fin.notify_one();
                }
            }
            NOP if id == 0 && frame.data.is_empty() => {}
            command => bail!("unexpected SMUX command {command} on stream {id}"),
        }
    }
}

async fn send_replies(
    mut reader: impl AsyncRead + Unpin,
    stream: u32,
    outgoing: mpsc::Sender<Frame>,
) -> Result<()> {
    let mut buffer = vec![0; PIPE_SIZE];
    loop {
        let size = reader.read(&mut buffer).await?;
        outgoing
            .send(Frame {
                command: if size == 0 { FIN } else { PSH },
                stream,
                data: buffer[..size].to_vec(),
            })
            .await
            .context("SMUX writer stopped")?;
        if size == 0 {
            return Ok(());
        }
    }
}
