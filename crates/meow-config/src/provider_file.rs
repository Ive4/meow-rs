use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

const MAX_FILE_PAYLOAD_BYTES: u64 = 128 * 1024 * 1024;

pub(crate) fn read_local(path: &Path) -> io::Result<Vec<u8>> {
    read_bounded(
        path,
        MAX_FILE_PAYLOAD_BYTES,
        "provider file exceeds 128 MiB",
    )
}

pub(crate) async fn read_local_async(path: &Path) -> io::Result<Vec<u8>> {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || read_local(&path)).await?
}

pub(crate) fn read_bounded(path: &Path, limit: u64, limit_error: &str) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let oversized = || io::Error::other(limit_error.to_owned());
    if file.metadata()?.len() > limit {
        return Err(oversized());
    }
    let mut bytes = Vec::new();
    let mut reader = file.take(limit);
    reader.read_to_end(&mut bytes)?;
    if reader.into_inner().read(&mut [0])? != 0 {
        return Err(oversized());
    }
    Ok(bytes)
}
