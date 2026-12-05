use crate::{profile::StagedFile, protocol};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions, TryLockError},
    io::{self, Read},
    path::{Path, PathBuf},
};

const DIRECTORY: &str = "providers/rewrite";
const INDEX: &str = "provider-cache-index.json";
const MAX_INDEX_BYTES: usize = 4 * 1024 * 1024;
const RECLAIM_PER_START: usize = 64;

pub(crate) type PathsByProvider = BTreeMap<String, BTreeSet<String>>;

pub(crate) struct ProviderCache {
    _lease: File,
    home: PathBuf,
    tracked: Option<PathsByProvider>,
    cold: bool,
}

impl ProviderCache {
    pub(crate) fn acquire(home: &Path) -> protocol::Result<Self> {
        fs::create_dir_all(home).map_err(anyhow::Error::from)?;
        let home = home.canonicalize().map_err(anyhow::Error::from)?;
        let lease = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(home.join("provider-cache.lock"))
            .map_err(anyhow::Error::from)?;
        lease.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => protocol::MethodError::new(
                "version_conflict",
                "Another Core still owns this provider cache",
            ),
            TryLockError::Error(error) => anyhow::Error::from(error).into(),
        })?;
        Ok(Self {
            _lease: lease,
            tracked: load_index(&home.join(INDEX)).ok(),
            home,
            cold: true,
        })
    }

    pub(crate) fn settle(&mut self, used: &PathsByProvider, created: PathsByProvider) {
        let Some(tracked) = &mut self.tracked else {
            return;
        };
        let mut changed = false;
        if std::mem::take(&mut self.cold) {
            let directory = self.home.join(DIRECTORY);
            if directory.canonicalize().is_ok_and(|real| real == directory) {
                // Old refresh tasks can still own paths during a live apply. This process
                // acquired the same lease after its predecessor stopped using the cache.
                let protected: BTreeSet<_> = used
                    .values()
                    .chain(tracked.iter().filter_map(|(provider, names)| {
                        (!used.contains_key(provider)).then_some(names)
                    }))
                    .flatten()
                    .cloned()
                    .collect();
                let mut remaining = RECLAIM_PER_START;
                for (provider, paths) in tracked.iter_mut() {
                    if remaining == 0 {
                        break;
                    }
                    if used.contains_key(provider) {
                        let before = paths.len();
                        paths.retain(|name| {
                            if remaining == 0 || protected.contains(name) {
                                return true;
                            }
                            remaining -= 1;
                            !remove_regular(&directory.join(name))
                        });
                        changed |= paths.len() != before;
                    }
                }
                tracked.retain(|_, names| !names.is_empty());
            }
        }
        for (provider, paths) in created {
            let known = tracked.entry(provider).or_default();
            let before = known.len();
            known.extend(paths);
            changed |= known.len() != before;
        }
        if changed {
            let bytes = serde_json::to_vec(tracked).expect("provider cache index is serializable");
            if bytes.len() <= MAX_INDEX_BYTES {
                if StagedFile::bytes(&self.home.join(INDEX), &bytes)
                    .and_then(StagedFile::commit)
                    .is_err()
                {
                    tracing::warn!("Could not save the provider cache index");
                }
            } else {
                self.tracked = None;
            }
        }
    }
}

pub(crate) fn provider_id(section: &str, name: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(section);
    hash.update([0]);
    hash.update(name);
    hex::encode(hash.finalize())
}

pub(crate) fn cache_name(home: &Path, path: &Path) -> Option<String> {
    let path = path.strip_prefix(home.join(DIRECTORY)).ok()?;
    let name = path.to_str()?;
    valid_name(name).then(|| name.to_owned())
}

fn valid_hash(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_name(value: &str) -> bool {
    value
        .strip_suffix(".yaml")
        .or_else(|| value.strip_prefix("file-")?.strip_suffix(".bin"))
        .is_some_and(valid_hash)
}

fn load_index(path: &Path) -> io::Result<PathsByProvider> {
    match path.symlink_metadata() {
        Ok(metadata) if metadata.is_file() => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error),
        Ok(_) => {
            return Err(io::Error::other(
                "Provider cache index is not a regular file",
            ));
        }
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_INDEX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_INDEX_BYTES {
        return Err(io::Error::other("Provider cache index is too large"));
    }
    let entries: PathsByProvider = serde_json::from_slice(&bytes)?;
    if !entries
        .iter()
        .all(|(provider, names)| valid_hash(provider) && names.iter().all(|name| valid_name(name)))
    {
        return Err(io::Error::other("Invalid provider cache index"));
    }
    Ok(entries)
}

fn remove_regular(path: &Path) -> bool {
    match path.symlink_metadata() {
        Ok(metadata) if metadata.is_file() => fs::remove_file(path).is_ok(),
        Err(error) => error.kind() == io::ErrorKind::NotFound,
        Ok(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_cold_activation_bounds_the_number_of_file_removals() {
        let home = tempfile::tempdir().unwrap();
        let directory = home.path().join(DIRECTORY);
        fs::create_dir_all(&directory).unwrap();
        let provider = provider_id("proxy-providers", "flclash-1-cache");
        let names: BTreeSet<_> = (0..67).map(|id| format!("{id:064x}.yaml")).collect();
        let selected = names.last().unwrap().clone();
        for name in &names {
            fs::write(directory.join(name), b"cache").unwrap();
        }
        let index = BTreeMap::from([(provider.clone(), names)]);
        fs::write(home.path().join(INDEX), serde_json::to_vec(&index).unwrap()).unwrap();
        let active = BTreeMap::from([(provider, BTreeSet::from([selected.clone()]))]);
        let mut cache = ProviderCache::acquire(home.path()).unwrap();
        cache.settle(&active, BTreeMap::new());
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 3);
        assert!(directory.join(&selected).is_file());

        drop(cache);
        let mut next = ProviderCache::acquire(home.path()).unwrap();
        next.settle(&active, BTreeMap::new());
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        assert!(directory.join(selected).is_file());
    }
}
