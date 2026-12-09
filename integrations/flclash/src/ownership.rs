use std::path::Path;

pub fn schedule(home: &Path) {
    #[cfg(all(unix, not(any(target_os = "android", target_env = "ohos"))))]
    {
        use std::sync::atomic::{AtomicBool, Ordering};
        static PENDING: AtomicBool = AtomicBool::new(false);
        // SAFETY: `getuid` and `geteuid` are thread-safe process credential queries.
        let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
        if uid == 0 || euid != 0 || PENDING.swap(true, Ordering::AcqRel) {
            return;
        }
        let home = home.to_path_buf();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            let _ = tokio::task::spawn_blocking(move || reclaim(&home)).await;
            PENDING.store(false, Ordering::Release);
        });
    }
    #[cfg(not(all(unix, not(any(target_os = "android", target_env = "ohos")))))]
    let _ = home;
}

#[cfg(any(
    test,
    all(unix, not(any(target_os = "android", target_env = "ohos")))
))]
fn relative_normal_components<'a>(
    home: &Path,
    path: &'a Path,
) -> std::io::Result<Vec<&'a std::ffi::OsStr>> {
    use std::path::Component;
    let rel = path.strip_prefix(home).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Ownership path is outside the app-owned home",
        )
    })?;
    let mut parts = Vec::new();
    for component in rel.components() {
        match component {
            Component::Normal(part) => parts.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Ownership path escapes the app-owned home",
                ));
            }
        }
    }
    Ok(parts)
}

#[cfg(all(unix, not(any(target_os = "android", target_env = "ohos"))))]
mod unix_impl {
    use std::ffi::{CStr, CString};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    const DIR_OPEN_FLAGS: libc::c_int =
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    const ENTRY_OPEN_FLAGS: libc::c_int =
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;

    fn fstat_fd(fd: &OwnedFd) -> std::io::Result<libc::stat> {
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `fd` is a valid open descriptor and `st` points to writable `MaybeUninit<stat>`.
        if unsafe { libc::fstat(fd.as_raw_fd(), st.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `libc::fstat` returned 0, so `st` is fully initialized.
        Ok(unsafe { st.assume_init() })
    }

    fn open_verified_home(home: &Path, uid: libc::uid_t) -> std::io::Result<OwnedFd> {
        let c_home = CString::new(home.as_os_str().as_bytes())?;
        // SAFETY: `c_home` is NUL-terminated; `O_DIRECTORY | O_NOFOLLOW` rejects symlinks and non-dirs.
        let raw = unsafe { libc::open(c_home.as_ptr(), DIR_OPEN_FLAGS) };
        if raw < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `raw >= 0` is a newly opened descriptor owned solely by `fd`.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let st = fstat_fd(&fd)?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR || st.st_uid != uid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Ownership home must be a directory owned by the real user",
            ));
        }
        Ok(fd)
    }

    #[derive(Clone, Copy)]
    enum OpenScope {
        AnyEntry,
        DirectoryOnly,
    }

    fn openat_nofollow(dir: &OwnedFd, name: &CStr, scope: OpenScope) -> std::io::Result<OwnedFd> {
        let flags = match scope {
            OpenScope::DirectoryOnly => DIR_OPEN_FLAGS,
            OpenScope::AnyEntry => ENTRY_OPEN_FLAGS,
        };
        // SAFETY: `dir` is an open directory fd and `name` is a single NUL-terminated path component.
        let raw = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) };
        if raw < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `raw >= 0` is a newly opened descriptor owned solely by `OwnedFd`.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }

    fn reclaim_fd(
        fd: &OwnedFd,
        st: &libc::stat,
        uid: libc::uid_t,
        gid: libc::gid_t,
    ) -> std::io::Result<bool> {
        let fmt = st.st_mode & libc::S_IFMT;
        let is_dir = fmt == libc::S_IFDIR;
        let is_reg = fmt == libc::S_IFREG;
        if !(is_dir || (is_reg && st.st_nlink == 1)) {
            return Ok(false);
        }
        if st.st_uid != uid {
            // SAFETY: `fd` is a verified `O_NOFOLLOW` descriptor for an unlinked-safe file or dir inside `home`.
            if unsafe { libc::fchown(fd.as_raw_fd(), uid, gid) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(is_dir)
    }

    struct DirGuard(*mut libc::DIR);

    impl Drop for DirGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` came from `fdopendir` and has not been closed yet.
                unsafe {
                    libc::closedir(self.0);
                }
            }
        }
    }

    fn read_dir_names(dir_fd: &OwnedFd) -> std::io::Result<Vec<CString>> {
        // SAFETY: `fcntl(F_DUPFD_CLOEXEC)` duplicates a valid directory fd for `fdopendir` ownership.
        let dup_fd = unsafe { libc::fcntl(dir_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `dup_fd` is an open directory descriptor; on failure we close it explicitly.
        let dir = unsafe { libc::fdopendir(dup_fd) };
        if dir.is_null() {
            let err = std::io::Error::last_os_error();
            // SAFETY: `fdopendir` failed, so ownership of `dup_fd` remains with us.
            unsafe {
                libc::close(dup_fd);
            }
            return Err(err);
        }
        let _guard = DirGuard(dir);
        let mut names = Vec::new();
        loop {
            // SAFETY: `dir` is a valid open `DIR*` guarded by `_guard`, single-threaded here.
            let entry = unsafe { libc::readdir(dir) };
            if entry.is_null() {
                break;
            }
            // SAFETY: `entry` is non-null and `d_name` is a NUL-terminated buffer within `dirent`.
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            let bytes = name.to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            names.push(name.to_owned());
        }
        Ok(names)
    }

    pub fn reclaim(home: &Path) {
        // SAFETY: `getuid`, `getgid`, and `geteuid` are thread-safe credential queries.
        let (uid, gid, euid) = unsafe { (libc::getuid(), libc::getgid(), libc::geteuid()) };
        if uid == 0 || euid != 0 {
            return;
        }
        let Ok(home_fd) = open_verified_home(home, uid) else {
            return;
        };
        let mut directories = vec![home_fd];
        while let Some(dir_fd) = directories.pop() {
            let Ok(names) = read_dir_names(&dir_fd) else {
                continue;
            };
            for name in names {
                let Ok(child_fd) = openat_nofollow(&dir_fd, &name, OpenScope::AnyEntry) else {
                    continue;
                };
                let Ok(st) = fstat_fd(&child_fd) else {
                    continue;
                };
                if matches!(reclaim_fd(&child_fd, &st, uid, gid), Ok(true)) {
                    directories.push(child_fd);
                }
            }
        }
    }

    pub fn reclaim_path(home: &Path, path: &Path) -> std::io::Result<()> {
        // SAFETY: `getuid`, `getgid`, and `geteuid` are thread-safe credential queries.
        let (uid, gid, euid) = unsafe { (libc::getuid(), libc::getgid(), libc::geteuid()) };
        if uid == 0 || euid != 0 {
            return Ok(());
        }
        let components = super::relative_normal_components(home, path)?;
        let mut current = open_verified_home(home, uid)?;
        if components.is_empty() {
            return Ok(());
        }
        for (idx, part) in components.iter().enumerate() {
            let is_last = idx + 1 == components.len();
            let c_part = CString::new(part.as_bytes())?;
            let scope = if is_last {
                OpenScope::AnyEntry
            } else {
                OpenScope::DirectoryOnly
            };
            let next = openat_nofollow(&current, &c_part, scope)?;
            let st = fstat_fd(&next)?;
            let is_dir = reclaim_fd(&next, &st, uid, gid)?;
            if !is_last && !is_dir {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Ownership path traverses a non-directory entry",
                ));
            }
            current = next;
        }
        Ok(())
    }
}

#[cfg(all(unix, not(any(target_os = "android", target_env = "ohos"))))]
pub use unix_impl::{reclaim, reclaim_path};

#[cfg(not(all(unix, not(any(target_os = "android", target_env = "ohos")))))]
pub fn reclaim(_home: &Path) {}

#[cfg(not(all(unix, not(any(target_os = "android", target_env = "ohos")))))]
pub fn reclaim_path(_home: &Path, _path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::relative_normal_components;
    use std::ffi::OsStr;
    use std::path::Path;

    #[test]
    fn relative_components_reject_outside_or_parent_traversal() {
        let home = Path::new("/tmp/app-home");
        assert!(relative_normal_components(home, Path::new("/tmp/other")).is_err());
        assert!(relative_normal_components(home, Path::new("/tmp/app-home/../other")).is_err());
        assert_eq!(
            relative_normal_components(home, Path::new("/tmp/app-home/responses/file.json"))
                .unwrap(),
            vec![OsStr::new("responses"), OsStr::new("file.json")]
        );
        assert!(relative_normal_components(home, home)
            .unwrap()
            .is_empty());
    }
}
