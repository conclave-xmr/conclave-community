use std::fs::{File, OpenOptions};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use fd_lock::{RwLock, RwLockWriteGuard};

use crate::error::StoreError;

/// Advisory OS file lock handle preventing concurrent `conclave` processes from mutating the same directory.
#[derive(Debug)]
pub struct ProcessLock {
    path: PathBuf,
    inner: RwLock<File>,
}

/// Active exclusive lock guard; dropping this guard releases the underlying OS file lock.
#[derive(Debug)]
#[must_use = "if unused the process lock will immediately unlock"]
pub struct ProcessLockGuard<'a> {
    _guard: RwLockWriteGuard<'a, File>,
}

impl ProcessLock {
    /// Opens (or creates with `0600` permissions on Unix) the lock file at `path`.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            inner: RwLock::new(file),
        })
    }

    /// Returns the filesystem path of the lock file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Attempts to acquire an exclusive non-blocking lock on the opened file.
    ///
    /// Returns [`StoreError::LockBusy`] if another handle or process currently holds the lock.
    pub fn try_lock_exclusive(&mut self) -> Result<ProcessLockGuard<'_>, StoreError> {
        match self.inner.try_write() {
            Ok(guard) => Ok(ProcessLockGuard { _guard: guard }),
            Err(err) if err.kind() == ErrorKind::WouldBlock => Err(StoreError::LockBusy {
                path: self.path.clone(),
            }),
            Err(err) => Err(StoreError::Io(err)),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn exclusive_process_lock_blocks_second_holder_until_dropped() {
        let tmp = tempfile::tempdir().unwrap();
        let lock_path = tmp.path().join("vault.lock");
        let mut lock1 = ProcessLock::open(&lock_path).unwrap();
        let mut lock2 = ProcessLock::open(&lock_path).unwrap();
        assert_eq!(lock1.path(), lock_path.as_path());
        let guard = lock1.try_lock_exclusive().unwrap();
        assert!(matches!(
            lock2.try_lock_exclusive(),
            Err(StoreError::LockBusy { .. })
        ));
        drop(guard);
        assert!(lock2.try_lock_exclusive().is_ok());
    }
}
