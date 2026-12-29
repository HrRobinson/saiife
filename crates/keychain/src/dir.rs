//! The debug-only test seam: one 0600 file per item in a 0700 dir.
//!
//! Selected by `SAIIFE_TEST_KEYCHAIN=<dir>` in debug builds (see
//! [`crate::from_env`]). It is not compiled into release builds.

use crate::{ItemId, Keychain, KeychainError};
#[cfg(unix)]
use std::fs::Permissions;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{ErrorKind, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// A [`Keychain`] kept as files: `<dir>/<service>.<account>`, mode 0600, in
/// a 0700 dir. Symlinked items and a symlinked dir are refused. While the
/// file `<dir>/.locked` exists, every call fails as locked.
#[derive(Debug)]
pub struct DirKeychain {
    dir: PathBuf,
}

impl DirKeychain {
    /// Open `dir`. A missing dir is created with mode 0700. An existing dir
    /// must be owned by the euid and be either already 0700 or empty (an
    /// empty one of our own is tightened to 0700); anything else is refused,
    /// so a dir that isn't ours is never chmodded.
    pub fn new(dir: impl Into<PathBuf>) -> Result<Self, KeychainError> {
        let dir = dir.into();
        let unavailable = |what: &str| {
            KeychainError::Unavailable(format!("test keychain {}: {what}", dir.display()))
        };
        match fs::symlink_metadata(&dir) {
            Ok(m) if m.file_type().is_symlink() => return Err(unavailable("is a symlink")),
            Ok(m) if !m.is_dir() => return Err(unavailable("is not a directory")),
            // Windows: a test dir's ACL is the temp dir's. This seam is debug-only and
            // holds test bytes; the real backend is Credential Manager.
            #[cfg(windows)]
            Ok(_) => {}
            #[cfg(unix)]
            Ok(m) => {
                let euid = rustix::process::geteuid().as_raw();
                if m.uid() != euid {
                    return Err(unavailable(&format!(
                        "is owned by uid {}, not {euid}",
                        m.uid()
                    )));
                }
                let mode = m.permissions().mode() & 0o7777;
                if mode != 0o700 {
                    let empty = fs::read_dir(&dir)
                        .map_err(|e| unavailable(&e.to_string()))?
                        .next()
                        .is_none();
                    if !empty {
                        return Err(unavailable(&format!(
                            "has mode {mode:04o} and is not empty (want 0700)"
                        )));
                    }
                    fs::set_permissions(&dir, Permissions::from_mode(0o700))
                        .map_err(|e| unavailable(&e.to_string()))?;
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let mut b = DirBuilder::new();
                b.recursive(true);
                #[cfg(unix)]
                b.mode(0o700);
                b.create(&dir).map_err(|e| unavailable(&e.to_string()))?;
                // We just made it, so pin the mode against the umask.
                #[cfg(unix)]
                fs::set_permissions(&dir, Permissions::from_mode(0o700))
                    .map_err(|e| unavailable(&e.to_string()))?;
            }
            Err(e) => return Err(unavailable(&e.to_string())),
        }
        Ok(Self { dir })
    }

    fn check_unlocked(&self) -> Result<(), KeychainError> {
        if self.dir.join(".locked").exists() {
            return Err(KeychainError::Locked("the test keychain is locked".into()));
        }
        Ok(())
    }

    fn item(&self, id: &ItemId) -> PathBuf {
        self.dir.join(format!("{}.{}", id.service, id.account))
    }

    /// `true` when the item exists as a plain file; an error for a symlink
    /// or anything else that is not a regular file.
    fn present(path: &Path) -> Result<bool, KeychainError> {
        match fs::symlink_metadata(path) {
            Ok(m) if m.file_type().is_symlink() => Err(other(path, "is a symlink")),
            Ok(m) if !m.is_file() => Err(other(path, "is not a regular file")),
            Ok(_) => Ok(true),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(other(path, &e.to_string())),
        }
    }
}

fn other(path: &Path, what: &str) -> KeychainError {
    KeychainError::Other(format!("test keychain item {}: {what}", path.display()))
}

impl Keychain for DirKeychain {
    fn get(&self, id: &ItemId) -> Result<Option<Zeroizing<Vec<u8>>>, KeychainError> {
        self.check_unlocked()?;
        let path = self.item(id);
        if !Self::present(&path)? {
            return Ok(None);
        }
        match fs::read(&path) {
            Ok(b) => Ok(Some(Zeroizing::new(b))),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(other(&path, &e.to_string())),
        }
    }

    fn set(&self, id: &ItemId, _label: &str, secret: &[u8]) -> Result<(), KeychainError> {
        self.check_unlocked()?;
        let path = self.item(id);
        Self::present(&path)?;
        let tmp = self.dir.join(format!(".{}.{}.tmp", id.service, id.account));
        let _ = fs::remove_file(&tmp);
        let write = || -> std::io::Result<()> {
            let mut o = OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            o.mode(0o600);
            let mut f = o.open(&tmp)?;
            #[cfg(unix)]
            f.set_permissions(Permissions::from_mode(0o600))?;
            f.write_all(secret)?;
            f.sync_all()?;
            fs::rename(&tmp, &path)
        };
        write().map_err(|e| {
            let _ = fs::remove_file(&tmp);
            other(&path, &e.to_string())
        })
    }

    fn delete(&self, id: &ItemId) -> Result<bool, KeychainError> {
        self.check_unlocked()?;
        let path = self.item(id);
        if !Self::present(&path)? {
            return Ok(false);
        }
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(other(&path, &e.to_string())),
        }
    }

    fn backend(&self) -> &'static str {
        "dir"
    }
}
