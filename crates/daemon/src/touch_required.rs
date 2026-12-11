//! The persistent per-uid "touch required" marker.
//!
//! Once a uid has paired a Workspace device or enrolled a touch device, it
//! is marked, and the mark is never cleared by anything the user's own
//! control socket can do. A revoke or `touch.remove` leaves it set. While
//! the mark is set, the personal broker does not treat "no credentials" as
//! a first-time setup: pairing a device needs a touch of a local security
//! key, and a host-approved first `touch enrol` is refused. Without this, a
//! process running as the user could revoke every device (or remove every
//! key) and then pair or enrol a device of its own with no touch.
//!
//! `<state>/state/touch_required.json` (0600, written atomically) holds
//! `{"v": 1, "uids": [...], "incomplete": bool}` (a file without
//! `incomplete` is complete). A uid, once in the file, is never dropped by
//! the daemon.
//!
//! - Missing file (the first start with this marker, or a deleted file):
//!   start seeds it before the daemon serves, with every uid that has a
//!   touch credential and every owner of a Workspace device, revoked ones
//!   included.
//! - A seeding with a source it could not read (an unreadable touch store
//!   or devices file, an owner name it cannot resolve) still writes the
//!   uids it did find, with `incomplete: true`, and the marker is set for
//!   every uid for that run. Every start that finds an incomplete file
//!   seeds again and merges into it; only a clean seeding writes
//!   `incomplete: false`. A uid marked during such a run is written too.
//! - A complete file is the record: start does not seed it again.
//! - A file that cannot be read, is corrupt, or sits in an unsafe directory
//!   counts as set for every uid and is never written over (fix or delete
//!   it on the host).
//!
//! Host recovery (no IPC op clears it): with the daemon stopped, the host
//! user (root for the locked daemon) removes the uid from `uids` of a
//! complete file and keeps the file. That holds across restarts, whatever
//! credentials or revoked devices remain. Deleting the file does not clear
//! anything: the next start seeds it again.

use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

pub const FILE_NAME: &str = "touch_required.json";
const MAX_FILE_BYTES: u64 = 64 * 1024;

/// `<state_dir>/state/touch_required.json`.
pub fn path_in(state_dir: &Path) -> PathBuf {
    state_dir.join("state").join(FILE_NAME)
}

#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct File {
    v: u32,
    uids: BTreeSet<u32>,
    /// A seeding that could not read every source wrote it.
    #[serde(default)]
    incomplete: bool,
}

/// What is on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
enum OnDisk {
    /// No file yet: [`seed`] fills and writes it.
    Missing,
    /// A valid file; `incomplete` as it says.
    Valid { incomplete: bool },
    /// Unreadable, corrupt or in an unsafe dir: never written.
    Broken,
}

#[derive(Debug)]
struct State {
    uids: BTreeSet<u32>,
    disk: OnDisk,
    /// Why the marker counts as set for everyone this run (fail closed): a
    /// broken file, or a seeding that could not read every source.
    closed: Option<String>,
}

pub struct Marker {
    path: Option<PathBuf>,
    state: Mutex<State>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Marker {
    /// No file (tests that never restart); [`seed`] fills it.
    pub fn memory() -> Marker {
        Marker {
            path: None,
            state: Mutex::new(State {
                uids: BTreeSet::new(),
                disk: OnDisk::Missing,
                closed: None,
            }),
        }
    }

    /// Reads the file. A missing file means no uid is marked (until [`seed`]
    /// fills it). Anything else that is not a valid marker counts as set
    /// for everyone, and the second value says why (for the start record).
    pub fn open(path: PathBuf) -> (Marker, Option<String>) {
        let read = crate::lockdown::check_parent(&path)
            .map_err(|e| format!("touch-required dir unsafe: {e}"))
            .and_then(|()| read(&path).map_err(|e| format!("touch-required file unreadable: {e}")));
        let (state, why) = match read {
            Ok(None) => (
                State {
                    uids: BTreeSet::new(),
                    disk: OnDisk::Missing,
                    closed: None,
                },
                None,
            ),
            Ok(Some(f)) => (
                State {
                    uids: f.uids,
                    disk: OnDisk::Valid {
                        incomplete: f.incomplete,
                    },
                    closed: None,
                },
                None,
            ),
            Err(why) => (
                State {
                    uids: BTreeSet::new(),
                    disk: OnDisk::Broken,
                    closed: Some(why.clone()),
                },
                Some(why),
            ),
        };
        (
            Marker {
                path: Some(path),
                state: Mutex::new(state),
            },
            why,
        )
    }

    /// Whether `uid` is marked (or the marker cannot tell: then yes).
    pub fn is_set(&self, uid: u32) -> bool {
        let s = lock(&self.state);
        s.closed.is_some() || s.uids.contains(&uid)
    }

    /// Why the marker counts as set for everyone, if it does.
    pub fn closed(&self) -> Option<String> {
        lock(&self.state).closed.clone()
    }

    /// From now on the marker counts as set for everyone, for this run.
    fn fail_closed(&self, why: String) {
        lock(&self.state).closed.get_or_insert(why);
    }

    /// Marks `uid`, on disk before in memory. `Err`: not saved (the caller
    /// refuses what needed the mark). A broken file is never written (every
    /// uid counts as marked already). A uid marked while the marker is set
    /// for everyone after a failed seeding is still written to the file,
    /// which stays incomplete.
    pub fn set(&self, uid: u32) -> io::Result<()> {
        let mut s = lock(&self.state);
        let incomplete = match s.disk {
            OnDisk::Broken => return Ok(()),
            OnDisk::Valid { incomplete } => incomplete,
            // Not seeded: complete unless this run is set for everyone.
            OnDisk::Missing => s.closed.is_some(),
        };
        if s.uids.contains(&uid) && s.disk != OnDisk::Missing {
            return Ok(());
        }
        let mut next = s.uids.clone();
        next.insert(uid);
        self.save(&mut s, next, incomplete)
    }

    /// Writes `uids` with `incomplete` (none when broken) and takes them.
    fn save(&self, s: &mut State, uids: BTreeSet<u32>, incomplete: bool) -> io::Result<()> {
        if s.disk == OnDisk::Broken {
            return Ok(());
        }
        if let Some(p) = &self.path {
            write(p, &uids, incomplete)?;
        }
        s.uids = uids;
        s.disk = OnDisk::Valid { incomplete };
        Ok(())
    }
}

/// The file; `None` when there is none.
fn read(path: &Path) -> io::Result<Option<File>> {
    let f = match crate::vault::open_regular(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut b = Vec::new();
    f.take(MAX_FILE_BYTES + 1).read_to_end(&mut b)?;
    if b.len() as u64 > MAX_FILE_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "too large"));
    }
    let f: File = serde_json::from_slice(&b)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("corrupt: {e}")))?;
    if f.v != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown version {}", f.v),
        ));
    }
    Ok(Some(f))
}

fn write(file: &Path, uids: &BTreeSet<u32>, incomplete: bool) -> io::Result<()> {
    let dir = file
        .parent()
        .ok_or_else(|| io::Error::other("the touch-required file has no directory"))?;
    crate::fsx::create_private_dirs(dir)?;
    crate::lockdown::check_parent(file)?;
    let bytes = serde_json::to_vec(&File {
        v: 1,
        uids: uids.clone(),
        incomplete,
    })
    .map_err(io::Error::other)?;
    let tmp = dir.join(format!(".{FILE_NAME}.tmp"));
    let _ = std::fs::remove_file(&tmp);
    let staged = (|| {
        let mut f = crate::fsx::new_private_file(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, file)
    })();
    if let Err(e) = staged {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    crate::fsx::sync_dir(dir)
}

/// At start, before the daemon serves. A missing or incomplete file is
/// seeded: every uid with a touch credential and every owner of a
/// Workspace device (revoked ones included), merged into the uids it holds
/// (none is ever dropped). A clean seeding writes the file complete; one
/// with a source it could not read (an unreadable touch store or devices
/// file, an owner name it cannot resolve) writes what it found as
/// incomplete and leaves the marker set for everyone for this run. A
/// complete file is kept as it is (host recovery removes a uid there),
/// and a broken one stays set for everyone, unwritten. Unreadable sources
/// or a failed write also set it for everyone. Gives the reason then, for
/// the warning and the start record.
pub fn seed(
    marker: &Marker,
    touch: &crate::touch::TouchState,
    workspace: &crate::workspace::Workspace,
    directory: &dyn saiife_policy::Directory,
    own: (u32, &str),
) -> Option<String> {
    let mut why: Vec<String> = Vec::new();
    if touch.is_unreadable() {
        why.push("the touch credentials cannot be read".into());
    }
    if workspace.locked() {
        why.push("the Workspace devices cannot be read".into());
    }
    let disk = lock(&marker.state).disk.clone();
    let seeding = matches!(disk, OnDisk::Missing | OnDisk::Valid { incomplete: true });
    if seeding {
        let mut found: BTreeSet<u32> = touch.all().iter().map(|c| c.owner_uid).collect();
        for d in workspace.devices() {
            if d.owner_user == own.1 && !own.1.is_empty() {
                found.insert(own.0);
                continue;
            }
            match directory.user(&d.owner_user) {
                Some(u) => {
                    found.insert(u.uid);
                }
                None => why.push(format!(
                    "the owner {:?} of device {:?} cannot be resolved (as root, with the \
                     daemon stopped, remove or fix that stale owner entry in {}, or fix the \
                     user lookup)",
                    d.owner_user,
                    d.id,
                    crate::workspace::DEVICES_FILE
                )),
            }
        }
        // Merged, never replaced: a uid the file holds stays. A seeding
        // that missed a source says so in the file, and the next start
        // seeds again.
        let mut s = lock(&marker.state);
        let mut next = s.uids.clone();
        next.extend(found);
        if let Err(e) = marker.save(&mut s, next, !why.is_empty()) {
            why.push(format!("cannot save the touch-required marker: {e}"));
        }
    }
    if let Some(c) = marker.closed() {
        why.push(c);
    }
    if why.is_empty() {
        return None;
    }
    let why = format!(
        "touch required for every user (fail closed): {}",
        why.join("; ")
    );
    marker.fail_closed(why.clone());
    Some(why)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn tmp() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn set_survives_reopen() {
        let d = tmp();
        let (m, why) = Marker::open(path_in(d.path()));
        assert!(why.is_none());
        assert!(!m.is_set(1000));
        m.set(1000).unwrap();
        assert!(m.is_set(1000));
        assert!(!m.is_set(1001));
        let (m, why) = Marker::open(path_in(d.path()));
        assert!(why.is_none(), "{why:?}");
        assert!(m.is_set(1000));
        assert!(!m.is_set(1001));
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path_in(d.path()))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn corrupt_or_unreadable_file_is_set_for_everyone_and_kept() {
        let d = tmp();
        let p = path_in(d.path());
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        for bad in [&b"{not json"[..], br#"{"v":2,"uids":[]}"#] {
            std::fs::write(&p, bad).unwrap();
            let (m, why) = Marker::open(p.clone());
            assert!(why.is_some());
            assert!(m.is_set(1000) && m.is_set(4242));
            m.set(7).unwrap();
            assert_eq!(std::fs::read(&p).unwrap(), bad, "never overwritten");
        }
        // A directory in place of the file: unreadable.
        std::fs::remove_file(&p).unwrap();
        std::fs::create_dir(&p).unwrap();
        let (m, why) = Marker::open(p.clone());
        assert!(why.is_some());
        assert!(m.is_set(1));
    }

    #[test]
    fn failed_write_does_not_mark() {
        use std::os::unix::fs::PermissionsExt;
        if rustix::process::geteuid().as_raw() == 0 {
            return; // root writes through a read-only directory
        }
        let d = tmp();
        let p = path_in(d.path());
        let dir = p.parent().unwrap().to_path_buf();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let (m, _) = Marker::open(p.clone());
        let r = m.set(1000);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(r.is_err());
        assert!(!m.is_set(1000));
    }

    fn on_disk(p: &Path) -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
    }

    #[test]
    fn set_on_an_incomplete_file_keeps_it_incomplete() {
        let d = tmp();
        let p = path_in(d.path());
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, br#"{"v":1,"uids":[1],"incomplete":true}"#).unwrap();
        let (m, why) = Marker::open(p.clone());
        assert!(why.is_none(), "{why:?}");
        m.set(2).unwrap();
        let f = on_disk(&p);
        assert_eq!(f["uids"], serde_json::json!([1, 2]));
        assert_eq!(f["incomplete"], true);
    }

    #[test]
    fn a_file_without_incomplete_is_complete() {
        let d = tmp();
        let p = path_in(d.path());
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, br#"{"v":1,"uids":[1]}"#).unwrap();
        let (m, why) = Marker::open(p.clone());
        assert!(why.is_none(), "{why:?}");
        assert!(m.is_set(1) && !m.is_set(2));
        m.set(2).unwrap();
        let f = on_disk(&p);
        assert_eq!(f["uids"], serde_json::json!([1, 2]));
        assert_eq!(f["incomplete"], false);
    }
}
