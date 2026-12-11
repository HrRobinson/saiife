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
//! `{"v": 1, "uids": [...]}`. A file that cannot be read, is corrupt, or
//! sits in an unsafe directory counts as set for every uid (fail closed),
//! as does a seeding that failed at start (which writes no file, so the
//! next start seeds again); a broken file is never written
//! over (it must be fixed or deleted on the host). When the file does not
//! exist (the first start with this marker, or a deleted file), the daemon
//! seeds it at start, before it serves: every uid that has a touch
//! credential and every owner of a Workspace device, revoked ones
//! included. An existing file is the record and is not seeded again.
//!
//! Host recovery (no IPC op clears it): with the daemon stopped, the host
//! user (root for the locked daemon) removes the uid from `uids` and keeps
//! the file. That holds across restarts, whatever credentials or revoked
//! devices remain. Deleting the file does not clear anything: the next
//! start seeds it again.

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
}

#[derive(Debug, Default)]
struct State {
    uids: BTreeSet<u32>,
    /// Why the marker counts as set for everyone (fail closed).
    closed: Option<String>,
    /// The file did not exist at open: [`seed`] fills and writes it.
    missing: bool,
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
                missing: true,
                ..State::default()
            }),
        }
    }

    /// Reads the file. A missing file means no uid is marked (until [`seed`]
    /// fills it). Anything else
    /// that is not a valid marker counts as set for everyone, and the second
    /// value says why (for the start record).
    pub fn open(path: PathBuf) -> (Marker, Option<String>) {
        let read = crate::lockdown::check_parent(&path)
            .map_err(|e| format!("touch-required dir unsafe: {e}"))
            .and_then(|()| read(&path).map_err(|e| format!("touch-required file unreadable: {e}")));
        let (state, why) = match read {
            Ok(found) => (
                State {
                    missing: found.is_none(),
                    uids: found.unwrap_or_default(),
                    closed: None,
                },
                None,
            ),
            Err(why) => (
                State {
                    uids: BTreeSet::new(),
                    closed: Some(why.clone()),
                    missing: false,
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

    /// From now on the marker counts as set for everyone (it is never
    /// written again while this daemon runs, so a broken file is never
    /// overwritten).
    pub fn fail_closed(&self, why: String) {
        lock(&self.state).closed.get_or_insert(why);
    }

    /// Marks `uid`, on disk before in memory. `Err`: not saved (the caller
    /// refuses what needed the mark). With the marker closed, every uid
    /// counts as marked already and nothing is written.
    pub fn set(&self, uid: u32) -> io::Result<()> {
        self.set_all(std::iter::once(uid))
    }

    /// [`Marker::set`] for several uids with one write.
    pub fn set_all(&self, uids: impl IntoIterator<Item = u32>) -> io::Result<()> {
        let mut s = lock(&self.state);
        if s.closed.is_some() {
            return Ok(());
        }
        let mut next = s.uids.clone();
        next.extend(uids);
        if next == s.uids && !s.missing {
            return Ok(());
        }
        if let Some(p) = &self.path {
            write(p, &next)?;
        }
        s.uids = next;
        s.missing = false;
        Ok(())
    }

    /// Whether the file did not exist yet (seeding still to do).
    fn missing(&self) -> bool {
        lock(&self.state).missing
    }
}

/// The marked uids; `None` when there is no file.
fn read(path: &Path) -> io::Result<Option<BTreeSet<u32>>> {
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
    Ok(Some(f.uids))
}

fn write(file: &Path, uids: &BTreeSet<u32>) -> io::Result<()> {
    let dir = file
        .parent()
        .ok_or_else(|| io::Error::other("the touch-required file has no directory"))?;
    crate::fsx::create_private_dirs(dir)?;
    crate::lockdown::check_parent(file)?;
    let bytes = serde_json::to_vec(&File {
        v: 1,
        uids: uids.clone(),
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

/// At start. When the marker file did not exist, seeds and writes it:
/// every uid with a touch credential and every owner of a Workspace device
/// (revoked ones included). An existing file is kept as it is (host
/// recovery removes a uid there), and a broken one stays set for everyone.
/// An unreadable touch store or devices file, an owner name that cannot be
/// resolved while seeding, or a failed write makes the marker set for
/// everyone; a seeding with any such failure writes nothing, so the file
/// stays missing and the next start seeds again. Gives the reason then,
/// for the warning and the start record.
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
    let seeding = marker.missing();
    let mut uids: BTreeSet<u32> = BTreeSet::new();
    if seeding {
        uids.extend(touch.all().iter().map(|c| c.owner_uid));
    }
    for d in workspace.devices().into_iter().filter(|_| seeding) {
        if d.owner_user == own.1 && !own.1.is_empty() {
            uids.insert(own.0);
            continue;
        }
        match directory.user(&d.owner_user) {
            Some(u) => {
                uids.insert(u.uid);
            }
            None => why.push(format!(
                "the owner {:?} of device {:?} cannot be resolved (as root, with the daemon \
                 stopped, remove or fix that stale owner entry in {}, or fix the user lookup)",
                d.owner_user,
                d.id,
                crate::workspace::DEVICES_FILE
            )),
        }
    }
    // Only a seeding whose every source could be read is written: a
    // partial one would be taken as the record by the next start, and a uid
    // it missed would stay unmarked for good. On any failure nothing is
    // written (the file stays missing, so the next start seeds again) and
    // the marker is set for everyone below.
    if seeding && why.is_empty() {
        if let Err(e) = marker.set_all(uids) {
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
}
