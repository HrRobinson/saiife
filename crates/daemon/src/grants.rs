//! One-use command grants (spec §6.10.4): approving a command request
//! (`[guard] ask`) leaves a grant keyed by SHA-256(uid, agent, project,
//! tool, input, raw_sha256); the next hook call with exactly that key uses
//! it up and is allowed once.
//!
//! The grant is kept in a **slot**: [`slot_key`] binds that call key to
//! the folder the call was asked in (the record's `project`, the cwd) and
//! its agent session, so the same command from another folder or another
//! session finds no grant. The request still stores the call key; the
//! daemon derives the slot from the request (insert, revoke) and from the
//! hook's fields (`grant.consume`).
//!
//! The **daemon** computes the key, from the peer uid and what the hook
//! sends (`grant.consume`, `approval.create`): the record's `agent`, `tool`
//! and `input`, the canonical project root, and `raw_sha256`, the SHA-256
//! of the exact command judged (never its text). A client never names a
//! key. `raw_sha256` binds the grant to the exact command; the hook also
//! offers approval only when the record's `input` is that command whole
//! (nothing masked or cut), so what the approver saw is what runs.
//!
//! Grants live in memory and in `<state>/state/grants.json` (0600, written
//! atomically; the dir is checked like lockdown's: ours, not group- or
//! world-writable), so a restart keeps them. Expired grants are dropped on
//! load and at every consume. An unreadable file is no grants (fail
//! closed: the command needs approval again).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const FILE_NAME: &str = "grants.json";
/// Far more than 20 pending requests per uid can ever leave.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// `<state_dir>/state/grants.json`.
pub fn path_in(state_dir: &Path) -> PathBuf {
    state_dir.join("state").join(FILE_NAME)
}

/// SHA-256 over `uid` (4 bytes, big-endian), `agent`, `project`, `tool`,
/// `input` (UTF-8) and `raw_sha256` (32 bytes), each prefixed by its length
/// as a u32 big-endian, in that order.
pub fn grant_key(
    uid: u32,
    agent: &str,
    project: &str,
    tool: &str,
    input: &str,
    raw_sha256: &[u8; 32],
) -> [u8; 32] {
    key_of(&uid.to_be_bytes(), agent, project, tool, input, raw_sha256)
}

/// [`grant_key`] for a Windows caller: bound to its SID, as every elevated admin shares
/// uid 0 and any two SIDs may share a label.
pub fn grant_key_for_sid(
    sid: &str,
    agent: &str,
    project: &str,
    tool: &str,
    input: &str,
    raw_sha256: &[u8; 32],
) -> [u8; 32] {
    key_of(sid.as_bytes(), agent, project, tool, input, raw_sha256)
}

fn key_of(
    who: &[u8],
    agent: &str,
    project: &str,
    tool: &str,
    input: &str,
    raw_sha256: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    for part in [
        who,
        agent.as_bytes(),
        project.as_bytes(),
        tool.as_bytes(),
        input.as_bytes(),
        &raw_sha256[..],
    ] {
        // Every part is far below 4 GiB (records are at most 64 KiB).
        h.update((part.len() as u32).to_be_bytes());
        h.update(part);
    }
    h.finalize().into()
}

/// Domain of [`slot_key`]: a slot key is never a call key.
const SLOT_DOMAIN: &[u8] = b"saiife-grant-slot-v1";

/// The slot a grant is kept in: the call key bound to the folder the call
/// was asked in (the record's `project`, the cwd) and its agent session.
/// SHA-256 over `"saiife-grant-slot-v1"`, `call_key`, the cwd prefixed by
/// its length (u32 big-endian), then `0x00` for no session or `0x01`, the
/// session's length (u32 big-endian) and the session.
pub fn slot_key(call_key: &[u8; 32], cwd: &str, session: Option<&str>) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(SLOT_DOMAIN);
    h.update(call_key);
    // Every part is far below 4 GiB (records are at most 64 KiB).
    h.update((cwd.len() as u32).to_be_bytes());
    h.update(cwd.as_bytes());
    match session {
        None => h.update([0u8]),
        Some(s) => {
            h.update([1u8]);
            h.update((s.len() as u32).to_be_bytes());
            h.update(s.as_bytes());
        }
    }
    h.finalize().into()
}

/// Lowercase hex, as the key is stored (`grant_key` of a request).
pub fn hex(key: &[u8; 32]) -> String {
    key.iter().map(|b| format!("{b:02x}")).collect()
}

/// [`hex`] read back.
pub fn unhex(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Grant {
    approval: u64,
    /// Unix seconds; the grant is good while `now < expires`.
    expires: u64,
    /// The Workspace device whose approval left the grant: revoking it
    /// drops the grant ([`Grants::revoke_device`]).
    device: Option<std::sync::Arc<str>>,
}

#[derive(Serialize, Deserialize)]
struct FileGrant {
    key: String,
    approval: u64,
    expires: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct File {
    v: u32,
    grants: Vec<FileGrant>,
}

/// The grants in memory and (unless [`Grants::memory`]) on disk.
pub struct Grants {
    path: Option<PathBuf>,
    /// Held across a change and its write: file and memory move together.
    cur: Mutex<HashMap<[u8; 32], Grant>>,
    /// Every `consume`, granted or not (for tests and `status`).
    consumes: AtomicU64,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl Grants {
    /// No file: tests that never restart.
    pub fn memory() -> Grants {
        Grants {
            path: None,
            cur: Mutex::new(HashMap::new()),
            consumes: AtomicU64::new(0),
        }
    }

    /// Reads the file, dropping grants expired at `now`. Missing is none;
    /// an unreadable file or an unsafe dir is none too, and the second
    /// value says why (for a stderr line and the start record).
    pub fn open(path: PathBuf, now: SystemTime) -> (Grants, Option<String>) {
        let (cur, why) = match crate::lockdown::check_parent(&path).and_then(|()| read(&path)) {
            Ok(mut m) => {
                let t = secs(now);
                m.retain(|_, g| g.expires > t);
                (m, None)
            }
            Err(e) => (HashMap::new(), Some(format!("grants file unusable: {e}"))),
        };
        (
            Grants {
                path: Some(path),
                cur: Mutex::new(cur),
                consumes: AtomicU64::new(0),
            },
            why,
        )
    }

    /// Keep a grant for `key` from approval `approval` until `expires`. A
    /// grant already there for the key is replaced. `Err`: it could not be
    /// saved, and it is not kept.
    pub fn insert(&self, key: [u8; 32], approval: u64, expires: SystemTime) -> io::Result<()> {
        self.insert_by(key, approval, expires, None)
    }

    /// [`Grants::insert`] for an approval that Workspace device `device`
    /// gave: revoking that device drops the grant.
    pub fn insert_by(
        &self,
        key: [u8; 32],
        approval: u64,
        expires: SystemTime,
        device: Option<&str>,
    ) -> io::Result<()> {
        let mut cur = lock(&self.cur);
        let mut next = cur.clone();
        next.insert(
            key,
            Grant {
                approval,
                expires: secs(expires),
                device: device.map(Into::into),
            },
        );
        self.save(&next)?;
        *cur = next;
        Ok(())
    }

    /// Use up the grant for `key` if one is good at `now`: its approval
    /// id. Expired grants are dropped on the way. `Err`: the use could not
    /// be saved; the grant is gone from memory all the same and the call
    /// is not allowed (a grant is good for one tool call; that call's other
    /// hook run gets the same answer once, `crate::hook_calls`).
    pub fn consume(&self, key: &[u8; 32], now: SystemTime) -> io::Result<Option<u64>> {
        self.consumes.fetch_add(1, Ordering::Relaxed);
        let t = secs(now);
        let mut cur = lock(&self.cur);
        let before = cur.len();
        cur.retain(|_, g| g.expires > t);
        let hit = cur.remove(key);
        if hit.is_none() && cur.len() == before {
            return Ok(None);
        }
        self.save(&cur)?;
        Ok(hit.map(|g| g.approval))
    }

    /// Drop the grant for `key`, if any (an interrupted approval). `Err`:
    /// the removal could not be saved; it is gone from memory all the same.
    pub fn revoke(&self, key: &[u8; 32]) -> io::Result<()> {
        let mut cur = lock(&self.cur);
        if cur.remove(key).is_none() {
            return Ok(());
        }
        self.save(&cur)
    }

    /// Drop every grant that an approval of Workspace device `device` left
    /// (the device is revoked): the approval ids dropped, in order. `Err`:
    /// the removal could not be saved (a restart could load them again);
    /// they are gone from memory all the same, with the ids.
    pub fn revoke_device(&self, device: &str) -> (Vec<u64>, io::Result<()>) {
        self.drop_devices(&|d| d == device)
    }

    /// Drop every grant whose approving device `revoked` says is revoked
    /// (at start: a revoke whose drop could not be saved holds across the
    /// restart). As [`Grants::revoke_device`].
    pub fn drop_devices(&self, revoked: &dyn Fn(&str) -> bool) -> (Vec<u64>, io::Result<()>) {
        let gone_one = |g: &Grant| g.device.as_deref().is_some_and(revoked);
        let mut cur = lock(&self.cur);
        let mut gone: Vec<u64> = cur
            .values()
            .filter(|g| gone_one(g))
            .map(|g| g.approval)
            .collect();
        if gone.is_empty() {
            return (gone, Ok(()));
        }
        gone.sort_unstable();
        cur.retain(|_, g| !gone_one(g));
        let saved = self.save(&cur);
        (gone, saved)
    }

    /// Drop every grant (lockdown coming on). When the empty set cannot be
    /// saved the file is removed instead (a missing file is no grants).
    /// `Err`: neither worked, so a restart could load the old grants;
    /// memory is emptied all the same, so no grant is usable while the
    /// daemon runs.
    pub fn clear(&self) -> io::Result<()> {
        let mut cur = lock(&self.cur);
        cur.clear();
        let Err(saved) = self.save(&cur) else {
            return Ok(());
        };
        let Some(p) = &self.path else {
            return Err(saved);
        };
        match std::fs::remove_file(p) {
            Ok(()) => {
                if let Some(dir) = p.parent() {
                    let _ = crate::fsx::sync_dir(dir);
                }
                Ok(())
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io::Error::new(
                e.kind(),
                format!("{saved}; removing the file failed too: {e}"),
            )),
        }
    }

    /// How many `consume` calls were made since start.
    pub fn consume_count(&self) -> u64 {
        self.consumes.load(Ordering::Relaxed)
    }

    /// The grants held now (expired ones included until the next consume).
    pub fn len(&self) -> usize {
        lock(&self.cur).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn save(&self, m: &HashMap<[u8; 32], Grant>) -> io::Result<()> {
        match &self.path {
            None => Ok(()),
            Some(p) => write(p, m),
        }
    }
}

fn read(path: &Path) -> io::Result<HashMap<[u8; 32], Grant>> {
    let f = match crate::vault::open_regular(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(e) => return Err(e),
    };
    let mut b = Vec::new();
    f.take(MAX_FILE_BYTES + 1).read_to_end(&mut b)?;
    if b.len() as u64 > MAX_FILE_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "too large"));
    }
    let file: File = serde_json::from_slice(&b)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("corrupt: {e}")))?;
    if file.v != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown version {}", file.v),
        ));
    }
    let mut out = HashMap::new();
    for g in file.grants {
        let key = unhex(&g.key)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "corrupt: a bad key"))?;
        out.insert(
            key,
            Grant {
                approval: g.approval,
                expires: g.expires,
                device: g.device.map(Into::into),
            },
        );
    }
    Ok(out)
}

fn write(file: &Path, m: &HashMap<[u8; 32], Grant>) -> io::Result<()> {
    let dir = file
        .parent()
        .ok_or_else(|| io::Error::other("the grants file has no directory"))?;
    crate::vault::check_dir(dir, true)?;
    let mut grants: Vec<FileGrant> = m
        .iter()
        .map(|(k, g)| FileGrant {
            key: hex(k),
            approval: g.approval,
            expires: g.expires,
            device: g.device.as_deref().map(str::to_string),
        })
        .collect();
    grants.sort_by_key(|g| g.approval);
    let bytes = serde_json::to_vec(&File { v: 1, grants }).map_err(io::Error::other)?;
    let tmp = dir.join(format!(".{FILE_NAME}.tmp"));
    let _ = std::fs::remove_file(&tmp);
    let staged = (|| {
        let mut f = crate::fsx::new_private_file(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, file)
    })();
    if let Err(e) = staged {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    crate::fsx::sync_dir(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const UID: u32 = 1001;
    const CMD: &str = "git push --force origin main";

    fn t0() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    fn raw(input: &str) -> [u8; 32] {
        Sha256::digest(input.as_bytes()).into()
    }

    fn key(uid: u32, input: &str) -> [u8; 32] {
        grant_key(uid, "claude", "/srv/p", "Bash", input, &raw(input))
    }

    fn ttl() -> Duration {
        saiife_policy::ApprovalCfg::default().grant_ttl
    }

    #[test]
    fn grant_used_once() {
        let g = Grants::memory();
        g.insert(key(UID, CMD), 42, t0() + ttl()).unwrap();
        assert_eq!(g.consume(&key(UID, CMD), t0()).unwrap(), Some(42));
        assert_eq!(g.consume(&key(UID, CMD), t0()).unwrap(), None);
        assert_eq!(g.consume_count(), 2);
    }

    #[test]
    fn grant_other_uid_no_match() {
        let g = Grants::memory();
        g.insert(key(UID, CMD), 42, t0() + ttl()).unwrap();
        assert_ne!(key(UID, CMD), key(UID + 1, CMD));
        assert_eq!(g.consume(&key(UID + 1, CMD), t0()).unwrap(), None);
        // Still there for its own uid.
        assert_eq!(g.consume(&key(UID, CMD), t0()).unwrap(), Some(42));
    }

    #[test]
    fn grant_trailing_space_is_other_key() {
        let g = Grants::memory();
        g.insert(key(UID, CMD), 42, t0() + ttl()).unwrap();
        let spaced = format!("{CMD} ");
        assert_ne!(key(UID, CMD), key(UID, &spaced));
        assert_eq!(g.consume(&key(UID, &spaced), t0()).unwrap(), None);
        assert_eq!(g.consume(&key(UID, CMD), t0()).unwrap(), Some(42));
    }

    #[test]
    fn fields_are_length_prefixed() {
        // Moving a byte from one field to the next changes the key.
        let a = grant_key(UID, "ab", "c", "Bash", CMD, &raw(CMD));
        let b = grant_key(UID, "a", "bc", "Bash", CMD, &raw(CMD));
        assert_ne!(a, b);
        // The same shown input, another exact command: another key.
        let c = grant_key(UID, "claude", "/srv/p", "Bash", CMD, &raw("other"));
        assert_ne!(key(UID, CMD), c);
        // The spec's layout, spelled out.
        let mut h = Sha256::new();
        for part in [
            &UID.to_be_bytes()[..],
            b"claude",
            b"/srv/p",
            b"Bash",
            CMD.as_bytes(),
            &raw(CMD)[..],
        ] {
            h.update((part.len() as u32).to_be_bytes());
            h.update(part);
        }
        let want: [u8; 32] = h.finalize().into();
        assert_eq!(key(UID, CMD), want);
        assert_eq!(unhex(&hex(&want)), Some(want));
    }

    #[test]
    fn slot_key_separates_cwd_and_session() {
        let k = key(UID, CMD);
        // A folder below is another slot.
        assert_ne!(slot_key(&k, "/p", None), slot_key(&k, "/p/sub", None));
        // No session is not the empty session.
        assert_ne!(slot_key(&k, "/p", None), slot_key(&k, "/p", Some("")));
        // The cwd is length-prefixed: a byte cannot move into the session.
        assert_ne!(slot_key(&k, "ab", None), slot_key(&k, "a", Some("b")));
        // Another call key: another slot.
        assert_ne!(
            slot_key(&k, "/p", Some("s1")),
            slot_key(&key(UID + 1, CMD), "/p", Some("s1"))
        );
        // Stable: grants on disk must keep matching across versions.
        assert_eq!(
            hex(&slot_key(&[7; 32], "/p", Some("s1"))),
            "1be92760a47c64f32dc4ac7f3bc665fdc0b6e8b2971b0e2107c4a0528e18ff9e"
        );
    }

    #[test]
    fn revoke_drops_the_grant() {
        let d = crate::fsx::TestDir::new();
        let p = path_in(d.path());
        let (g, _) = Grants::open(p.clone(), t0());
        g.insert(key(UID, CMD), 42, t0() + ttl()).unwrap();
        g.revoke(&key(UID, CMD)).unwrap();
        assert!(g.is_empty());
        assert!(Grants::open(p, t0()).0.is_empty());
    }

    /// Revoking a device drops the grants its approvals left, and only
    /// those, on disk too.
    #[test]
    fn revoking_a_device_drops_its_grants() {
        let d = crate::fsx::TestDir::new();
        let p = path_in(d.path());
        let (g, _) = Grants::open(p.clone(), t0());
        g.insert_by(key(UID, CMD), 42, t0() + ttl(), Some("phone-p"))
            .unwrap();
        g.insert_by(key(UID, "ls"), 43, t0() + ttl(), Some("phone-q"))
            .unwrap();
        g.insert_by(key(UID, "rm x"), 44, t0() + ttl(), Some("phone-p"))
            .unwrap();
        g.insert(key(UID, "pwd"), 45, t0() + ttl()).unwrap();
        drop(g);
        let (g, _) = Grants::open(p.clone(), t0());
        let (gone, saved) = g.revoke_device("phone-p");
        saved.unwrap();
        assert_eq!(gone, vec![42, 44]);
        assert_eq!(g.consume(&key(UID, CMD), t0()).unwrap(), None);
        let (g, _) = Grants::open(p, t0());
        assert_eq!(g.len(), 2);
        assert_eq!(g.consume(&key(UID, "rm x"), t0()).unwrap(), None);
        assert_eq!(g.consume(&key(UID, "ls"), t0()).unwrap(), Some(43));
        assert_eq!(g.consume(&key(UID, "pwd"), t0()).unwrap(), Some(45));
        assert_eq!(g.revoke_device("phone-p").0, Vec::<u64>::new());
    }

    #[test]
    fn clear_drops_every_grant() {
        let d = crate::fsx::TestDir::new();
        let p = path_in(d.path());
        let (g, _) = Grants::open(p.clone(), t0());
        g.insert(key(UID, CMD), 42, t0() + ttl()).unwrap();
        g.insert(key(UID, "git push -f"), 43, t0() + ttl()).unwrap();
        g.clear().unwrap();
        assert!(g.is_empty());
        assert_eq!(g.consume(&key(UID, CMD), t0()).unwrap(), None);
        assert_eq!(g.consume(&key(UID, "git push -f"), t0()).unwrap(), None);
        // The file is empty too: a restart brings none back.
        assert!(Grants::open(p, t0()).0.is_empty());
    }

    /// A clear whose empty set cannot be saved removes the file instead:
    /// a restart loads no grant.
    #[test]
    fn clear_that_cannot_save_removes_the_file() {
        let d = crate::fsx::TestDir::new();
        let p = path_in(d.path());
        let (g, _) = Grants::open(p.clone(), t0());
        g.insert(key(UID, CMD), 42, t0() + ttl()).unwrap();
        // A directory where the staged file goes: the save fails.
        let staged = p.parent().unwrap().join(format!(".{FILE_NAME}.tmp"));
        std::fs::create_dir(&staged).unwrap();
        g.clear().unwrap();
        assert!(g.is_empty());
        assert!(!p.exists());
        std::fs::remove_dir(&staged).unwrap();
        assert!(Grants::open(p, t0()).0.is_empty());
    }

    /// A clear that can neither save nor remove the file is an error, and
    /// still empties memory: no grant stays usable while the daemon runs.
    #[test]
    fn failed_clear_still_empties_memory() {
        let d = crate::fsx::TestDir::new();
        let p = path_in(d.path());
        let (g, _) = Grants::open(p.clone(), t0());
        g.insert(key(UID, CMD), 42, t0() + ttl()).unwrap();
        let staged = p.parent().unwrap().join(format!(".{FILE_NAME}.tmp"));
        std::fs::create_dir(&staged).unwrap();
        // The file itself a non-empty directory: it cannot be removed.
        std::fs::remove_file(&p).unwrap();
        std::fs::create_dir(&p).unwrap();
        std::fs::write(p.join("x"), b"x").unwrap();
        let r = g.clear();
        assert!(r.is_err(), "neither the save nor the removal can work");
        assert!(g.is_empty());
        assert_eq!(g.consume(&key(UID, CMD), t0()).unwrap(), None);
    }

    #[test]
    fn grant_expires_after_ttl() {
        let g = Grants::memory();
        g.insert(key(UID, CMD), 42, t0() + ttl()).unwrap();
        let late = t0() + ttl();
        assert_eq!(g.consume(&key(UID, CMD), late).unwrap(), None);
        assert!(g.is_empty(), "the expired grant is pruned");
        // Just inside the TTL it is good.
        g.insert(key(UID, CMD), 43, t0() + ttl()).unwrap();
        let inside = t0() + ttl() - Duration::from_secs(1);
        assert_eq!(g.consume(&key(UID, CMD), inside).unwrap(), Some(43));
    }

    #[cfg(unix)]
    #[test]
    fn grants_survive_restart() {
        use std::os::unix::fs::PermissionsExt;
        let d = crate::fsx::TestDir::new();
        let p = path_in(d.path());
        let (g, why) = Grants::open(p.clone(), t0());
        assert!(why.is_none() && g.is_empty());
        g.insert(key(UID, CMD), 42, t0() + ttl()).unwrap();
        g.insert(key(UID, "git push -f"), 43, t0() + Duration::from_secs(5))
            .unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        drop(g);
        // After a restart past the second grant's expiry: only the first.
        let (g, why) = Grants::open(p.clone(), t0() + Duration::from_secs(10));
        assert!(why.is_none(), "{why:?}");
        assert_eq!(g.len(), 1);
        assert_eq!(
            g.consume(&key(UID, CMD), t0() + Duration::from_secs(10))
                .unwrap(),
            Some(42)
        );
        // The use is saved too.
        let (g, _) = Grants::open(p, t0() + Duration::from_secs(11));
        assert!(g.is_empty());
    }

    #[test]
    fn unreadable_file_is_no_grants() {
        let d = crate::fsx::TestDir::new();
        let p = path_in(d.path());
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"{not json").unwrap();
        let (g, why) = Grants::open(p, t0());
        assert!(g.is_empty());
        assert!(why.unwrap().contains("corrupt"));
    }

    #[cfg(unix)]
    #[test]
    fn unsafe_dir_is_no_grants() {
        use std::os::unix::fs::PermissionsExt;
        let d = crate::fsx::TestDir::new();
        let p = path_in(d.path());
        let (g, _) = Grants::open(p.clone(), t0());
        g.insert(key(UID, CMD), 42, t0() + ttl()).unwrap();
        std::fs::set_permissions(p.parent().unwrap(), std::fs::Permissions::from_mode(0o777))
            .unwrap();
        let (g, why) = Grants::open(p.clone(), t0());
        assert!(g.is_empty());
        assert!(why.is_some());
        std::fs::set_permissions(p.parent().unwrap(), std::fs::Permissions::from_mode(0o700))
            .unwrap();
    }
}
