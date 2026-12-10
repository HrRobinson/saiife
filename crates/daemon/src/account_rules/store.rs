//! The daemon's account rules files, in `<config dir>/account-rules/`:
//!
//! - `chain.json`: the whole `saiife_org::Chain` (head and pending
//!   recovery), refused on load unless `Chain::check_loaded` passes;
//! - `target.json`: `{"seq":N,"bundle":"<b64u canonical bundle>"|null}`, the
//!   latest verified, not refused policy (`null`: no account rules);
//! - `pending.json`: `{"seq":N,"items":[{"kind","key","hash"}]}`, the
//!   loosening items of the target not applied;
//! - `state.json`: the org, the last `rules` answer time, the ack to send
//!   and whether the hub confirmed it, the local accept grant;
//! - `current.json`: the applied rules the loader reads (AR-3, written as
//!   `saiife_policy::current_text`).
//!
//! Every write is a temp file in the same dir, fsync, rename, fsync of the
//! dir, never through a symlink. Modes: on a locked host the hook reads the
//! files as the calling user, so the dir is 0755 and files 0644; on a
//! personal host 0700 and 0600. Reads refuse symlinks, non-regular files,
//! group- or world-writable files and files owned by neither root nor the
//! dir's owner (AR-7).

use super::engine::{Outcome, MAX_PENDING_LOOSEN};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use saiife_org::Chain;
use saiife_policy::account::{canonical_bytes, parse_canonical, Bundle, Item, ItemKind};
use saiife_policy::{current_text, read_current, CURRENT_FILE};
use saiife_wire::events::RULES_REASONS;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const CHAIN_FILE: &str = "chain.json";
pub const TARGET_FILE: &str = "target.json";
pub const PENDING_FILE: &str = "pending.json";
pub const STATE_FILE: &str = "state.json";
/// The `current.json` a write replaced, kept until the policy reload with
/// the new one succeeded (empty: there was none). Found at start, it is put
/// back: the new one was never confirmed, and `chain.json` (written last)
/// is still behind it, so the hub delivers the statement again.
pub const BACKUP_FILE: &str = "current.prev.json";
/// Makes each temp file name unique within the process.
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
/// The largest file the store reads.
const MAX_FILE_BYTES: u64 = 4 << 20;

/// The ack the daemon owes the hub for its last processed statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ack {
    pub chain: String,
    pub seq: u64,
    pub outcome: Outcome,
    pub pending_loosen: u32,
    pub reason: Option<String>,
}

impl Ack {
    /// The contract's outcome rules (§2.4): `applied` ⇒ no pending, no
    /// reason; `partial` ⇒ 1..=10 000 pending, no reason; `rejected` ⇒ a
    /// RULES_REASONS reason, no pending; `too_old` ⇒ `min_saiife`, no
    /// pending.
    pub fn valid(&self) -> bool {
        let max = u32::try_from(MAX_PENDING_LOOSEN).unwrap_or(u32::MAX);
        match (self.outcome, self.reason.as_deref()) {
            (Outcome::Applied, None) => self.pending_loosen == 0,
            (Outcome::Partial, None) => (1..=max).contains(&self.pending_loosen),
            (Outcome::Rejected, Some(r)) => self.pending_loosen == 0 && RULES_REASONS.contains(&r),
            (Outcome::TooOld, Some("min_saiife")) => self.pending_loosen == 0,
            _ => false,
        }
    }
}

/// A local `accept` grant (AR-6): the target seq and the sorted hashes of
/// the loosening items it accepts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Accepted {
    pub seq: u64,
    pub hashes: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    /// `acct_…` as the hub last told it.
    pub org: Option<String>,
    pub last_rules_at: Option<u64>,
    pub ack: Option<Ack>,
    /// The hub answered `rules_ack_ok` for `ack`.
    pub ack_ok: bool,
    pub accepted: Option<Accepted>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TargetFile {
    seq: u64,
    bundle: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingFile {
    seq: u64,
    items: Vec<PendingItem>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingItem {
    kind: String,
    key: String,
    hash: String,
}

/// The account rules dir and what it held when opened.
#[derive(Debug)]
pub struct Store {
    dir: PathBuf,
    locked: bool,
    pub chain: Option<Chain>,
    pub target: Option<(u64, Bundle)>,
    pub pending: Option<(u64, Vec<Item>)>,
    pub state: State,
}

fn bad(path: &Path, why: impl std::fmt::Display) -> String {
    format!("{}: {why}", path.display())
}

impl Store {
    /// Opens `dir` (missing: an empty store, made at the first write).
    /// `locked`: a locked host (0755/0644), else personal (0700/0600). Any
    /// file present but unreadable, malformed, or unsafe (AR-7) is an
    /// error, and so is a `chain.json` failing `Chain::check_loaded`.
    pub fn open(dir: PathBuf, locked: bool) -> Result<Store, String> {
        let mut s = Store {
            dir,
            locked,
            chain: None,
            target: None,
            pending: None,
            state: State::default(),
        };
        let Some(dir_uid) = check_dir(&s.dir)? else {
            return Ok(s);
        };
        let read = |name: &str| read_file(&s.dir.join(name), dir_uid);
        if let Some(b) = read(CHAIN_FILE)? {
            let c: Chain = parse_json(&s.dir.join(CHAIN_FILE), &b)?;
            c.check_loaded()
                .map_err(|e| bad(&s.dir.join(CHAIN_FILE), format!("refused ({e})")))?;
            s.chain = Some(c);
        }
        if let Some(b) = read(TARGET_FILE)? {
            let path = s.dir.join(TARGET_FILE);
            let t: TargetFile = parse_json(&path, &b)?;
            let bundle = match t.bundle {
                None => Bundle::empty(),
                Some(text) => URL_SAFE_NO_PAD
                    .decode(text)
                    .ok()
                    .and_then(|b| parse_canonical(&b).ok())
                    .ok_or_else(|| bad(&path, "not a canonical bundle"))?,
            };
            s.target = Some((t.seq, bundle));
        }
        if let Some(b) = read(PENDING_FILE)? {
            let path = s.dir.join(PENDING_FILE);
            let p: PendingFile = parse_json(&path, &b)?;
            let mut items = Vec::with_capacity(p.items.len());
            for it in p.items {
                let item = Item {
                    kind: ItemKind::from_name(&it.kind)
                        .ok_or_else(|| bad(&path, "unknown item kind"))?,
                    key: it.key,
                };
                if item.hash() != it.hash {
                    return Err(bad(&path, "an item hash does not match"));
                }
                items.push(item);
            }
            s.pending = Some((p.seq, items));
        }
        if let Some(b) = read(STATE_FILE)? {
            s.state = parse_json(&s.dir.join(STATE_FILE), &b)?;
            // Never sign an ack the contract forbids (§2.4): drop it.
            if s.state.ack.as_ref().is_some_and(|a| !a.valid()) {
                s.state.ack = None;
                s.state.ack_ok = false;
            }
        }
        Ok(s)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The applied rules in `current.json` for `chain` (the loader's own
    /// reader): `None` when there are none.
    pub fn applied(&self, chain: &str) -> Result<Option<(u64, Bundle)>, String> {
        let Some((seq, bytes)) = read_current(&self.dir, chain).map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let b = parse_canonical(&bytes)
            .map_err(|e| bad(&self.dir.join(CURRENT_FILE), format!("bad bundle ({e})")))?;
        Ok(Some((seq, b)))
    }

    pub fn save_chain(&mut self, chain: &Chain) -> io::Result<()> {
        self.write(CHAIN_FILE, &to_json(chain)?)?;
        self.chain = Some(chain.clone());
        Ok(())
    }

    pub fn save_target(&mut self, seq: u64, bundle: &Bundle) -> io::Result<()> {
        let t = TargetFile {
            seq,
            bundle: (*bundle != Bundle::empty())
                .then(|| URL_SAFE_NO_PAD.encode(canonical_bytes(bundle))),
        };
        self.write(TARGET_FILE, &to_json(&t)?)?;
        self.target = Some((seq, bundle.clone()));
        Ok(())
    }

    pub fn save_pending(&mut self, seq: u64, items: &[Item]) -> io::Result<()> {
        let p = PendingFile {
            seq,
            items: items
                .iter()
                .map(|i| PendingItem {
                    kind: i.kind.name().to_string(),
                    key: i.key.clone(),
                    hash: i.hash(),
                })
                .collect(),
        };
        self.write(PENDING_FILE, &to_json(&p)?)?;
        self.pending = Some((seq, items.to_vec()));
        Ok(())
    }

    pub fn save_state(&mut self, state: &State) -> io::Result<()> {
        self.write(STATE_FILE, &to_json(state)?)?;
        self.state = state.clone();
        Ok(())
    }

    /// Writes `current.json` for `chain` (the chain id) at `seq`.
    pub fn write_current(&self, chain: &str, seq: u64, bundle: &Bundle) -> io::Result<()> {
        self.write(
            CURRENT_FILE,
            &current_text(chain, seq, &canonical_bytes(bundle)),
        )
    }

    /// Keeps the present `current.json` (none: an empty file) as
    /// [`BACKUP_FILE`], before a new one is written.
    pub fn backup_current(&self) -> Result<(), String> {
        let bytes = match check_dir(&self.dir)? {
            Some(uid) => read_file(&self.dir.join(CURRENT_FILE), uid)?.unwrap_or_default(),
            None => Vec::new(),
        };
        self.write(BACKUP_FILE, &bytes)
            .map_err(|e| bad(&self.dir.join(BACKUP_FILE), e))
    }

    /// The new `current.json` is in force: the backup goes.
    pub fn drop_backup(&self) -> Result<(), String> {
        match std::fs::remove_file(self.dir.join(BACKUP_FILE)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                return Err(bad(&self.dir.join(BACKUP_FILE), e))
            }
            _ => {}
        }
        crate::fsx::sync_dir(&self.dir).map_err(|e| bad(&self.dir, e))
    }

    /// Puts the [`BACKUP_FILE`] back as `current.json` (an empty one: no
    /// `current.json`) and drops it; `false` when there is none.
    pub fn restore_backup(&self) -> Result<bool, String> {
        let Some(uid) = check_dir(&self.dir)? else {
            return Ok(false);
        };
        let Some(bytes) = read_file(&self.dir.join(BACKUP_FILE), uid)? else {
            return Ok(false);
        };
        let cur = self.dir.join(CURRENT_FILE);
        if bytes.is_empty() {
            match std::fs::remove_file(&cur) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(bad(&cur, e)),
                _ => {}
            }
        } else {
            self.write(CURRENT_FILE, &bytes).map_err(|e| bad(&cur, e))?;
        }
        self.drop_backup()?;
        Ok(true)
    }

    /// Puts `target.json` and `pending.json` back as they were when opened
    /// (`None`: the file goes), on disk and here.
    pub fn put_back(
        &mut self,
        target: Option<(u64, Bundle)>,
        pending: Option<(u64, Vec<Item>)>,
    ) -> io::Result<()> {
        match &target {
            Some((seq, b)) => self.save_target(*seq, b)?,
            None => {
                self.remove(TARGET_FILE)?;
                self.target = None;
            }
        }
        match &pending {
            Some((seq, items)) => self.save_pending(*seq, items)?,
            None => {
                self.remove(PENDING_FILE)?;
                self.pending = None;
            }
        }
        Ok(())
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        match std::fs::remove_file(self.dir.join(name)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    fn modes(&self) -> (u32, u32) {
        if self.locked {
            (0o755, 0o644)
        } else {
            (0o700, 0o600)
        }
    }

    /// Temp file beside `name`, fsync, rename over it, fsync of the dir.
    fn write(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let (dir_mode, file_mode) = self.modes();
        make_dir(&self.dir, dir_mode)?;
        // Unique per writer: `create_new` never takes over another's file
        // (a name left by an earlier process with the same pid is skipped).
        let (tmp, mut f) = {
            let mut tries = 0;
            loop {
                let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
                let tmp = self
                    .dir
                    .join(format!(".{name}.{}.{n}.tmp", std::process::id()));
                match new_file(&tmp, file_mode) {
                    Ok(f) => break (tmp, f),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists && tries < 16 => {
                        tries += 1;
                    }
                    Err(e) => return Err(e),
                }
            }
        };
        // Only our own temp file is ever removed.
        let staged = (|| {
            f.write_all(bytes)?;
            f.sync_all()?;
            drop(f);
            std::fs::rename(&tmp, self.dir.join(name))
        })();
        if let Err(e) = staged {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        crate::fsx::sync_dir(&self.dir)
    }
}

/// The daemon's own files in the account rules dir: what `enable` and
/// `disable` remove. Anything else there (the CLI's `signer.json`) stays.
pub const OWN_FILES: &[&str] = &[
    CURRENT_FILE,
    BACKUP_FILE,
    CHAIN_FILE,
    TARGET_FILE,
    PENDING_FILE,
    STATE_FILE,
];

/// Removes the daemon's own files ([`OWN_FILES`]) from `dir`, each by name
/// (a link at such a name is removed itself, never followed); every other
/// entry and the dir stay. A dir that fails the AR-7 dir check is refused.
/// Returns how many went.
pub fn clear_dir(dir: &Path) -> Result<usize, String> {
    if check_dir(dir)?.is_none() {
        return Ok(0);
    }
    let mut n = 0;
    for name in OWN_FILES {
        let path = dir.join(name);
        match std::fs::remove_file(&path) {
            Ok(()) => n += 1,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(bad(&path, e)),
        }
    }
    crate::fsx::sync_dir(dir).map_err(|e| bad(dir, e))?;
    Ok(n)
}

fn to_json<T: Serialize>(v: &T) -> io::Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(io::Error::other)
}

fn parse_json<T: DeserializeOwned>(path: &Path, bytes: &[u8]) -> Result<T, String> {
    serde_json::from_slice(bytes).map_err(|e| bad(path, format!("malformed ({e})")))
}

/// The dir's owner uid (0 off Unix) when it exists; an error when it is a
/// link, not a dir, or (Unix) group- or world-writable.
fn check_dir(dir: &Path) -> Result<Option<u32>, String> {
    let md = match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(bad(dir, e)),
        Ok(m) => m,
    };
    if crate::fsx::is_link(&md) || !md.is_dir() {
        return Err(bad(dir, "is not a directory (links are not followed)"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if md.permissions().mode() & 0o022 != 0 {
            return Err(bad(dir, "is group- or world-writable"));
        }
        Ok(Some(md.uid()))
    }
    #[cfg(not(unix))]
    {
        Ok(Some(0))
    }
}

/// `path`'s bytes, `None` when missing. Refuses a link, a non-regular file,
/// (Unix) a group- or world-writable file or one owned by neither root nor
/// `dir_uid`, and anything over `MAX_FILE_BYTES`.
fn read_file(path: &Path, dir_uid: u32) -> Result<Option<Vec<u8>>, String> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(bad(path, e)),
        Ok(md) if crate::fsx::is_link(&md) || !md.is_file() => {
            return Err(bad(path, "is not a regular file (links are not followed)"))
        }
        Ok(_) => {}
    }
    let mut o = OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32);
    }
    let f = o.open(path).map_err(|e| bad(path, e))?;
    let md = f.metadata().map_err(|e| bad(path, e))?;
    if !md.is_file() {
        return Err(bad(path, "is not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if md.permissions().mode() & 0o022 != 0 {
            return Err(bad(path, "is group- or world-writable"));
        }
        if md.uid() != 0 && md.uid() != dir_uid {
            return Err(bad(path, format!("owned by uid {}", md.uid())));
        }
    }
    #[cfg(not(unix))]
    let _ = dir_uid;
    let mut buf = Vec::new();
    f.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| bad(path, e))?;
    if buf.len() as u64 > MAX_FILE_BYTES {
        return Err(bad(path, "too large"));
    }
    Ok(Some(buf))
}

/// `dir` (and missing parents) with `mode`; an existing one must pass
/// [`check_dir`].
fn make_dir(dir: &Path, mode: u32) -> io::Result<()> {
    if check_dir(dir).map_err(io::Error::other)?.is_some() {
        return Ok(());
    }
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        b.mode(mode);
        b.create(dir)?;
        // Exact, whatever the umask.
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        b.create(dir)?;
    }
    check_dir(dir).map_err(io::Error::other).map(|_| ())
}

/// A new file at `path` with `mode`, never following or replacing anything.
fn new_file(path: &Path, mode: u32) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        o.mode(mode)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
        let f = o.open(path)?;
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        Ok(f)
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        o.open(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use saiife_org::personal::genesis;
    use saiife_org::verify::{verify_genesis, RP_CLI};
    use saiife_org::{OrgSig, SignedStatement};
    use saiife_touch::soft::SoftAuthenticator;

    const NOW: u64 = 1_800_000_000;
    const ORG: &str = "acct_0123456789abcdef0123456789abcdef";

    fn chain() -> Chain {
        let soft = SoftAuthenticator::new_es256();
        let mut rpub = vec![7u8; 65];
        rpub[0] = 0x04;
        let g = genesis(
            ORG,
            soft.credential(RP_CLI, 0, "k"),
            URL_SAFE_NO_PAD.encode(rpub),
            NOW,
        );
        let ch = g.challenge().unwrap();
        let s = SignedStatement {
            statement: g,
            sigs: vec![OrgSig::Touch {
                member: "owner".into(),
                assertion: soft.assert_ctap(RP_CLI, &ch),
            }],
        };
        Chain::new(verify_genesis(&s, NOW).unwrap())
    }

    fn bundle() -> Bundle {
        let mut b = Bundle::empty();
        b.packs.insert("core.git".into());
        b.ask.insert("core.git/force-push".into());
        b.timeout = Some(600);
        b
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    fn fill(s: &mut Store, c: &Chain) -> State {
        s.save_chain(c).unwrap();
        s.save_target(3, &bundle()).unwrap();
        let items = vec![Item {
            kind: ItemKind::AskAdd,
            key: "core.git/force-push".into(),
        }];
        s.save_pending(3, &items).unwrap();
        let state = State {
            org: Some(ORG.into()),
            last_rules_at: Some(NOW),
            ack: Some(Ack {
                chain: c.head.org_id.clone(),
                seq: 4,
                outcome: Outcome::Partial,
                pending_loosen: 1,
                reason: None,
            }),
            ack_ok: false,
            accepted: Some(Accepted {
                seq: 3,
                hashes: vec![items[0].hash()],
            }),
        };
        s.save_state(&state).unwrap();
        s.write_current(&c.head.org_id, 3, &bundle()).unwrap();
        state
    }

    #[test]
    fn round_trip_and_no_temp_file_left() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("account-rules");
        let mut s = Store::open(dir.clone(), false).unwrap();
        assert!(s.chain.is_none() && s.target.is_none() && s.pending.is_none());
        assert_eq!(s.state, State::default());
        let c = chain();
        let state = fill(&mut s, &c);
        // Rewrites replace in place.
        s.save_target(5, &Bundle::empty()).unwrap();

        let r = Store::open(dir.clone(), false).unwrap();
        assert_eq!(r.chain, Some(c.clone()));
        assert_eq!(r.target, Some((5, Bundle::empty())));
        assert_eq!(
            r.pending,
            Some((
                3,
                vec![Item {
                    kind: ItemKind::AskAdd,
                    key: "core.git/force-push".into()
                }]
            ))
        );
        assert_eq!(r.state, state);
        assert_eq!(r.applied(&c.head.org_id).unwrap(), Some((3, bundle())));
        assert_eq!(
            names(&dir),
            [
                "chain.json",
                "current.json",
                "pending.json",
                "state.json",
                "target.json"
            ]
        );
        let target: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join(TARGET_FILE)).unwrap()).unwrap();
        assert_eq!(target, serde_json::json!({"seq": 5, "bundle": null}));
    }

    #[cfg(unix)]
    #[test]
    fn modes_follow_host_kind() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        for (locked, d, f) in [(true, 0o755, 0o644), (false, 0o700, 0o600)] {
            let t = tempfile::tempdir().unwrap();
            let dir = t.path().join("account-rules");
            let mut s = Store::open(dir.clone(), locked).unwrap();
            fill(&mut s, &chain());
            assert_eq!(mode(&dir), d);
            for n in names(&dir) {
                assert_eq!(mode(&dir.join(&n)), f, "{n}");
            }
        }
    }

    #[test]
    fn backup_restores_the_old_current_or_none() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("account-rules");
        let s = Store::open(dir.clone(), false).unwrap();
        let c = chain();
        // No current.json yet: the backup says so, and a restore removes
        // the new one.
        s.backup_current().unwrap();
        s.write_current(&c.head.org_id, 1, &bundle()).unwrap();
        assert!(s.restore_backup().unwrap());
        assert!(!dir.join(CURRENT_FILE).exists());
        assert!(!dir.join(BACKUP_FILE).exists());
        assert!(!s.restore_backup().unwrap());
        // With one: it comes back byte for byte.
        s.write_current(&c.head.org_id, 1, &bundle()).unwrap();
        let old = std::fs::read(dir.join(CURRENT_FILE)).unwrap();
        s.backup_current().unwrap();
        s.write_current(&c.head.org_id, 2, &Bundle::empty())
            .unwrap();
        assert!(s.restore_backup().unwrap());
        assert_eq!(std::fs::read(dir.join(CURRENT_FILE)).unwrap(), old);
        // A confirmed write drops it.
        s.backup_current().unwrap();
        s.drop_backup().unwrap();
        assert!(!dir.join(BACKUP_FILE).exists());
        assert_eq!(s.applied(&c.head.org_id).unwrap(), Some((1, bundle())));
    }

    #[test]
    fn invalid_ack_is_dropped_on_load() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("account-rules");
        let mut s = Store::open(dir.clone(), false).unwrap();
        let ack = |outcome, pending_loosen, reason: Option<&str>| Ack {
            chain: "sha256:x".into(),
            seq: 1,
            outcome,
            pending_loosen,
            reason: reason.map(str::to_string),
        };
        let cases = [
            (ack(Outcome::Applied, 0, None), true),
            (ack(Outcome::Applied, 1, None), false),
            (ack(Outcome::Partial, 0, None), false),
            (ack(Outcome::Partial, 10_001, None), false),
            (ack(Outcome::Partial, 2, Some("threshold")), false),
            (ack(Outcome::Rejected, 0, Some("bad_seq")), true),
            (ack(Outcome::Rejected, 0, Some("nonsense")), false),
            (ack(Outcome::Rejected, 0, None), false),
            (ack(Outcome::TooOld, 0, Some("min_saiife")), true),
            (ack(Outcome::TooOld, 0, Some("bad_seq")), false),
        ];
        for (a, ok) in cases {
            s.save_state(&State {
                ack: Some(a.clone()),
                ack_ok: true,
                ..State::default()
            })
            .unwrap();
            let r = Store::open(dir.clone(), false).unwrap();
            assert_eq!(r.state.ack.is_some(), ok, "{a:?}");
            assert_eq!(r.state.ack_ok, ok, "{a:?}");
        }
    }

    #[test]
    fn stale_temp_name_is_skipped_not_removed() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("account-rules");
        let mut s = Store::open(dir.clone(), false).unwrap();
        s.save_state(&State::default()).unwrap();
        let n = TMP_COUNTER.load(Ordering::Relaxed);
        let other = dir.join(format!(".{STATE_FILE}.{}.{n}.tmp", std::process::id()));
        std::fs::write(&other, b"theirs").unwrap();
        s.save_state(&State::default()).unwrap();
        assert_eq!(std::fs::read(&other).unwrap(), b"theirs");
    }

    #[test]
    fn chain_failing_check_loaded_refuses_to_open() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("account-rules");
        let mut s = Store::open(dir.clone(), false).unwrap();
        let mut c = chain();
        c.head.hash = format!("sha256:{}", "00".repeat(32));
        s.save_chain(&c).unwrap();
        let e = Store::open(dir.clone(), false).unwrap_err();
        assert!(e.contains("chain.json"), "{e}");
        // A malformed file is refused too.
        std::fs::write(dir.join(CHAIN_FILE), b"{}").unwrap();
        assert!(Store::open(dir, false).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_file_or_dir_refused() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("account-rules");
        let mut s = Store::open(dir.clone(), false).unwrap();
        s.save_state(&State::default()).unwrap();
        let elsewhere = t.path().join("elsewhere.json");
        std::fs::write(&elsewhere, b"{}").unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.join(TARGET_FILE)).unwrap();
        assert!(Store::open(dir.clone(), false).is_err());
        // A write never goes through the link either: it replaces it.
        s.save_target(1, &bundle()).unwrap();
        assert_eq!(std::fs::read(&elsewhere).unwrap(), b"{}");
        assert!(Store::open(dir.clone(), false).is_ok());

        let link = t.path().join("linked");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(Store::open(link, false).is_err());
    }
}
