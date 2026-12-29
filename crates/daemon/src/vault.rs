//! The credential vault file (spec §6.6, §8.9): `magic "SAIIFEV1" || u8
//! version (1) || 24-byte nonce || XChaCha20-Poly1305(key, nonce, aad =
//! magic || version, JSON)`, at `<state>/vault/vault.bin`, 0600 in a 0700
//! dir. Every write goes to a temp file, is fsynced, renamed, and the dir is
//! fsynced, with a new nonce each time. Secret bytes live in `Zeroizing`
//! buffers and never reach `Debug` output.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 8] = b"SAIIFEV1";
pub const VERSION: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Token,
    Basic,
    Header,
    /// `client_id`, `client_secret` and `refresh_token`; the access token
    /// lives in daemon memory only (`crate::oauth`).
    OAuth2,
    /// `access_key_id`, `secret_access_key` and an optional `session_token`.
    #[serde(rename = "aws")]
    Aws,
    /// A Google service account: `client_email`, `private_key`,
    /// `private_key_id` and an optional `project_id`.
    #[serde(rename = "gcp_sa")]
    GcpSa,
    /// An Azure service principal: `tenant_id`, `client_id`, `client_secret`.
    #[serde(rename = "azure_sp")]
    AzureSp,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    pub kind: Kind,
    pub fields: BTreeMap<String, Zeroizing<String>>,
    pub allowed_services: Vec<String>,
    pub created_by: u32,
    pub created: String,
    pub last_used: Option<String>,
    pub rotate_after: Option<String>,
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Entry")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("fields", &self.fields.keys().collect::<Vec<_>>())
            .field("allowed_services", &self.allowed_services)
            .field("created_by", &self.created_by)
            .field("created", &self.created)
            .field("last_used", &self.last_used)
            .field("rotate_after", &self.rotate_after)
            .finish()
    }
}

/// An entry without its values, for `secret list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    pub name: String,
    pub kind: Kind,
    pub allowed_services: Vec<String>,
    pub created_by: u32,
    pub created: String,
    pub last_used: Option<String>,
    pub rotate_after: Option<String>,
}

pub enum VaultState {
    Ready(Vault),
    Unavailable(String),
}

/// Flushes of `last_used` happen at most this often.
const FLUSH_EVERY: Duration = Duration::from_secs(60);
const NONCE_LEN: usize = 24;
const HEADER_LEN: usize = 8 + 1 + NONCE_LEN;
/// A vault file larger than this is not read.
const MAX_VAULT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Deserialize)]
struct Body {
    entries: Vec<Entry>,
}

#[derive(Serialize)]
struct BodyRef<'a> {
    entries: Vec<&'a Entry>,
}

pub struct Vault {
    key: Zeroizing<[u8; 32]>,
    file: PathBuf,
    entries: BTreeMap<String, Entry>,
    /// In-memory changes so far, and how many of them the file holds: the
    /// vault is dirty while they differ.
    changes: u64,
    saved: u64,
    /// Generation of the last snapshot sealed (see [`Sealed`]).
    gen: u64,
    last_write: Option<Instant>,
    /// The fsync of the dir after the rename (a seam for tests).
    dir_sync: fn(&Path) -> io::Result<()>,
}

fn real_dir_sync(dir: &Path) -> io::Result<()> {
    crate::fsx::sync_dir(dir)
}

/// Open a regular file without following a symlink and without blocking on
/// a FIFO; anything else is `InvalidData`.
pub(crate) fn open_regular(path: &Path) -> io::Result<std::fs::File> {
    #[cfg(unix)]
    let f = {
        use rustix::fs::{Mode, OFlags};
        std::fs::File::from(rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?)
    };
    // `FILE_FLAG_OPEN_REPARSE_POINT`: the link itself opens, and is refused below.
    #[cfg(windows)]
    let f = {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(0x0020_0000)
            .open(path)?
    };
    let md = f.metadata()?;
    if crate::fsx::is_link(&md) || !md.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    Ok(f)
}

/// The vault dir must be a real directory (no symlink) owned by the euid,
/// mode 0700 (fixed when it is not). With `create`, a missing dir is made;
/// otherwise a missing dir is `NotFound`.
pub(crate) fn check_dir(dir: &Path, create: bool) -> io::Result<()> {
    let md = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound && create => {
            crate::fsx::create_private_dirs(dir)?;
            std::fs::symlink_metadata(dir)?
        }
        Err(e) => return Err(e),
    };
    if !md.file_type().is_dir() {
        return Err(io::Error::other(format!(
            "{} is not a directory",
            dir.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if md.uid() != rustix::process::geteuid().as_raw() {
            return Err(io::Error::other(format!(
                "{} is not owned by this user",
                dir.display()
            )));
        }
        if md.permissions().mode() & 0o7777 != 0o700 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    #[cfg(windows)]
    crate::fsx::check_private_dir(dir)?;
    Ok(())
}

/// Where a write failed: before the rename the old file is intact; after it
/// the new file is already the vault.
enum WriteErr {
    Before(io::Error),
    After(io::Error),
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault")
            .field("file", &self.file)
            .field("entries", &self.entries.len())
            .finish()
    }
}

/// `^[a-z0-9][a-z0-9._-]{0,63}$`
pub fn valid_name(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b[1..].iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        })
}

fn read_key(key_file: &Path) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let f = open_regular(key_file).map_err(|_| "no vault key")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let md = f.metadata().map_err(|_| "no vault key")?;
        key_file_ok(
            cfg!(target_os = "macos"),
            md.uid(),
            md.mode(),
            rustix::process::geteuid().as_raw(),
        )?;
    }
    #[cfg(windows)]
    {
        let text = saiife_win::ffi::acl::get_sddl(key_file).map_err(|_| "no vault key")?;
        let own = crate::fsx::own_sid().map_err(|_| "no vault key")?;
        win_key_ok(&text, &own)?;
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(64));
    f.take(33)
        .read_to_end(&mut buf)
        .map_err(|_| "no vault key")?;
    if buf.len() != 32 {
        return Err("vault key is not 32 bytes");
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&buf);
    Ok(key)
}

/// The vault key's descriptor on Windows (W15): it passes `protected_ok` with no extra
/// writer, the daemon's SID may read it, and nobody else but the system's accounts may.
/// The file's ACL is the barrier here, as its mode is on Unix.
pub fn win_key_ok(text: &str, own_sid: &str) -> Result<(), &'static str> {
    use saiife_win::sddl;
    const FILE_READ_DATA: u32 = 0x1;
    let refused = "the vault key file's ACL is not the one install sets";
    let sd = sddl::parse(text).map_err(|_| refused)?;
    saiife_system::winacl::protected_ok(&sd, &[]).map_err(|_| refused)?;
    if sddl::private_problem(text, own_sid, true).is_some() {
        return Err(refused);
    }
    let reads = sd
        .aces
        .iter()
        .any(|a| a.allow && a.sid == own_sid && a.mask & FILE_READ_DATA != 0);
    let denied = sd.aces.iter().any(|a| !a.allow && a.sid == own_sid);
    if !reads || denied {
        return Err(refused);
    }
    Ok(())
}

/// The key file's owner and mode. On Linux it is systemd's credential
/// (`$CREDENTIALS_DIRECTORY`, root's to manage), so nothing more is asked.
/// On macOS it is `/var/db/saiife/keys/vault.key`, which install writes
/// 0400 for the daemon user: it must be the daemon's own (`euid`), and
/// group and others must have no access.
#[cfg_attr(windows, allow(dead_code))]
fn key_file_ok(macos: bool, uid: u32, mode: u32, euid: u32) -> Result<(), &'static str> {
    if !macos {
        return Ok(());
    }
    if uid != euid {
        return Err("vault key is not owned by the daemon user");
    }
    if mode & 0o077 != 0 {
        return Err("vault key is open to group or others (must be 0400)");
    }
    Ok(())
}

fn cipher(key: &[u8; 32]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(key.into())
}

const NOT_A_VAULT: &str = "vault file is not a saiife vault";
/// Damage and a wrong key look the same: the seal does not open.
const NOT_DECRYPTED: &str = "vault cannot be decrypted";

/// Whether an `Unavailable` reason is about the file's content. Any other
/// reason (a locked keychain, no key, a file that cannot be opened now) says
/// nothing about the file, so nobody is told to replace it.
pub(crate) fn damaged(reason: &str) -> bool {
    matches!(reason, NOT_A_VAULT | NOT_DECRYPTED)
}

fn not_a_vault() -> VaultState {
    VaultState::Unavailable(NOT_A_VAULT.into())
}

/// The vault file or its dir could not be opened. An error of the system
/// (no permission, an I/O error) is passed on; a link or anything else that
/// is not a plain file or dir of this user is not a vault.
fn not_opened(e: &io::Error) -> VaultState {
    #[cfg(unix)]
    let link = e.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error());
    #[cfg(windows)]
    let link = false;
    if e.raw_os_error().is_none() || link {
        return not_a_vault();
    }
    VaultState::Unavailable(format!("vault file cannot be opened: {e}"))
}

/// Open the vault. A missing `vault_file` with a good key is an empty vault.
pub fn open(key_file: &Path, vault_file: &Path) -> VaultState {
    match read_key(key_file) {
        Ok(key) => open_with_key(key, vault_file),
        Err(r) => VaultState::Unavailable(r.into()),
    }
}

/// Open the vault under `key` (the personal broker's key comes from the
/// keychain). A missing `vault_file` is an empty vault.
pub fn open_with_key(key: Zeroizing<[u8; 32]>, vault_file: &Path) -> VaultState {
    let mut v = Vault {
        key,
        file: vault_file.to_path_buf(),
        entries: BTreeMap::new(),
        changes: 0,
        saved: 0,
        gen: 0,
        last_write: None,
        dir_sync: real_dir_sync,
    };
    if let Some(dir) = vault_file.parent() {
        match check_dir(dir, false) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return VaultState::Ready(v),
            Err(e) => return not_opened(&e),
        }
    }
    let raw = match open_regular(vault_file) {
        Ok(f) => {
            let mut raw = Vec::new();
            if let Err(e) = f.take(MAX_VAULT_BYTES + 1).read_to_end(&mut raw) {
                return not_opened(&e);
            }
            if raw.len() as u64 > MAX_VAULT_BYTES {
                return not_a_vault();
            }
            raw
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return VaultState::Ready(v),
        Err(e) => return not_opened(&e),
    };
    // The version byte is not checked on its own: the AAD binds it, so a
    // flipped one fails to decrypt.
    if raw.len() < HEADER_LEN + 16 || &raw[..8] != MAGIC {
        return not_a_vault();
    }
    let mut n = [0u8; NONCE_LEN];
    n.copy_from_slice(&raw[9..HEADER_LEN]);
    let nonce = XNonce::from(n);
    let plain = match cipher(&v.key).decrypt(
        &nonce,
        Payload {
            msg: &raw[HEADER_LEN..],
            aad: &raw[..9],
        },
    ) {
        Ok(p) => Zeroizing::new(p),
        Err(_) => return VaultState::Unavailable(NOT_DECRYPTED.into()),
    };
    match serde_json::from_slice::<Body>(&plain) {
        Ok(b) => {
            for e in b.entries {
                v.entries.insert(e.name.clone(), e);
            }
            VaultState::Ready(v)
        }
        Err(_) => VaultState::Unavailable(NOT_DECRYPTED.into()),
    }
}

/// The rename succeeded and the dir fsync did not: the change is on disk,
/// so `put`/`remove` count it as done (memory stays ahead, never behind the
/// file) and report `Ok`; the only trace is this one stderr line.
fn warn_committed(e: &io::Error) {
    eprintln!("saiife: warning: vault written but the directory sync failed: {e}");
}

fn finish(r: Result<(), WriteErr>) -> io::Result<()> {
    r.map_err(|e| match e {
        WriteErr::Before(e) | WriteErr::After(e) => e,
    })
}

impl Vault {
    pub fn get(&self, name: &str) -> Option<&Entry> {
        self.entries.get(name)
    }

    /// Insert or replace, then write. On a write error the in-memory vault
    /// is left as it was.
    pub fn put(&mut self, e: Entry) -> io::Result<()> {
        let (name, old) = self.insert(e)?;
        match self.write(Instant::now()) {
            Ok(()) => {}
            Err(WriteErr::Before(err)) => {
                self.restore(&name, old);
                return Err(err);
            }
            Err(WriteErr::After(err)) => warn_committed(&err),
        }
        Ok(())
    }

    /// Remove and write; `false` when there was no such entry.
    pub fn remove(&mut self, name: &str) -> io::Result<bool> {
        let Some(old) = self.take(name) else {
            return Ok(false);
        };
        match self.write(Instant::now()) {
            Ok(()) => {}
            Err(WriteErr::Before(err)) => {
                self.restore(name, Some(old));
                return Err(err);
            }
            Err(WriteErr::After(err)) => warn_committed(&err),
        }
        Ok(true)
    }

    /// Insert or replace in memory: the name and the entry it replaced.
    fn insert(&mut self, e: Entry) -> io::Result<(String, Option<Entry>)> {
        if !valid_name(&e.name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid secret name",
            ));
        }
        let name = e.name.clone();
        let old = self.entries.insert(name.clone(), e);
        self.changes += 1;
        Ok((name, old))
    }

    /// Remove in memory.
    fn take(&mut self, name: &str) -> Option<Entry> {
        let old = self.entries.remove(name)?;
        self.changes += 1;
        Some(old)
    }

    /// Put `name` back as it was before a write that did not happen.
    fn restore(&mut self, name: &str, old: Option<Entry>) {
        match old {
            Some(o) => self.entries.insert(name.to_string(), o),
            None => self.entries.remove(name),
        };
        self.changes += 1;
    }

    fn dirty(&self) -> bool {
        self.changes != self.saved
    }

    /// Dirty, and the last write is a minute old.
    fn flush_due(&self, now: Instant) -> bool {
        self.dirty()
            && self
                .last_write
                .is_none_or(|t| now.saturating_duration_since(t) >= FLUSH_EVERY)
    }

    pub fn list(&self) -> Vec<Meta> {
        self.entries
            .values()
            .map(|e| Meta {
                name: e.name.clone(),
                kind: e.kind,
                allowed_services: e.allowed_services.clone(),
                created_by: e.created_by,
                created: e.created.clone(),
                last_used: e.last_used.clone(),
                rotate_after: e.rotate_after.clone(),
            })
            .collect()
    }

    /// Set `last_used` in memory only; `flush_if_due` or `flush` writes it.
    pub fn touch(&mut self, name: &str, ts: &str) {
        if let Some(e) = self.entries.get_mut(name) {
            e.last_used = Some(ts.to_string());
            self.changes += 1;
        }
    }

    /// Write pending `last_used` changes when the last write is a minute
    /// old. `true` when it wrote.
    pub fn flush_if_due(&mut self, now: Instant) -> io::Result<bool> {
        if !self.flush_due(now) {
            return Ok(false);
        }
        match self.write(now) {
            Ok(()) => {}
            Err(WriteErr::Before(e)) => return Err(e),
            Err(WriteErr::After(e)) => warn_committed(&e),
        }
        Ok(true)
    }

    /// Write pending changes now (on stop).
    pub fn flush(&mut self) -> io::Result<()> {
        if self.dirty() {
            finish(self.write(Instant::now()))?;
        }
        Ok(())
    }

    /// The vault as it is now, serialized and encrypted with a new nonce,
    /// ready to be written without this vault (or its lock) at hand.
    fn seal(&mut self) -> io::Result<Sealed> {
        // Reserved up front so growth does not leave plaintext copies in
        // freed memory for typical vault sizes.
        let mut plain = Zeroizing::new(Vec::with_capacity(64 * 1024));
        let body = BodyRef {
            entries: self.entries.values().collect(),
        };
        serde_json::to_writer(&mut *plain, &body).map_err(io::Error::other)?;
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|e| io::Error::other(e.to_string()))?;
        let mut head = [0u8; 9];
        head[..8].copy_from_slice(MAGIC);
        head[8] = VERSION;
        let ct = cipher(&self.key)
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &plain,
                    aad: &head,
                },
            )
            .map_err(|_| io::Error::other("cannot encrypt the vault"))?;
        let mut bytes = Vec::with_capacity(HEADER_LEN + ct.len());
        bytes.extend_from_slice(&head);
        bytes.extend_from_slice(&nonce);
        bytes.extend_from_slice(&ct);
        self.gen += 1;
        Ok(Sealed {
            gen: self.gen,
            changes: self.changes,
            file: self.file.clone(),
            bytes,
            dir_sync: self.dir_sync,
        })
    }

    /// `s` is on disk (an `After` failure counts as written).
    fn saved(&mut self, s: &Sealed, now: Instant) {
        self.saved = self.saved.max(s.changes);
        self.last_write = Some(now);
    }

    fn write(&mut self, now: Instant) -> Result<(), WriteErr> {
        let s = self.seal().map_err(WriteErr::Before)?;
        let r = write_atomic(&s.file, &s.bytes, s.dir_sync);
        if !matches!(r, Err(WriteErr::Before(_))) {
            self.saved(&s, now);
        }
        r
    }
}

/// A snapshot of the vault, encrypted, not yet on disk. Its generation
/// orders it: an older snapshot never replaces a newer one on disk.
struct Sealed {
    gen: u64,
    changes: u64,
    file: PathBuf,
    bytes: Vec<u8>,
    dir_sync: fn(&Path) -> io::Result<()>,
}

/// The vault as the daemon shares it. Reading (a connector call, a lease,
/// `secret list`) takes only the memory lock, which is never held across
/// disk IO. Changes go through a [`Writer`]: one at a time, in order, with
/// the snapshot sealed under the memory lock and written after it is
/// released.
pub struct Shared {
    mem: std::sync::Mutex<VaultState>,
    /// Held by the one [`Writer`]; the generation last written.
    order: std::sync::Mutex<u64>,
}

impl Shared {
    pub fn new(s: VaultState) -> Shared {
        Shared {
            mem: std::sync::Mutex::new(s),
            order: std::sync::Mutex::new(0),
        }
    }

    /// The vault in memory. Never waits on disk IO.
    pub fn lock(&self) -> std::sync::MutexGuard<'_, VaultState> {
        self.mem.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The writer, once every earlier writer is done. Blocks: call it off
    /// the runtime thread.
    pub fn writer(&self) -> Writer<'_> {
        Writer {
            shared: self,
            last: self.order.lock().unwrap_or_else(|p| p.into_inner()),
        }
    }

    /// Seal `plain` with the vault key for another daemon-owned file (an
    /// approval request, its result): `nonce (24) || XChaCha20-Poly1305(key,
    /// nonce, aad, plain)`, a fresh nonce each time. The key never leaves
    /// the vault; an unavailable vault is an error (fail closed).
    pub fn seal(&self, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, VaultError> {
        let g = self.lock();
        let VaultState::Ready(v) = &*g else {
            return Err(VaultError::Unavailable);
        };
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| VaultError::Random)?;
        let ct = cipher(&v.key)
            .encrypt(&XNonce::from(nonce), Payload { msg: plain, aad })
            .map_err(|_| VaultError::Crypto)?;
        let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Open what [`Shared::seal`] made with the same `aad`. A short,
    /// altered or differently bound input is `Crypto`; an unavailable vault
    /// is `Unavailable`.
    pub fn open_sealed(&self, aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let g = self.lock();
        let VaultState::Ready(v) = &*g else {
            return Err(VaultError::Unavailable);
        };
        if sealed.len() < NONCE_LEN + 16 {
            return Err(VaultError::Crypto);
        }
        let (n, ct) = sealed.split_at(NONCE_LEN);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(n);
        cipher(&v.key)
            .decrypt(&XNonce::from(nonce), Payload { msg: ct, aad })
            .map(Zeroizing::new)
            .map_err(|_| VaultError::Crypto)
    }
}

/// Why [`Shared::seal`] or [`Shared::open_sealed`] failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultError {
    /// No vault key, or the vault could not be decrypted.
    Unavailable,
    /// No random nonce.
    Random,
    /// Encryption failed, or the sealed bytes are short, altered or bound
    /// to other AAD.
    Crypto,
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            VaultError::Unavailable => "the vault is unavailable",
            VaultError::Random => "no random nonce",
            VaultError::Crypto => "sealed data cannot be opened",
        })
    }
}

impl std::error::Error for VaultError {}

/// The one writer of a [`Shared`] vault; changes made through it are
/// serialized, so a check made through [`Writer::lock`] still holds when
/// the change is made.
pub struct Writer<'a> {
    shared: &'a Shared,
    last: std::sync::MutexGuard<'a, u64>,
}

fn unavailable() -> io::Error {
    io::Error::other("the vault is unavailable")
}

impl Writer<'_> {
    /// The vault in memory (see [`Shared::lock`]).
    pub fn lock(&self) -> std::sync::MutexGuard<'_, VaultState> {
        self.shared.lock()
    }

    /// Change the vault in memory and seal it, under the memory lock.
    fn change<T>(&mut self, f: impl FnOnce(&mut Vault) -> io::Result<T>) -> io::Result<T> {
        let mut g = self.shared.lock();
        let VaultState::Ready(v) = &mut *g else {
            return Err(unavailable());
        };
        f(v)
    }

    /// Write `s` (no lock held but the writer's), unless a newer snapshot
    /// is already on disk.
    fn store(&mut self, s: &Sealed) -> Result<(), WriteErr> {
        if s.gen <= *self.last {
            return Ok(());
        }
        let r = write_atomic(&s.file, &s.bytes, s.dir_sync);
        if !matches!(r, Err(WriteErr::Before(_))) {
            *self.last = s.gen;
        }
        r
    }

    fn mark_saved(&self, s: &Sealed, now: Instant) {
        if let VaultState::Ready(v) = &mut *self.shared.lock() {
            v.saved(s, now);
        }
    }

    /// [`Vault::put`], with the file written outside the memory lock.
    pub fn put(&mut self, e: Entry) -> io::Result<()> {
        let mut undo = None;
        let s = self.change(|v| {
            let (name, old) = v.insert(e)?;
            match v.seal() {
                Ok(s) => {
                    undo = Some((name, old));
                    Ok(s)
                }
                Err(err) => {
                    v.restore(&name, old);
                    Err(err)
                }
            }
        })?;
        self.commit(&s, |v| {
            if let Some((name, old)) = undo {
                v.restore(&name, old);
            }
        })
    }

    /// [`Vault::remove`], with the file written outside the memory lock.
    pub fn remove(&mut self, name: &str) -> io::Result<bool> {
        let mut undo = None;
        let sealed = self.change(|v| {
            let Some(old) = v.take(name) else {
                return Ok(None);
            };
            match v.seal() {
                Ok(s) => {
                    undo = Some(old);
                    Ok(Some(s))
                }
                Err(err) => {
                    v.restore(name, Some(old));
                    Err(err)
                }
            }
        })?;
        let Some(s) = sealed else {
            return Ok(false);
        };
        self.commit(&s, |v| v.restore(name, undo))?;
        Ok(true)
    }

    /// [`Vault::flush_if_due`], with the file written outside the memory
    /// lock.
    pub fn flush_if_due(&mut self, now: Instant) -> io::Result<bool> {
        let s = {
            let mut g = self.shared.lock();
            let VaultState::Ready(v) = &mut *g else {
                return Ok(false);
            };
            if !v.flush_due(now) {
                return Ok(false);
            }
            v.seal()?
        };
        match self.store(&s) {
            Ok(()) => self.mark_saved(&s, now),
            Err(WriteErr::Before(e)) => return Err(e),
            Err(WriteErr::After(e)) => {
                self.mark_saved(&s, now);
                warn_committed(&e)
            }
        }
        Ok(true)
    }

    /// [`Vault::flush`], with the file written outside the memory lock.
    pub fn flush(&mut self) -> io::Result<()> {
        let now = Instant::now();
        let s = {
            let mut g = self.shared.lock();
            let VaultState::Ready(v) = &mut *g else {
                return Ok(());
            };
            if !v.dirty() {
                return Ok(());
            }
            v.seal()?
        };
        let r = self.store(&s);
        if !matches!(r, Err(WriteErr::Before(_))) {
            self.mark_saved(&s, now);
        }
        finish(r)
    }

    /// Write `s`: on success (or a failure after the rename) it is saved;
    /// on a failure before the rename `undo` puts memory back as the file
    /// still has it.
    fn commit(&mut self, s: &Sealed, undo: impl FnOnce(&mut Vault)) -> io::Result<()> {
        let now = Instant::now();
        match self.store(s) {
            Ok(()) => self.mark_saved(s, now),
            Err(WriteErr::Before(err)) => {
                if let VaultState::Ready(v) = &mut *self.shared.lock() {
                    undo(v);
                }
                return Err(err);
            }
            Err(WriteErr::After(err)) => {
                self.mark_saved(s, now);
                warn_committed(&err)
            }
        }
        Ok(())
    }
}

/// Check the dir, then: temp file in the same dir (0600), fsync, rename,
/// fsync the dir. A failure before the rename removes the temp file and
/// leaves the old file as it was; one after it is `After`.
fn write_atomic(
    file: &Path,
    bytes: &[u8],
    dir_sync: fn(&Path) -> io::Result<()>,
) -> Result<(), WriteErr> {
    let dir = file
        .parent()
        .ok_or_else(|| WriteErr::Before(io::Error::other("vault path has no directory")))?;
    check_dir(dir, true).map_err(WriteErr::Before)?;
    let tmp = dir.join(".vault.bin.tmp");
    let _ = std::fs::remove_file(&tmp);
    let staged = (|| {
        let mut f = crate::fsx::new_private_file(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, file)
    })();
    if let Err(e) = staged {
        let _ = std::fs::remove_file(&tmp);
        return Err(WriteErr::Before(e));
    }
    dir_sync(dir).map_err(WriteErr::After)
}

#[cfg(test)]
mod win_key_tests {
    use super::win_key_ok;
    use saiife_win::sid::service_sid;

    fn table(s: &str) -> String {
        format!("O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{s})")
    }

    #[test]
    fn the_table_row_is_accepted() {
        let s = service_sid("saiifed");
        win_key_ok(&table(&s), &s).unwrap();
    }

    #[test]
    fn anything_else_is_refused() {
        let s = service_sid("saiifed");
        // Another SID's key file: this daemon has no read.
        win_key_ok(&table(&s), "S-1-5-21-1-2-3-1001").unwrap_err();
        // The service may write it.
        win_key_ok(&format!("O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;{s})"), &s).unwrap_err();
        // Users may read it.
        win_key_ok(&format!("{}(A;;FR;;;BU)", table(&s)), &s).unwrap_err();
        // A user owns it, so it can give itself anything.
        win_key_ok(
            &format!("O:S-1-5-21-1-2-3-1001D:P(A;;FA;;;SY)(A;;FR;;;{s})"),
            &s,
        )
        .unwrap_err();
        // No read at all, a deny, and text that is no descriptor.
        win_key_ok("O:BAG:SYD:P(A;;FA;;;SY)", &s).unwrap_err();
        win_key_ok(&format!("O:BAG:SYD:P(D;;FR;;;{s})(A;;FR;;;{s})"), &s).unwrap_err();
        win_key_ok("nonsense", &s).unwrap_err();
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const KEY: [u8; 32] = [7; 32];

    fn entry(name: &str, value: &str) -> Entry {
        let mut fields = BTreeMap::new();
        fields.insert("token".to_string(), Zeroizing::new(value.to_string()));
        Entry {
            name: name.into(),
            kind: Kind::Token,
            fields,
            allowed_services: vec!["github".into()],
            created_by: 1000,
            created: "2026-10-26T10:00:00Z".into(),
            last_used: None,
            rotate_after: None,
        }
    }

    struct Env {
        _t: tempfile::TempDir,
        key: PathBuf,
        file: PathBuf,
    }

    fn env() -> Env {
        let t = tempfile::tempdir().unwrap();
        let key = t.path().join("vault-key");
        std::fs::write(&key, KEY).unwrap();
        // The key is the daemon's own and private (macOS checks it).
        std::fs::set_permissions(
            &key,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
        )
        .unwrap();
        let file = t.path().join("vault").join("vault.bin");
        Env { _t: t, key, file }
    }

    fn ready(e: &Env) -> Vault {
        match open(&e.key, &e.file) {
            VaultState::Ready(v) => v,
            VaultState::Unavailable(r) => panic!("unavailable: {r}"),
        }
    }

    fn reason(e: &Env) -> String {
        match open(&e.key, &e.file) {
            VaultState::Ready(_) => panic!("ready"),
            VaultState::Unavailable(r) => r,
        }
    }

    #[test]
    fn round_trip_put_reopen() {
        let e = env();
        let mut v = ready(&e);
        v.put(entry("gh", "s3cret-value")).unwrap();
        drop(v);
        let v = ready(&e);
        let got = v.get("gh").unwrap();
        assert_eq!(got.fields["token"].as_str(), "s3cret-value");
        assert_eq!(got.allowed_services, vec!["github".to_string()]);
        assert_eq!(v.list().len(), 1);
        let raw = std::fs::read(&e.file).unwrap();
        assert!(!raw.windows(12).any(|w| w == b"s3cret-value"));
        assert_eq!(&raw[..8], MAGIC);
        assert_eq!(raw[8], VERSION);
    }

    #[test]
    fn cloud_kinds_roundtrip_vault() {
        let e = env();
        let mut v = ready(&e);
        let akid = concat!("AKI", "A", "TESTTESTTEST0001");
        let sk = concat!("sk-", "aws-test-secret-0001");
        let pem = concat!(
            "-----BEGIN ",
            "PRIVATE KEY-----\n",
            "TESTBODYTESTBODY0001\n",
            "-----END ",
            "PRIVATE KEY-----\n"
        );
        for (name, kind, fields) in [
            (
                "a",
                Kind::Aws,
                vec![("access_key_id", akid), ("secret_access_key", sk)],
            ),
            (
                "g",
                Kind::GcpSa,
                vec![
                    ("client_email", "sa@p.iam.gserviceaccount.com"),
                    ("private_key", pem),
                    ("private_key_id", "abcd1234"),
                ],
            ),
            (
                "z",
                Kind::AzureSp,
                vec![
                    ("tenant_id", "t.example.com"),
                    ("client_id", "c"),
                    ("client_secret", "cs-test-0001"),
                ],
            ),
        ] {
            let mut en = entry(name, "x");
            en.kind = kind;
            en.fields = fields
                .into_iter()
                .map(|(k, v)| (k.to_string(), Zeroizing::new(v.to_string())))
                .collect();
            v.put(en).unwrap();
        }
        drop(v);
        let v = ready(&e);
        assert_eq!(v.get("a").unwrap().kind, Kind::Aws);
        assert_eq!(v.get("g").unwrap().kind, Kind::GcpSa);
        assert_eq!(v.get("g").unwrap().fields["private_key"].as_str(), pem);
        assert_eq!(v.get("z").unwrap().kind, Kind::AzureSp);
        assert_eq!(
            serde_json::to_string(&[Kind::Aws, Kind::GcpSa, Kind::AzureSp]).unwrap(),
            r#"["aws","gcp_sa","azure_sp"]"#
        );
        let raw = std::fs::read(&e.file).unwrap();
        assert!(!raw.windows(8).any(|w| w == b"TESTBODY"));
        // The values are not in Debug output.
        assert!(!format!("{:?}", v.get("a").unwrap()).contains("aws-test-secret"));
    }

    #[test]
    fn new_nonce_every_write() {
        let e = env();
        let mut v = ready(&e);
        v.put(entry("gh", "x")).unwrap();
        let a = std::fs::read(&e.file).unwrap();
        v.put(entry("gh", "x")).unwrap();
        let b = std::fs::read(&e.file).unwrap();
        assert_ne!(a[9..33], b[9..33]);
    }

    #[test]
    fn aad_binds_magic_and_version() {
        let e = env();
        ready(&e).put(entry("gh", "x")).unwrap();
        let mut raw = std::fs::read(&e.file).unwrap();
        raw[8] ^= 1;
        std::fs::write(&e.file, &raw).unwrap();
        assert_eq!(reason(&e), "vault cannot be decrypted");
        raw[8] ^= 1;
        raw[0] ^= 1;
        std::fs::write(&e.file, &raw).unwrap();
        assert_eq!(reason(&e), "vault file is not a saiife vault");
        std::fs::write(&e.file, b"short").unwrap();
        assert_eq!(reason(&e), "vault file is not a saiife vault");
    }

    #[test]
    fn open_with_key_matches_open() {
        let e = env();
        ready(&e).put(entry("gh", "s3cret-value")).unwrap();
        let v = match open_with_key(Zeroizing::new(KEY), &e.file) {
            VaultState::Ready(v) => v,
            VaultState::Unavailable(r) => panic!("unavailable: {r}"),
        };
        assert_eq!(
            v.get("gh").unwrap().fields["token"].as_str(),
            "s3cret-value"
        );
        let names = |v: &Vault| v.list().into_iter().map(|m| m.name).collect::<Vec<_>>();
        assert_eq!(names(&v), names(&ready(&e)));
        match open_with_key(Zeroizing::new([8u8; 32]), &e.file) {
            VaultState::Ready(_) => panic!("wrong key opened the vault"),
            VaultState::Unavailable(r) => assert_eq!(r, "vault cannot be decrypted"),
        }
    }

    #[test]
    fn wrong_key_is_unavailable() {
        let e = env();
        ready(&e).put(entry("gh", "x")).unwrap();
        std::fs::write(&e.key, [8u8; 32]).unwrap();
        assert_eq!(reason(&e), "vault cannot be decrypted");
    }

    #[test]
    fn short_key_is_unavailable() {
        let e = env();
        std::fs::write(&e.key, [7u8; 31]).unwrap();
        assert_eq!(reason(&e), "vault key is not 32 bytes");
        std::fs::write(&e.key, [7u8; 33]).unwrap();
        assert_eq!(reason(&e), "vault key is not 32 bytes");
        std::fs::remove_file(&e.key).unwrap();
        assert_eq!(reason(&e), "no vault key");
    }

    #[test]
    fn missing_vault_with_good_key_is_empty() {
        let e = env();
        let v = ready(&e);
        assert!(v.list().is_empty());
        assert!(!e.file.exists());
    }

    #[test]
    fn atomic_write_leaves_no_temp_on_success() {
        let e = env();
        let mut v = ready(&e);
        v.put(entry("gh", "x")).unwrap();
        v.remove("gh").unwrap();
        let names: Vec<_> = std::fs::read_dir(e.file.parent().unwrap())
            .unwrap()
            .map(|d| d.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("vault.bin")]);
    }

    #[test]
    fn failed_rename_keeps_old_vault() {
        let e = env();
        let mut v = ready(&e);
        v.put(entry("gh", "old")).unwrap();
        let before = std::fs::read(&e.file).unwrap();
        // Seam: the target becomes a non-empty dir, so the rename fails
        // after the temp file was written.
        let moved = e.file.with_file_name("moved.bin");
        std::fs::rename(&e.file, &moved).unwrap();
        std::fs::create_dir(&e.file).unwrap();
        std::fs::write(e.file.join("x"), b"x").unwrap();
        let r = v.put(entry("gh", "new"));
        assert!(r.is_err());
        std::fs::remove_dir_all(&e.file).unwrap();
        std::fs::rename(&moved, &e.file).unwrap();
        assert_eq!(std::fs::read(&e.file).unwrap(), before);
        // The in-memory view did not move ahead of the file.
        assert_eq!(v.get("gh").unwrap().fields["token"].as_str(), "old");
        assert_eq!(
            std::fs::read_dir(e.file.parent().unwrap()).unwrap().count(),
            1
        );
    }

    #[test]
    fn file_and_dir_modes_0600_0700() {
        let e = env();
        ready(&e).put(entry("gh", "x")).unwrap();
        let f = std::fs::metadata(&e.file).unwrap().permissions().mode() & 0o777;
        let d = std::fs::metadata(e.file.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!((f, d), (0o600, 0o700));
    }

    #[test]
    fn debug_never_prints_values() {
        let en = entry("gh", "very-secret-value");
        let s = format!("{en:?}");
        assert!(!s.contains("very-secret-value"), "{s}");
        assert!(s.contains("token"));
    }

    #[test]
    fn add_refuses_when_vault_undecryptable() {
        let e = env();
        ready(&e).put(entry("gh", "x")).unwrap();
        std::fs::write(&e.key, [9u8; 32]).unwrap();
        // There is no `Vault` to call `put` on: only a reason.
        assert!(matches!(open(&e.key, &e.file), VaultState::Unavailable(_)));
    }

    #[test]
    fn names_are_checked() {
        let e = env();
        let mut v = ready(&e);
        for bad in ["", "A", "-a", "a/b", "a b", &"a".repeat(65)] {
            assert!(v.put(entry(bad, "x")).is_err(), "{bad}");
        }
        for ok in ["a", "0a", "gh.prod_1-x", &"a".repeat(64)] {
            v.put(entry(ok, "x")).unwrap();
        }
    }

    #[test]
    fn remove_reports_presence() {
        let e = env();
        let mut v = ready(&e);
        v.put(entry("gh", "x")).unwrap();
        assert!(v.remove("gh").unwrap());
        assert!(!v.remove("gh").unwrap());
        assert!(ready(&e).get("gh").is_none());
    }

    #[test]
    fn last_used_flushed_at_most_once_per_minute() {
        let e = env();
        let mut v = ready(&e);
        v.put(entry("gh", "x")).unwrap();
        let t0 = Instant::now();
        v.touch("gh", "2026-10-26T10:01:00Z");
        // A put just wrote; a flush inside the minute does nothing.
        assert!(!v.flush_if_due(t0 + Duration::from_secs(10)).unwrap());
        assert_eq!(ready(&e).get("gh").unwrap().last_used, None);
        assert!(v.flush_if_due(t0 + Duration::from_secs(61)).unwrap());
        assert_eq!(
            ready(&e).get("gh").unwrap().last_used.as_deref(),
            Some("2026-10-26T10:01:00Z")
        );
        // Nothing dirty: no write. A new touch inside the minute waits.
        assert!(!v.flush_if_due(t0 + Duration::from_secs(200)).unwrap());
        v.touch("gh", "2026-10-26T10:05:00Z");
        assert!(!v.flush_if_due(t0 + Duration::from_secs(100)).unwrap());
        v.flush().unwrap();
        assert_eq!(
            ready(&e).get("gh").unwrap().last_used.as_deref(),
            Some("2026-10-26T10:05:00Z")
        );
    }

    #[test]
    fn existing_dir_is_fixed_to_0700_and_symlinked_dir_refused() {
        let e = env();
        let dir = e.file.parent().unwrap().to_path_buf();
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Open fixes it too.
        let _ = ready(&e);
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        ready(&e).put(entry("gh", "x")).unwrap();
        assert_eq!(mode(&dir), 0o700);
        // A symlinked vault dir is refused at open and at write.
        let other = e.file.parent().unwrap().parent().unwrap().join("elsewhere");
        std::fs::create_dir(&other).unwrap();
        let mut v = ready(&e);
        std::fs::remove_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink(&other, &dir).unwrap();
        assert!(v.put(entry("gh", "y")).is_err());
        assert_eq!(std::fs::read_dir(&other).unwrap().count(), 0);
        assert_eq!(reason(&e), "vault file is not a saiife vault");
    }

    #[test]
    fn failure_after_rename_counts_as_committed() {
        let e = env();
        let mut v = ready(&e);
        v.put(entry("gh", "x")).unwrap();
        v.dir_sync = |_| Err(io::Error::other("injected"));
        v.put(entry("gh2", "y")).unwrap();
        assert!(v.get("gh2").is_some());
        assert!(v.remove("gh").unwrap());
        assert!(v.get("gh").is_none());
        // The file agrees with memory: the removed secret is not back.
        let on_disk = ready(&e);
        assert!(on_disk.get("gh").is_none());
        assert!(on_disk.get("gh2").is_some());
    }

    static IN_SLOW_WRITE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    /// A dir fsync that takes 800 ms (a slow disk).
    fn slow_sync(dir: &Path) -> io::Result<()> {
        IN_SLOW_WRITE.store(true, std::sync::atomic::Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(800));
        real_dir_sync(dir)
    }

    #[test]
    fn read_during_slow_write_does_not_block() {
        let e = env();
        let mut v = ready(&e);
        v.put(entry("gh", "x")).unwrap();
        v.dir_sync = slow_sync;
        let shared = std::sync::Arc::new(Shared::new(VaultState::Ready(v)));
        let s2 = std::sync::Arc::clone(&shared);
        let writer = std::thread::spawn(move || s2.writer().put(entry("gh2", "y")));
        let t = Instant::now();
        while !IN_SLOW_WRITE.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(
                t.elapsed() < Duration::from_secs(10),
                "the write never began"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        // The write is on disk IO now: a connector call's read and touch
        // go straight through.
        let t = Instant::now();
        {
            let mut g = shared.lock();
            let VaultState::Ready(v) = &mut *g else {
                panic!("unavailable");
            };
            assert_eq!(v.get("gh").unwrap().fields["token"].as_str(), "x");
            v.touch("gh", "2026-10-26T11:00:00Z");
        }
        assert!(
            t.elapsed() < Duration::from_millis(200),
            "{:?}",
            t.elapsed()
        );
        writer.join().unwrap().unwrap();
        // The touch made after the snapshot was sealed is still pending.
        let VaultState::Ready(v) = &*shared.lock() else {
            panic!("unavailable");
        };
        assert!(v.dirty());
        assert!(ready(&e).get("gh2").is_some());
    }

    #[test]
    fn older_snapshot_never_overwrites_newer() {
        let e = env();
        let shared = Shared::new(VaultState::Ready(ready(&e)));
        let mut w = shared.writer();
        let (old, new) = {
            let mut g = shared.lock();
            let VaultState::Ready(v) = &mut *g else {
                panic!("unavailable");
            };
            v.insert(entry("a", "1")).unwrap();
            let old = v.seal().unwrap();
            v.insert(entry("b", "2")).unwrap();
            (old, v.seal().unwrap())
        };
        assert!(w.store(&new).is_ok());
        assert!(w.store(&old).is_ok());
        drop(w);
        let on_disk = ready(&e);
        assert!(on_disk.get("a").is_some() && on_disk.get("b").is_some());
    }

    #[test]
    fn writer_keeps_commit_semantics() {
        let e = env();
        let shared = Shared::new(VaultState::Ready(ready(&e)));
        shared.writer().put(entry("gh", "old")).unwrap();
        // A failure before the rename: memory stays as the file is.
        let moved = e.file.with_file_name("moved.bin");
        std::fs::rename(&e.file, &moved).unwrap();
        std::fs::create_dir(&e.file).unwrap();
        std::fs::write(e.file.join("x"), b"x").unwrap();
        assert!(shared.writer().put(entry("gh", "new")).is_err());
        assert!(shared.writer().remove("gh").is_err());
        std::fs::remove_dir_all(&e.file).unwrap();
        std::fs::rename(&moved, &e.file).unwrap();
        {
            let VaultState::Ready(v) = &*shared.lock() else {
                panic!("unavailable");
            };
            assert_eq!(v.get("gh").unwrap().fields["token"].as_str(), "old");
        }
        // A failure after it: done.
        if let VaultState::Ready(v) = &mut *shared.lock() {
            v.dir_sync = |_| Err(io::Error::other("injected"));
        }
        assert!(shared.writer().remove("gh").unwrap());
        assert!(!shared.writer().remove("gh").unwrap());
        assert!(ready(&e).get("gh").is_none());
        // An unavailable vault refuses changes.
        let gone = Shared::new(VaultState::Unavailable("x".into()));
        assert!(gone.writer().put(entry("gh", "x")).is_err());
        assert!(!gone.writer().flush_if_due(Instant::now()).unwrap());
    }

    #[test]
    fn macos_key_must_be_own_and_private() {
        // Linux: the systemd credential, as before.
        assert_eq!(key_file_ok(false, 0, 0o100644, 990), Ok(()));
        // macOS: 0400 (or 0600) of the daemon uid.
        assert_eq!(key_file_ok(true, 990, 0o100400, 990), Ok(()));
        assert_eq!(key_file_ok(true, 990, 0o100600, 990), Ok(()));
        assert_eq!(
            key_file_ok(true, 0, 0o100400, 990),
            Err("vault key is not owned by the daemon user")
        );
        assert_eq!(
            key_file_ok(true, 990, 0o100440, 990),
            Err("vault key is open to group or others (must be 0400)")
        );
        assert_eq!(
            key_file_ok(true, 990, 0o100404, 990),
            Err("vault key is open to group or others (must be 0400)")
        );
    }

    #[test]
    fn own_0400_key_opens() {
        let e = env();
        std::fs::set_permissions(&e.key, std::fs::Permissions::from_mode(0o400)).unwrap();
        ready(&e);
    }

    /// A FIFO at `p` (rustix has no `mknodat` on macOS: `mkfifo(1)` there).
    fn mkfifo(p: &Path) {
        #[cfg(target_os = "linux")]
        rustix::fs::mknodat(
            rustix::fs::CWD,
            p,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        #[cfg(not(target_os = "linux"))]
        assert!(std::process::Command::new("/usr/bin/mkfifo")
            .args(["-m", "600"])
            .arg(p)
            .status()
            .unwrap()
            .success());
    }

    #[test]
    fn fifo_or_symlinked_key_is_unavailable_without_blocking() {
        let e = env();
        std::fs::remove_file(&e.key).unwrap();
        mkfifo(&e.key);
        let t = Instant::now();
        assert_eq!(reason(&e), "no vault key");
        assert!(t.elapsed() < Duration::from_secs(1));
        std::fs::remove_file(&e.key).unwrap();
        let real = e.key.with_file_name("real-key");
        std::fs::write(&real, KEY).unwrap();
        std::os::unix::fs::symlink(&real, &e.key).unwrap();
        assert_eq!(reason(&e), "no vault key");
    }

    #[test]
    fn vault_file_that_cannot_be_opened_is_not_called_damaged() {
        if rustix::process::geteuid().is_root() {
            return; // root reads a mode 000 file
        }
        let e = env();
        ready(&e).put(entry("gh", "x")).unwrap();
        let mode = |m| std::fs::set_permissions(&e.file, std::fs::Permissions::from_mode(m));
        mode(0o000).unwrap();
        let r = reason(&e);
        assert!(r.starts_with("vault file cannot be opened: "), "{r}");
        assert!(!damaged(&r));
        mode(0o600).unwrap();
        assert!(ready(&e).get("gh").is_some());
        for r in [
            "vault cannot be decrypted",
            "vault file is not a saiife vault",
        ] {
            assert!(damaged(r));
        }
        assert!(!damaged("no vault key"));
    }

    #[test]
    fn fifo_or_symlinked_vault_file_is_unavailable() {
        let e = env();
        ready(&e).put(entry("gh", "x")).unwrap();
        let real = e.file.with_file_name("real.bin");
        std::fs::rename(&e.file, &real).unwrap();
        std::os::unix::fs::symlink(&real, &e.file).unwrap();
        assert_eq!(reason(&e), "vault file is not a saiife vault");
        std::fs::remove_file(&e.file).unwrap();
        mkfifo(&e.file);
        let t = Instant::now();
        assert_eq!(reason(&e), "vault file is not a saiife vault");
        assert!(t.elapsed() < Duration::from_secs(1));
    }
}
