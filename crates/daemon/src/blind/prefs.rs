//! A user's Data Shield preferences (plan 49 R49-5, Task 9): the number
//! locale remembered per dataset, `{"<dataset>": "da" | "en"}` in
//! `<blind>/prefs/<uid>.json` (0600 in a 0700 dir, written temp + rename,
//! never through a link).
//!
//! A missing, unreadable, linked, foreign or damaged file loads as no
//! preference: the user is asked again (never a guessed locale).

use super::{lock, write_private};
use crate::ops::Ctx;
use saiife_shield::lang::NumberLocale;
use saiife_shield::schema::DatasetName;
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::PathBuf;
use std::sync::Mutex;

/// The prefs dir under the blind root.
pub const PREFS_DIR: &str = "prefs";
/// The largest prefs file read.
const MAX_PREFS_BYTES: u64 = 64 << 10;

/// One change at a time (a read, a change, a write).
static WRITE: Mutex<()> = Mutex::new(());

/// What one user chose.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct Prefs {
    /// Dataset name -> the locale an ambiguous number is read in.
    pub number_locale: BTreeMap<String, NumberLocale>,
}

impl Prefs {
    /// The remembered locale for `ds`.
    pub fn number_locale(&self, ds: &DatasetName) -> Option<NumberLocale> {
        self.number_locale.get(ds.as_str()).copied()
    }
}

/// `<blind>/prefs/<uid>.json`.
pub fn path_of(ctx: &Ctx, uid: u32) -> PathBuf {
    ctx.blind.root.join(PREFS_DIR).join(format!("{uid}.json"))
}

/// The prefs of `uid`; empty when there are none or the file is not one
/// the daemon wrote (a link, another owner, group or other access, too
/// large, not valid).
pub fn load(ctx: &Ctx, uid: u32) -> Prefs {
    read(&path_of(ctx, uid)).ok().flatten().unwrap_or_default()
}

fn read(p: &std::path::Path) -> io::Result<Option<Prefs>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let f = std::fs::OpenOptions::new()
        .read(true)
        // M2 (T9b review): a FIFO or device planted at the path must not
        // block the open; the fstat below refuses anything but a file.
        .custom_flags(
            (rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::NOCTTY)
                .bits() as i32,
        )
        .open(p);
    let f = match f {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let md = f.metadata()?;
    if !md.is_file() || md.uid() != crate::fsx::process_uid() || md.mode() & 0o077 != 0 {
        return Err(io::Error::other("not a prefs file of the daemon"));
    }
    let mut b = Vec::new();
    f.take(MAX_PREFS_BYTES + 1).read_to_end(&mut b)?;
    if b.len() as u64 > MAX_PREFS_BYTES {
        return Err(io::Error::other("too large"));
    }
    serde_json::from_slice(&b)
        .map(Some)
        .map_err(|_| io::Error::other("not valid"))
}

/// Sets (`Some`) or clears (`None`) `uid`'s number locale for `ds`.
pub fn set_number_locale(
    ctx: &Ctx,
    uid: u32,
    ds: &DatasetName,
    l: Option<NumberLocale>,
) -> Result<(), String> {
    let _g = lock(&WRITE);
    let path = path_of(ctx, uid);
    // A damaged file is replaced (it loads as empty anyway).
    let mut p = read(&path).ok().flatten().unwrap_or_default();
    match l {
        Some(l) => {
            p.number_locale.insert(ds.to_string(), l);
        }
        None => {
            p.number_locale.remove(ds.as_str());
        }
    }
    let bytes = serde_json::to_vec(&p).map_err(|e| e.to_string())?;
    super::private_dir(&ctx.blind.root).map_err(|e| e.to_string())?;
    write_private(&path, &bytes).map_err(|e| format!("the preferences could not be saved: {e}"))
}
