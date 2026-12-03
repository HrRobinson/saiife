//! The calculator's data image (plan 52 R52-3): one copy of the held
//! snapshot, `/snapshot.sqlite` (0444), in a journal-less ext4 `data.img`.
//!
//! The image is made from a fresh `O_EXCL` 0700 staging directory that
//! holds only a **copy** of the snapshot, filled from the already-open
//! descriptor (never the snapshot's path again, never a hard link: a link
//! would share the live snapshot's inode, so the `chmod` below would change
//! the live file, and a link fails across filesystems).

use crate::pins;
use crate::tools::{Tool, Tools};
use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Debug builds: `1` selects [`Imager::RawCopy`] (data.img is a verbatim
/// copy of the snapshot). Release builds ignore it.
pub const RAW_SEAM: &str = "SAIIFE_TEST_CALCBOX_RAW_DATA";

/// The one file in the image.
pub const SNAPSHOT_NAME: &str = "snapshot.sqlite";
const PART: &str = ".data.img.part";
const BLOCK: u64 = 4096;
const SLACK: u64 = 64 * 1024 * 1024;
const MKE2FS_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Imager {
    Mke2fs,
    /// Debug builds only: data.img is a verbatim copy of the snapshot.
    #[cfg(debug_assertions)]
    RawCopy,
}

impl Imager {
    /// `RawCopy` when the debug seam asks for it, else `Mke2fs`.
    pub fn from_env(env: &dyn Fn(&str) -> Option<OsString>) -> Imager {
        #[cfg(debug_assertions)]
        if env(RAW_SEAM).is_some_and(|v| v == "1") {
            return Imager::RawCopy;
        }
        let _ = env;
        Imager::Mke2fs
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataImage {
    pub path: PathBuf,
    pub sha256: String,
    pub bytes: u64,
}

/// Blocks of 4 KiB: `ceil((snapshot_bytes * 11 / 10 + 64 MiB) / 4 KiB)`.
pub fn image_blocks(snap_bytes: u64) -> u64 {
    let b = (snap_bytes as u128) * 11 / 10 + SLACK as u128;
    b.div_ceil(BLOCK as u128) as u64
}

/// Builds `<box_dir>/data.img` from the snapshot open as `snap` (its
/// content is copied through the descriptor; its path is never re-opened
/// and the held file is not touched). The image is in its final state
/// (mode 0640) when this returns.
pub fn build(
    tools: &Tools,
    imager: Imager,
    snap: &File,
    snap_bytes: u64,
    box_dir: &Path,
) -> Result<DataImage, String> {
    let stage = Stage::create(box_dir)?;
    let r = build_in(tools, imager, snap, snap_bytes, box_dir, &stage.dir);
    drop(stage);
    if r.is_err() {
        let _ = std::fs::remove_file(box_dir.join(PART));
    }
    r
}

fn build_in(
    tools: &Tools,
    imager: Imager,
    snap: &File,
    snap_bytes: u64,
    box_dir: &Path,
    stage: &Path,
) -> Result<DataImage, String> {
    fill_stage(stage, snap, snap_bytes)?;
    let part = box_dir.join(PART);
    // A leftover (or a planted link) is removed, never written through.
    if std::fs::symlink_metadata(&part).is_ok() {
        std::fs::remove_file(&part).map_err(|e| format!("data image: {PART}: {e}"))?;
    }
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(&part)
        .map_err(|e| format!("data image: {PART}: {e}"))?;
    let made = identity(&f)?;
    match imager {
        Imager::Mke2fs => {
            let blocks = image_blocks(snap_bytes).to_string();
            let args: Vec<std::ffi::OsString> = [
                "-q",
                "-t",
                "ext4",
                "-O",
                "^has_journal",
                "-E",
                "root_owner=0:0",
                "-L",
                "shield-data",
                "-b",
                "4096",
                "-d",
            ]
            .iter()
            .map(Into::into)
            .chain([stage.into(), part.clone().into(), blocks.into()])
            .collect();
            let refs: Vec<&std::ffi::OsStr> = args.iter().map(|a| a.as_os_str()).collect();
            tools
                .run(Tool::Mke2fs, &refs, MKE2FS_TIMEOUT)
                .map_err(|e| format!("data image: mke2fs: {e:?}"))?;
        }
        #[cfg(debug_assertions)]
        Imager::RawCopy => {
            let mut src = std::fs::File::open(stage.join(SNAPSHOT_NAME))
                .map_err(|e| format!("data image: {e}"))?;
            io::copy(&mut src, &mut &f).map_err(|e| format!("data image: {e}"))?;
        }
    }
    drop(f);
    // The tool wrote through its own descriptor: reopen the part file (a
    // plain file only) for the final mode and fsync.
    // It must still be the file made above (review Low, PR #54): the box
    // dir is group-writable, and the hash is what `create` checks against.
    let f = open_plain(&part).map_err(|e| format!("data image: {PART}: {e}"))?;
    if identity(&f)? != made {
        return Err(format!(
            "data image: {PART} was replaced while it was built"
        ));
    }
    f.set_permissions(std::fs::Permissions::from_mode(0o640))
        .map_err(|e| format!("data image: {e}"))?;
    f.sync_all().map_err(|e| format!("data image: {e}"))?;
    // hashed through this descriptor, never by re-opening a path
    let bytes = f.metadata().map_err(|e| e.to_string())?.len();
    let sha256 = pins::sha256_fd(&f).map_err(|e| format!("data image: hash: {e}"))?;
    drop(f);
    let target = box_dir.join(crate::paths::DATA_DISK);
    std::fs::rename(&part, &target).map_err(|e| format!("data image: rename: {e}"))?;
    if let Ok(d) = File::open(box_dir) {
        let _ = d.sync_all();
    }
    Ok(DataImage {
        path: target,
        sha256,
        bytes,
    })
}

/// `(dev, ino)` of an open file.
fn identity(f: &File) -> Result<(u64, u64), String> {
    use std::os::unix::fs::MetadataExt;
    let m = f.metadata().map_err(|e| format!("data image: {e}"))?;
    Ok((m.dev(), m.ino()))
}

/// A plain file opened through `O_NOFOLLOW`.
fn open_plain(p: &Path) -> io::Result<File> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(p)?;
    if !f.metadata()?.file_type().is_file() {
        return Err(io::Error::other("not a plain file"));
    }
    Ok(f)
}

/// The staging directory, removed when dropped (success or failure).
struct Stage {
    dir: PathBuf,
}

impl Stage {
    fn create(box_dir: &Path) -> Result<Stage, String> {
        use ring::rand::SecureRandom;
        let rng = ring::rand::SystemRandom::new();
        for _ in 0..8 {
            let mut b = [0u8; 8];
            rng.fill(&mut b)
                .map_err(|_| "data image: no randomness for the staging name".to_string())?;
            let name: String = b.iter().map(|x| format!("{x:02x}")).collect();
            match Stage::create_named(box_dir, &format!(".stage-{name}")) {
                Ok(s) => return Ok(s),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("data image: staging dir: {e}")),
            }
        }
        Err("data image: no free staging name".into())
    }

    /// `mkdir` (0700) fails on anything already at the name, a link
    /// included; nothing is followed.
    fn create_named(box_dir: &Path, name: &str) -> io::Result<Stage> {
        let dir = box_dir.join(name);
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        Ok(Stage { dir })
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The one file: a fresh `O_EXCL|O_NOFOLLOW` copy of the held snapshot,
/// 0444.
fn fill_stage(stage: &Path, snap: &File, snap_bytes: u64) -> Result<(), String> {
    let out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(stage.join(SNAPSHOT_NAME))
        .map_err(|e| format!("data image: {SNAPSHOT_NAME}: {e}"))?;
    let n = copy_all(snap, &out).map_err(|e| format!("data image: copy: {e}"))?;
    if n != snap_bytes {
        return Err(format!(
            "data image: the snapshot is {n} bytes, expected {snap_bytes}"
        ));
    }
    out.set_permissions(std::fs::Permissions::from_mode(0o444))
        .map_err(|e| format!("data image: {e}"))?;
    out.sync_all().map_err(|e| format!("data image: {e}"))?;
    Ok(())
}

/// Reader over a descriptor at an explicit offset: the held file's own
/// offset is never moved.
struct AtReader<'a> {
    f: &'a File,
    off: u64,
}

impl io::Read for AtReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.f.read_at(buf, self.off)?;
        self.off += n as u64;
        Ok(n)
    }
}

/// Copies `src` from offset 0 to the end into `dst` (at its offset 0).
fn copy_all(src: &File, dst: &File) -> io::Result<u64> {
    #[cfg(target_os = "linux")]
    {
        let mut off_in = 0u64;
        let mut total = 0u64;
        loop {
            match rustix::fs::copy_file_range(src, Some(&mut off_in), dst, None, 1 << 30) {
                Ok(0) => return Ok(total),
                Ok(n) => total += n as u64,
                Err(e) if e == rustix::io::Errno::INTR => continue,
                Err(_) if total == 0 => break, // unsupported here: plain copy
                Err(e) => return Err(e.into()),
            }
        }
    }
    let mut w = dst;
    io::copy(&mut AtReader { f: src, off: 0 }, &mut w)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    const BODY: &[u8] = "Ægir Østergård, Åse Sørensen: 4 200,50 kr\n".as_bytes();

    struct Rig {
        dir: tempfile::TempDir,
        out: PathBuf,
        boxd: PathBuf,
        snap_path: PathBuf,
        snap: File,
        tools: Tools,
    }

    fn script_tools(dir: &Path, body: &str) -> Tools {
        let p = dir.join("p52-t2-mke2fs.sh");
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        let pv = p.into_os_string();
        Tools::system(dir).with_env(&move |k| (k == "SAIIFE_TOOL_MKE2FS").then(|| pv.clone()))
    }

    fn rig(body: impl Fn(&Path) -> String) -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let boxd = dir.path().join("box");
        std::fs::create_dir(&boxd).unwrap();
        let snap_path = dir.path().join("live.sqlite");
        std::fs::write(&snap_path, BODY).unwrap();
        std::fs::set_permissions(&snap_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let snap = File::open(&snap_path).unwrap();
        let tools = script_tools(dir.path(), &body(&out));
        Rig {
            dir,
            out,
            boxd,
            snap_path,
            snap,
            tools,
        }
    }

    /// The fake mke2fs: records argv, lists and stats the `-d` dir (GNU
    /// `stat -c`, else BSD `stat -f` on macOS), and
    /// writes the image file (the last-but-one argument).
    fn fake(out: &Path) -> String {
        let o = out.display();
        format!(
            r#"echo "$@" > {o}/argv
while [ $# -gt 0 ]; do
  case "$1" in -d) d="$2"; shift 2;; *) b="$a"; a="$1"; shift;; esac
done
ls -1A "$d" > {o}/list
stat -c '%a %i %s' "$d/snapshot.sqlite" > {o}/stat 2>/dev/null ||
  stat -f '%Lp %i %z' "$d/snapshot.sqlite" > {o}/stat
cat "$d/snapshot.sqlite" > {o}/copy
echo image-bytes >> "$b"
true"#
        )
    }

    /// `build`, again while the just-written script is busy (ETXTBSY).
    fn go(r: &Rig, imager: Imager) -> Result<DataImage, String> {
        let mut last = Err(String::new());
        for _ in 0..50 {
            last = build(&r.tools, imager, &r.snap, BODY.len() as u64, &r.boxd);
            match &last {
                Err(e) if e.contains("busy") => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                _ => return last,
            }
        }
        last
    }

    fn entries(d: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn image_blocks_formula() {
        assert_eq!(image_blocks(0), 16_384);
        assert_eq!(image_blocks(1 << 30), 304_743);
    }

    #[test]
    fn stage_dir_holds_one_file() {
        let r = rig(fake);
        go(&r, Imager::Mke2fs).unwrap();
        assert_eq!(
            std::fs::read_to_string(r.out.join("list")).unwrap(),
            "snapshot.sqlite\n"
        );
        let stat = std::fs::read_to_string(r.out.join("stat")).unwrap();
        let mut it = stat.split_whitespace();
        assert_eq!(it.next(), Some("444"));
        let ino: u64 = it.next().unwrap().parse().unwrap();
        assert_ne!(ino, r.snap.metadata().unwrap().ino(), "a copy, not a link");
        assert_eq!(std::fs::read(r.out.join("copy")).unwrap(), BODY);
    }

    #[test]
    fn live_snapshot_mode_unchanged() {
        let r = rig(fake);
        let before = r.snap.metadata().unwrap();
        go(&r, Imager::Mke2fs).unwrap();
        let after = r.snap.metadata().unwrap();
        assert_eq!(before.ino(), after.ino());
        assert_eq!(before.mode(), after.mode());
        assert_eq!(before.nlink(), 1);
        assert_eq!(after.nlink(), 1);
        assert_eq!(
            std::fs::metadata(&r.snap_path).unwrap().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn mke2fs_argv() {
        let r = rig(fake);
        let img = go(&r, Imager::Mke2fs).unwrap();
        let argv = std::fs::read_to_string(r.out.join("argv")).unwrap();
        let w: Vec<&str> = argv.split_whitespace().collect();
        let part = r.boxd.join(".data.img.part");
        assert_eq!(
            &w[..11],
            &[
                "-q",
                "-t",
                "ext4",
                "-O",
                "^has_journal",
                "-E",
                "root_owner=0:0",
                "-L",
                "shield-data",
                "-b",
                "4096"
            ]
        );
        assert_eq!(w[11], "-d");
        let stage = Path::new(w[12]);
        assert_eq!(stage.parent(), Some(r.boxd.as_path()));
        assert!(stage
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with(".stage-"));
        assert_eq!(w[13], part.to_str().unwrap());
        assert_eq!(w[14], image_blocks(BODY.len() as u64).to_string());
        assert_eq!(w.len(), 15);
        assert_eq!(img.path, r.boxd.join("data.img"));
        assert!(!part.exists(), "renamed to data.img");
        assert_eq!(
            std::fs::metadata(&img.path).unwrap().mode() & 0o777,
            0o640,
            "final mode"
        );
    }

    #[test]
    fn stage_refuses_planted_link() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("elsewhere");
        std::fs::create_dir(&target).unwrap();
        std::os::unix::fs::symlink(&target, d.path().join(".stage-0011223344556677")).unwrap();
        let e = Stage::create_named(d.path(), ".stage-0011223344556677").err();
        assert_eq!(e.unwrap().kind(), io::ErrorKind::AlreadyExists);
        assert!(entries(&target).is_empty(), "nothing followed");
        // a planted link at the file name inside a fresh stage
        let s = Stage::create_named(d.path(), ".stage-a").unwrap();
        let victim = d.path().join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        std::os::unix::fs::symlink(&victim, s.dir.join(SNAPSHOT_NAME)).unwrap();
        let src = tempfile::tempfile().unwrap();
        assert!(fill_stage(&s.dir, &src, 0).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
    }

    #[test]
    fn a_planted_part_link_is_not_written_through() {
        let r = rig(fake);
        let victim = r.dir.path().join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        std::os::unix::fs::symlink(&victim, r.boxd.join(PART)).unwrap();
        go(&r, Imager::Mke2fs).unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
    }

    #[test]
    fn stage_dir_removed_on_success_and_failure() {
        let r = rig(fake);
        go(&r, Imager::Mke2fs).unwrap();
        assert_eq!(entries(&r.boxd), vec!["data.img".to_string()]);
        let r = rig(|_| "echo boom >&2; exit 3".into());
        let e = go(&r, Imager::Mke2fs).unwrap_err();
        assert!(e.contains("boom"), "{e}");
        assert!(entries(&r.boxd).is_empty(), "{:?}", entries(&r.boxd));
    }

    #[test]
    fn sha256_matches_written_image() {
        let r = rig(fake);
        let img = go(&r, Imager::Mke2fs).unwrap();
        let bytes = std::fs::read(&img.path).unwrap();
        assert_eq!(img.bytes, bytes.len() as u64);
        assert_eq!(img.sha256, pins::sha256_file(&img.path).unwrap());
        assert_eq!(img.sha256.len(), 64);
    }

    #[cfg(not(debug_assertions))]
    #[test]
    fn release_ignores_the_raw_seam() {
        let on = |k: &str| (k == RAW_SEAM).then(|| OsString::from("1"));
        assert_eq!(Imager::from_env(&on), Imager::Mke2fs);
    }

    #[cfg(debug_assertions)]
    #[test]
    fn raw_copy_is_verbatim() {
        let r = rig(fake);
        let img = go(&r, Imager::RawCopy).unwrap();
        assert_eq!(std::fs::read(&img.path).unwrap(), BODY);
        assert!(!r.out.join("argv").exists(), "no mke2fs ran");
        // the seam
        let on = |k: &str| (k == RAW_SEAM).then(|| OsString::from("1"));
        assert_eq!(Imager::from_env(&on), Imager::RawCopy);
        assert_eq!(Imager::from_env(&|_| None), Imager::Mke2fs);
    }

    #[test]
    fn copy_leaves_the_held_offset_alone() {
        let r = rig(fake);
        go(&r, Imager::Mke2fs).unwrap();
        let mut f = &r.snap;
        let mut s = Vec::new();
        io::Read::read_to_end(&mut f, &mut s).unwrap();
        assert_eq!(s, BODY);
    }
}
