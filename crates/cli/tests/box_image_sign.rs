//! `saiife box image sign` (plan 52 Task 5) and the canonical manifest bytes
//! with `serde_json/preserve_order` unified on (the saiife binary's build).
#![cfg(target_os = "linux")]

use saiife_boxhost::image::sign::{canonical, key_id, public_key, verify};
use saiife_boxhost::image::Manifest;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::process::{Command, Output};

/// The canonical bytes of the manifest `manifest_for("aaaa…")` builds.
const EXPECTED: &str = include_str!("../../boxhost/tests/fixtures/canonical-manifest.json");
const SEED: [u8; 32] = [7u8; 32];

fn manifest() -> Manifest {
    Manifest::parse(EXPECTED.trim_end()).expect("the fixture is a valid manifest")
}

fn sign(path: &Path, key: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_saiife"))
        .args(["box", "image", "sign"])
        .arg(path)
        .arg("--key")
        .arg(key)
        .env_clear()
        .output()
        .unwrap()
}

struct W {
    d: tempfile::TempDir,
}

impl W {
    fn new() -> W {
        let d = tempfile::tempdir().unwrap();
        let m = manifest();
        std::fs::write(d.path().join(format!("{}.raw", m.id)), b"img").unwrap();
        std::fs::write(d.path().join(format!("{}.json", m.id)), m.to_json()).unwrap();
        W { d }
    }
    fn raw(&self) -> std::path::PathBuf {
        self.d.path().join(format!("{}.raw", manifest().id))
    }
    fn json(&self) -> std::path::PathBuf {
        self.raw().with_extension("json")
    }
    fn key(&self, name: &str, bytes: &[u8], mode: u32) -> std::path::PathBuf {
        let p = self.d.path().join(name);
        std::fs::write(&p, bytes).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }
}

#[test]
fn canonical_is_stable() {
    let bytes = canonical(&manifest());
    assert_eq!(String::from_utf8(bytes).unwrap(), EXPECTED.trim_end());
}

#[test]
fn cli_sign_refuses_open_key_file() {
    let w = W::new();
    let before = std::fs::read(w.json()).unwrap();
    let key = w.key("open.key", &SEED, 0o644);
    let o = sign(&w.raw(), &key);
    assert_eq!(o.status.code(), Some(2), "{o:?}");
    assert!(String::from_utf8_lossy(&o.stderr).contains("accessible to others"));
    let key = w.key("group.key", &SEED, 0o640);
    assert_eq!(sign(&w.raw(), &key).status.code(), Some(2));
    assert_eq!(
        std::fs::read(w.json()).unwrap(),
        before,
        "manifest untouched"
    );
}

#[test]
fn cli_sign_refuses_bad_key_files() {
    let w = W::new();
    let short = w.key("short.key", &SEED[..31], 0o600);
    assert_eq!(sign(&w.raw(), &short).status.code(), Some(2));
    let long = w.key("long.key", &[7u8; 33], 0o600);
    assert_eq!(sign(&w.raw(), &long).status.code(), Some(2));
    let good = w.key("good.key", &SEED, 0o600);
    let link = w.d.path().join("link.key");
    symlink(&good, &link).unwrap();
    let o = sign(&w.raw(), &link);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("symlink"));
    let o = sign(&w.d.path().join("nope.raw"), &good);
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn cli_sign_writes_a_verifiable_signature() {
    let w = W::new();
    let key = w.key("owner.key", &SEED, 0o600);
    let o = sign(&w.raw(), &key);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    let public = public_key(&SEED);
    assert!(String::from_utf8_lossy(&o.stdout).contains(&key_id(&public)));
    let m = Manifest::parse(&std::fs::read_to_string(w.json()).unwrap()).unwrap();
    assert_eq!(verify(&m, &[public]), Ok(key_id(&public)));
    // Otherwise identical: unsigning gives the original.
    let mut un = m.clone();
    un.signature = None;
    assert_eq!(un, manifest());
    // No temp file left behind.
    let names: Vec<_> = std::fs::read_dir(w.d.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(!names.iter().any(|n| n.ends_with(".tmp")), "{names:?}");
}
