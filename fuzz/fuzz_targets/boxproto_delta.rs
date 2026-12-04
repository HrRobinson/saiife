#![no_main]
use libfuzzer_sys::fuzz_target;
use saiife_boxproto::delta::{
    apply_manifest, is_git_alias, normalize_component, BlobSink, DeltaError, Limits, Op, Reader,
    MAX_DEPTH,
};
use saiife_boxproto::frame::{read_frame, write_frame, Frame};
use saiife_boxproto::manifest::{check_path, BaseManifest};
use saiife_wire::text::is_unsafe_char;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{self, Cursor};
use std::sync::LazyLock;

// Byte 0 picks the mode, the rest is the input:
// - bit 2 set: the rest is a base manifest JSON text (`BaseManifest::parse`);
// - otherwise the rest is a stream of boxproto frames (tag, u32 BE length,
//   body) fed to a delta `Reader`: bit 0 set validates against the fixture
//   base manifest below (`Reader::new`), clear is `Reader::paths_only`;
//   bit 1 set rewrites each entry header's `sha256` to the hash of the
//   content bytes that follow it, so the fuzzer gets past the hash check.

fn sha(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// The fixture of `crates/boxproto/tests/delta_adversarial.rs`, plus one
/// NFD path as a macOS checkout commits it.
const FIXTURE: &[(&str, &str, u32, &[u8])] = &[
    ("README.md", "file", 0o644, b"hello\n"),
    ("cafe\u{301}.txt", "file", 0o644, b"cafe\n"),
    ("docs/a", "file", 0o644, b"doc a\n"),
    ("docs/b", "file", 0o644, b"doc b\n"),
    ("ln", "symlink", 0, b"docs"),
    ("run.sh", "file", 0o755, b"#!/bin/sh\n"),
    ("src/lib.rs", "file", 0o644, b"pub fn f() {}\n"),
    ("src/main.rs", "file", 0o644, b"fn main() {}\n"),
    ("src/util/mod.rs", "file", 0o644, b"// util\n"),
    ("tests/t.rs", "file", 0o644, b"#[test] fn t() {}\n"),
    ("z.txt", "file", 0o644, b"zzz\n"),
];

static BASE: LazyLock<BaseManifest> = LazyLock::new(|| {
    let mut entries = serde_json::Map::new();
    let mut bytes = 0u64;
    for (p, kind, mode, content) in FIXTURE {
        bytes += content.len() as u64;
        entries.insert(
            p.to_string(),
            json!({"kind": kind, "mode": mode, "size": content.len(), "sha256": sha(content)}),
        );
    }
    let m = json!({
        "version": 1,
        "repo": "demo",
        "base_commit": "c".repeat(40),
        "snapshot_commit": "d".repeat(40),
        "files": entries.len(),
        "bytes": bytes,
        "entries": entries,
    });
    BaseManifest::parse(&m.to_string()).expect("the fixture is a valid manifest")
});

/// Checks the `BlobSink` contract the reader promises: `begin`, `write`s,
/// then `finish` with the verified hash of exactly the bytes written.
#[derive(Default)]
struct Sink {
    cur: Option<Vec<u8>>,
    finished: usize,
}

impl BlobSink for Sink {
    fn begin(&mut self) -> io::Result<()> {
        assert!(self.cur.is_none(), "begin while a blob is open");
        self.cur = Some(Vec::new());
        Ok(())
    }
    fn write(&mut self, b: &[u8]) -> io::Result<()> {
        assert!(!b.is_empty(), "an empty write");
        self.cur
            .as_mut()
            .expect("write before begin")
            .extend_from_slice(b);
        Ok(())
    }
    fn finish(&mut self, sha256: &str) -> io::Result<()> {
        let b = self.cur.take().expect("finish before begin");
        assert_eq!(sha(&b), sha256, "finish with an unverified hash");
        self.finished += 1;
        Ok(())
    }
}

fn has_float(v: &Value) -> bool {
    match v {
        Value::Number(n) => n.is_f64(),
        Value::Array(a) => a.iter().any(has_float),
        Value::Object(o) => o.values().any(has_float),
        _ => false,
    }
}

/// Every reason (and the rendered error) is free of unsafe chars.
fn assert_clean(e: &DeltaError) {
    assert!(!e.reason.chars().any(is_unsafe_char), "{:?}", e.reason);
    assert!(!e.to_string().chars().any(is_unsafe_char), "{e:?}");
}

/// Bit 1: each non-delete entry's `sha256` becomes the hash of the new
/// content in the Bytes frames after it (skipping a modify's old bytes).
fn fix_hashes(frames: &mut [Frame]) {
    for i in 0..frames.len() {
        let Frame::Json(v) = &frames[i] else {
            continue;
        };
        if v.get("t").and_then(Value::as_str) != Some("entry") {
            continue;
        }
        let op = v.get("op").and_then(Value::as_str);
        if op == Some("delete") {
            continue;
        }
        let size = v.get("size").and_then(Value::as_u64).unwrap_or(0);
        let old = if op == Some("modify") {
            v.get("old_size").and_then(Value::as_u64).unwrap_or(0)
        } else {
            0
        };
        let mut content = Vec::new();
        for f in &frames[i + 1..] {
            match f {
                Frame::Bytes(b) => content.extend_from_slice(b),
                Frame::Json(_) => break,
            }
        }
        let start = old.min(content.len() as u64) as usize;
        let end = old.saturating_add(size).min(content.len() as u64) as usize;
        let h = sha(&content[start..end]);
        if let Frame::Json(Value::Object(o)) = &mut frames[i] {
            o.insert("sha256".into(), h.into());
        }
    }
}

fn manifest_mode(rest: &[u8]) {
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    let Ok(m) = BaseManifest::parse(text) else {
        return;
    };
    // What `parse` documents it checked.
    assert_eq!(m.files, m.entries.len() as u64);
    assert_eq!(m.bytes, m.entries.values().map(|e| e.size).sum::<u64>());
    for p in m.entries.keys() {
        assert_eq!(check_path(p), Ok(()));
    }
    let again = serde_json::to_string(&m).expect("a manifest serializes");
    assert_eq!(BaseManifest::parse(&again).as_ref(), Ok(&m));
    assert_eq!(m.sha256().len(), 64);
}

fn delta_mode(flags: u8, rest: &[u8]) {
    let mut frames = Vec::new();
    let mut r = Cursor::new(rest);
    loop {
        match read_frame(&mut r) {
            Ok(Some(f)) => frames.push(f),
            Ok(None) | Err(_) => break,
        }
    }
    // A frame read back after writing is the same frame (JSON floats are
    // left out: serde_json's default float parse is not exact).
    for f in &frames {
        let mut buf = Vec::new();
        if write_frame(&mut buf, f).is_err() {
            continue;
        }
        let back = read_frame(&mut Cursor::new(&buf))
            .expect("a written frame reads back")
            .expect("not EOF");
        match f {
            Frame::Json(v) if has_float(v) => {}
            _ => assert_eq!(&back, f),
        }
    }
    if flags & 2 != 0 {
        fix_hashes(&mut frames);
    }

    let with_base = flags & 1 != 0;
    let base: &BaseManifest = &BASE;
    let mut sink = Sink::default();
    let mut reader = if with_base {
        Reader::new(base, Limits::default(), &mut sink)
    } else {
        Reader::paths_only(Limits::default(), &mut sink)
    };
    let mut ended = false;
    for f in frames {
        match reader.push(f) {
            Ok(done) => {
                if ended {
                    panic!("a frame after the end frame was accepted");
                }
                ended = done;
            }
            Err(e) => {
                assert_clean(&e);
                // Errors stick.
                assert_eq!(reader.push(Frame::Bytes(Vec::new())), Err(e.clone()));
                assert_eq!(reader.finish(), Err(e));
                return;
            }
        }
    }
    let v = match reader.finish() {
        Ok(v) => v,
        Err(e) => {
            // After the end frame only the resulting-tree checks remain.
            assert!(
                !ended || e.reason.contains("would be both") || e.reason.contains("goes through"),
                "{e:?}"
            );
            assert_clean(&e);
            return;
        }
    };
    assert!(ended);
    let new_sides = v.entries.iter().filter(|h| h.op != Op::Delete).count();
    assert_eq!(sink.finished, new_sides);
    assert!(sink.cur.is_none());

    for (i, h) in v.entries.iter().enumerate() {
        let p = h.path.as_str();
        assert_eq!(check_path(p), Ok(()), "{p:?}");
        assert!(!p.split('/').any(is_git_alias), "{p:?}");
        assert!(p.split('/').count() <= MAX_DEPTH, "{p:?}");
        assert!(!p.chars().any(is_unsafe_char), "{p:?}");
        for c in p.split('/') {
            let n = normalize_component(c);
            assert!(n != ".git", "{p:?}");
        }
        if i > 0 {
            assert!(v.entries[i - 1].path.as_bytes() < p.as_bytes(), "unsorted");
        }
        if with_base {
            let have = base.entries.get(p);
            match h.op {
                Op::Add => assert!(have.is_none(), "{p:?}"),
                Op::Modify | Op::Delete => {
                    let e = have.expect("modify/delete of a base path");
                    assert_eq!(h.old_kind.as_ref(), Some(&e.kind));
                    assert_eq!(h.old_size, Some(e.size));
                    assert_eq!(h.old_sha256.as_deref(), Some(e.sha256.as_str()));
                }
            }
        }
    }
    if with_base {
        // Landing a valid delta on its base gives a valid manifest.
        let landed = apply_manifest(base, &v, None);
        let text = serde_json::to_string(&landed).expect("a manifest serializes");
        assert_eq!(BaseManifest::parse(&text).as_ref(), Ok(&landed));
    }
}

fn run(data: &[u8]) {
    let Some((&flags, rest)) = data.split_first() else {
        return;
    };
    if flags & 4 != 0 {
        manifest_mode(rest);
    } else {
        delta_mode(flags, rest);
    }
}

fuzz_target!(|data: &[u8]| run(data));
