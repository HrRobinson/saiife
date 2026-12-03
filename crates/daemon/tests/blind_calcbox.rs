//! Data Shield calculator boxes (plan 53 Task 2): the daemon's
//! `CalcBoxes` boots a calculator VM per live snapshot through plan 52's box
//! layer and runs checked methods in it. Offline: the VMM is
//! `saiife-fake-ch` (`cargo build -p saiife-boxhost --features fake --bin
//! saiife-fake-ch`) launched directly through the debug seam
//! `SAIIFE_TEST_CALCBOX_CH`; its `FAKE_CH_CALC_GUEST` runs the debug guest
//! `saiife __calc-guest --stdio` (`cargo build -p saiife`) on each vsock
//! connection; the data image is a raw copy (`SAIIFE_TEST_CALCBOX_RAW_DATA`).
//! The seams are environment variables: one test at a time.
#![cfg(all(target_os = "linux", feature = "calc-box"))]

#[path = "common/bins.rs"]
mod bins;
#[path = "../../shield/tests/common/mod.rs"]
mod common;

use saiife_audit::{ChainWriter, WriterOptions};
use saiife_boxhost::image::ubuntu::UBUNTU_CLOUD_FPR;
use saiife_boxhost::image::{
    image_id, sign, Manifest, ManifestBoot, ManifestPin, ManifestUbuntu, ManifestVmm,
    Store as ImageStore, SHIELD_CALC,
};
use saiife_boxhost::pins::sha256_file;
use saiife_daemon::blind::calc::{self, HeldSnapshot, CALC_SEAM};
use saiife_daemon::blind::calcbox::{
    BoxError, BOX_UNAVAILABLE_TEXT, BOX_UNSIGNED_LABEL, CH_SEAM, IDLE_SEAM, IMAGE_STALE_TEXT,
    UNSIGNED_LOCKED_TEXT, WAIT_SEAM,
};
use saiife_daemon::box_images::ImagePaths;
use saiife_daemon::ops::{Ctx, CtxInit, Mode, PolicyState};
use saiife_daemon::writer::{self, WriterConfig};
use saiife_policy::{Directory, FixedDirectory, Fsync};
use saiife_shield::calc::Caps;
use saiife_shield::calc_proto::{CalcAnswer, CalcJob, CALC_JOB_VERSION};
use saiife_shield::schema::DatasetName;
use saiife_shield::snapshot::hash_file;
use serde_json::Value;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const BALANCE: &str = "SELECT SUM(i.amount) AS owed, c.credit_limit FROM invoices i \
    JOIN customers c ON c.id = i.customer_id WHERE c.id = :p1 AND i.status = 'open'";

/// The release key of these tests (plan 52's test seed).
const SEED: [u8; 32] = [7u8; 32];
/// A key nobody trusts.
const OTHER_SEED: [u8; 32] = [9u8; 32];

/// The env seams are process-wide: one test at a time.
static SEAMS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Every knob a test may set, cleared before each.
const KNOBS: &[&str] = &[
    "FAKE_CH_CALC_PONG_BUMP",
    "FAKE_CH_CALC_HANG_JOB",
    "FAKE_CH_EXIT_AT_START",
    "FAKE_CH_STDERR",
    IDLE_SEAM,
    WAIT_SEAM,
    "SAIIFE_TEST_CALCBOX_NO_KVM",
    "SAIIFE_TEST_BOX_ROOT",
    "SAIIFE_TEST_BLIND_NO_LANDLOCK",
];

fn scratch() -> tempfile::TempDir {
    let base = std::env::var_os("SAIIFE_TEST_TMP")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_TARGET_TMPDIR")));
    std::fs::create_dir_all(&base).unwrap();
    tempfile::Builder::new()
        .prefix("cb")
        .tempdir_in(base)
        .unwrap()
}

fn landlock() -> bool {
    saiife_system::sandbox::landlock_abi() > 0
}

fn hex(c: char) -> String {
    c.to_string().repeat(64)
}

fn public_hex(seed: &[u8; 32]) -> String {
    sign::public_key(seed)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

struct World {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    state: PathBuf,
    audit: PathBuf,
    ctx: Arc<Ctx>,
    image: String,
    ds: DatasetName,
}

/// How a world is made.
struct Opts {
    mode: Mode,
    /// `[blind.calc]` lines after `mode = "box"`.
    calc: String,
    /// The image's signer, if any.
    signer: Option<[u8; 32]>,
}

impl Default for Opts {
    fn default() -> Opts {
        Opts {
            mode: Mode::Personal,
            calc: format!("image_keys = [\"{}\"]\n", public_hex(&SEED)),
            signer: Some(SEED),
        }
    }
}

/// The seams of every test, pointed into `root`.
fn seams(root: &Path) {
    for k in KNOBS {
        std::env::remove_var(k);
    }
    let fake_ch = bins::built(
        "saiife-fake-ch",
        "cargo build -p saiife-boxhost --features fake --bin saiife-fake-ch",
    );
    std::env::set_var(CH_SEAM, &fake_ch);
    std::env::set_var("FAKE_CH_CALC_GUEST", bins::saiife());
    std::env::set_var(CALC_SEAM, bins::saiife());
    std::env::set_var("SAIIFE_TEST_CALCBOX_RAW_DATA", "1");
    let t = root.join("tools");
    std::fs::create_dir_all(&t).unwrap();
    let qemu = t.join("qemu-img");
    std::fs::write(
        &qemu,
        "#!/bin/sh\nfor a in \"$@\"; do prev=$last; last=$a; done\necho qcow > \"$prev\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&qemu, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::env::set_var("SAIIFE_TOOL_QEMU_IMG", &qemu);
    let kvm = root.join("kvm");
    std::fs::write(&kvm, b"").unwrap();
    std::env::set_var("SAIIFE_TEST_KVM", &kvm);
    let data = root.join("data");
    std::fs::create_dir_all(data.join("saiife/vmm")).unwrap();
    std::fs::write(data.join("saiife/vmm/CLOUDHV.fd"), b"fw").unwrap();
    std::env::set_var("XDG_DATA_HOME", &data);
}

/// A shield-calc manifest for a raw image with digest `sha`.
fn shield_manifest(sha: &str, built_at: &str) -> Manifest {
    let none = || ManifestPin {
        version: "none".into(),
        sha256: "none".into(),
    };
    Manifest {
        version: 1,
        id: image_id(sha),
        sha256: sha.to_string(),
        virtual_gib: 2,
        actual_bytes: 13,
        built_at: built_at.into(),
        builder: "saiife 0.0.0".into(),
        recipe_sha256: hex('d'),
        ubuntu: ManifestUbuntu {
            release: "release-20261017".into(),
            image_sha256: hex('e'),
            sums_signer: UBUNTU_CLOUD_FPR.into(),
        },
        vmm: ManifestVmm {
            ch_version: "v0".into(),
            ch_sha256: hex('1'),
            fw_version: "v0".into(),
            fw_sha256: hex('2'),
        },
        saiife: ManifestPin {
            version: "0.0.0".into(),
            sha256: hex('3'),
        },
        claude: none(),
        agents: Default::default(),
        capabilities: vec![SHIELD_CALC.into()],
        packages: Vec::new(),
        images: Vec::new(),
        boot: ManifestBoot::Firmware,
        signature: None,
    }
}

fn world(o: Opts) -> World {
    let tmp = scratch();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    seams(&root);
    let audit = root.join("audit");
    let state = root.join("state");
    std::fs::create_dir_all(&audit).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    let cw = ChainWriter::open(
        &audit,
        WriterOptions {
            mode: o.mode.as_str().into(),
            saiife: "test".into(),
            key: None,
        },
    )
    .unwrap();
    let cfg = WriterConfig {
        checkpoint_every: 1000,
        checkpoint_interval: Duration::from_secs(900),
        fsync: Fsync::Always,
    };
    let (handle, _join) = writer::spawn(cw, cfg, None).unwrap();
    let dirs: Arc<dyn Directory + Send + Sync> = Arc::new(FixedDirectory::from_text(
        "me:x:1000:1000::/home/me:/bin/sh\nsaiife:x:999:999::/var/lib/saiife:/bin/sh\n",
        "",
    ));
    let paths = ImagePaths {
        records: state.join("image-records"),
        images: state.join("images"),
    };
    let own_uid = match o.mode {
        Mode::Locked => 999,
        Mode::Personal => rustix::process::getuid().as_raw(),
    };
    if o.mode == Mode::Locked {
        std::env::set_var("SAIIFE_TEST_BOX_ROOT", root.join("lockroot"));
    }
    let ctx = Arc::new(Ctx::new(CtxInit {
        audit_dir: audit.clone(),
        mode: o.mode,
        own_uid,
        own_user: "saiife".into(),
        box_images: Some(paths.clone()),
        ..CtxInit::minimal(handle, cfg, dirs, &state)
    }));
    let conf = root.join("config.toml");
    std::fs::write(
        &conf,
        format!("version = 2\n\n[blind.calc]\nmode = \"box\"\n{}", o.calc),
    )
    .unwrap();
    let l = saiife_policy::load_system(&conf).unwrap();
    *ctx.policy.lock().unwrap() =
        PolicyState::from_loaded(&l, &[], saiife_broker::Catalog::new(&[], vec![]));
    let image = add_image(&root, &paths, "shield image\n", o.signer);
    World {
        _tmp: tmp,
        root,
        state,
        audit,
        ctx,
        image,
        ds: "crm".parse().unwrap(),
    }
}

/// A shield image in the store; its id.
fn add_image(root: &Path, paths: &ImagePaths, content: &str, signer: Option<[u8; 32]>) -> String {
    let raw = root.join("shield.raw");
    std::fs::write(&raw, content).unwrap();
    let mut m = shield_manifest(&sha256_file(&raw).unwrap(), "2026-12-01T00:00:00Z");
    if let Some(seed) = signer {
        sign::sign(&mut m, &seed);
    }
    let store = ImageStore::open(paths.records.clone(), paths.images.clone()).unwrap();
    store
        .insert(&std::fs::File::open(&raw).unwrap(), &m, None)
        .unwrap();
    m.id
}

impl World {
    /// The dataset's dir, as the daemon keeps it.
    fn dataset_dir(&self, name: &str) -> PathBuf {
        self.state.join("blind/datasets").join(name)
    }

    /// A snapshot of the fixture (plus `heavy` invoices: another build)
    /// under `<dataset>/live-<tag>/`, held as an ask holds it.
    fn held(&self, name: &str, tag: &str, heavy: i64) -> HeldSnapshot {
        let dir = self.dataset_dir(name).join(format!("live-{tag}"));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("snapshot.sqlite");
        if !path.exists() {
            let db = common::fixture();
            if heavy > 0 {
                common::heavy(&db, heavy);
            }
            db.execute("VACUUM INTO ?1", [path.to_str().unwrap()])
                .unwrap();
        }
        HeldSnapshot::hold(
            &path,
            &self.dataset_dir(name).join("held"),
            hash_file(&path).unwrap(),
        )
        .unwrap()
    }

    fn calc_run(&self) -> PathBuf {
        self.state.join("calc-run")
    }

    /// The box dirs under the calc dir.
    fn box_dirs(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(self.calc_run())
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    }

    /// Every `blind_calc_box` record so far.
    fn records(&self) -> Vec<Value> {
        let mut files: Vec<_> = std::fs::read_dir(&self.audit)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "jsonl"))
            .collect();
        files.sort();
        files
            .iter()
            .flat_map(|f| {
                std::fs::read_to_string(f)
                    .unwrap()
                    .lines()
                    .map(|l| serde_json::from_str::<Value>(l).unwrap())
                    .collect::<Vec<_>>()
            })
            .filter(|r| r["kind"] == "blind_calc_box")
            .collect()
    }

    fn actions(&self, action: &str) -> Vec<Value> {
        self.records()
            .into_iter()
            .filter(|r| r["action"] == action)
            .collect()
    }

    async fn run(
        &self,
        held: &HeldSnapshot,
        job: CalcJob,
    ) -> Result<saiife_daemon::blind::calcbox::BoxRun, BoxError> {
        self.ctx
            .blind
            .calcboxes
            .run(&self.ctx, &self.ds, held, job)
            .await
    }

    /// Stops every box; nothing may be left in the calc dir.
    async fn done(self) {
        self.ctx.blind.calcboxes.stop_all().await;
        assert_eq!(self.box_dirs(), Vec::<String>::new());
    }
}

/// A job as plan 48 builds it (the snapshot fields are replaced).
fn job(wall_ms: u64) -> CalcJob {
    let mut p = common::entity(1);
    p.display = "Soren Hansen p53-t2-name".into();
    CalcJob {
        v: CALC_JOB_VERSION,
        snapshot: PathBuf::from("/nowhere"),
        snapshot_sha256: String::new(),
        schema: common::schema(),
        public: common::public(),
        method: BALANCE.into(),
        checks: vec![],
        params: vec![p],
        caps: Caps {
            wall_ms,
            ..Caps::default()
        },
        mask_identifiers: false,
    }
}

/// An answer with its timing zeroed.
fn norm(a: &CalcAnswer) -> CalcAnswer {
    let mut a = a.clone();
    if let CalcAnswer::Ok { result, .. } = &mut a {
        result.ms = 0;
    }
    a
}

async fn wait_until(what: &str, limit: Duration, f: impl Fn() -> bool) {
    let t0 = Instant::now();
    while !f() {
        assert!(t0.elapsed() < limit, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

macro_rules! need_landlock {
    ($name:literal) => {
        if !landlock() {
            eprintln!("{}: skipped: this kernel has no Landlock", $name);
            return;
        }
    };
}

// ---------------------------------------------------------------- lifecycle

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_run_boots_and_answers() {
    need_landlock!("first_run_boots_and_answers");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    let held = w.held("crm", "a", 0);
    let b = w.run(&held, job(10_000)).await.unwrap();
    assert!(b.signed, "{b:?}");
    assert_eq!(b.image, w.image);
    assert!(matches!(b.answer, CalcAnswer::Ok { .. }), "{b:?}");
    // the same answer as stage 1's process on the same snapshot
    let p = calc::run(&w.ctx, &held, job(10_000)).await.unwrap();
    assert_eq!(norm(&b.answer), norm(&p));
    let starts = w.actions("start");
    assert_eq!(starts.len(), 1, "{starts:?}");
    assert_eq!(starts[0]["dataset"], "crm");
    assert_eq!(starts[0]["image"], w.image.as_str());
    assert_eq!(starts[0]["data_sha256"].as_str().unwrap().len(), 64);
    // not in the box store: `box ls` never sees it
    assert!(!saiife_daemon::box_ops::dir_in(&w.state).join("c1").exists());
    assert_eq!(w.box_dirs(), vec!["c1"]);
    let st = w.ctx.blind.calcboxes.status();
    assert_eq!(st.len(), 1);
    assert_eq!(st[0].state, "running");
    assert_eq!(st[0].dataset, "crm");
    assert!(st[0].data_bytes > 0);
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn second_run_reuses_box() {
    need_landlock!("second_run_reuses_box");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    let held = w.held("crm", "a", 0);
    let a = w.run(&held, job(10_000)).await.unwrap();
    let b = w.run(&held, job(10_000)).await.unwrap();
    assert_eq!(norm(&a.answer), norm(&b.answer));
    assert_eq!(w.actions("start").len(), 1);
    assert_eq!(w.box_dirs(), vec!["c1"]);
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refresh_mid_ask_keeps_old_box() {
    need_landlock!("refresh_mid_ask_keeps_old_box");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    // the ask holds build A; a refresh makes B live
    let a = w.held("crm", "a", 0);
    let b = w.held("crm", "b", 10);
    w.run(&a, job(10_000)).await.unwrap();
    let starts = w.actions("start");
    assert_eq!(starts.len(), 1);
    // the box reads A's bytes (a raw copy here)
    let sha_a = sha256_file(a.path()).unwrap();
    assert_eq!(starts[0]["data_sha256"], sha_a.as_str());
    assert_eq!(
        sha256_file(&w.calc_run().join("c1/data.img")).unwrap(),
        sha_a
    );
    // A again: the same box
    w.run(&a, job(10_000)).await.unwrap();
    assert_eq!(w.actions("start").len(), 1);
    // B: a second box
    w.run(&b, job(10_000)).await.unwrap();
    let starts = w.actions("start");
    assert_eq!(starts.len(), 2);
    assert_eq!(
        starts[1]["data_sha256"],
        sha256_file(b.path()).unwrap().as_str()
    );
    assert_eq!(w.box_dirs(), vec!["c1", "c2"]);
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn superseded_box_stops_when_released() {
    need_landlock!("superseded_box_stops_when_released");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    let a = w.held("crm", "a", 0);
    let b = w.held("crm", "b", 10);
    w.run(&a, job(10_000)).await.unwrap();
    w.run(&b, job(10_000)).await.unwrap();
    assert_eq!(w.box_dirs(), vec!["c1", "c2"]);
    // the last holder of A goes: its box stops within a reaper tick
    drop(a);
    wait_until("A's box to stop", Duration::from_secs(10), || {
        w.box_dirs() == vec!["c2"]
    })
    .await;
    wait_until("the stop record", Duration::from_secs(5), || {
        !w.actions("stop").is_empty()
    })
    .await;
    let stops = w.actions("stop");
    assert_eq!(stops.len(), 1, "{stops:?}");
    assert_eq!(stops[0]["reason"], "superseded");
    // B's box (live) runs on
    let st = w.ctx.blind.calcboxes.status();
    assert_eq!(st.len(), 1);
    assert_eq!(st[0].state, "running");
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_box_stops() {
    need_landlock!("idle_box_stops");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    std::env::set_var(IDLE_SEAM, "1000");
    let held = w.held("crm", "a", 0);
    w.run(&held, job(10_000)).await.unwrap();
    wait_until("the idle stop", Duration::from_secs(10), || {
        w.box_dirs().is_empty()
    })
    .await;
    wait_until("the stop record", Duration::from_secs(5), || {
        !w.actions("stop").is_empty()
    })
    .await;
    assert_eq!(w.actions("stop")[0]["reason"], "idle");
    assert!(w.ctx.blind.calcboxes.status().is_empty());
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn max_boxes_respected() {
    need_landlock!("max_boxes_respected");
    let _g = SEAMS.lock().await;
    let mut o = Opts::default();
    o.calc.push_str("max_boxes = 1\n");
    let w = world(o);
    std::env::set_var(WAIT_SEAM, "1500");
    let a = w.held("crm", "a", 0);
    w.run(&a, job(10_000)).await.unwrap();
    // a second dataset: waits for room, then refused
    let shop: DatasetName = "shop".parse().unwrap();
    let s = w.held("shop", "a", 3);
    let t0 = Instant::now();
    let r = w
        .ctx
        .blind
        .calcboxes
        .run(&w.ctx, &shop, &s, job(10_000))
        .await;
    assert_eq!(r.unwrap_err(), BoxError::Unavailable(BOX_UNAVAILABLE_TEXT));
    assert!(t0.elapsed() >= Duration::from_millis(1500), "it waited");
    let refused = w.actions("refused");
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0]["dataset"], "shop");
    assert_eq!(refused[0]["reason"], BOX_UNAVAILABLE_TEXT);
    assert_eq!(w.box_dirs(), vec!["c1"]);
    // once crm's snapshot is released the waiting start gets the room
    drop(a);
    w.ctx
        .blind
        .calcboxes
        .run(&w.ctx, &shop, &s, job(10_000))
        .await
        .unwrap();
    let st = w.ctx.blind.calcboxes.status();
    assert_eq!(st.len(), 1);
    assert_eq!(st[0].dataset, "shop");
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_deletes_box_dir() {
    need_landlock!("stop_deletes_box_dir");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    let records = w.state.join("blind/calc-records");
    let gone = |id: &str| !w.calc_run().join(id).exists() && !records.join(id).exists();
    // superseded
    let a = w.held("crm", "a", 0);
    w.run(&a, job(10_000)).await.unwrap();
    assert!(w.calc_run().join("c1/data.img").exists());
    assert!(w.calc_run().join("c1/root.qcow2").exists());
    assert!(w.calc_run().join("c1/ch.log").exists());
    assert!(records.join("c1").is_dir());
    drop(a);
    wait_until("the superseded stop", Duration::from_secs(10), || {
        gone("c1")
    })
    .await;
    // idle
    std::env::set_var(IDLE_SEAM, "800");
    let b = w.held("crm", "b", 10);
    w.run(&b, job(10_000)).await.unwrap();
    assert!(w.calc_run().join("c2/data.img").exists());
    wait_until("the idle stop", Duration::from_secs(10), || gone("c2")).await;
    std::env::remove_var(IDLE_SEAM);
    // a failed ping (a wedged guest)
    std::env::set_var("FAKE_CH_CALC_HANG_JOB", "1");
    let r = w.run(&b, job(200)).await;
    assert_eq!(r.unwrap_err(), BoxError::TimeCap);
    wait_until("the failed-ping stop", Duration::from_secs(15), || {
        gone("c3")
    })
    .await;
    let reasons: Vec<Value> = w
        .actions("stop")
        .iter()
        .map(|r| r["reason"].clone())
        .collect();
    assert_eq!(reasons, vec!["superseded", "idle", "failed"]);
    assert_eq!(w.box_dirs(), Vec::<String>::new());
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leftover_dirs_swept_at_start() {
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    let left = w.calc_run().join("c7");
    std::fs::create_dir_all(&left).unwrap();
    for f in ["data.img", "root.qcow2", "ch.log", "serial.log"] {
        std::fs::write(left.join(f), b"leftover").unwrap();
    }
    let rec = w.state.join("blind/calc-records/c7");
    std::fs::create_dir_all(&rec).unwrap();
    // not a box dir: kept
    std::fs::create_dir_all(w.calc_run().join("keep")).unwrap();
    w.ctx.blind.calcboxes.sweep(&w.ctx);
    assert!(!left.exists());
    assert!(!rec.exists());
    assert!(w.calc_run().join("keep").is_dir());
    std::fs::remove_dir(w.calc_run().join("keep")).unwrap();
    w.done().await;
}

// ------------------------------------------------------------- verification

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn locked_unsigned_refused() {
    let _g = SEAMS.lock().await;
    let w = world(Opts {
        mode: Mode::Locked,
        signer: None,
        ..Opts::default()
    });
    let held = w.held("crm", "a", 0);
    assert_eq!(
        w.ctx.blind.calcboxes.usable(&w.ctx),
        Err(UNSIGNED_LOCKED_TEXT)
    );
    let r = w.run(&held, job(10_000)).await;
    assert_eq!(r.unwrap_err(), BoxError::Unavailable(UNSIGNED_LOCKED_TEXT));
    let refused = w.actions("refused");
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert_eq!(refused[0]["reason"], UNSIGNED_LOCKED_TEXT);
    assert!(w.actions("start").is_empty());
    // before any VMM start: no id taken, no calc dir, no box dir
    assert!(!w.state.join("blind/calc-ids").exists());
    assert!(!w.root.join("lockroot/var/lib/saiife-box/calc").exists());
    assert!(w.ctx.blind.calcboxes.status().is_empty());
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_key_refused_locked() {
    let _g = SEAMS.lock().await;
    let w = world(Opts {
        mode: Mode::Locked,
        signer: Some(OTHER_SEED),
        ..Opts::default()
    });
    let held = w.held("crm", "a", 0);
    let r = w.run(&held, job(10_000)).await;
    assert_eq!(r.unwrap_err(), BoxError::Unavailable(UNSIGNED_LOCKED_TEXT));
    assert_eq!(w.actions("refused")[0]["reason"], UNSIGNED_LOCKED_TEXT);
    assert!(!w.state.join("blind/calc-ids").exists());
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unsigned_runs_personal_labelled() {
    need_landlock!("unsigned_runs_personal_labelled");
    let _g = SEAMS.lock().await;
    let w = world(Opts {
        calc: String::new(),
        signer: None,
        ..Opts::default()
    });
    assert_eq!(
        w.ctx.blind.calcboxes.usable(&w.ctx),
        Ok((w.image.clone(), false))
    );
    let held = w.held("crm", "a", 0);
    let b = w.run(&held, job(10_000)).await.unwrap();
    assert!(!b.signed);
    assert_eq!(b.label(), BOX_UNSIGNED_LABEL);
    assert!(matches!(b.answer, CalcAnswer::Ok { .. }), "{b:?}");
    // also an image signed by an unknown key
    let w2 = {
        drop(held);
        w.done().await;
        world(Opts {
            calc: String::new(),
            signer: Some(OTHER_SEED),
            ..Opts::default()
        })
    };
    let held = w2.held("crm", "a", 0);
    assert!(!w2.run(&held, job(10_000)).await.unwrap().signed);
    w2.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_image_refused() {
    need_landlock!("stale_image_refused");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    std::env::set_var("FAKE_CH_CALC_PONG_BUMP", "1");
    let held = w.held("crm", "a", 0);
    let r = w.run(&held, job(10_000)).await;
    assert_eq!(r.unwrap_err(), BoxError::Stale);
    let refused = w.actions("refused");
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert_eq!(refused[0]["reason"], IMAGE_STALE_TEXT);
    assert!(w.actions("start").is_empty());
    // the box was stopped and its dir removed
    assert_eq!(w.box_dirs(), Vec::<String>::new());
    assert!(w.ctx.blind.calcboxes.status().is_empty());
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hung_guest_restarts() {
    need_landlock!("hung_guest_restarts");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    std::env::set_var("FAKE_CH_CALC_HANG_JOB", "1");
    let held = w.held("crm", "a", 0);
    let t0 = Instant::now();
    let r = w.run(&held, job(200)).await;
    let took = t0.elapsed();
    assert_eq!(r.unwrap_err(), BoxError::TimeCap);
    // wall + 5 s guest slack + 2 s vsock slack, on the daemon's timer
    assert!(took >= Duration::from_millis(7_200), "{took:?}");
    assert!(took < Duration::from_secs(15), "{took:?}");
    // the post-timeout ping failed: the box is stopped
    wait_until("the box to stop", Duration::from_secs(15), || {
        w.box_dirs().is_empty()
    })
    .await;
    // the next run boots a new VMM
    std::env::remove_var("FAKE_CH_CALC_HANG_JOB");
    let b = w.run(&held, job(10_000)).await.unwrap();
    assert!(matches!(b.answer, CalcAnswer::Ok { .. }), "{b:?}");
    assert_eq!(w.box_dirs(), vec!["c2"]);
    assert_eq!(w.actions("start").len(), 2);
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_disk_checked_each_boot() {
    need_landlock!("data_disk_checked_each_boot");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    std::env::set_var(IDLE_SEAM, "800");
    let held = w.held("crm", "a", 0);
    let first = w.run(&held, job(10_000)).await.unwrap();
    wait_until("the idle stop", Duration::from_secs(10), || {
        w.box_dirs().is_empty()
    })
    .await;
    std::env::remove_var(IDLE_SEAM);
    // a changed data.img where the next box of the same key will be
    let next = w.calc_run().join("c2");
    std::fs::create_dir_all(&next).unwrap();
    std::fs::write(next.join("data.img"), b"changed data, never booted").unwrap();
    let again = w.run(&held, job(10_000)).await.unwrap();
    assert_eq!(norm(&first.answer), norm(&again.answer));
    // rebuilt from the held file
    let want = sha256_file(held.path()).unwrap();
    assert_eq!(sha256_file(&next.join("data.img")).unwrap(), want);
    let starts = w.actions("start");
    assert_eq!(starts.len(), 2);
    assert_eq!(starts[1]["data_sha256"], want.as_str());
    w.done().await;
}

#[cfg(not(feature = "boxes"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn calc_box_only_build_imports_images() {
    use saiife_daemon::box_ops;
    use saiife_daemon::ops::{dispatch, dispatch_conn, Conn};
    use saiife_ipc::msg::Request;
    use saiife_ipc::peer::PeerCred;
    use serde_json::json;
    use std::os::fd::OwnedFd;
    let _g = SEAMS.lock().await;
    let tmp = scratch();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    seams(&root);
    let state = root.join("state");
    std::fs::create_dir_all(&state).unwrap();
    let audit = root.join("audit");
    std::fs::create_dir_all(&audit).unwrap();
    let envf = |k: &str| std::env::var_os(k);
    // the image store is there in a calc-box-only build
    let paths = box_ops::image_paths(&state, &Mode::Personal, &envf).expect("image paths");
    // every agent box op: not enabled
    let why = match box_ops::build_with(&state, &Mode::Personal, &root.join("c.toml"), &envf) {
        Ok(Err(why)) => why,
        _ => panic!("boxes came up in a calc-box-only build"),
    };
    assert!(why.contains(box_ops::NOT_ENABLED), "{why}");
    let cw = ChainWriter::open(
        &audit,
        WriterOptions {
            mode: "personal".into(),
            saiife: "test".into(),
            key: None,
        },
    )
    .unwrap();
    let cfg = WriterConfig {
        checkpoint_every: 1000,
        checkpoint_interval: Duration::from_secs(900),
        fsync: Fsync::Always,
    };
    let (handle, _join) = writer::spawn(cw, cfg, None).unwrap();
    let dirs: Arc<dyn Directory + Send + Sync> = Arc::new(FixedDirectory::from_text(
        "me:x:1000:1000::/home/me:/bin/sh\n",
        "",
    ));
    let me = rustix::process::getuid().as_raw();
    let ctx = Arc::new(Ctx::new(CtxInit {
        audit_dir: audit,
        mode: Mode::Personal,
        own_uid: me,
        own_user: "me".into(),
        box_images: Some(paths.clone()),
        box_unavailable: Some(why.clone()),
        ..CtxInit::minimal(handle, cfg, dirs, &state)
    }));
    let peer = PeerCred {
        uid: me,
        gid: me,
        pid: std::process::id(),
        sid: None,
        group_sids: Vec::new(),
    };
    let raw = root.join("shield.raw");
    std::fs::write(&raw, "shield image\n").unwrap();
    let mut m = shield_manifest(&sha256_file(&raw).unwrap(), "2026-12-01T00:00:00Z");
    sign::sign(&mut m, &SEED);
    let conn = Conn::new(peer.clone(), None);
    let fd: OwnedFd = std::fs::File::open(&raw).unwrap().into();
    *conn.fds.lock().unwrap() = vec![fd];
    let a = dispatch_conn(
        &ctx,
        &conn,
        Request {
            id: 1,
            op: "box.image.import".into(),
            args: json!({"manifest": serde_json::to_value(&m).unwrap(), "default": false})
                .as_object()
                .cloned()
                .unwrap(),
        },
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    assert!(paths.records.join(format!("{}.json", m.id)).exists());
    for op in ["box.list", "box.spawn"] {
        let a = dispatch(
            &ctx,
            &peer,
            Request {
                id: 2,
                op: op.into(),
                args: json!({"template": "claude-code", "repo": "r", "task": "t"})
                    .as_object()
                    .cloned()
                    .unwrap(),
            },
        )
        .await;
        assert_eq!(a["error"], "unavailable", "{op}: {a}");
        assert!(
            a["message"]
                .as_str()
                .unwrap()
                .contains(box_ops::NOT_ENABLED),
            "{op}: {a}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_reason_has_no_ch_log() {
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    const MARKER: &str = "p53-ch-log-marker-Østergård";
    std::env::set_var("FAKE_CH_STDERR", MARKER);
    std::env::set_var("FAKE_CH_EXIT_AT_START", "3");
    let held = w.held("crm", "a", 0);
    let r = w.run(&held, job(10_000)).await;
    let e = r.unwrap_err();
    assert_eq!(e, BoxError::Unavailable(BOX_UNAVAILABLE_TEXT));
    assert!(!format!("{e:?}").contains(MARKER));
    let all = serde_json::to_string(&w.records()).unwrap();
    assert!(!all.contains(MARKER), "{all}");
    assert_eq!(w.actions("refused")[0]["reason"], BOX_UNAVAILABLE_TEXT);
    let st = serde_json::to_string(&w.ctx.blind.calcboxes.status()).unwrap();
    assert!(!st.contains(MARKER), "{st}");
    // the failed box left nothing, its ch.log included
    assert_eq!(w.box_dirs(), Vec::<String>::new());
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn records_hold_no_paths_or_values() {
    need_landlock!("records_hold_no_paths_or_values");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    let held = w.held("crm", "a", 0);
    w.run(&held, job(10_000)).await.unwrap();
    let dsdir = w.dataset_dir("crm").display().to_string();
    let root = w.root.display().to_string();
    w.ctx.blind.calcboxes.stop_all().await;
    let recs = w.records();
    assert_eq!(recs.len(), 2, "a start and a stop: {recs:?}");
    for r in &recs {
        let s = r.to_string();
        for bad in [
            dsdir.as_str(),
            root.as_str(),
            "snapshot.sqlite",
            "Soren",
            "Hansen",
            "Aarhus",
            "p53-t2-name",
            BALANCE,
        ] {
            assert!(!s.contains(bad), "{bad} in {s}");
        }
        assert_eq!(r["dataset"], "crm");
        assert_eq!(r["input"], "blind_calc_box crm");
    }
    w.done().await;
}
