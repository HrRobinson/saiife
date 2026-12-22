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
#[path = "common/calcbox.rs"]
mod calcbox_fx;
#[path = "../../shield/tests/common/mod.rs"]
mod common;
#[path = "../../shield/tests/fixtures.rs"]
mod fixtures;

use calcbox_fx::{add_image, public_hex, seams, shield_manifest, OTHER_SEED, SEED};
use saiife_audit::{ChainWriter, WriterOptions};
use saiife_boxhost::image::sign;
use saiife_boxhost::pins::sha256_file;
use saiife_boxhost::vmm::UNTRUSTED_CALC_IMAGE;
use saiife_daemon::blind::calc::{self, Calculator, HeldSnapshot};
use saiife_daemon::blind::calcbox::{
    BoxError, BOX_LABEL, BOX_UNAVAILABLE_TEXT, IDLE_SEAM, IMAGE_STALE_TEXT, WAIT_SEAM,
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
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

const BALANCE: &str = "SELECT SUM(i.amount) AS owed, c.credit_limit FROM invoices i \
    JOIN customers c ON c.id = i.customer_id WHERE c.id = :p1 AND i.status = 'open'";

/// The env seams are process-wide: one test at a time.
static SEAMS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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

struct World {
    /// Restores the seams when the world goes (declared first: dropped
    /// first, before the scratch dir).
    _env: calcbox_fx::EnvGuard,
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

fn world(o: Opts) -> World {
    let tmp = scratch();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let env = seams(&root);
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
        env.set("SAIIFE_TEST_BOX_ROOT", root.join("lockroot"));
    }
    let ctx = Arc::new(Ctx::new(CtxInit {
        audit_dir: audit.clone(),
        mode: o.mode,
        own_uid,
        own_user: "saiife".into(),
        box_images: Some(paths.clone()),
        vault: saiife_daemon::vault::open_with_key(
            zeroize::Zeroizing::new([5; 32]),
            &state.join("vault/vault.bin"),
        ),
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
        _env: env,
        _tmp: tmp,
        root,
        state,
        audit,
        ctx,
        image,
        ds: "crm".parse().unwrap(),
    }
}

impl World {
    /// The seams of this world (restored when it goes).
    fn env(&self) -> &calcbox_fx::EnvGuard {
        &self._env
    }

    /// Loads a new `[blind.calc]` (after `mode = "box"`).
    fn set_calc(&self, calc: &str) {
        let conf = self.root.join("config.toml");
        std::fs::write(
            &conf,
            format!("version = 2\n\n[blind.calc]\nmode = \"box\"\n{calc}"),
        )
        .unwrap();
        let l = saiife_policy::load_system(&conf).unwrap();
        *self.ctx.policy.lock().unwrap() =
            PolicyState::from_loaded(&l, &[], saiife_broker::Catalog::new(&[], vec![]));
    }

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
    // M2: a box runs a signed image only; it names the key that verified
    assert_eq!(b.key, seed_key(), "{b:?}");
    assert_eq!(b.label(), BOX_LABEL);
    assert_eq!(b.image, w.image);
    assert!(matches!(b.answer, CalcAnswer::Ok { .. }), "{b:?}");
    // the same answer as stage 1's process on the same snapshot
    let p = calc::run(
        &w.ctx,
        &w.ds,
        &held,
        job(10_000),
        Some(&Calculator::Process),
    )
    .await
    .unwrap();
    assert_eq!(p.calculator, Calculator::Process);
    assert_eq!(norm(&b.answer), norm(&p.answer));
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
    assert_eq!(st[0].key, seed_key());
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
    w.env().set(IDLE_SEAM, "1000");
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
    w.env().set(WAIT_SEAM, "1500");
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
    w.env().set(IDLE_SEAM, "800");
    let b = w.held("crm", "b", 10);
    w.run(&b, job(10_000)).await.unwrap();
    assert!(w.calc_run().join("c2/data.img").exists());
    wait_until("the idle stop", Duration::from_secs(10), || gone("c2")).await;
    w.env().remove(IDLE_SEAM);
    // a failed ping (a wedged guest)
    w.env().set("FAKE_CH_CALC_HANG_JOB", "1");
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

/// The key id of [`SEED`], as the store's resolver names it.
fn seed_key() -> String {
    sign::key_id(&sign::public_key(&SEED))
}

/// M2: an image that does not verify against `[blind.calc] image_keys` is
/// refused in `"box"` mode, in every mode of the daemon: the fixed text
/// `UNTRUSTED_CALC_IMAGE`, one `blind_calc_box {action: refused}` record,
/// and nothing started (no id taken, no calc dir, no box dir, no VMM).
async fn assert_untrusted_refused(o: Opts) {
    let locked = o.mode == Mode::Locked;
    let w = world(o);
    let held = w.held("crm", "a", 0);
    assert_eq!(
        w.ctx.blind.calcboxes.usable(&w.ctx),
        Err(UNTRUSTED_CALC_IMAGE)
    );
    let r = w.run(&held, job(10_000)).await;
    assert_eq!(r.unwrap_err(), BoxError::Unavailable(UNTRUSTED_CALC_IMAGE));
    let refused = w.actions("refused");
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert_eq!(refused[0]["reason"], UNTRUSTED_CALC_IMAGE);
    assert!(refused[0]["image"].is_null(), "{}", refused[0]);
    assert!(w.actions("start").is_empty());
    // before any VMM start: no id taken, no calc dir, no box dir
    assert!(!w.state.join("blind/calc-ids").exists());
    assert!(!w.state.join("blind/calc-records").exists());
    if locked {
        assert!(!w.root.join("lockroot/var/lib/saiife-box/calc").exists());
    } else {
        assert!(!w.calc_run().exists());
    }
    assert!(w.ctx.blind.calcboxes.status().is_empty());
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn locked_unsigned_refused() {
    let _g = SEAMS.lock().await;
    assert_untrusted_refused(Opts {
        mode: Mode::Locked,
        signer: None,
        ..Opts::default()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_key_refused_locked() {
    let _g = SEAMS.lock().await;
    assert_untrusted_refused(Opts {
        mode: Mode::Locked,
        signer: Some(OTHER_SEED),
        ..Opts::default()
    })
    .await;
}

/// M2 supersedes R53-5's personal clause: personal mode never runs an
/// unsigned image either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn personal_unsigned_refused() {
    let _g = SEAMS.lock().await;
    assert_untrusted_refused(Opts {
        signer: None,
        ..Opts::default()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn personal_unknown_key_refused() {
    let _g = SEAMS.lock().await;
    assert_untrusted_refused(Opts {
        signer: Some(OTHER_SEED),
        ..Opts::default()
    })
    .await;
}

/// No `image_keys` at all: no image is trusted, a signed one neither
/// (fail closed).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_image_keys_refuses_signed() {
    let _g = SEAMS.lock().await;
    assert_untrusted_refused(Opts {
        calc: String::new(),
        ..Opts::default()
    })
    .await;
}

/// M2: the store a box boots through pins `[blind.calc] image_keys` as
/// they are now: a new key set is used at the next start, and an image
/// only the old set trusted is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn image_keys_change_takes_effect() {
    need_landlock!("image_keys_change_takes_effect");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    let held = w.held("crm", "a", 0);
    assert_eq!(w.run(&held, job(10_000)).await.unwrap().key, seed_key());
    w.ctx.blind.calcboxes.forget(&w.ctx, &w.ds).await;
    let paths = calcbox_fx::image_paths(&w.state);
    let other = add_image(&w.root, &paths, "other shield image\n", Some(OTHER_SEED));
    let other_keys = format!("image_keys = [\"{}\"]\n", public_hex(&OTHER_SEED));
    w.set_calc(&format!("image = \"{other}\"\n{other_keys}"));
    let b = w.run(&held, job(10_000)).await.unwrap();
    assert_eq!(b.image, other);
    assert_eq!(b.key, sign::key_id(&sign::public_key(&OTHER_SEED)));
    w.ctx.blind.calcboxes.forget(&w.ctx, &w.ds).await;
    // the first image: its key is no longer pinned
    w.set_calc(&format!("image = \"{}\"\n{other_keys}", w.image));
    let r = w.run(&held, job(10_000)).await;
    assert_eq!(r.unwrap_err(), BoxError::Unavailable(UNTRUSTED_CALC_IMAGE));
    w.done().await;
}

/// Final review I1: a running box answers only while the key that verified
/// its image is in `[blind.calc] image_keys` and its image is the pinned
/// one (when one is pinned): otherwise the next run stops it (`untrusted`)
/// and a fresh start is verified again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removed_key_stops_running_box() {
    need_landlock!("removed_key_stops_running_box");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    let held = w.held("crm", "a", 0);
    assert_eq!(w.run(&held, job(10_000)).await.unwrap().key, seed_key());
    assert_eq!(w.box_dirs(), vec!["c1"]);
    // SEED's key removed (another key trusted): the running box no longer
    // answers, and no box starts from the image only SEED signed
    w.set_calc(&format!("image_keys = [\"{}\"]\n", public_hex(&OTHER_SEED)));
    let r = w.run(&held, job(10_000)).await;
    assert_eq!(r.unwrap_err(), BoxError::Unavailable(UNTRUSTED_CALC_IMAGE));
    wait_until("the untrusted box to stop", Duration::from_secs(15), || {
        w.box_dirs().is_empty()
    })
    .await;
    wait_until("the stop record", Duration::from_secs(5), || {
        !w.actions("stop").is_empty()
    })
    .await;
    let stops = w.actions("stop");
    assert_eq!(stops.len(), 1, "{stops:?}");
    assert_eq!(stops[0]["reason"], "untrusted");
    assert_eq!(w.actions("start").len(), 1);
    assert!(w.ctx.blind.calcboxes.status().is_empty());
    // SEED trusted again: a fresh, verified box
    w.set_calc(&format!("image_keys = [\"{}\"]\n", public_hex(&SEED)));
    let b = w.run(&held, job(10_000)).await.unwrap();
    assert_eq!(b.key, seed_key());
    assert_eq!(b.image, w.image);
    assert_eq!(w.box_dirs(), vec!["c2"]);
    // the `image` pin moves to another image SEED signed: the running box
    // (of the old image) stops and the next run boots the pinned one
    let paths = calcbox_fx::image_paths(&w.state);
    let other = add_image(&w.root, &paths, "pinned shield image\n", Some(SEED));
    w.set_calc(&format!(
        "image = \"{other}\"\nimage_keys = [\"{}\"]\n",
        public_hex(&SEED)
    ));
    let b = w.run(&held, job(10_000)).await.unwrap();
    assert_eq!(b.image, other);
    wait_until("the unpinned box to stop", Duration::from_secs(15), || {
        w.box_dirs() == vec!["c3"]
    })
    .await;
    assert_eq!(w.actions("start").len(), 3);
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_image_refused() {
    need_landlock!("stale_image_refused");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    w.env().set("FAKE_CH_CALC_PONG_BUMP", "1");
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
    w.env().set("FAKE_CH_CALC_HANG_JOB", "1");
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
    w.env().remove("FAKE_CH_CALC_HANG_JOB");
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
    w.env().set(IDLE_SEAM, "800");
    let held = w.held("crm", "a", 0);
    let first = w.run(&held, job(10_000)).await.unwrap();
    wait_until("the idle stop", Duration::from_secs(10), || {
        w.box_dirs().is_empty()
    })
    .await;
    w.env().remove(IDLE_SEAM);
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
    let _env = seams(&root);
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
    w.env().set("FAKE_CH_STDERR", MARKER);
    w.env().set("FAKE_CH_EXIT_AT_START", "3");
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

// ------------------------------------------------- data rm and refresh (T4)

/// Plan 43's fixture (made-up people) as one SQLite file, as the CLI
/// passes it to `blind.data.stage` / `blind.data.refresh`.
fn fixture_sqlite(root: &std::path::Path, seed: u64) -> PathBuf {
    use saiife_shield::dataset::{stage_snapshot, DatasetDir};
    use std::os::unix::fs::PermissionsExt;
    let csv = root.join(format!("csv-{seed}"));
    std::fs::create_dir_all(&csv).unwrap();
    fixtures::write_fixture(&csv, 300, seed).unwrap();
    let mut src = fixtures::MultiSource::csv_dir(&csv).unwrap();
    let dir = DatasetDir {
        root: root.join(format!("make-{seed}")).join("crm"),
    };
    let info = stage_snapshot(&dir, &mut src, &mut |_| {}).unwrap();
    let out = root.join(format!("crm-{seed}.sqlite"));
    std::fs::copy(&info.path, &out).unwrap();
    std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o600)).unwrap();
    out
}

/// `crm`'s policy entry (SQLite source, every column classed).
const CRM_POLICY: &str = "\n[[blind.dataset]]\nname = \"crm\"\n\
    source = { kind = \"sqlite\", file_name = \"crm.sqlite\" }\n\n\
    [blind.dataset.columns]\n\
    \"customers.id\" = { class = \"identifier\" }\n\
    \"customers.first_name\" = { class = \"identifier\" }\n\
    \"customers.last_name\" = { class = \"identifier\" }\n\
    \"customers.email\" = { class = \"identifier\" }\n\
    \"customers.phone\" = { class = \"identifier\" }\n\
    \"customers.city\" = { class = \"quasi\" }\n\
    \"customers.postcode\" = { class = \"quasi\" }\n\
    \"customers.birth_date\" = { class = \"quasi\" }\n\
    \"customers.segment\" = { class = \"quasi\" }\n\
    \"customers.credit_limit\" = { class = \"sensitive\" }\n\
    \"customers.ref_code\" = { class = \"identifier\" }\n\
    \"invoices.id\" = { class = \"identifier\" }\n\
    \"invoices.customer_id\" = { class = \"identifier\" }\n\
    \"invoices.amount\" = { class = \"sensitive\" }\n\
    \"invoices.status\" = { class = \"quasi\" }\n\
    \"invoices.issued\" = { class = \"quasi\" }\n\
    \"invoices.notes\" = { class = \"free_text\" }\n\n\
    [[blind.dataset.entity]]\ntable = \"customers\"\nkey = \"id\"\n\
    names = [\"first_name\", \"last_name\"]\n";

fn own_peer() -> saiife_ipc::peer::PeerCred {
    let uid = rustix::process::getuid().as_raw();
    saiife_ipc::peer::PeerCred {
        uid,
        gid: uid,
        pid: std::process::id(),
        sid: None,
        group_sids: Vec::new(),
    }
}

fn ok(v: &Value) {
    assert!(v.get("error").is_none(), "{v}");
}

impl World {
    async fn call(&self, op: &str, args: Value, fds: Vec<std::os::fd::OwnedFd>) -> Value {
        let conn = saiife_daemon::ops::Conn::new(own_peer(), None);
        conn.fds.lock().unwrap().extend(fds);
        let Value::Object(args) = args else {
            panic!("args")
        };
        let req = saiife_ipc::msg::Request {
            id: 7,
            op: op.into(),
            args,
        };
        // Boxed: the op's future is large in a debug build (as blind_ask).
        Box::pin(saiife_daemon::blind::ops::handle(&self.ctx, &conn, req)).await
    }

    /// Stage, the policy (box calculator and `crm`), commit: `crm` live.
    async fn build_live(&self) {
        use saiife_ipc::msg::{OP_BLIND_DATA_COMMIT, OP_BLIND_DATA_STAGE};
        let file = fixture_sqlite(&self.root, 11);
        ok(&self
            .call(
                OP_BLIND_DATA_STAGE,
                serde_json::json!({"dataset": "crm", "kind": "sqlite", "file_name": "crm.sqlite"}),
                vec![std::fs::File::open(&file).unwrap().into()],
            )
            .await);
        self.set_calc(&format!("{}{CRM_POLICY}", calcbox_fx::trust_seed()));
        ok(&self
            .call(
                OP_BLIND_DATA_COMMIT,
                serde_json::json!({"dataset": "crm"}),
                vec![],
            )
            .await);
    }

    /// A refresh from `file`, waited out.
    async fn refresh(&self, file: &std::path::Path) {
        ok(&self
            .call(
                saiife_ipc::msg::OP_BLIND_DATA_REFRESH,
                serde_json::json!({"dataset": "crm"}),
                vec![std::fs::File::open(file).unwrap().into()],
            )
            .await);
        self.ctx.blind.test_wait_builds().await;
        assert_eq!(self.ctx.blind.last_build_error(&self.ds), None);
    }

    /// `saiife blind data rm` as the CLI runs it: the `data_rm` touch. The
    /// commit's answer.
    async fn rm_touched(&self) -> Value {
        use saiife_ipc::msg::{OP_BLIND_TOUCH_BEGIN, OP_BLIND_TOUCH_COMMIT};
        use saiife_touch::soft::SoftAuthenticator;
        use saiife_touch::{TouchRequest, LOCAL_RP_ID};
        let s = SoftAuthenticator::new_es256();
        self.ctx
            .touch
            .add(s.credential(LOCAL_RP_ID, own_peer().uid, "soft"))
            .unwrap();
        let b = self
            .call(
                OP_BLIND_TOUCH_BEGIN,
                serde_json::json!({"purpose": "data_rm", "dataset": "crm"}),
                vec![],
            )
            .await;
        ok(&b);
        let tr: TouchRequest = serde_json::from_value(b["touch"].clone()).unwrap();
        let asr = serde_json::to_value(s.assert_ctap(LOCAL_RP_ID, &tr.challenge)).unwrap();
        self.call(
            OP_BLIND_TOUCH_COMMIT,
            serde_json::json!({"request_id": b["request_id"], "assertion": asr}),
            vec![],
        )
        .await
    }

    /// The live build of `crm`, as an ask holds it.
    fn live(&self) -> Arc<saiife_daemon::blind::data::LiveSnapshot> {
        saiife_daemon::blind::data::live_snapshot(&self.ctx, &self.ds).unwrap()
    }

    async fn prewarm(&self, held: &HeldSnapshot) {
        self.ctx
            .blind
            .calcboxes
            .prewarm(&self.ctx, &self.ds, held)
            .await;
    }

    /// The pid record of box `id`'s VMM.
    fn vmm_pid(&self, id: &str) -> saiife_boxhost::vault::PidRecord {
        let raw = std::fs::read(self.state.join(format!("box-vault/{id}.pid"))).unwrap();
        serde_json::from_slice(&raw).unwrap()
    }
}

/// Whether the process of `rec` is gone (not running, or reaped).
fn vmm_gone(rec: &saiife_boxhost::vault::PidRecord) -> bool {
    saiife_boxhost::vault::proc_starttime(rec.pid).unwrap() != Some(rec.starttime)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rm_deletes_data_images() {
    need_landlock!("rm_deletes_data_images");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    w.build_live().await;
    let snap = w.live();
    w.prewarm(snap.held()).await;
    assert_eq!(w.box_dirs(), vec!["c1"]);
    assert!(w.calc_run().join("c1/data.img").exists());
    assert_eq!(w.ctx.blind.calcboxes.status()[0].state, "running");
    let pid = w.vmm_pid("c1");
    assert!(!vmm_gone(&pid));
    drop(snap);
    ok(&w.rm_touched().await);
    // when `data rm` answers: the VMM has exited, the data image and the
    // box's dirs are gone, no box of crm is left
    assert!(vmm_gone(&pid), "the VMM still runs");
    assert_eq!(w.box_dirs(), Vec::<String>::new());
    assert!(!w.state.join("blind/calc-records/c1").exists());
    assert!(w.ctx.blind.calcboxes.status().is_empty());
    // `removed`; or `superseded` when the reaper took the box first (the
    // old build's held name goes before the forget): forget waits for that
    // stop as well
    let stops = w.actions("stop");
    assert_eq!(stops.len(), 1, "{stops:?}");
    let why = stops[0]["reason"].as_str().unwrap();
    assert!(why == "removed" || why == "superseded", "{why}");
    w.done().await;
}

/// An ask that held the snapshot across `data rm` starts no box after it
/// (the start checks its held name under the map lock).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rm_leaves_no_late_box() {
    need_landlock!("rm_leaves_no_late_box");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    w.build_live().await;
    let snap = w.live();
    ok(&w.rm_touched().await);
    let r = w.run(snap.held(), job(10_000)).await;
    assert_eq!(r.unwrap_err(), BoxError::Unavailable(BOX_UNAVAILABLE_TEXT));
    assert_eq!(w.box_dirs(), Vec::<String>::new());
    assert!(w.ctx.blind.calcboxes.status().is_empty());
    assert!(w.actions("start").is_empty());
    drop(snap);
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refresh_prewarms() {
    need_landlock!("refresh_prewarms");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    w.build_live().await;
    let a = w.live();
    w.prewarm(a.held()).await;
    assert_eq!(w.actions("start").len(), 1);
    w.refresh(&fixture_sqlite(&w.root, 12)).await;
    let b = w.live();
    assert_ne!(b.manifest.snapshot_sha256, a.manifest.snapshot_sha256);
    // the refresh started B's box without an ask
    wait_until("B's box", Duration::from_secs(5), || {
        w.ctx.blind.calcboxes.status().len() == 2
    })
    .await;
    wait_until("B's box to run", Duration::from_secs(30), || {
        w.ctx
            .blind
            .calcboxes
            .status()
            .iter()
            .all(|s| s.state == "running")
    })
    .await;
    // The box shows "running" before its start record is written.
    wait_until("B's start record", Duration::from_secs(5), || {
        w.actions("start").len() >= 2
    })
    .await;
    let starts = w.actions("start");
    assert_eq!(starts.len(), 2, "{starts:?}");
    assert_eq!(
        starts[1]["data_sha256"],
        sha256_file(b.held().path()).unwrap().as_str()
    );
    // B's box answers the first ask: no second start
    w.run(b.held(), job(10_000)).await.unwrap();
    assert_eq!(w.actions("start").len(), 2);
    // A's box stops once the last ask on A lets go
    drop(a);
    wait_until("A's box to stop", Duration::from_secs(10), || {
        w.box_dirs() == vec!["c2"]
    })
    .await;
    wait_until("the stop record", Duration::from_secs(5), || {
        !w.actions("stop").is_empty()
    })
    .await;
    assert_eq!(w.actions("stop")[0]["reason"], "superseded");
    drop(b);
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refresh_without_box_starts_none() {
    need_landlock!("refresh_without_box_starts_none");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    w.build_live().await;
    w.refresh(&fixture_sqlite(&w.root, 12)).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(w.ctx.blind.calcboxes.status().is_empty());
    assert!(w.actions("start").is_empty());
    assert!(w.actions("refused").is_empty());
    assert_eq!(w.box_dirs(), Vec::<String>::new());
    w.done().await;
}

/// Final review M4: in mode `"process"` a refresh warms no box, even while
/// a box of the dataset (left from mode `"box"`) still runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn process_mode_refresh_prewarms_none() {
    need_landlock!("process_mode_refresh_prewarms_none");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    w.build_live().await;
    let a = w.live();
    w.prewarm(a.held()).await;
    assert_eq!(w.actions("start").len(), 1);
    let conf = w.root.join("config.toml");
    std::fs::write(
        &conf,
        format!(
            "version = 2\n\n[blind.calc]\nmode = \"process\"\n{}{CRM_POLICY}",
            calcbox_fx::trust_seed()
        ),
    )
    .unwrap();
    let l = saiife_policy::load_system(&conf).unwrap();
    *w.ctx.policy.lock().unwrap() =
        PolicyState::from_loaded(&l, &[], saiife_broker::Catalog::new(&[], vec![]));
    w.refresh(&fixture_sqlite(&w.root, 12)).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    // only the leftover box (A's): no start for the new build
    assert_eq!(w.actions("start").len(), 1);
    assert_eq!(w.ctx.blind.calcboxes.status().len(), 1);
    drop(a);
    w.done().await;
}

/// Final review M2: `stop_all` (daemon shutdown) latches: a prewarm after
/// it starts nothing and a late run is refused, with no box and no dir.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_all_latches() {
    need_landlock!("stop_all_latches");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    let held = w.held("crm", "a", 0);
    w.run(&held, job(10_000)).await.unwrap();
    w.ctx.blind.calcboxes.stop_all().await;
    assert_eq!(w.box_dirs(), Vec::<String>::new());
    w.prewarm(&held).await;
    assert!(w.ctx.blind.calcboxes.status().is_empty());
    let r = w.run(&held, job(10_000)).await;
    assert_eq!(r.unwrap_err(), BoxError::Unavailable(BOX_UNAVAILABLE_TEXT));
    assert!(w.ctx.blind.calcboxes.status().is_empty());
    assert_eq!(w.box_dirs(), Vec::<String>::new());
    assert_eq!(w.actions("start").len(), 1);
    w.done().await;
}

// ------------------------------------------------------------------ status

/// Task 5: `blind status` shows the running box: the image, the id of the
/// key it verified against, its data image size; no path, no value.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_box_line() {
    need_landlock!("status_box_line");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    w.build_live().await;
    let snap = w.live();
    w.prewarm(snap.held()).await;
    let v = w
        .call(
            saiife_ipc::msg::OP_BLIND_STATUS,
            serde_json::json!({}),
            vec![],
        )
        .await;
    ok(&v);
    let c = &v["calculator"];
    assert_eq!(c["mode"], "box");
    assert_eq!(c["box"], "ready");
    assert_eq!(c["label"], BOX_LABEL);
    assert_eq!(c["image"], w.image.as_str());
    assert_eq!(c["key"], seed_key());
    let boxes = c["boxes"].as_array().unwrap();
    assert_eq!(boxes.len(), 1, "{c}");
    assert_eq!(boxes[0]["dataset"], "crm");
    assert_eq!(boxes[0]["state"], "running");
    assert_eq!(boxes[0]["image"], w.image.as_str());
    assert_eq!(boxes[0]["key"], seed_key());
    assert!(boxes[0]["data_bytes"].as_u64().unwrap() > 0);
    let all = v.to_string();
    assert!(!all.contains(w.root.to_str().unwrap()), "{all}");
    assert!(
        !all.contains("calc-run") && !all.contains("data.img"),
        "{all}"
    );
    drop(snap);
    w.done().await;
}

/// Task 5: `"auto"` on a host without `/dev/kvm`: the weaker label and the
/// fixed reason; with KVM back, the box (none running yet).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_weaker_line_names_reason() {
    use saiife_daemon::blind::calcbox::{NO_KVM_SEAM, NO_KVM_TEXT};
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    let conf = w.root.join("config.toml");
    std::fs::write(
        &conf,
        format!(
            "version = 2\n\n[blind.calc]\nmode = \"auto\"\n{}",
            calcbox_fx::trust_seed()
        ),
    )
    .unwrap();
    let l = saiife_policy::load_system(&conf).unwrap();
    *w.ctx.policy.lock().unwrap() =
        PolicyState::from_loaded(&l, &[], saiife_broker::Catalog::new(&[], vec![]));
    w.env().set(NO_KVM_SEAM, "1");
    let v = w
        .call(
            saiife_ipc::msg::OP_BLIND_STATUS,
            serde_json::json!({}),
            vec![],
        )
        .await;
    ok(&v);
    let c = &v["calculator"];
    assert_eq!(c["mode"], "auto");
    assert_eq!(c["box"], "unavailable");
    assert_eq!(c["label"], saiife_system::sandbox::CALC_LABEL);
    assert_eq!(c["reason"], NO_KVM_TEXT);
    assert!(c.get("image").is_none() && c.get("key").is_none(), "{c}");
    assert_eq!(c["boxes"], serde_json::json!([]));
    w.env().remove(NO_KVM_SEAM);
    let v = w
        .call(
            saiife_ipc::msg::OP_BLIND_STATUS,
            serde_json::json!({}),
            vec![],
        )
        .await;
    let c = &v["calculator"];
    assert_eq!(c["box"], "ready", "{c}");
    assert_eq!(c["label"], BOX_LABEL);
    assert_eq!(c["key"], seed_key());
    assert_eq!(c["boxes"], serde_json::json!([]));
    w.done().await;
}
