//! The calculator boxes (plan 53 Task 2): one calculator VM (plan 52) per
//! live snapshot, keyed by (dataset, `snapshot_sha256`), that runs the
//! checked methods instead of the stage-1 process calculator.
//!
//! **Start** (R53-2, R53-5 as security review M2 rules it): the image is
//! chosen and verified at every start ([`CalcBoxes::usable`]: `[blind.calc]
//! image` or the newest store image with `shield-calc`). In every mode it
//! must be signed by a key in `[blind.calc] image_keys`: the image store
//! opened with those keys (`Store::with_calc_keys`) verifies it on every
//! resolve, so at `create` and `boot`; `usable` runs the same check with the
//! same keys first, so an untrusted image is refused
//! ([`UNTRUSTED_CALC_IMAGE`]) before an id or a dir is taken. Within the
//! limits (at most [`MAX_BOXES_PER_DATASET`] per dataset and
//! `[blind.calc] max_boxes` in all; a start over them waits up to 30 s for
//! a box to stop, then is refused) the box gets a fresh id `c<n>` (a
//! counter under `<state>/blind/calc-ids`, never reused), a fresh 0700
//! (locked 3770: the VMM group cannot swap the daemon's `data.img`) runtime
//! dir, a data image built from the ask's
//! [`HeldSnapshot`] file (a copy, plan 52 R52-3), then `ChVmm::create`
//! (which hashes `data.img`) and `boot`. It is usable once its guest answers
//! `PING` with this saiife's protocol, job version and version, the
//! snapshot and Landlock (R53-4), within [`BOOT_TIMEOUT`]; a mismatch stops
//! it ([`BoxError::Stale`]).
//!
//! **Jobs** (R53-6): the job's snapshot becomes [`GUEST_SNAPSHOT`] and its
//! hash the held one; names are stripped. A job waits at most its wall cap
//! for one of `vcpus` slots; then it is written over vsock and its answer
//! read on the daemon's own timer, `caps.wall_ms` + 5 s guest slack + 2 s
//! vsock slack. A timeout drops the connection (the guest kills its child)
//! and answers [`BoxError::TimeCap`]; a `PING` with a 2 s deadline follows,
//! and no answer stops the box, so the next run starts a fresh one.
//!
//! **Stops** (R53-7): idle for `[blind.calc] idle_minutes`, superseded (no
//! ask holds its snapshot any more: the held link is gone), a failed ping,
//! [`CalcBoxes::forget`] and [`CalcBoxes::stop_all`]. Every stop deletes the
//! box dir (data image, overlay, logs) once the VMM has exited. Calc boxes
//! are not in the box store; `box ls` never sees them.
//!
//! **Records** (R53-8): `blind_calc_box {dataset, action, image,
//! data_sha256, reason}` on each start, stop and refused start, shaped by
//! `audit::BlindRecord::CalcBox`; `reason` is a fixed text or label. No
//! VMM log line (`ch.log`, `serial.log`) ever
//! reaches a record, a refusal or the status; the daemon log gets the first
//! line of a box-layer error only.

use super::audit::BlindRecord;
use super::calc::HeldSnapshot;
use crate::box_images::ImagePaths;
use crate::ops::{Ctx, Mode};
use crate::writer::WriterHandle;
use saiife_audit::Record;
use saiife_boxes::template::{AgentKind, ImageRef, Size};
use saiife_boxes::vmm::{DataDisk, VmHandle, VmSpec, VmStatus, Vmm, VmmError};
use saiife_boxhost::data_image::{self, DataImage, Imager};
use saiife_boxhost::image::{sign, Manifest, Store as ImageStore};
use saiife_boxhost::launch::{ChildLauncher, Launcher, UnitLauncher};
use saiife_boxhost::layout::Layout;
use saiife_boxhost::paths::BoxPaths;
use saiife_boxhost::tools::Tools;
pub use saiife_boxhost::vmm::UNTRUSTED_CALC_IMAGE;
use saiife_boxhost::vmm::{ChVmm, ChVmmInit, StopTimes};
use saiife_boxproto::calc::{Pong, CALC_PORT, GUEST_SNAPSHOT, PROTO_CALC};
use saiife_policy::blind::CalcCfg;
use saiife_shield::calc_proto::{
    read_frame, write_frame, CalcAnswer, CalcJob, CALC_JOB_VERSION, CLASS_SANDBOX_UNAVAILABLE,
    MAX_ANSWER_BYTES, MAX_JOB_BYTES,
};
use saiife_shield::schema::DatasetName;
use saiife_wire::source::BoxId;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex as AsyncMutex, Notify, OwnedMutexGuard, Semaphore};

include!("calcbox_api.rs");

/// The guest must answer `PING` within this after the boot (R53-4).
pub const BOOT_TIMEOUT: Duration = Duration::from_secs(30);
/// How often the boot pings.
const BOOT_PING_EVERY: Duration = Duration::from_millis(250);
/// The guest's own wall slack over `caps.wall_ms` (plan 52 R52-5).
const GUEST_SLACK_MS: u64 = 5_000;
/// The vsock slack on top (R53-6).
pub const VSOCK_SLACK_MS: u64 = 2_000;
/// The ping after a timed-out job, and each boot ping.
const PING_TIMEOUT: Duration = Duration::from_secs(2);
/// The longest wall cap honoured (as the guest clamps it).
const MAX_WALL_MS: u64 = 3_600_000;
/// How often idle and superseded boxes are looked for.
const REAP_TICK: Duration = Duration::from_secs(1);
/// A start over the limits waits this long for a box to stop (R53-2).
const START_WAIT: Duration = Duration::from_secs(30);
/// How long a stop waits for the VMM to exit before it keeps the dir.
const STOP_WAIT: Duration = Duration::from_secs(60);
/// A calculator VM holds no state: a short ladder.
const STOP_TIMES: StopTimes = StopTimes {
    power_s: 5,
    shutdown_s: 5,
    force_s: 35,
};
/// The record kind (R53-8).
const KIND: &str = "blind_calc_box";
/// The box id counter under the blind root.
const IDS_FILE: &str = "calc-ids";
/// The daemon-only record dirs (`VmSpec.dir`) under the blind root.
const RECORDS_DIR: &str = "calc-records";
/// The highest box id (`c` and at most nine digits, plan 52).
const MAX_ID: u64 = 999_999_999;

type Key = (String, String);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn env(k: &str) -> Option<OsString> {
    std::env::var_os(k)
}

/// A debug-build millisecond seam.
fn seam_ms(name: &str) -> Option<Duration> {
    if !cfg!(debug_assertions) {
        return None;
    }
    env(name)?
        .to_str()?
        .parse::<u64>()
        .ok()
        .map(Duration::from_millis)
}

fn unavailable() -> BoxError {
    BoxError::Unavailable(BOX_UNAVAILABLE_TEXT)
}

/// A refusal's fixed record reason.
fn reason_of(e: BoxError) -> &'static str {
    match e {
        BoxError::Unavailable(why) => why,
        BoxError::Stale => IMAGE_STALE_TEXT,
        BoxError::TimeCap => "time_cap",
    }
}

/// The first line of a box-layer error, printable only: a `ch.log` tail
/// that follows it never reaches the log.
fn log(id: &str, what: &str, e: &str) {
    let line: String = e
        .lines()
        .next()
        .unwrap_or_default()
        .chars()
        .take(200)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    eprintln!("saiifed: calculator box {id}: {what}: {line}");
}

fn vmm_text(e: &VmmError) -> &str {
    match e {
        VmmError::Unavailable(m) | VmmError::Failed(m) => m,
    }
}

fn calc_cfg(ctx: &Ctx) -> CalcCfg {
    ctx.policy()
        .system
        .and_then(|s| s.blind.calc.clone())
        .unwrap_or_default()
}

/// The daemon's state dir (`<state>/blind`'s parent).
fn state_dir(ctx: &Ctx) -> PathBuf {
    ctx.blind
        .root
        .parent()
        .map_or_else(|| ctx.blind.root.clone(), Path::to_path_buf)
}

/// The calculator layout of this daemon: [`Layout::calc_personal`], or
/// [`Layout::calc_locked`] (re-rooted under the debug-only test root, as
/// the agent boxes' layout is).
fn calc_layout(
    state: &Path,
    mode: Mode,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<Layout, String> {
    let l = crate::box_vmm::layout_for(state, &mode, env)?;
    Ok(match mode {
        Mode::Personal => {
            // `layout_for` put the VMM dir at `<data_home>/saiife/vmm`.
            let data_home = l
                .vmm
                .parent()
                .and_then(Path::parent)
                .ok_or("the VMM dir has no data home")?;
            Layout::calc_personal(state, data_home)
        }
        Mode::Locked if l == Layout::locked() => Layout::calc_locked(),
        Mode::Locked => Layout {
            boxes: l.boxes.with_file_name("calc"),
            ..l
        },
    })
}

/// The uid the calculator VMMs run as: the daemon's in personal mode, the
/// `saiife-calc` user in locked mode (never `saiife-box`, R52-8). A
/// re-rooted (test) locked layout never reaches the system bus.
fn calc_vmm_uid(layout: &Layout, mode: Mode) -> Result<u32, String> {
    match mode {
        Mode::Personal => Ok(rustix::process::geteuid().as_raw()),
        Mode::Locked => {
            if layout != &Layout::calc_locked() {
                return Err("a locked test layout never reaches the system bus".into());
            }
            let user = saiife_system::boxes_install::CALC_USER;
            saiife_ipc::client::system_uid(user).ok_or_else(|| {
                format!("the {user} user is missing: run \"sudo saiife system install --boxes\"")
            })
        }
    }
}

/// What a box is started with: the image, verified against `keys`
/// (`[blind.calc] image_keys`) by `key`, and the store.
struct Usable {
    manifest: Manifest,
    key: String,
    keys: Vec<[u8; 32]>,
    paths: ImagePaths,
}

/// The box layer, built once, lazily: `ChVmm` with the calculator launcher
/// and no hooks (a calculator VM binds no listener).
struct Driver {
    vmm: ChVmm,
    layout: Layout,
    records: PathBuf,
    tools: Tools,
    vmm_uid: u32,
    /// The pinned calculator image keys its store verifies with (M2).
    keys: Vec<[u8; 32]>,
}

fn build_driver(
    state: &Path,
    blind_root: &Path,
    mode: Mode,
    paths: &ImagePaths,
    keys: Vec<[u8; 32]>,
) -> Result<Driver, String> {
    let layout = calc_layout(state, mode, &env)?;
    let tools = Tools::system(&layout.vmm).with_env(&env);
    // M2: the store's resolver verifies a calculator image against these
    // keys at every `create` and `boot`; with none, no image resolves.
    let images = ImageStore::open(paths.records.clone(), paths.images.clone())?
        .with_firmware(layout.vmm.join("CLOUDHV.fd"))
        .with_calc_keys(keys.clone());
    saiife_boxhost::vault::ensure(&layout.vault)?;
    let vmm_uid = calc_vmm_uid(&layout, mode)?;
    let launcher: Arc<dyn Launcher> = match test_ch() {
        Some(ch) => Arc::new(ChildLauncher::direct(ch, layout.vault.clone())),
        None => match mode {
            Mode::Personal => {
                let exe = std::env::current_exe()
                    .map_err(|e| format!("cannot find the saiife binary: {}", e.kind()))?;
                Arc::new(ChildLauncher::helper_calc(exe, layout.vault.clone()))
            }
            Mode::Locked => {
                let bus = crate::box_unit::SystemdBus::connect_blocking()
                    .map_err(|e| format!("calculator boxes need the system bus: {e}"))?;
                Arc::new(UnitLauncher::calc(Arc::new(bus)))
            }
        },
    };
    let records = blind_root.join(RECORDS_DIR);
    let vmm = ChVmm::new(ChVmmInit {
        layout: layout.clone(),
        records: records.clone(),
        tools: tools.clone(),
        images: Arc::new(images),
        launcher,
        hooks: Vec::new(),
        vmm_uid,
        landlock: true,
        stop: STOP_TIMES,
    });
    Ok(Driver {
        vmm,
        layout,
        records,
        tools,
        vmm_uid,
        keys,
    })
}

/// Debug builds: the fake VMM to launch directly ([`CH_SEAM`]).
fn test_ch() -> Option<PathBuf> {
    if !cfg!(debug_assertions) {
        return None;
    }
    env(CH_SEAM).filter(|p| !p.is_empty()).map(PathBuf::from)
}

/// Writes `blind_calc_box` records: a base record of the daemon (kind,
/// input `blind_calc_box <dataset>`, the daemon's uid), stamped anew on
/// each write. Kept by each box so the reaper can write without a context.
#[derive(Clone)]
struct Sink {
    writer: WriterHandle,
    base: Record,
    dataset: String,
}

impl Sink {
    fn of(ctx: &Ctx, dataset: &str) -> Sink {
        let mut base = ctx.record(KIND, &format!("{KIND} {dataset}"));
        base.uid = Some(ctx.own_uid);
        base.user = Some(ctx.own_user.clone());
        Sink {
            writer: ctx.writer.clone(),
            base,
            dataset: dataset.to_string(),
        }
    }

    async fn write(
        &self,
        action: &'static str,
        image: Option<&str>,
        data_sha256: Option<&str>,
        reason: Option<&'static str>,
    ) {
        let mut r = self.base.clone();
        let fmt = time::macros::format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z"
        );
        if let Ok(ts) = time::OffsetDateTime::now_utc().format(fmt) {
            r.ts = ts;
        }
        // The one shape of the record (no free text: nothing to scrub).
        super::audit::put_fixed(
            &mut r,
            BlindRecord::CalcBox {
                dataset: self.dataset.clone(),
                action,
                image: image.map(str::to_string),
                data_sha256: data_sha256.map(str::to_string),
                reason,
            },
        );
        if let Err(e) = self.writer.append(r).await {
            eprintln!("saiifed: warning: cannot write a {KIND} record: {e}");
        }
    }
}

/// An ask's held snapshot name, by its link's inode: the box is
/// superseded once no held name of its snapshot is left (the last
/// `HeldSnapshot` holder dropped removes its link).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Holder {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl Holder {
    fn of(h: &HeldSnapshot) -> Option<Holder> {
        let m = h.file().metadata().ok()?;
        Some(Holder {
            path: h.path().to_path_buf(),
            dev: m.dev(),
            ino: m.ino(),
        })
    }

    fn alive(&self) -> bool {
        std::fs::symlink_metadata(&self.path)
            .is_ok_and(|m| (m.dev(), m.ino()) == (self.dev, self.ino))
    }
}

/// A booted, verified box.
struct Ready {
    handle: VmHandle,
    paths: BoxPaths,
    image: String,
    key: String,
    data_sha256: String,
    driver: Arc<Driver>,
}

enum Phase {
    /// The boot task holds the lock until it is done.
    Booting,
    Ready(Arc<Ready>),
    /// Stopped or failed; what a run that still held it answers.
    Gone(BoxError),
}

/// What `status` shows of a box.
struct View {
    state: &'static str,
    image: String,
    key: String,
    data_bytes: u64,
}

struct CalcBox {
    key: Key,
    id: BoxId,
    phase: Arc<AsyncMutex<Phase>>,
    jobs: Semaphore,
    /// Runs that hold this box; raised under the map lock only.
    active: AtomicUsize,
    last: Mutex<Instant>,
    holders: Mutex<Vec<Holder>>,
    idle: Duration,
    view: Mutex<View>,
    sink: Sink,
}

impl CalcBox {
    fn hold(&self, h: &Holder) {
        let mut g = lock(&self.holders);
        if !g.contains(h) {
            g.push(h.clone());
        }
    }

    fn superseded(&self) -> bool {
        let mut g = lock(&self.holders);
        g.retain(Holder::alive);
        g.is_empty()
    }

    fn running(&self) -> bool {
        lock(&self.view).state == "running"
    }

    fn set_state(&self, s: &'static str) {
        lock(&self.view).state = s;
    }
}

/// A run's hold on a box: it is neither idle nor taken by the reaper while
/// this lives.
struct Active(Arc<CalcBox>);

impl Active {
    /// Call under the map lock.
    fn new(b: &Arc<CalcBox>) -> Active {
        b.active.fetch_add(1, Ordering::SeqCst);
        Active(Arc::clone(b))
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        *lock(&self.0.last) = Instant::now();
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

struct Inner {
    boxes: Mutex<BTreeMap<Key, Arc<CalcBox>>>,
    driver: Mutex<Option<Arc<Driver>>>,
    reaper: Mutex<Option<tokio::task::JoinHandle<()>>>,
    freed: Notify,
    ids: Mutex<()>,
    /// Per dataset, how often [`CalcBoxes::forget`] ran: a start that read
    /// another count than the map lock sees inserts nothing (taken after
    /// `boxes`, never before).
    forgets: Mutex<BTreeMap<String, u64>>,
    /// Boxes taken out of the map whose [`stop_box`] has not ended (put in
    /// under the map lock, taken out by `stop_box`): `forget` waits for
    /// a stop another path began.
    stopping: Mutex<Vec<Arc<CalcBox>>>,
    /// Set by [`CalcBoxes::stop_all`] (under the map lock): no box and no
    /// reaper starts after the shutdown.
    closed: AtomicBool,
}

/// The daemon's calculator boxes (`Blind::calcboxes`).
pub struct CalcBoxes {
    inner: Arc<Inner>,
}

impl Default for CalcBoxes {
    fn default() -> Self {
        CalcBoxes::new()
    }
}

/// How a job on a box ended.
enum Talk {
    Answer(CalcAnswer),
    /// The connection could not be made: the box is not usable.
    NoConnect,
    /// The job went out and no whole answer came back.
    Broken,
    TimeCap,
}

impl CalcBoxes {
    pub fn new() -> CalcBoxes {
        CalcBoxes {
            inner: Arc::new(Inner {
                boxes: Mutex::new(BTreeMap::new()),
                driver: Mutex::new(None),
                reaper: Mutex::new(None),
                freed: Notify::new(),
                ids: Mutex::new(()),
                forgets: Mutex::new(BTreeMap::new()),
                stopping: Mutex::new(Vec::new()),
                closed: AtomicBool::new(false),
            }),
        }
    }

    /// Runs `job` on the box of `held` (started first when there is none)
    /// and returns its answer and the box's image. `job.snapshot` becomes
    /// [`GUEST_SNAPSHOT`], `job.snapshot_sha256` the held hash, and the
    /// names are stripped.
    pub async fn run(
        &self,
        ctx: &Ctx,
        dataset: &DatasetName,
        held: &HeldSnapshot,
        mut job: CalcJob,
    ) -> Result<BoxRun, BoxError> {
        job.snapshot = PathBuf::from(GUEST_SNAPSHOT);
        job.snapshot_sha256 = held.sha256().to_string();
        for p in &mut job.params {
            p.display.clear();
        }
        let mut frame = b"JOB\n".to_vec();
        write_frame(&mut frame, &job, MAX_JOB_BYTES).map_err(|_| unavailable())?;
        let (active, ready) = self.acquire(ctx, dataset, held).await?;
        let wall_ms = job.caps.wall_ms.min(MAX_WALL_MS);
        let permit =
            match tokio::time::timeout(Duration::from_millis(wall_ms), active.0.jobs.acquire())
                .await
            {
                Ok(Ok(p)) => p,
                _ => return Err(BoxError::TimeCap),
            };
        let total = Duration::from_millis(wall_ms + GUEST_SLACK_MS + VSOCK_SLACK_MS);
        let talk = talk(&ready, frame, total).await;
        drop(permit);
        let done = |answer| BoxRun {
            answer,
            image: ready.image.clone(),
            key: ready.key.clone(),
        };
        match talk {
            Talk::Answer(a) => Ok(done(a)),
            Talk::NoConnect => {
                self.discard(&active.0, "failed");
                Err(unavailable())
            }
            Talk::Broken => {
                if !ping_ok(&ready).await {
                    self.discard(&active.0, "failed");
                }
                Ok(done(CalcAnswer::Err {
                    class: super::calc::CLASS_RUNTIME_ERROR.into(),
                    empty_for: None,
                    confinement: None,
                }))
            }
            Talk::TimeCap => {
                eprintln!(
                    "saiifed: a calculator box job ran past its time; the connection was dropped"
                );
                if !ping_ok(&ready).await {
                    self.discard(&active.0, "failed");
                }
                Err(BoxError::TimeCap)
            }
        }
    }

    /// Starts the box of `held` when it is not running, without a job
    /// (a refresh's prewarm, plan 53 Task 4). Errors are recorded, not
    /// returned.
    pub async fn prewarm(&self, ctx: &Ctx, dataset: &DatasetName, held: &HeldSnapshot) {
        if self.inner.closed.load(Ordering::SeqCst) {
            return;
        }
        let _ = self.acquire(ctx, dataset, held).await;
    }

    /// The image a new box would start from and the id of the
    /// `[blind.calc] image_keys` key it verified against, or the fixed
    /// reason no box can start (no image, an image no trusted key signed:
    /// [`UNTRUSTED_CALC_IMAGE`], in every mode; no `/dev/kvm`).
    pub fn usable(&self, ctx: &Ctx) -> Result<(String, String), &'static str> {
        usable_with(ctx, &calc_cfg(ctx)).map(|u| (u.manifest.id, u.key))
    }

    /// Stops every box of `dataset`, waits for each VMM to exit and removes
    /// their dirs (`data rm`). A start of `dataset` already under way
    /// inserts no box after this (the forget count, checked under the map
    /// lock), and a stop of one of its boxes that another path began (the
    /// reaper, a failed ping) has ended too, so none is left when it
    /// returns.
    pub async fn forget(&self, ctx: &Ctx, dataset: &DatasetName) {
        let _ = ctx;
        let taken: Vec<Arc<CalcBox>> = {
            let mut m = lock(&self.inner.boxes);
            *lock(&self.inner.forgets)
                .entry(dataset.as_str().to_string())
                .or_default() += 1;
            let keys: Vec<Key> = m
                .keys()
                .filter(|k| k.0 == dataset.as_str())
                .cloned()
                .collect();
            let taken: Vec<Arc<CalcBox>> = keys.iter().filter_map(|k| m.remove(k)).collect();
            for b in &taken {
                mark_stopping(&self.inner, b);
            }
            taken
        };
        self.stop_each(taken, "removed").await;
        loop {
            let freed = self.inner.freed.notified();
            tokio::pin!(freed);
            freed.as_mut().enable();
            let busy = lock(&self.inner.stopping)
                .iter()
                .any(|b| b.key.0 == dataset.as_str());
            if !busy {
                return;
            }
            freed.await;
        }
    }

    /// Stops every box (daemon shutdown). Latches: a start after this (a
    /// refresh's prewarm, a late run) is refused and starts no reaper.
    pub async fn stop_all(&self) {
        let taken: Vec<Arc<CalcBox>> = {
            let mut m = lock(&self.inner.boxes);
            self.inner.closed.store(true, Ordering::SeqCst);
            std::mem::take(&mut *m).into_values().collect()
        };
        if let Some(r) = lock(&self.inner.reaper).take() {
            r.abort();
        }
        self.stop_each(taken, "shutdown").await;
    }

    /// The boxes, for `blind status`.
    pub fn status(&self) -> Vec<BoxStatus> {
        lock(&self.inner.boxes)
            .values()
            .map(|b| {
                let v = lock(&b.view);
                let idle_s = if b.active.load(Ordering::SeqCst) > 0 {
                    0
                } else {
                    lock(&b.last).elapsed().as_secs()
                };
                BoxStatus {
                    dataset: b.key.0.clone(),
                    state: v.state,
                    image: v.image.clone(),
                    key: v.key.clone(),
                    idle_s,
                    data_bytes: v.data_bytes,
                }
            })
            .collect()
    }

    /// Daemon start: removes calc box dirs a crash left (no box runs yet,
    /// so every `c<n>` dir of the calc layout and every record dir is a
    /// leftover; a dir of a box in the map is kept).
    pub fn sweep(&self, ctx: &Ctx) {
        let live: Vec<String> = lock(&self.inner.boxes)
            .values()
            .map(|b| b.id.as_str().to_string())
            .collect();
        let is_box = |n: &str| {
            n.len() >= 2
                && n.len() <= 10
                && n.starts_with('c')
                && n[1..].bytes().all(|b| b.is_ascii_digit())
                && !live.iter().any(|l| l == n)
        };
        if let Ok(layout) = calc_layout(&state_dir(ctx), ctx.mode, &env) {
            for n in dir_names(&layout.boxes) {
                if is_box(&n) {
                    let paths = BoxPaths::new(layout.boxes.join(&n));
                    if let Err(e) = saiife_boxhost::snapshot::remove_runtime_dir(&paths) {
                        log(&n, "a leftover box dir is kept", &e);
                    }
                }
            }
        }
        let records = ctx.blind.root.join(RECORDS_DIR);
        for n in dir_names(&records) {
            if is_box(&n) {
                let _ = std::fs::remove_dir_all(records.join(&n));
            }
        }
    }

    async fn stop_each(&self, taken: Vec<Arc<CalcBox>>, why: &'static str) {
        let stops: Vec<_> = taken
            .into_iter()
            .map(|b| tokio::spawn(stop_box(Arc::clone(&self.inner), b, why)))
            .collect();
        for s in stops {
            let _ = s.await;
        }
    }

    /// Takes `b` out of the map (when it is still there) and stops it in
    /// the background: a failed ping (`"failed"`), or a box whose key or
    /// image is no longer trusted (`"untrusted"`).
    fn discard(&self, b: &Arc<CalcBox>, why: &'static str) {
        let taken = {
            let mut m = lock(&self.inner.boxes);
            let taken = match m.get(&b.key) {
                Some(x) if Arc::ptr_eq(x, b) => m.remove(&b.key),
                _ => None,
            };
            if let Some(t) = &taken {
                mark_stopping(&self.inner, t);
            }
            taken
        };
        if let Some(b) = taken {
            tokio::spawn(stop_box(Arc::clone(&self.inner), b, why));
        }
    }

    /// The running box of `held`, started when there is none.
    async fn acquire(
        &self,
        ctx: &Ctx,
        dataset: &DatasetName,
        held: &HeldSnapshot,
    ) -> Result<(Active, Arc<Ready>), BoxError> {
        let key: Key = (dataset.as_str().to_string(), held.sha256().to_string());
        let holder = Holder::of(held);
        let mut deadline: Option<tokio::time::Instant> = None;
        loop {
            let freed = self.inner.freed.notified();
            tokio::pin!(freed);
            freed.as_mut().enable();
            let found = lock(&self.inner.boxes).get(&key).map(Active::new);
            let active = match found {
                Some(a) => a,
                None => match self
                    .start(ctx, dataset, held, holder.as_ref(), &key)
                    .await?
                {
                    Some(a) => a,
                    None => {
                        // Over the limits: stop what can stop, then wait.
                        reap(&self.inner, true);
                        let d = *deadline.get_or_insert_with(|| {
                            tokio::time::Instant::now() + seam_ms(WAIT_SEAM).unwrap_or(START_WAIT)
                        });
                        if tokio::time::timeout_at(d, freed).await.is_err() {
                            Sink::of(ctx, dataset.as_str())
                                .write("refused", None, None, Some(BOX_UNAVAILABLE_TEXT))
                                .await;
                            return Err(unavailable());
                        }
                        continue;
                    }
                },
            };
            if let Some(h) = &holder {
                active.0.hold(h);
            }
            let ready = match &*active.0.phase.lock().await {
                Phase::Ready(r) => Arc::clone(r),
                Phase::Gone(e) => return Err(*e),
                Phase::Booting => return Err(unavailable()),
            };
            if !still_trusted(&calc_cfg(ctx), &ready) {
                // The key that verified this box left `[blind.calc]
                // image_keys`, or the `image` pin moved: stop it; the next
                // pass starts a box through `usable_with` again.
                let b = Arc::clone(&active.0);
                drop(active);
                self.discard(&b, "untrusted");
                continue;
            }
            return Ok((active, ready));
        }
    }

    /// A new box for `key`: verified image, driver, limits, id, then the
    /// boot task. `Ok(None)` when the limits leave no room. Refused when
    /// [`CalcBoxes::forget`] ran for the dataset since this start began, or
    /// the held name is gone (`data rm` removed it): no box of a removed
    /// dataset is inserted.
    async fn start(
        &self,
        ctx: &Ctx,
        dataset: &DatasetName,
        held: &HeldSnapshot,
        holder: Option<&Holder>,
        key: &Key,
    ) -> Result<Option<Active>, BoxError> {
        let forgets = || lock(&self.inner.forgets).get(&key.0).copied();
        let forgot = {
            let _m = lock(&self.inner.boxes);
            forgets()
        };
        let sink = Sink::of(ctx, dataset.as_str());
        let rsink = sink.clone();
        let refuse = move |why: &'static str| {
            let sink = rsink.clone();
            async move {
                sink.write("refused", None, None, Some(why)).await;
                Err(BoxError::Unavailable(why))
            }
        };
        let cfg = calc_cfg(ctx);
        let u = match usable_with(ctx, &cfg) {
            Ok(u) => u,
            Err(why) => return refuse(why).await,
        };
        let driver = match self.driver(ctx, &u).await {
            Ok(d) => d,
            Err(why) => {
                log("-", "the calculator box layer is unavailable", &why);
                return refuse(BOX_UNAVAILABLE_TEXT).await;
            }
        };
        let (file, bytes) = match held
            .file()
            .try_clone()
            .and_then(|f| f.metadata().map(|m| (f, m.len())))
        {
            Ok(x) => x,
            Err(_) => return refuse(BOX_UNAVAILABLE_TEXT).await,
        };
        let idle = seam_ms(IDLE_SEAM).unwrap_or_else(|| cfg.idle());
        let vcpus = cfg.vcpus().max(1);
        let size = Size {
            vcpus,
            mem_mib: u64::from(cfg.mem_mib()),
            mem_max_mib: u64::from(cfg.mem_mib()),
            disk_gib: u.manifest.virtual_gib.max(1),
        };
        /// What the map lock decided.
        enum Slot {
            Found(Active),
            Full,
            Failed,
            Removed,
            New(Active, OwnedMutexGuard<Phase>, Arc<CalcBox>),
        }
        let slot = {
            let mut m = lock(&self.inner.boxes);
            if self.inner.closed.load(Ordering::SeqCst) {
                // the daemon is shutting down (`stop_all`)
                Slot::Removed
            } else if let Some(b) = m.get(key) {
                // started meanwhile
                Slot::Found(Active::new(b))
            } else if forgets() != forgot || holder.is_some_and(|h| !h.alive()) {
                Slot::Removed
            } else if m.keys().filter(|k| k.0 == key.0).count() >= MAX_BOXES_PER_DATASET
                || m.len() >= cfg.max_boxes() as usize
            {
                Slot::Full
            } else {
                let phase = Arc::new(AsyncMutex::new(Phase::Booting));
                match (
                    self.next_id(&ctx.blind.root),
                    Arc::clone(&phase).try_lock_owned(),
                ) {
                    (Ok(id), Ok(guard)) => {
                        let b = Arc::new(CalcBox {
                            key: key.clone(),
                            id,
                            phase,
                            jobs: Semaphore::new(vcpus as usize),
                            active: AtomicUsize::new(0),
                            last: Mutex::new(Instant::now()),
                            holders: Mutex::new(Vec::new()),
                            idle,
                            view: Mutex::new(View {
                                state: "starting",
                                image: u.manifest.id.clone(),
                                key: u.key.clone(),
                                data_bytes: 0,
                            }),
                            sink,
                        });
                        m.insert(key.clone(), Arc::clone(&b));
                        Slot::New(Active::new(&b), guard, b)
                    }
                    _ => Slot::Failed,
                }
            }
        };
        let (active, guard, b) = match slot {
            Slot::Found(a) => return Ok(Some(a)),
            Slot::Full => return Ok(None),
            Slot::Failed | Slot::Removed => return refuse(BOX_UNAVAILABLE_TEXT).await,
            Slot::New(a, g, b) => (a, g, b),
        };
        self.ensure_reaper();
        tokio::spawn(boot_task(
            Arc::clone(&self.inner),
            b,
            guard,
            driver,
            u,
            file,
            bytes,
            size,
        ));
        Ok(Some(active))
    }

    /// The box layer, built on first use and again when `[blind.calc]
    /// image_keys` changed (its image store pins the keys; boxes already
    /// running keep the driver they started with).
    async fn driver(&self, ctx: &Ctx, u: &Usable) -> Result<Arc<Driver>, String> {
        if let Some(d) = lock(&self.inner.driver).as_ref() {
            if d.keys == u.keys {
                return Ok(Arc::clone(d));
            }
        }
        let (state, root, mode, paths, keys) = (
            state_dir(ctx),
            ctx.blind.root.clone(),
            ctx.mode,
            u.paths.clone(),
            u.keys.clone(),
        );
        let d =
            tokio::task::spawn_blocking(move || build_driver(&state, &root, mode, &paths, keys))
                .await
                .map_err(|_| "the driver build failed".to_string())??;
        let d = Arc::new(d);
        let mut g = lock(&self.inner.driver);
        match g.as_ref() {
            Some(cur) if cur.keys == d.keys => Ok(Arc::clone(cur)),
            _ => Ok(Arc::clone(g.insert(d))),
        }
    }

    /// The next box id `c<n>` from the counter under the blind root (never
    /// reused within a state dir).
    fn next_id(&self, blind_root: &Path) -> Result<BoxId, ()> {
        use std::os::unix::fs::OpenOptionsExt;
        let _g = lock(&self.inner.ids);
        let path = blind_root.join(IDS_FILE);
        let last: u64 = match std::fs::read_to_string(&path) {
            Ok(t) => t.trim().parse().map_err(|_| ())?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            Err(_) => return Err(()),
        };
        let n = last + 1;
        if n > MAX_ID {
            return Err(());
        }
        let tmp = blind_root.join(format!(".{IDS_FILE}.tmp"));
        let _ = std::fs::remove_file(&tmp);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|_| ())?;
        f.write_all(format!("{n}\n").as_bytes()).map_err(|_| ())?;
        f.sync_all().map_err(|_| ())?;
        std::fs::rename(&tmp, &path).map_err(|_| ())?;
        BoxId::parse(&format!("c{n}")).map_err(|_| ())
    }

    fn ensure_reaper(&self) {
        let mut g = lock(&self.inner.reaper);
        let closed = self.inner.closed.load(Ordering::SeqCst);
        if closed || g.as_ref().is_some_and(|h| !h.is_finished()) {
            return;
        }
        let weak = Arc::downgrade(&self.inner);
        *g = Some(tokio::spawn(async move {
            loop {
                tokio::time::sleep(REAP_TICK).await;
                let Some(inner) = weak.upgrade() else { break };
                reap(&inner, false);
            }
        }));
    }
}

/// The names in `dir` (none when it cannot be read).
fn dir_names(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.take(100_000)
                .flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default()
}

/// Verifies the image a new box would boot (R53-5, M2) and the host. The
/// signature check is the store resolver's (`with_calc_keys`), done again
/// at `create` and `boot`; this pure pre-check with the same keys and the
/// same text refuses an untrusted image before an id or a dir is taken.
fn usable_with(ctx: &Ctx, cfg: &CalcCfg) -> Result<Usable, &'static str> {
    let paths = ctx.box_images.clone().ok_or(NO_IMAGE_TEXT)?;
    let store =
        ImageStore::open(paths.records.clone(), paths.images.clone()).map_err(|_| NO_IMAGE_TEXT)?;
    let manifest = match &cfg.image {
        Some(id) => store
            .get(id)
            .ok()
            .filter(Manifest::is_shield_calc)
            .ok_or(NO_IMAGE_TEXT)?,
        None => store
            .list()
            .0
            .into_iter()
            .filter(|(m, warn)| m.is_shield_calc() && warn.is_empty())
            .map(|(m, _)| m)
            .max_by(|a, b| (&a.built_at, &a.id).cmp(&(&b.built_at, &b.id)))
            .ok_or(NO_IMAGE_TEXT)?,
    };
    let keys = cfg.keys();
    let key = sign::verify(&manifest, &keys).map_err(|_| UNTRUSTED_CALC_IMAGE)?;
    if (cfg!(debug_assertions) && env(NO_KVM_SEAM).is_some_and(|v| v == "1"))
        || std::fs::metadata(crate::box_vmm::kvm_path(&env)).is_err()
    {
        return Err(NO_KVM_TEXT);
    }
    Ok(Usable {
        manifest,
        key,
        keys,
        paths,
    })
}

/// Whether a running box may still answer: the key its image verified
/// against (`Ready::key`, a key id) is still in `[blind.calc] image_keys`,
/// and its image is the pinned `[blind.calc] image` when one is set.
fn still_trusted(cfg: &CalcCfg, ready: &Ready) -> bool {
    let key_kept = cfg.keys().iter().any(|k| sign::key_id(k) == ready.key);
    let pin_moved = cfg.image.as_ref().is_some_and(|id| *id != ready.image);
    key_kept && !pin_moved
}

/// Stops idle and superseded boxes that no run holds (the reaper's tick;
/// `superseded_only` for a start waiting for room, which stops superseded
/// boxes at once and leaves idle ones to their timer).
fn reap(inner: &Arc<Inner>, superseded_only: bool) {
    let cands: Vec<Arc<CalcBox>> = lock(&inner.boxes).values().cloned().collect();
    for b in cands {
        if b.active.load(Ordering::SeqCst) > 0 || !b.running() {
            continue;
        }
        let why = if b.superseded() {
            "superseded"
        } else if !superseded_only && lock(&b.last).elapsed() >= b.idle {
            "idle"
        } else {
            continue;
        };
        let taken = {
            let mut m = lock(&inner.boxes);
            let taken = match m.get(&b.key) {
                Some(x) if Arc::ptr_eq(x, &b) && b.active.load(Ordering::SeqCst) == 0 => {
                    m.remove(&b.key)
                }
                _ => None,
            };
            if let Some(t) = &taken {
                mark_stopping(inner, t);
            }
            taken
        };
        if let Some(b) = taken {
            tokio::spawn(stop_box(Arc::clone(inner), b, why));
        }
    }
}

/// Notes `b`, just taken out of the map (call under the map lock), as
/// stopping until its [`stop_box`] ends.
fn mark_stopping(inner: &Inner, b: &Arc<CalcBox>) {
    lock(&inner.stopping).push(Arc::clone(b));
}

/// Takes a box out of `stopping` and wakes the waiters when its
/// [`stop_box`] ends in any way (done, panicked or cancelled), so a
/// [`CalcBoxes::forget`] never waits for a stop that will not end.
struct Stopped {
    inner: Arc<Inner>,
    b: Arc<CalcBox>,
}

impl Drop for Stopped {
    fn drop(&mut self) {
        lock(&self.inner.stopping).retain(|x| !Arc::ptr_eq(x, &self.b));
        self.inner.freed.notify_waiters();
    }
}

/// Stops a box taken out of the map: waits for its boot, stops the VMM,
/// removes its dirs, writes the `stop` record.
async fn stop_box(inner: Arc<Inner>, b: Arc<CalcBox>, why: &'static str) {
    let _stopped = Stopped {
        inner,
        b: Arc::clone(&b),
    };
    let mut p = b.phase.lock().await;
    let prev = std::mem::replace(&mut *p, Phase::Gone(unavailable()));
    b.set_state("stopping");
    if let Phase::Ready(r) = prev {
        let r2 = Arc::clone(&r);
        let _ = tokio::task::spawn_blocking(move || stop_vm(&r2.driver, &r2.handle)).await;
        b.sink
            .write("stop", Some(&r.image), Some(&r.data_sha256), Some(why))
            .await;
    }
    drop(p);
}

#[allow(clippy::too_many_arguments)]
async fn boot_task(
    inner: Arc<Inner>,
    b: Arc<CalcBox>,
    mut guard: OwnedMutexGuard<Phase>,
    driver: Arc<Driver>,
    u: Usable,
    file: File,
    bytes: u64,
    size: Size,
) {
    let image = u.manifest.id.clone();
    match boot(&driver, &b.id, &u, file, bytes, size).await {
        Ok((ready, data_bytes)) => {
            {
                let mut v = lock(&b.view);
                v.state = "running";
                v.data_bytes = data_bytes;
            }
            *lock(&b.last) = Instant::now();
            b.sink
                .write("start", Some(&image), Some(&ready.data_sha256), None)
                .await;
            *guard = Phase::Ready(Arc::new(ready));
        }
        Err(e) => {
            {
                let mut m = lock(&inner.boxes);
                if m.get(&b.key).is_some_and(|x| Arc::ptr_eq(x, &b)) {
                    m.remove(&b.key);
                }
            }
            b.set_state("stopping");
            b.sink
                .write("refused", Some(&image), None, Some(reason_of(e)))
                .await;
            *guard = Phase::Gone(e);
            drop(guard);
            inner.freed.notify_waiters();
        }
    }
}

/// Makes and boots the VM, then waits for its verified `PING`.
async fn boot(
    driver: &Arc<Driver>,
    id: &BoxId,
    u: &Usable,
    file: File,
    bytes: u64,
    size: Size,
) -> Result<(Ready, u64), BoxError> {
    let (d, i, m) = (Arc::clone(driver), id.clone(), u.manifest.clone());
    let (handle, img) =
        tokio::task::spawn_blocking(move || make_vm(&d, &i, &file, bytes, size, &m))
            .await
            .map_err(|_| unavailable())??;
    let paths = driver.layout.box_paths(id);
    if let Err(e) = wait_ready(driver, &handle, &paths).await {
        let (d, h) = (Arc::clone(driver), handle.clone());
        let _ = tokio::task::spawn_blocking(move || stop_vm(&d, &h)).await;
        return Err(e);
    }
    Ok((
        Ready {
            handle,
            paths,
            image: u.manifest.id.clone(),
            key: u.key.clone(),
            data_sha256: img.sha256,
            driver: Arc::clone(driver),
        },
        img.bytes,
    ))
}

/// Personal mode: the calc runtime root `<state>/calc-run`, 0700, ours.
/// Locked: `system install --boxes` made it.
fn runtime_root(layout: &Layout) -> Result<(), String> {
    if layout.locked {
        return Ok(());
    }
    private(&layout.boxes)
}

/// A dir of ours, 0700: made when missing, a link or foreign one refused.
fn private(dir: &Path) -> Result<(), String> {
    if std::fs::symlink_metadata(dir).is_err() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let m = std::fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !m.file_type().is_dir() || m.uid() != rustix::process::geteuid().as_raw() {
        return Err(format!("{} is not a directory of this user", dir.display()));
    }
    if m.mode() & 0o7777 != 0o700 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    Ok(())
}

/// The box's runtime and record dirs, removed (by fd, never following).
fn remove_dirs(d: &Driver, id: &BoxId) {
    if let Err(e) = saiife_boxhost::snapshot::remove_runtime_dir(&d.layout.box_paths(id)) {
        log(id.as_str(), "its dir is kept", &e);
    }
    let rec = d.records.join(id.as_str());
    if std::fs::symlink_metadata(&rec).is_ok() {
        let _ = std::fs::remove_dir_all(&rec);
    }
}

/// The blocking half of a start (plan 52 contract order): the runtime dir,
/// fresh (a dir already there is removed first, so nothing planted is ever
/// booted), the data image from the held file, the record dir, `create`
/// (which hashes `data.img`), `boot`. Undone on any failure.
fn make_vm(
    d: &Driver,
    id: &BoxId,
    file: &File,
    bytes: u64,
    size: Size,
    m: &Manifest,
) -> Result<(VmHandle, DataImage), BoxError> {
    let fail = |what: &str, e: &str| {
        log(id.as_str(), what, e);
        remove_dirs(d, id);
        // fixed texts only: the store's own refusal of an untrusted image
        // (M2), else the generic one (never a `ch.log` tail)
        if e == UNTRUSTED_CALC_IMAGE {
            BoxError::Unavailable(UNTRUSTED_CALC_IMAGE)
        } else {
            unavailable()
        }
    };
    let paths = d.layout.box_paths(id);
    runtime_root(&d.layout).map_err(|e| fail("the calc dir", &e))?;
    if std::fs::symlink_metadata(&paths.dir).is_ok() {
        saiife_boxhost::snapshot::remove_runtime_dir(&paths)
            .map_err(|e| fail("a dir of the same id is in the way", &e))?;
    }
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&paths.dir)
        .map_err(|e| fail("the box dir", &e.to_string()))?;
    if d.layout.locked {
        // saiife:saiife-calc 3770 (the calc dir's setgid gives the group;
        // sticky: the VMM group cannot rename or unlink the daemon's
        // `data.img`, plan 52 M2). `data.img` itself is never chmod-ed or
        // chown-ed: `build` leaves it the daemon's, 0640, as `create` and
        // `boot` require.
        std::fs::set_permissions(&paths.dir, std::fs::Permissions::from_mode(0o3770))
            .map_err(|e| fail("the box dir", &e.to_string()))?;
    }
    let img = data_image::build(&d.tools, Imager::from_env(&env), file, bytes, &paths.dir)
        .map_err(|e| fail("the data image", &e))?;
    private(&d.records).map_err(|e| fail("the record dir", &e))?;
    let rec = d.records.join(id.as_str());
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&rec)
        .map_err(|e| fail("the record dir", &e.to_string()))?;
    let spec = VmSpec {
        id: id.clone(),
        size,
        image: ImageRef::Pinned(m.id.clone()),
        // ignored for a calculator VM (plan 52 R52-1)
        agent: AgentKind::ClaudeCode,
        dir: rec,
        data: Some(DataDisk {
            path: paths.data_disk(),
            sha256: img.sha256.clone(),
        }),
    };
    let h = d
        .vmm
        .create(&spec)
        .map_err(|e| fail("create", vmm_text(&e)))?;
    if let Err(e) = d.vmm.boot(&h) {
        let _ = d.vmm.destroy(&h);
        return Err(fail("boot", vmm_text(&e)));
    }
    Ok((h, img))
}

/// Stops the VMM and, once it has exited, removes the box's dirs
/// (`destroy` removes the runtime dir). A VMM that does not exit within
/// [`STOP_WAIT`] keeps its dir (the next daemon start sweeps it).
fn stop_vm(d: &Driver, h: &VmHandle) {
    let _ = d.vmm.stop(h);
    let until = Instant::now() + STOP_WAIT;
    loop {
        match d.vmm.destroy(h) {
            Ok(()) => break,
            Err(e) if Instant::now() >= until => {
                log(h.id.as_str(), "the VMM did not stop", vmm_text(&e));
                return;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
    remove_dirs(d, &h.id);
}

/// Pings until the guest answers or [`BOOT_TIMEOUT`] passes; a VMM that is
/// off ends it early.
async fn wait_ready(driver: &Arc<Driver>, h: &VmHandle, paths: &BoxPaths) -> Result<(), BoxError> {
    let deadline = tokio::time::Instant::now() + BOOT_TIMEOUT;
    loop {
        if let Some(p) = ping(driver, paths).await {
            return check_pong(&p);
        }
        let (d, hh) = (Arc::clone(driver), h.clone());
        let off = tokio::task::spawn_blocking(move || {
            matches!(d.vmm.status(&hh), VmStatus::Off | VmStatus::Gone)
        })
        .await
        .unwrap_or(true);
        if off || tokio::time::Instant::now() >= deadline {
            log(h.id.as_str(), "boot", "the guest did not answer PING");
            return Err(unavailable());
        }
        tokio::time::sleep(BOOT_PING_EVERY).await;
    }
}

/// R53-4: this saiife's protocol, job version and version; the snapshot
/// there; Landlock enforced.
fn check_pong(p: &Pong) -> Result<(), BoxError> {
    if p.proto != PROTO_CALC
        || p.calc_job_version != CALC_JOB_VERSION
        || p.saiife != env!("CARGO_PKG_VERSION")
    {
        return Err(BoxError::Stale);
    }
    if !p.snapshot || !p.landlock {
        return Err(unavailable());
    }
    Ok(())
}

/// One `PING` with a [`PING_TIMEOUT`] deadline on the daemon's timer.
async fn ping(driver: &Arc<Driver>, paths: &BoxPaths) -> Option<Pong> {
    let (p, uid) = (paths.clone(), driver.vmm_uid);
    let t = tokio::task::spawn_blocking(move || -> io::Result<Pong> {
        let mut s = saiife_boxhost::vsock::connect(&p, CALC_PORT, PING_TIMEOUT, uid)?;
        s.write_all(b"PING\n")?;
        read_frame::<Pong>(&mut s, 4096)
    });
    match tokio::time::timeout(PING_TIMEOUT, t).await {
        Ok(Ok(Ok(p))) => Some(p),
        _ => None,
    }
}

/// The ping after a failed job: a valid answer keeps the box.
async fn ping_ok(r: &Ready) -> bool {
    ping(&r.driver, &r.paths)
        .await
        .is_some_and(|p| check_pong(&p).is_ok())
}

/// One job: connect, `JOB\n` and the frame (the write side stays open, a
/// half-close is a hangup to the guest), one answer frame, all within
/// `total` on the daemon's timer.
async fn talk(r: &Ready, frame: Vec<u8>, total: Duration) -> Talk {
    let (p, uid) = (r.paths.clone(), r.driver.vmm_uid);
    let connect = tokio::task::spawn_blocking(move || {
        saiife_boxhost::vsock::connect(&p, CALC_PORT, total, uid)
    });
    let s = match tokio::time::timeout(total, connect).await {
        Ok(Ok(Ok(s))) => s,
        _ => return Talk::NoConnect,
    };
    let Ok(mut s) = s
        .set_nonblocking(true)
        .and_then(|()| tokio::net::UnixStream::from_std(s))
    else {
        return Talk::NoConnect;
    };
    let io = async {
        s.write_all(&frame).await?;
        let mut len = [0u8; 4];
        s.read_exact(&mut len).await?;
        let n = u32::from_be_bytes(len) as usize;
        if n > MAX_ANSWER_BYTES {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        let mut body = vec![0u8; n];
        s.read_exact(&mut body).await?;
        Ok(body)
    };
    let body = match tokio::time::timeout(total, io).await {
        Err(_) => return Talk::TimeCap,
        Ok(Err(_)) => return Talk::Broken,
        Ok(Ok(b)) => b,
    };
    match serde_json::from_slice::<CalcAnswer>(&body) {
        // Belt and braces, as the process client: an answer from an
        // unconfined run must not exist; refuse one if it does.
        Ok(CalcAnswer::Ok { confinement, .. })
            if confinement.landlock_abi == 0 || !confinement.seccomp =>
        {
            Talk::Answer(CalcAnswer::Err {
                class: CLASS_SANDBOX_UNAVAILABLE.into(),
                empty_for: None,
                confinement: None,
            })
        }
        Ok(a) => Talk::Answer(a),
        Err(_) => Talk::Broken,
    }
}
