#![cfg(feature = "fake")]

mod common;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use common::{id, template_sized, world, world_with, World};
use saiife_boxes::capacity::{self, Committed};
use saiife_boxes::guest::GuestEvent;
use saiife_boxes::manager::{
    Change, DiskPlace, DiskPlacer, GcReport, GuardCounts, Manager, SpawnArgs, BOOT_TIMEOUT_SECS,
    DESTROY_RETRY_FIRST_SECS, DESTROY_RETRY_MAX_SECS, DONE_IDLE_SECS, HELD_PROMPT_SENT_FIRST,
    MAX_REVISED_PROMPT_BYTES,
};
use saiife_boxes::store::{BoxRecord, Store};
use saiife_boxes::template::{Login, Size};
use saiife_boxes::vmm::fake::{FakeVmm, VmOp};
use saiife_boxes::vmm::{VmHandle, VmSpec, VmStatus, Vmm, VmmError};
use saiife_boxes::{BoxError, BoxId, BoxState};
use saiife_wire::source::Start;

fn ops(w: &World, i: &BoxId) -> Vec<VmOp> {
    w.vmm
        .calls()
        .into_iter()
        .filter(|c| &c.id == i)
        .map(|c| c.op)
        .collect()
}

fn count(w: &World, i: &BoxId, op: VmOp) -> usize {
    ops(w, i).into_iter().filter(|o| *o == op).count()
}

fn handle(i: &BoxId) -> VmHandle {
    VmHandle {
        id: i.clone(),
        driver: "fake".into(),
        data: String::new(),
    }
}

fn change(i: &BoxId, from: BoxState, to: BoxState, why: &'static str) -> Change {
    Change {
        id: i.clone(),
        from,
        to,
        why,
        image: None,
    }
}

fn state(w: &World, i: &BoxId) -> BoxState {
    w.mgr.get(i).unwrap().state
}

/// Spawn and send `Ready`: a running box.
fn running(w: &World, task: &str) -> BoxId {
    let r = w.spawn(task);
    assert_eq!(r.state, BoxState::Starting);
    w.mgr.guest_event(&r.id, GuestEvent::Ready).unwrap();
    r.id
}

#[test]
fn constants_are_the_fixed_values() {
    assert_eq!(BOOT_TIMEOUT_SECS, 90);
    assert_eq!(DONE_IDLE_SECS, 30);
    assert_eq!(DESTROY_RETRY_FIRST_SECS, 5);
    assert_eq!(DESTROY_RETRY_MAX_SECS, 300);
}

#[test]
fn spawn_starts_when_room() {
    let w = world(1);
    let r = w.spawn("do the thing");
    assert_eq!(r.id, id("b1"));
    assert_eq!(r.state, BoxState::Starting);
    assert!(r.vm_on);
    assert_eq!(r.started_at, Some(w.now()));
    assert_eq!(r.session, "box-b1");
    assert_eq!(r.owner_uid, 1000);
    assert_eq!(r.queue_seq, None);
    assert_eq!(r.pending_prompt.as_deref(), Some("do the thing"));
    assert_eq!(r.image, None);
    assert_eq!(ops(&w, &r.id), vec![VmOp::Create, VmOp::Boot]);
    assert!(w.mgr.queue().is_empty());
    w.assert_saved(&r.id);
    let (_, c) = w.mgr.capacity();
    assert_eq!(
        c,
        Committed {
            mem_mib: capacity::charge_mib(&Size::default()),
            vcpus: 2
        }
    );
}

#[test]
fn manager_specs_have_no_data() {
    // Plan 52 R52-1: only the calculator host sets `VmSpec.data`; every
    // box the manager makes is an agent box.
    let w = world(2);
    let a = w.spawn("do the thing");
    assert_eq!(w.vmm.saw_data(&a.id), Some(None));
}

#[test]
fn spawn_queues_when_full() {
    let w = world(1);
    w.spawn("a");
    let b = w.spawn("b");
    assert_eq!(b.state, BoxState::Queued);
    assert!(!b.vm_on);
    assert_eq!(b.pending_prompt.as_deref(), Some("b"));
    assert_eq!(w.mgr.queue(), vec![b.id.clone()]);
    assert_eq!(w.mgr.queue_pos(&b.id), Some(1));
    assert_eq!(w.mgr.queue_pos(&id("b1")), None);
    assert!(ops(&w, &b.id).is_empty());
    w.assert_saved(&b.id);
}

#[test]
fn now_is_busy_when_full_and_claims_no_id() {
    let w = world(1);
    let a = w.spawn("a");
    let now = w.args("claude-code", "x", Start::Now);
    assert_eq!(w.mgr.spawn(&now), Err(BoxError::Busy));
    // Room, but a non-empty queue: Now never jumps it.
    let b = w.spawn("b");
    assert_eq!(b.id, id("b2"));
    w.mgr.stop(&a.id, false).unwrap();
    assert_eq!(w.mgr.spawn(&now), Err(BoxError::Busy));
    assert_eq!(w.spawn("c").id, id("b3"));
    assert!(!w.root.join("b4").exists());
}

#[test]
fn now_starts_when_room_and_queue_empty() {
    let w = world(1);
    let r = w
        .mgr
        .spawn(&w.args("claude-code", "x", Start::Now))
        .unwrap();
    assert_eq!(r.state, BoxState::Starting);
}

#[test]
fn unknown_template_is_invalid() {
    let w = world(1);
    assert_eq!(
        w.mgr.spawn(&w.args("nope", "x", Start::Queue)),
        Err(BoxError::Invalid("unknown template nope".into()))
    );
    assert!(w.mgr.list().is_empty());
}

#[test]
fn subscription_is_gated() {
    let mut t = template_sized("sub", Size::default());
    t.login = Login::Subscription;
    let w = world_with(1, vec![t]);
    assert_eq!(
        w.mgr.spawn(&w.args("sub", "x", Start::Queue)),
        Err(BoxError::Invalid(
            "subscription login is waiting for the owner's terms check (spec §7.9); use login = \"api-key\"".into()
        ))
    );
    assert!(w.mgr.list().is_empty());
    assert!(!w.root.join("b1").exists());
}

#[test]
fn api_key_spawns() {
    let mut t = template_sized("key", Size::default());
    t.login = Login::ApiKey;
    let w = world_with(1, vec![t]);
    let r = w.mgr.spawn(&w.args("key", "x", Start::Queue)).unwrap();
    assert_eq!(r.id, id("b1"));
}

#[test]
fn credential_in_box_is_refused() {
    let mut t = template_sized("inbox", Size::default());
    t.credential_in_box = true;
    let w = world_with(1, vec![t]);
    assert_eq!(
        w.mgr.spawn(&w.args("inbox", "x", Start::Queue)),
        Err(BoxError::Invalid(
            "credential_in_box is not supported: the real credential never enters the box".into()
        ))
    );
    assert!(w.mgr.list().is_empty());
    assert!(!w.root.join("b1").exists());
}

#[test]
fn never_fits_is_invalid() {
    let huge = Size {
        mem_mib: 65536,
        mem_max_mib: 65536,
        ..Size::default()
    };
    let w = world_with(1, vec![template_sized("huge", huge)]);
    let want = capacity::fits_ever(&w.host, &huge).unwrap_err().message();
    assert_eq!(
        w.mgr.spawn(&w.args("huge", "x", Start::Queue)),
        Err(BoxError::Invalid(want))
    );
    assert!(w.mgr.list().is_empty());
    assert_eq!(w.spawn("a").id, id("b1"));
}

#[test]
fn task_with_escape_is_invalid() {
    let w = world(2);
    let bad = w.args("claude-code", "a\x1bb", Start::Queue);
    assert!(matches!(w.mgr.spawn(&bad), Err(BoxError::Invalid(_))));
    let mut bad_repo = w.args("claude-code", "ok", Start::Queue);
    bad_repo.repo = "a\x1bb".into();
    assert!(matches!(w.mgr.spawn(&bad_repo), Err(BoxError::Invalid(_))));
    bad_repo.repo = "r".repeat(257);
    assert!(matches!(w.mgr.spawn(&bad_repo), Err(BoxError::Invalid(_))));
    let long = w.args("claude-code", &"t".repeat(8193), Start::Queue);
    assert!(matches!(w.mgr.spawn(&long), Err(BoxError::Invalid(_))));
    assert!(w.mgr.list().is_empty());
    // An empty task is allowed and leaves nothing to prompt.
    let r = w.spawn("");
    assert_eq!(r.id, id("b1"));
    assert_eq!(r.pending_prompt, None);
    w.mgr.guest_event(&r.id, GuestEvent::Ready).unwrap();
    assert!(w.guest.prompts().is_empty());
}

/// `<root>/.incoming/<sub>/` with a repo disk and a base manifest in it,
/// as the daemon's intake leaves them.
fn incoming(w: &World, sub: &str) -> (PathBuf, PathBuf) {
    let d = w.root.join(".incoming").join(sub);
    std::fs::create_dir_all(&d).unwrap();
    let (img, man) = (d.join("repo.img"), d.join("base.json"));
    std::fs::write(&img, b"disk").unwrap();
    std::fs::write(&man, b"{}").unwrap();
    (img, man)
}

fn with_disk(w: &World, img: &Path, man: &Path) -> SpawnArgs {
    let mut a = w.args("claude-code", "x", Start::Queue);
    a.repo_image = Some(img.to_path_buf());
    a.base_manifest = Some(man.to_path_buf());
    a
}

#[test]
fn spawn_places_repo_disk_before_admission() {
    let w = world(1);
    let (img, man) = incoming(&w, "00112233aabbccdd");
    let r = w.mgr.spawn(&with_disk(&w, &img, &man)).unwrap();
    assert_eq!(r.state, BoxState::Starting);
    // The VMM's create already saw the disk in the box dir.
    assert_eq!(w.vmm.saw_repo_disk(&r.id), Some(true));
    let dir = w.root.join(r.id.as_str());
    assert_eq!(std::fs::read(dir.join("repo.img")).unwrap(), b"disk");
    assert_eq!(std::fs::read(dir.join("base.json")).unwrap(), b"{}");
    assert!(!img.exists() && !man.exists());
    assert!(!w.root.join(".incoming/00112233aabbccdd").exists());
    w.assert_saved(&r.id);
    // `.incoming` is no box: no warning on a restart, no orphan for gc.
    let mut w = w;
    assert!(w.reopen().is_empty());
    assert_eq!(w.mgr.gc(), GcReport::default());
    // A queued box gets its disk at spawn too, long before its admission.
    let (img, man) = incoming(&w, "1111111111111111");
    let q = w.mgr.spawn(&with_disk(&w, &img, &man)).unwrap();
    assert_eq!(q.state, BoxState::Queued);
    assert!(w.root.join(q.id.as_str()).join("repo.img").is_file());
    assert_eq!(w.vmm.saw_repo_disk(&q.id), None);
}

#[test]
fn spawn_without_repo_is_unchanged() {
    let w = world(1);
    let r = w.spawn("a");
    assert_eq!(r.id, id("b1"));
    assert_eq!(r.state, BoxState::Starting);
    assert_eq!(w.vmm.saw_repo_disk(&r.id), Some(false));
    assert!(!w.root.join("b1/repo.img").exists());
    assert!(!w.root.join("b1/base.json").exists());
    assert!(!w.root.join(".incoming").exists());
}

#[test]
fn repo_image_without_manifest_is_invalid() {
    let w = world(1);
    let (img, man) = incoming(&w, "00112233aabbccdd");
    let mut a = w.args("claude-code", "x", Start::Queue);
    a.repo_image = Some(img.clone());
    assert!(matches!(w.mgr.spawn(&a), Err(BoxError::Invalid(_))));
    let mut a = w.args("claude-code", "x", Start::Queue);
    a.base_manifest = Some(man.clone());
    assert!(matches!(w.mgr.spawn(&a), Err(BoxError::Invalid(_))));
    // Outside .incoming, in two dirs, or one file twice: invalid too.
    let elsewhere = w.dir.path().join("repo.img");
    std::fs::write(&elsewhere, b"x").unwrap();
    let (img2, _) = incoming(&w, "ffffffffffffffff");
    let deep = w.root.join(".incoming/a/b/repo.img");
    for (i, m) in [
        (&elsewhere, &man),
        (&img2, &man),
        (&img, &img),
        (&deep, &man),
    ] {
        let e = w.mgr.spawn(&with_disk(&w, i, m));
        assert!(matches!(e, Err(BoxError::Invalid(_))), "{i:?} {m:?}: {e:?}");
    }
    // No id was claimed: the counter is unchanged.
    assert!(!w.root.join("b1").exists());
    assert!(!w.root.join("next-id").exists());
    assert_eq!(w.spawn("a").id, id("b1"));
    assert!(img.exists() && man.exists(), "left for the caller");
}

#[test]
fn rename_failure_releases_the_id() {
    let w = world(1);
    // In .incoming, but not there: the move fails after the id is claimed.
    let d = w.root.join(".incoming/00112233aabbccdd");
    let e = w
        .mgr
        .spawn(&with_disk(&w, &d.join("repo.img"), &d.join("base.json")));
    assert!(matches!(e, Err(BoxError::Unavailable(_))), "{e:?}");
    assert!(!w.root.join("b1").exists(), "the id's dir is released");
    assert!(w.mgr.list().is_empty());
    assert!(w.vmm.calls().is_empty());
    // A manifest that is not a regular file: refused the same way, and the
    // disk moved in first goes with the dir.
    let (img, man) = incoming(&w, "1111111111111111");
    std::fs::remove_file(&man).unwrap();
    std::fs::create_dir(&man).unwrap();
    let e = w.mgr.spawn(&with_disk(&w, &img, &man));
    assert!(matches!(e, Err(BoxError::Unavailable(_))), "{e:?}");
    assert!(!w.root.join("b2").exists());
    // Ids are never reused.
    assert_eq!(w.spawn("a").id, id("b3"));
}

/// `w`'s manager reopened with `place` as its disk placer.
fn with_placer(w: &mut World, place: Option<DiskPlacer>) {
    let guest: Arc<dyn saiife_boxes::guest::GuestLink> = w.guest.clone();
    let mut init = w.init(guest);
    init.disk_place = place;
    w.mgr = Arc::new(Manager::open(init).unwrap().manager);
}

#[test]
fn spawn_places_the_disk_where_the_placer_says() {
    let mut w = world(1);
    with_placer(
        &mut w,
        Some(Arc::new(|root: &Path, i: &BoxId| DiskPlace {
            repo_image: root.join(i.as_str()).join("disk.img"),
            base_manifest: root.join(i.as_str()).join("m.json"),
        })),
    );
    let (img, man) = incoming(&w, "00112233aabbccdd");
    let r = w.mgr.spawn(&with_disk(&w, &img, &man)).unwrap();
    let dir = w.root.join(r.id.as_str());
    assert_eq!(std::fs::read(dir.join("disk.img")).unwrap(), b"disk");
    assert_eq!(std::fs::read(dir.join("m.json")).unwrap(), b"{}");
    assert!(!dir.join("repo.img").exists() && !dir.join("base.json").exists());
    // A place outside the box dir: refused once the id is claimed, which
    // is then released; the disk stays for the caller to discard.
    with_placer(
        &mut w,
        Some(Arc::new(|root: &Path, i: &BoxId| DiskPlace {
            repo_image: root.join(i.as_str()).join("repo.img"),
            base_manifest: root.join("elsewhere").join("base.json"),
        })),
    );
    let (img, man) = incoming(&w, "1111111111111111");
    let e = w.mgr.spawn(&with_disk(&w, &img, &man));
    assert!(matches!(e, Err(BoxError::Unavailable(_))), "{e:?}");
    assert!(!w.root.join("b2").exists());
    assert!(img.exists() && man.exists());
    // No placer: a repo disk is refused before any id is claimed.
    with_placer(&mut w, None);
    let e = w.mgr.spawn(&with_disk(&w, &img, &man));
    assert!(matches!(e, Err(BoxError::Unavailable(_))), "{e:?}");
    assert_eq!(w.spawn("a").id, id("b3"));
}

/// A placer that, once, runs `during` on the manager while the spawn has
/// the lock let go (the id claimed, the disk not yet moved in), then names
/// the usual places.
fn placer_running(
    w: &mut World,
    during: impl Fn(&Manager, &BoxId) + Send + Sync + 'static,
) -> Arc<Mutex<Option<std::sync::Weak<Manager>>>> {
    let slot: Arc<Mutex<Option<std::sync::Weak<Manager>>>> = Arc::new(Mutex::new(None));
    let s = Arc::clone(&slot);
    let once = std::sync::atomic::AtomicBool::new(false);
    let usual = common::placer();
    with_placer(
        w,
        Some(Arc::new(move |root: &Path, i: &BoxId| {
            let m = s
                .lock()
                .unwrap()
                .as_ref()
                .and_then(std::sync::Weak::upgrade);
            if let Some(m) = m {
                if !once.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    during(&m, i);
                }
            }
            usual(root, i)
        })),
    );
    *slot.lock().unwrap() = Some(Arc::downgrade(&w.mgr));
    slot
}

#[test]
fn gc_skips_an_id_being_placed() {
    let mut w = world(1);
    let seen: Arc<Mutex<Option<(GcReport, bool)>>> = Arc::new(Mutex::new(None));
    let s = Arc::clone(&seen);
    let root = w.root.clone();
    placer_running(&mut w, move |m, i| {
        // The claimed dir has no record yet: an orphan, but for `placing`.
        let rep = m.gc();
        *s.lock().unwrap() = Some((rep, root.join(i.as_str()).is_dir()));
    });
    let (img, man) = incoming(&w, "00112233aabbccdd");
    let r = w.mgr.spawn(&with_disk(&w, &img, &man)).unwrap();
    let (rep, kept) = seen.lock().unwrap().take().expect("gc ran mid-spawn");
    assert_eq!(rep, GcReport::default(), "{rep:?}");
    assert!(kept, "the dir being placed stays");
    assert_eq!(r.id, id("b1"));
    assert_eq!(r.state, BoxState::Starting);
    assert!(w.root.join("b1/repo.img").is_file());
    w.assert_saved(&r.id);
}

#[test]
fn now_busy_after_the_renames_leaves_no_dir() {
    let mut w = world(1);
    let other = w.args("claude-code", "other", Start::Now);
    placer_running(&mut w, move |m, _| {
        // Another spawn takes the one slot while the disk moves in.
        let r = m.spawn(&other).unwrap();
        assert_eq!(r.state, BoxState::Starting);
    });
    let (img, man) = incoming(&w, "00112233aabbccdd");
    let mut a = with_disk(&w, &img, &man);
    a.start = Start::Now;
    assert_eq!(w.mgr.spawn(&a), Err(BoxError::Busy));
    // The racing spawn got b2; b1's dir and the disk moved into it are gone.
    let ids: Vec<BoxId> = w.mgr.list().iter().map(|r| r.id.clone()).collect();
    assert_eq!(ids, vec![id("b2")]);
    assert!(!w.root.join("b1").exists(), "no stray dir");
    assert!(!w.root.join(".incoming/00112233aabbccdd").exists());
    assert_eq!(w.vmm.saw_repo_disk(&id("b2")), Some(false));
    // Nothing for gc either, and the id is not reused.
    assert_eq!(w.mgr.gc(), GcReport::default());
    assert_eq!(w.spawn("q").id, id("b3"));
}

#[test]
fn incoming_is_swept_by_gc() {
    use std::os::unix::fs::symlink;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    let w = world(1);
    let now = SystemTime::now();
    w.clock.store(
        now.duration_since(UNIX_EPOCH).unwrap().as_secs(),
        std::sync::atomic::Ordering::SeqCst,
    );
    let (old_img, _) = incoming(&w, "0000000000000000");
    let (new_img, _) = incoming(&w, "1111111111111111");
    // A file outside, linked from the old dir: never followed.
    let outside = w.dir.path().join("keep");
    std::fs::write(&outside, b"keep").unwrap();
    let old = old_img.parent().unwrap().to_path_buf();
    symlink(&outside, old.join("link")).unwrap();
    std::fs::create_dir(old.join("nested")).unwrap();
    std::fs::write(old.join("nested/f"), b"f").unwrap();
    let back = now - Duration::from_secs(2 * 3600);
    std::fs::File::open(&old)
        .unwrap()
        .set_modified(back)
        .unwrap();
    let stray = w.root.join(".incoming/stray");
    std::fs::write(&stray, b"s").unwrap();
    std::fs::File::options()
        .write(true)
        .open(&stray)
        .unwrap()
        .set_modified(back)
        .unwrap();
    let rep = w.mgr.gc();
    assert_eq!(rep, GcReport::default());
    assert!(!old.exists());
    assert!(!stray.exists());
    assert!(new_img.exists(), "under an hour old: kept");
    assert_eq!(std::fs::read(&outside).unwrap(), b"keep");
}

#[test]
fn queue_head_blocks() {
    let big = Size {
        mem_mib: 8192,
        mem_max_mib: 8192,
        ..Size::default()
    };
    let w = world_with(2, vec![template_sized("big", big)]);
    let a = w.spawn("a");
    assert_eq!(a.state, BoxState::Starting);
    let head = w.mgr.spawn(&w.args("big", "b", Start::Queue)).unwrap();
    let small = w.spawn("c");
    assert_eq!(head.state, BoxState::Queued);
    assert_eq!(small.state, BoxState::Queued);
    assert!(w.mgr.tick().is_empty());
    assert_eq!(w.mgr.queue(), vec![head.id.clone(), small.id.clone()]);
    assert!(ops(&w, &small.id).is_empty());
}

#[test]
fn ready_sends_the_task_once() {
    let w = world(1);
    let r = w.spawn("do it");
    w.advance(5);
    let c = w.mgr.guest_event(&r.id, GuestEvent::Ready).unwrap();
    assert_eq!(
        c,
        Some(change(
            &r.id,
            BoxState::Starting,
            BoxState::Running,
            "ready"
        ))
    );
    assert_eq!(w.guest.prompts(), vec![(r.id.clone(), "do it".to_string())]);
    let g = w.mgr.get(&r.id).unwrap();
    assert_eq!(g.pending_prompt, None);
    assert_eq!(g.last_activity, w.now());
    assert_eq!(g.updated_at, w.now());
    w.assert_saved(&r.id);
    assert_eq!(
        w.mgr.guest_event(&r.id, GuestEvent::Ready),
        Err(BoxError::WrongState {
            state: BoxState::Running
        })
    );
    assert_eq!(w.guest.prompts().len(), 1);
}

#[test]
fn ready_prompt_failure_is_kept_in_error() {
    let w = world(1);
    let r = w.spawn("do it");
    w.guest.disconnect(&r.id);
    w.mgr.guest_event(&r.id, GuestEvent::Ready).unwrap();
    let g = w.mgr.get(&r.id).unwrap();
    assert_eq!(g.state, BoxState::Running);
    assert!(g.error.is_some());
    assert_eq!(g.pending_prompt, None);
}

#[test]
fn turn_finished_then_idle_is_done() {
    let w = world(1);
    let i = running(&w, "a");
    w.mgr.guest_event(&i, GuestEvent::TurnFinished).unwrap();
    assert_eq!(w.mgr.get(&i).unwrap().turn_finished_at, Some(w.now()));
    w.assert_saved(&i);
    w.advance(DONE_IDLE_SECS - 1);
    assert!(w.mgr.tick().is_empty());
    // Activity resets the clock and the finished turn.
    w.mgr.guest_event(&i, GuestEvent::Activity).unwrap();
    assert_eq!(w.mgr.get(&i).unwrap().turn_finished_at, None);
    w.assert_saved(&i);
    w.advance(60);
    assert!(w.mgr.tick().is_empty());
    assert_eq!(state(&w, &i), BoxState::Running);
    w.mgr.guest_event(&i, GuestEvent::TurnFinished).unwrap();
    w.advance(DONE_IDLE_SECS - 1);
    assert!(w.mgr.tick().is_empty());
    w.advance(1);
    assert_eq!(
        w.mgr.tick(),
        vec![change(
            &i,
            BoxState::Running,
            BoxState::Done,
            "turn finished"
        )]
    );
    let g = w.mgr.get(&i).unwrap();
    assert!(g.vm_on);
    w.assert_saved(&i);
}

/// FU1: GuardChecks only counts (saturating); it is not activity: no idle
/// or Done clock moves.
#[test]
fn guard_checks_count_and_are_not_activity() {
    let w = world(1);
    let i = running(&w, "a");
    w.mgr.guest_event(&i, GuestEvent::TurnFinished).unwrap();
    let before = w.mgr.get(&i).unwrap();
    w.advance(30);
    assert_eq!(
        w.mgr.guest_event(&i, GuestEvent::GuardChecks(3)).unwrap(),
        None
    );
    w.mgr
        .guest_event(&i, GuestEvent::GuardChecks(u32::MAX))
        .unwrap();
    let r = w.mgr.get(&i).unwrap();
    assert_eq!(r.guard_checks, 3 + u64::from(u32::MAX));
    assert_eq!(r.last_activity, before.last_activity);
    assert_eq!(r.turn_finished_at, before.turn_finished_at);
    assert_eq!(r.updated_at, before.updated_at);
    assert_eq!(r.turns, 1);
    assert!(!r.guard_skipped);
    // The next ordinary save carries the in-memory count.
    w.mgr.guest_event(&i, GuestEvent::TurnFinished).unwrap();
    assert_eq!(w.mgr.get(&i).unwrap().turns, 2);
    w.assert_saved(&i);
    assert_eq!(w.on_disk(&i).unwrap().guard_checks, 3 + u64::from(u32::MAX));
}

/// FU1 (review I1): a flood of GuardChecks saves the record once (the
/// 0 -> nonzero step the flag depends on); the count stays exact in memory.
#[test]
fn guard_check_flood_saves_the_record_once() {
    let w = world(1);
    let i = running(&w, "a");
    let file = Store::open(w.root.clone())
        .unwrap()
        .box_dir(&i)
        .join("box.json");
    w.mgr.guest_event(&i, GuestEvent::GuardChecks(1)).unwrap();
    assert_eq!(w.on_disk(&i).unwrap().guard_checks, 1);
    let saved = std::fs::read(&file).unwrap();
    for _ in 0..1000 {
        w.mgr.guest_event(&i, GuestEvent::GuardChecks(2)).unwrap();
    }
    assert_eq!(
        std::fs::read(&file).unwrap(),
        saved,
        "no save after the first"
    );
    assert_eq!(w.mgr.get(&i).unwrap().guard_checks, 2001);
}

/// FU1: a box that changed files with no guard check is flagged, once, and
/// only once it is Done or Landed (review M2: a running box's review may
/// beat a guard check still in flight).
#[test]
fn note_review_flags_changes_without_guard_checks_once() {
    let w = world(2);
    let i = running(&w, "a");
    w.mgr.guest_event(&i, GuestEvent::TurnFinished).unwrap();
    // Running: not judged yet.
    assert_eq!(w.mgr.note_review(&i, 2), Ok(None));
    assert!(!w.mgr.get(&i).unwrap().guard_skipped);
    w.mgr.done(&i).unwrap();
    // No changes: never flagged.
    assert_eq!(w.mgr.note_review(&i, 0), Ok(None));
    assert!(!w.mgr.get(&i).unwrap().guard_skipped);
    assert_eq!(
        w.mgr.note_review(&i, 2),
        Ok(Some(GuardCounts {
            guard_checks: 0,
            turns: 1
        }))
    );
    assert!(w.mgr.get(&i).unwrap().guard_skipped);
    w.assert_saved(&i);
    assert_eq!(w.mgr.note_review(&i, 2), Ok(None));
    // Sticky: a later check does not clear it.
    w.mgr.guest_event(&i, GuestEvent::GuardChecks(1)).unwrap();
    assert_eq!(w.mgr.note_review(&i, 2), Ok(None));
    assert!(w.mgr.get(&i).unwrap().guard_skipped);
    // A box whose guard reported checks is not flagged.
    let j = running(&w, "b");
    w.mgr.guest_event(&j, GuestEvent::GuardChecks(1)).unwrap();
    w.mgr.done(&j).unwrap();
    assert_eq!(w.mgr.note_review(&j, 5), Ok(None));
    assert!(!w.mgr.get(&j).unwrap().guard_skipped);
    assert_eq!(w.mgr.note_review(&id("b9"), 1), Err(BoxError::NotFound));
}

#[test]
fn exited_is_done() {
    let w = world(1);
    let i = running(&w, "a");
    assert_eq!(
        w.mgr.guest_event(&i, GuestEvent::Exited).unwrap(),
        Some(change(&i, BoxState::Running, BoxState::Done, "exited"))
    );
    assert!(w.mgr.get(&i).unwrap().vm_on);
    w.assert_saved(&i);
}

#[test]
fn guest_event_for_unknown_box_is_not_found() {
    let w = world(1);
    assert_eq!(
        w.mgr.guest_event(&id("b9"), GuestEvent::Activity),
        Err(BoxError::NotFound)
    );
}

#[test]
fn spawn_changes_reports_every_admission() {
    let w = world(1);
    // Own admission only.
    let (a, ch) = w
        .mgr
        .spawn_changes(&w.args("claude-code", "a", Start::Queue))
        .unwrap();
    assert_eq!(a.state, BoxState::Starting);
    assert_eq!(
        ch,
        vec![change(
            &a.id,
            BoxState::Queued,
            BoxState::Starting,
            "admitted"
        )]
    );
    // Queued: no change at all.
    let (b, ch) = w
        .mgr
        .spawn_changes(&w.args("claude-code", "b", Start::Queue))
        .unwrap();
    assert_eq!(b.state, BoxState::Queued);
    assert!(ch.is_empty());
    // A slot frees; the next spawn's pass admits the earlier head, whose
    // boot fails, then the one after it; the new box waits.
    let (c, _) = w
        .mgr
        .spawn_changes(&w.args("claude-code", "c", Start::Queue))
        .unwrap();
    w.mgr.stop(&a.id, false).unwrap();
    w.vmm.fail_next(VmOp::Boot, "no kvm");
    let (d, ch) = w
        .mgr
        .spawn_changes(&w.args("claude-code", "d", Start::Queue))
        .unwrap();
    assert_eq!(d.state, BoxState::Queued);
    assert_eq!(
        ch,
        vec![
            change(&b.id, BoxState::Queued, BoxState::Starting, "admitted"),
            change(
                &b.id,
                BoxState::Starting,
                BoxState::Discarded,
                "boot failed"
            ),
            change(&c.id, BoxState::Queued, BoxState::Starting, "admitted"),
        ]
    );
    assert_eq!(w.mgr.queue(), vec![d.id.clone()]);
}

#[test]
fn boot_failure_discards_and_keeps_dir() {
    let w = world(1);
    w.vmm.fail_next(VmOp::Boot, "no kvm");
    let r = w.spawn("a");
    assert_eq!(r.state, BoxState::Discarded);
    assert!(!r.vm_on);
    assert_eq!(r.error.as_deref(), Some("boot failed: no kvm"));
    assert_eq!(
        ops(&w, &r.id),
        vec![VmOp::Create, VmOp::Boot, VmOp::Destroy]
    );
    assert!(w.root.join("b1").join("box.json").exists());
    w.assert_saved(&r.id);
    assert_eq!(w.mgr.capacity().1, Committed::default());
    // The pass goes on with the next head.
    let a = w.spawn("b");
    let b = w.spawn("c");
    let c = w.spawn("d");
    assert_eq!(a.state, BoxState::Starting);
    assert_eq!(b.state, BoxState::Queued);
    w.vmm.fail_next(VmOp::Create, "disk gone");
    w.mgr.stop(&a.id, false).unwrap();
    let changes = w.mgr.tick();
    assert_eq!(
        changes,
        vec![
            change(&b.id, BoxState::Queued, BoxState::Starting, "admitted"),
            change(
                &b.id,
                BoxState::Starting,
                BoxState::Discarded,
                "boot failed"
            ),
            change(&c.id, BoxState::Queued, BoxState::Starting, "admitted"),
        ]
    );
    assert_eq!(
        w.mgr.get(&b.id).unwrap().error.as_deref(),
        Some("boot failed: disk gone")
    );
    assert_eq!(state(&w, &c.id), BoxState::Starting);
}

#[test]
fn boot_timeout_discards() {
    let w = world(1);
    let r = w.spawn("a");
    w.advance(BOOT_TIMEOUT_SECS - 1);
    assert!(w.mgr.tick().is_empty());
    w.advance(1);
    assert_eq!(
        w.mgr.tick(),
        vec![change(
            &r.id,
            BoxState::Starting,
            BoxState::Discarded,
            "boot timed out"
        )]
    );
    let g = w.mgr.get(&r.id).unwrap();
    assert!(!g.vm_on);
    assert_eq!(g.error.as_deref(), Some("boot timed out"));
    assert_eq!(
        ops(&w, &r.id),
        vec![VmOp::Create, VmOp::Boot, VmOp::Stop, VmOp::Destroy]
    );
    assert!(w.root.join("b1").exists());
    w.assert_saved(&r.id);
}

#[test]
fn idle_stop_turns_vm_off() {
    let w = world(2);
    let a = running(&w, "a");
    let b = running(&w, "b");
    w.mgr.done(&b).unwrap();
    let idle = 120 * 60;
    w.advance(idle - 1);
    assert!(w.mgr.tick().is_empty());
    w.advance(1);
    let changes = w.mgr.tick();
    assert_eq!(
        changes,
        vec![
            change(&a, BoxState::Running, BoxState::Done, "idle stop"),
            change(&b, BoxState::Done, BoxState::Done, "idle stop"),
        ]
    );
    for i in [&a, &b] {
        let g = w.mgr.get(i).unwrap();
        assert!(!g.vm_on);
        assert_eq!(g.state, BoxState::Done);
        assert_eq!(count(&w, i, VmOp::Stop), 1);
        w.assert_saved(i);
    }
    assert_eq!(w.mgr.capacity().1, Committed::default());
    assert!(w.mgr.tick().is_empty());
}

#[test]
fn stop_running_is_done_vm_off() {
    let w = world(1);
    let i = running(&w, "a");
    w.advance(3);
    assert_eq!(
        w.mgr.stop(&i, false).unwrap(),
        change(&i, BoxState::Running, BoxState::Done, "stop")
    );
    let g = w.mgr.get(&i).unwrap();
    assert!(!g.vm_on);
    assert!(!g.keep);
    assert_eq!(g.updated_at, w.now());
    assert_eq!(w.vmm.status(&handle(&i)), VmStatus::Off);
    w.assert_saved(&i);
}

#[test]
fn stop_queued_is_wrong_state() {
    let w = world(1);
    w.spawn("a");
    let b = w.spawn("b");
    assert_eq!(
        w.mgr.stop(&b.id, false),
        Err(BoxError::WrongState {
            state: BoxState::Queued
        })
    );
    assert!(ops(&w, &b.id).is_empty());
    assert_eq!(w.mgr.queue(), vec![b.id.clone()]);
}

#[test]
fn stop_twice_is_ok_and_calls_vmm_once() {
    let w = world(1);
    let i = running(&w, "a");
    w.mgr.stop(&i, false).unwrap();
    assert_eq!(
        w.mgr.stop(&i, false).unwrap(),
        change(&i, BoxState::Done, BoxState::Done, "stop")
    );
    assert_eq!(count(&w, &i, VmOp::Stop), 1);
}

#[test]
fn stop_keep_snapshots_first() {
    let w = world(1);
    let i = running(&w, "a");
    w.mgr.stop(&i, true).unwrap();
    assert_eq!(
        ops(&w, &i),
        vec![
            VmOp::Create,
            VmOp::Boot,
            VmOp::Pause,
            VmOp::Snapshot,
            VmOp::Stop
        ]
    );
    assert!(w.root.join("b1/snapshot/snapshot.fake").exists());
    let g = w.mgr.get(&i).unwrap();
    assert!(g.keep);
    assert!(!g.vm_on);
    assert_eq!(g.state, BoxState::Done);
    w.assert_saved(&i);
}

#[test]
fn stop_keep_snapshot_failure_changes_nothing() {
    let w = world(1);
    let i = running(&w, "a");
    let before = w.mgr.get(&i).unwrap();
    w.vmm.fail_next(VmOp::Snapshot, "disk full");
    assert_eq!(
        w.mgr.stop(&i, true),
        Err(BoxError::Unavailable("snapshot failed: disk full".into()))
    );
    assert_eq!(w.mgr.get(&i).unwrap(), before);
    assert_eq!(w.vmm.status(&handle(&i)), VmStatus::Running);
    assert_eq!(count(&w, &i, VmOp::Stop), 0);
    w.assert_saved(&i);
}

#[test]
fn stop_does_not_admit_until_tick() {
    let w = world(1);
    let a = running(&w, "a");
    let b = w.spawn("b");
    w.mgr.stop(&a, false).unwrap();
    assert_eq!(state(&w, &b.id), BoxState::Queued);
    assert_eq!(
        w.mgr.tick(),
        vec![change(
            &b.id,
            BoxState::Queued,
            BoxState::Starting,
            "admitted"
        )]
    );
    assert!(w.mgr.queue().is_empty());
    w.assert_saved(&b.id);
}

#[test]
fn pause_resume_roundtrip() {
    let w = world(1);
    let i = running(&w, "a");
    assert_eq!(
        w.mgr.pause(&i).unwrap(),
        change(&i, BoxState::Running, BoxState::Paused, "pause")
    );
    assert_eq!(w.vmm.status(&handle(&i)), VmStatus::Paused);
    w.assert_saved(&i);
    assert_eq!(
        w.mgr.resume(&i).unwrap(),
        change(&i, BoxState::Paused, BoxState::Running, "resume")
    );
    assert_eq!(w.vmm.status(&handle(&i)), VmStatus::Running);
    w.assert_saved(&i);
}

#[test]
fn pause_for_sets_error() {
    let w = world(1);
    let i = running(&w, "a");
    let c = w
        .mgr
        .pause_for(&i, "paused: the host disk is almost full")
        .unwrap();
    assert_eq!(c, change(&i, BoxState::Running, BoxState::Paused, "pause"));
    let r = w.mgr.get(&i).unwrap();
    assert_eq!(r.state, BoxState::Paused);
    assert_eq!(
        r.error.as_deref(),
        Some("paused: the host disk is almost full")
    );
    assert_eq!(w.vmm.status(&handle(&i)), VmStatus::Paused);
    w.assert_saved(&i);
    w.mgr.resume(&i).unwrap();
    assert_eq!(w.mgr.get(&i).unwrap().error, None);
}

#[test]
fn pause_wrong_state_makes_no_vmm_call() {
    let w = world(1);
    let a = w.spawn("a");
    let q = w.spawn("q");
    let before = w.vmm.calls().len();
    assert_eq!(
        w.mgr.pause(&a.id),
        Err(BoxError::WrongState {
            state: BoxState::Starting
        })
    );
    assert_eq!(
        w.mgr.pause(&q.id),
        Err(BoxError::WrongState {
            state: BoxState::Queued
        })
    );
    assert_eq!(
        w.mgr.resume(&a.id),
        Err(BoxError::WrongState {
            state: BoxState::Starting
        })
    );
    assert_eq!(w.vmm.calls().len(), before);
    assert_eq!(w.mgr.pause(&id("b9")), Err(BoxError::NotFound));
    // A VMM error leaves the state unchanged.
    w.mgr.guest_event(&a.id, GuestEvent::Ready).unwrap();
    w.vmm.fail_next(VmOp::Pause, "busy");
    assert_eq!(
        w.mgr.pause(&a.id),
        Err(BoxError::Unavailable("busy".into()))
    );
    assert_eq!(state(&w, &a.id), BoxState::Running);
}

#[test]
fn say_needs_running() {
    // R3: Running and Paused both accept a steer.
    let w = world(1);
    let i = w.spawn("");
    assert_eq!(
        w.mgr.say(&i.id, "hi"),
        Err(BoxError::WrongState {
            state: BoxState::Starting
        })
    );
    w.mgr.guest_event(&i.id, GuestEvent::Ready).unwrap();
    w.mgr.say(&i.id, "hi").unwrap();
    w.mgr.pause(&i.id).unwrap();
    w.mgr.say(&i.id, "still there").unwrap();
    w.mgr.resume(&i.id).unwrap();
    assert!(matches!(
        w.mgr.say(&i.id, "a\x1bb"),
        Err(BoxError::Invalid(_))
    ));
    assert!(matches!(w.mgr.say(&i.id, ""), Err(BoxError::Invalid(_))));
    w.mgr.done(&i.id).unwrap();
    assert_eq!(
        w.mgr.say(&i.id, "hi"),
        Err(BoxError::WrongState {
            state: BoxState::Done
        })
    );
    let sent: Vec<String> = w.guest.prompts().into_iter().map(|(_, t)| t).collect();
    assert_eq!(sent, vec!["hi".to_string(), "still there".to_string()]);
}

#[test]
fn done_needs_running() {
    let w = world(1);
    let i = w.spawn("a");
    assert_eq!(
        w.mgr.done(&i.id),
        Err(BoxError::WrongState {
            state: BoxState::Starting
        })
    );
    w.mgr.guest_event(&i.id, GuestEvent::Ready).unwrap();
    assert_eq!(
        w.mgr.done(&i.id).unwrap(),
        change(&i.id, BoxState::Running, BoxState::Done, "done")
    );
    w.assert_saved(&i.id);
}

/// Plan 39: `land` is Done/Landed → Landed with `lands += 1`, saved.
#[test]
fn land_moves_done_to_landed() {
    let mut w = world(1);
    let i = running(&w, "a");
    assert_eq!(
        w.mgr.land(&i),
        Err(BoxError::WrongState {
            state: BoxState::Running
        })
    );
    assert_eq!(w.mgr.get(&i).unwrap().lands, 0);
    w.mgr.done(&i).unwrap();
    assert_eq!(
        w.mgr.land(&i).unwrap(),
        change(&i, BoxState::Done, BoxState::Landed, "land")
    );
    assert_eq!(w.mgr.get(&i).unwrap().lands, 1);
    w.assert_saved(&i);
    // A second land of what is left (a partial land): Landed again.
    assert_eq!(
        w.mgr.land(&i).unwrap(),
        change(&i, BoxState::Landed, BoxState::Landed, "land")
    );
    assert!(w.reopen().is_empty());
    let r = w.mgr.get(&i).unwrap();
    assert_eq!((r.state, r.lands), (BoxState::Landed, 2));
    // The VM is untouched: a land never stops it.
    assert!(r.vm_on);
    assert_eq!(w.mgr.land(&id("zz")), Err(BoxError::NotFound));
}

#[test]
fn revise_running_box_is_wrong_state() {
    let w = world(1);
    let i = running(&w, "a");
    assert_eq!(
        w.mgr.revise(&i, "more"),
        Err(BoxError::WrongState {
            state: BoxState::Running
        })
    );
    assert_eq!(w.guest.prompts().len(), 1);
}

#[test]
fn revise_done_vm_on_prompts_and_runs() {
    let w = world(1);
    let i = running(&w, "a");
    w.mgr.guest_event(&i, GuestEvent::TurnFinished).unwrap();
    w.mgr.guest_event(&i, GuestEvent::Exited).unwrap();
    assert_eq!(
        w.mgr.revise(&i, "more tests").unwrap(),
        change(&i, BoxState::Done, BoxState::Running, "revise")
    );
    assert_eq!(w.guest.prompts().last().unwrap().1, "more tests");
    let g = w.mgr.get(&i).unwrap();
    assert_eq!(g.turn_finished_at, None);
    assert!(g.vm_on);
    w.assert_saved(&i);
    assert!(matches!(
        w.mgr.revise(&i, "a\x1bb"),
        Err(BoxError::Invalid(_))
    ));
}

#[test]
fn revise_done_vm_off_requeues_and_prompts_on_ready() {
    let w = world(1);
    let i = running(&w, "a");
    w.mgr.stop(&i, false).unwrap();
    assert_eq!(
        w.mgr.revise(&i, "again").unwrap(),
        change(&i, BoxState::Done, BoxState::Queued, "requeue")
    );
    let g = w.mgr.get(&i).unwrap();
    assert_eq!(g.pending_prompt.as_deref(), Some("again"));
    assert_eq!(w.mgr.queue_pos(&i), Some(1));
    w.assert_saved(&i);
    assert_eq!(
        w.mgr.tick(),
        vec![change(&i, BoxState::Queued, BoxState::Starting, "admitted")]
    );
    w.mgr.guest_event(&i, GuestEvent::Ready).unwrap();
    assert_eq!(w.guest.prompts().last().unwrap().1, "again");
    assert_eq!(w.mgr.get(&i).unwrap().pending_prompt, None);
}

#[test]
fn revise_prompt_failure_keeps_done() {
    let w = world(1);
    let i = running(&w, "a");
    w.mgr.done(&i).unwrap();
    w.guest.disconnect(&i);
    assert!(matches!(
        w.mgr.revise(&i, "more"),
        Err(BoxError::Unavailable(_))
    ));
    assert_eq!(state(&w, &i), BoxState::Done);
}

#[test]
fn revise_landed_is_like_done() {
    let mut w = world(1);
    let i = running(&w, "a");
    w.mgr.stop(&i, false).unwrap();
    let mut r = w.mgr.get(&i).unwrap();
    r.state = BoxState::Landed;
    r.lands = 1;
    Store::open(w.root.clone()).unwrap().save(&r).unwrap();
    assert!(w.reopen().is_empty());
    assert_eq!(
        w.mgr.revise(&i, "again").unwrap(),
        change(&i, BoxState::Landed, BoxState::Queued, "requeue")
    );
    assert_eq!(w.mgr.get(&i).unwrap().lands, 1);
}

#[test]
fn reorder_rules() {
    let w = world(1);
    w.spawn("a");
    let q: Vec<BoxId> = (0..3).map(|n| w.spawn(&format!("q{n}")).id).collect();
    assert_eq!(w.mgr.queue(), q);
    let bad = Err(BoxError::Invalid(
        "reorder must list every queued box once".into(),
    ));
    assert_eq!(w.mgr.reorder(&q[..2]), bad);
    let mut extra = q.clone();
    extra.push(id("b1"));
    assert_eq!(w.mgr.reorder(&extra), bad);
    let dup = vec![q[0].clone(), q[0].clone(), q[1].clone()];
    assert_eq!(w.mgr.reorder(&dup), bad);
    assert_eq!(w.mgr.queue(), q);
    let rev: Vec<BoxId> = q.iter().rev().cloned().collect();
    w.mgr.reorder(&rev).unwrap();
    assert_eq!(w.mgr.queue(), rev);
    assert_eq!(w.mgr.queue_pos(&q[2]), Some(1));
    assert_eq!(w.mgr.queue_pos(&q[0]), Some(3));
    for i in &q {
        w.assert_saved(i);
    }
}

#[test]
fn discard_removes_dir_and_frees_capacity() {
    let w = world(1);
    let a = running(&w, "a");
    let b = w.spawn("b");
    // R2: a live box must be stopped first.
    assert_eq!(
        w.mgr.discard(&a),
        Err(BoxError::WrongState {
            state: BoxState::Running
        })
    );
    assert_eq!(count(&w, &a, VmOp::Stop), 0);
    w.mgr.done(&a).unwrap();
    assert_eq!(
        w.mgr.discard(&a).unwrap(),
        change(&a, BoxState::Done, BoxState::Discarded, "discard")
    );
    assert_eq!(count(&w, &a, VmOp::Stop), 1);
    assert_eq!(count(&w, &a, VmOp::Destroy), 1);
    assert!(!w.root.join("b1").exists());
    assert_eq!(w.mgr.get(&a), Err(BoxError::NotFound));
    assert_eq!(w.mgr.capacity().1, Committed::default());
    assert_eq!(
        w.mgr.tick(),
        vec![change(
            &b.id,
            BoxState::Queued,
            BoxState::Starting,
            "admitted"
        )]
    );
}

#[test]
fn discard_queued_renumbers_queue() {
    let w = world(1);
    w.spawn("a");
    let q: Vec<BoxId> = (0..3).map(|n| w.spawn(&format!("q{n}")).id).collect();
    assert_eq!(w.mgr.queue_pos(&q[2]), Some(3));
    assert_eq!(
        w.mgr.discard(&q[1]).unwrap(),
        change(&q[1], BoxState::Queued, BoxState::Discarded, "discard")
    );
    assert!(ops(&w, &q[1]).is_empty());
    assert!(!w.root.join(q[1].as_str()).exists());
    assert_eq!(w.mgr.queue(), vec![q[0].clone(), q[2].clone()]);
    assert_eq!(w.mgr.queue_pos(&q[2]), Some(2));
    assert_eq!(w.mgr.discard(&q[1]), Err(BoxError::NotFound));
}

#[test]
fn discard_boot_failed_box() {
    let w = world(1);
    w.vmm.fail_next(VmOp::Boot, "no kvm");
    let r = w.spawn("a");
    assert_eq!(
        w.mgr.discard(&r.id).unwrap(),
        change(&r.id, BoxState::Discarded, BoxState::Discarded, "discard")
    );
    assert!(!w.root.join("b1").exists());
    assert_eq!(w.mgr.get(&r.id), Err(BoxError::NotFound));
}

#[test]
fn list_order_matches_plan_28() {
    let w = world(4);
    w.vmm.fail_next(VmOp::Boot, "no kvm");
    let discarded = w.spawn("x").id;
    let run = running(&w, "r");
    let paused = running(&w, "p");
    w.mgr.pause(&paused).unwrap();
    let done = running(&w, "d");
    w.mgr.done(&done).unwrap();
    let starting = w.spawn("s").id;
    let q1 = w.spawn("q1").id;
    let q2 = w.spawn("q2").id;
    w.mgr.reorder(&[q2.clone(), q1.clone()]).unwrap();
    let got: Vec<BoxId> = w.mgr.list().into_iter().map(|r| r.id).collect();
    assert_eq!(got, vec![run, paused, done, q2, q1, starting, discarded]);
}

/// A queued box whose template file is refused at the next daemon start gets
/// no VM, neither a default one: it ends with the reason, and the queue goes
/// on.
#[test]
fn a_queued_box_of_a_refused_template_does_not_start() {
    use saiife_boxes::template::TemplateWarning;
    let mut w = world(1);
    let first = running(&w, "a");
    let refused = w.spawn("b");
    w.templates.push(template_sized("other", Size::default()));
    w.reopen();
    let other = w.mgr.spawn(&w.args("other", "c", Start::Queue)).unwrap();
    assert_eq!(other.state, BoxState::Queued);

    let guest = w.guest.clone();
    let mut init = w.init(guest);
    init.templates.retain(|t| t.name != "claude-code");
    init.refused = vec![TemplateWarning {
        file: "/t/claude-code.toml".into(),
        reason: "line 2: bad".into(),
        names: vec!["claude-code".into()],
        whole_folder: false,
    }];
    w.mgr = Arc::new(Manager::open(init).unwrap().manager);
    w.mgr.stop(&first, false).unwrap();
    w.mgr.tick();
    let r = w.mgr.get(&refused.id).unwrap();
    assert_eq!(r.state, BoxState::Discarded);
    let why = r.error.unwrap();
    assert!(
        why.contains("/t/claude-code.toml: line 2: bad") && why.contains("restart"),
        "{why}"
    );
    assert!(ops(&w, &refused.id).is_empty());
    assert_eq!(state(&w, &other.id), BoxState::Starting);
}

#[test]
fn templates_are_the_init_templates() {
    let w = world(1);
    let names: Vec<String> = w.mgr.templates().into_iter().map(|t| t.name).collect();
    assert_eq!(
        names,
        vec![
            "claude-code".to_string(),
            "codex".to_string(),
            "gemini".to_string()
        ]
    );
}

#[test]
fn restart_marks_lost_vms_done() {
    let mut w = world(2);
    let a = running(&w, "a");
    let b = w.spawn("b").id;
    w.vmm.set_status(&a, VmStatus::Gone);
    w.vmm.set_status(&b, VmStatus::Off);
    let warns = w.reopen();
    assert_eq!(warns.len(), 2, "{warns:?}");
    for i in [&a, &b] {
        let g = w.mgr.get(i).unwrap();
        assert_eq!(g.state, BoxState::Done);
        assert!(!g.vm_on);
        assert_eq!(
            g.error.as_deref(),
            Some("the VM was gone after a daemon restart")
        );
        w.assert_saved(i);
    }
    assert_eq!(w.mgr.capacity().1, Committed::default());
}

#[test]
fn restart_keeps_live_vms() {
    let mut w = world(3);
    let a = running(&w, "a");
    let p = running(&w, "p");
    let s = w.spawn("s").id;
    w.vmm.set_status(&p, VmStatus::Paused);
    w.vmm.set_status(&s, VmStatus::Created);
    let before = w.mgr.get(&a).unwrap();
    w.reopen();
    assert_eq!(w.mgr.get(&a).unwrap(), before);
    assert_eq!(state(&w, &p), BoxState::Paused);
    w.assert_saved(&p);
    assert_eq!(state(&w, &s), BoxState::Starting);
    assert!(w.mgr.get(&s).unwrap().vm_on);
    // The boot timeout still applies to the kept starting box.
    w.advance(BOOT_TIMEOUT_SECS);
    let changes = w.mgr.tick();
    assert_eq!(
        changes,
        vec![change(
            &s,
            BoxState::Starting,
            BoxState::Discarded,
            "boot timed out"
        )]
    );
}

#[test]
fn restart_keeps_queue_order() {
    let mut w = world(1);
    w.spawn("a");
    let q: Vec<BoxId> = (0..3).map(|n| w.spawn(&format!("q{n}")).id).collect();
    let order = vec![q[2].clone(), q[0].clone(), q[1].clone()];
    w.mgr.reorder(&order).unwrap();
    assert!(w.reopen().is_empty());
    assert_eq!(w.mgr.queue(), order);
    let e = w.spawn("e").id;
    assert_eq!(e, id("b5"));
    assert_eq!(w.mgr.queue_pos(&e), Some(4));
}

#[test]
fn gc_removes_discarded_and_orphans() {
    let w = world(1);
    w.vmm.fail_next(VmOp::Boot, "no kvm");
    let failed = w.spawn("a").id;
    let live = w.spawn("b").id;
    // A claimed dir with no box.json: a crash between claim and save.
    let orphan = Store::open(w.root.clone()).unwrap().claim_id().unwrap();
    assert_eq!(
        w.mgr.gc(),
        GcReport {
            removed: vec![failed.clone(), orphan.clone()],
            error: None,
        }
    );
    assert!(!w.root.join(failed.as_str()).exists());
    assert!(!w.root.join(orphan.as_str()).exists());
    assert_eq!(w.mgr.get(&failed), Err(BoxError::NotFound));
    assert!(w.root.join(live.as_str()).join("box.json").exists());
    assert_eq!(w.mgr.gc(), GcReport::default());
    // Ids are never reused.
    assert_eq!(w.spawn("c").id, id("b4"));
}

#[test]
fn discard_destroy_failure_keeps_record_for_gc() {
    let w = world(1);
    let a = running(&w, "a");
    w.mgr.done(&a).unwrap();
    w.vmm.fail_next(VmOp::Destroy, "busy");
    assert_eq!(
        w.mgr.discard(&a).unwrap(),
        change(&a, BoxState::Done, BoxState::Discarded, "discard")
    );
    let g = w.mgr.get(&a).unwrap();
    assert_eq!(g.state, BoxState::Discarded);
    assert!(!g.vm_on);
    assert!(g.vm.is_some());
    assert_eq!(
        g.error.as_deref(),
        Some("discard: the VM could not be destroyed: busy")
    );
    assert!(w.root.join(a.as_str()).join("box.json").exists());
    w.assert_saved(&a);
    assert_eq!(w.mgr.capacity().1, Committed::default());
    // gc retries the destroy; a second failure keeps the record.
    w.vmm.fail_next(VmOp::Destroy, "still busy");
    assert_eq!(w.mgr.gc(), GcReport::default());
    assert_eq!(
        w.mgr.get(&a).unwrap().error.as_deref(),
        Some("gc: the VM could not be destroyed: still busy")
    );
    w.assert_saved(&a);
    assert_eq!(
        w.mgr.gc(),
        GcReport {
            removed: vec![a.clone()],
            error: None,
        }
    );
    assert_eq!(count(&w, &a, VmOp::Destroy), 3);
    assert!(!w.root.join(a.as_str()).exists());
    assert_eq!(w.mgr.get(&a), Err(BoxError::NotFound));
}

#[test]
fn discard_clears_the_vm_handle_on_success() {
    let w = world(1);
    w.vmm.fail_next(VmOp::Boot, "no kvm");
    let r = w.spawn("a");
    // The boot failure destroyed the VM, so its handle is gone and a later
    // discard makes no VMM call.
    assert_eq!(r.vm, None);
    let before = w.vmm.calls().len();
    w.mgr.discard(&r.id).unwrap();
    assert_eq!(w.vmm.calls().len(), before);
}

#[test]
fn boot_timeout_destroy_failure_is_recorded() {
    let w = world(1);
    let r = w.spawn("a");
    w.vmm.fail_next(VmOp::Destroy, "stuck");
    w.advance(BOOT_TIMEOUT_SECS);
    assert_eq!(
        w.mgr.tick(),
        vec![change(
            &r.id,
            BoxState::Starting,
            BoxState::Discarded,
            "boot timed out"
        )]
    );
    let g = w.mgr.get(&r.id).unwrap();
    assert_eq!(
        g.error.as_deref(),
        Some("boot timed out; destroy failed: stuck")
    );
    assert!(g.vm.is_some());
    w.assert_saved(&r.id);
    assert_eq!(
        w.mgr.gc(),
        GcReport {
            removed: vec![r.id.clone()],
            error: None,
        }
    );
    assert_eq!(count(&w, &r.id, VmOp::Destroy), 2);
}

#[test]
fn boot_failure_destroy_failure_keeps_vm() {
    let w = world(1);
    w.vmm.fail_next(VmOp::Boot, "no kvm");
    w.vmm.fail_next(VmOp::Destroy, "stuck");
    let r = w.spawn("a");
    assert_eq!(r.state, BoxState::Discarded);
    assert_eq!(
        r.error.as_deref(),
        Some("boot failed: no kvm; destroy failed: stuck")
    );
    assert!(r.vm.is_some());
    w.assert_saved(&r.id);
}

#[test]
fn admission_save_failure_leaves_box_queued() {
    let w = world(1);
    let a = running(&w, "a");
    let b = w.spawn("b");
    // Without its marker the store refuses to save the box.
    std::fs::remove_file(w.root.join(b.id.as_str()).join(".saiife-box")).unwrap();
    w.mgr.stop(&a, false).unwrap();
    assert!(w.mgr.tick().is_empty());
    assert_eq!(state(&w, &b.id), BoxState::Queued);
    assert_eq!(w.mgr.queue(), vec![b.id.clone()]);
    assert!(ops(&w, &b.id).is_empty());
    assert_eq!(w.mgr.capacity().1, Committed::default());
}

#[test]
fn restart_returns_its_changes() {
    let mut w = world(3);
    let a = running(&w, "a");
    let p = running(&w, "p");
    w.mgr.pause(&p).unwrap();
    let d = running(&w, "d");
    w.mgr.done(&d).unwrap();
    w.vmm.set_status(&a, VmStatus::Gone);
    w.vmm.set_status(&p, VmStatus::Running);
    w.vmm.set_status(&d, VmStatus::Gone);
    let (warns, changes) = w.reopen_changes();
    assert_eq!(warns.len(), 3, "{warns:?}");
    assert_eq!(
        changes,
        vec![
            change(
                &a,
                BoxState::Running,
                BoxState::Done,
                "vm lost after restart"
            ),
            change(&p, BoxState::Paused, BoxState::Running, "reconciled"),
            change(&d, BoxState::Done, BoxState::Done, "vm lost after restart"),
        ]
    );
    // Nothing more to recover on the next start.
    assert_eq!(w.reopen_changes(), (Vec::new(), Vec::new()));
}

/// A VMM that reads the box's record from disk when asked to boot it.
struct PeekVmm {
    inner: Arc<FakeVmm>,
    root: std::path::PathBuf,
    seen: Mutex<Vec<BoxRecord>>,
}

impl Vmm for PeekVmm {
    fn create(&self, spec: &VmSpec) -> Result<VmHandle, VmmError> {
        self.inner.create(spec)
    }
    fn boot(&self, h: &VmHandle) -> Result<(), VmmError> {
        let r = Store::open(self.root.clone()).unwrap().load(&h.id).unwrap();
        self.seen.lock().unwrap().extend(r);
        self.inner.boot(h)
    }
    fn pause(&self, h: &VmHandle) -> Result<(), VmmError> {
        self.inner.pause(h)
    }
    fn resume(&self, h: &VmHandle) -> Result<(), VmmError> {
        self.inner.resume(h)
    }
    fn stop(&self, h: &VmHandle) -> Result<(), VmmError> {
        self.inner.stop(h)
    }
    fn snapshot(&self, h: &VmHandle, dest: &std::path::Path) -> Result<(), VmmError> {
        self.inner.snapshot(h, dest)
    }
    fn status(&self, h: &VmHandle) -> VmStatus {
        self.inner.status(h)
    }
    fn destroy(&self, h: &VmHandle) -> Result<(), VmmError> {
        self.inner.destroy(h)
    }
}

#[test]
fn the_handle_is_saved_before_boot() {
    let w = world(1);
    let peek = Arc::new(PeekVmm {
        inner: w.vmm.clone(),
        root: w.root.clone(),
        seen: Mutex::new(Vec::new()),
    });
    let mut init = w.init(w.guest.clone());
    init.vmm = peek.clone();
    let mgr = Manager::open(init).unwrap().manager;
    let r = mgr
        .spawn(&w.args("claude-code", "a", Start::Queue))
        .unwrap();
    assert_eq!(r.state, BoxState::Starting);
    let seen = peek.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "boot read the record once");
    assert_eq!(seen[0].state, BoxState::Starting);
    assert_eq!(seen[0].vm, Some(handle(&r.id)), "saved before boot");
    assert!(!seen[0].vm_on);
}

/// A crash after `create` (and maybe `boot`) but before the save of
/// `vm_on`: the record is Starting, names its VM and says it is off.
fn crash_after_create(w: &World) -> BoxId {
    let r = w.spawn("a");
    let mut d = w.on_disk(&r.id).unwrap();
    assert_eq!(d.vm, Some(handle(&r.id)));
    d.vm_on = false;
    Store::open(w.root.clone()).unwrap().save(&d).unwrap();
    r.id
}

#[test]
fn restart_with_a_created_vm_lets_the_boot_timeout_destroy_it() {
    let mut w = world(1);
    let i = crash_after_create(&w);
    w.vmm.set_status(&i, VmStatus::Created);
    let (warns, changes) = w.reopen_changes();
    assert!(
        warns.is_empty() && changes.is_empty(),
        "{warns:?} {changes:?}"
    );
    assert_eq!(state(&w, &i), BoxState::Starting);
    w.advance(BOOT_TIMEOUT_SECS);
    assert_eq!(
        w.mgr.tick(),
        vec![change(
            &i,
            BoxState::Starting,
            BoxState::Discarded,
            "boot timed out"
        )]
    );
    let g = w.mgr.get(&i).unwrap();
    assert_eq!(g.vm, None, "the VM was destroyed");
    assert_eq!(w.vmm.status(&handle(&i)), VmStatus::Gone);
    w.assert_saved(&i);
}

#[test]
fn restart_with_a_booted_vm_marks_it_on() {
    let mut w = world(1);
    let i = crash_after_create(&w);
    // The fake VM is running (boot happened before the crash).
    assert_eq!(w.vmm.status(&handle(&i)), VmStatus::Running);
    let (warns, changes) = w.reopen_changes();
    assert_eq!(warns.len(), 1, "{warns:?}");
    assert_eq!(
        changes,
        vec![change(
            &i,
            BoxState::Starting,
            BoxState::Starting,
            "reconciled"
        )]
    );
    assert!(w.mgr.get(&i).unwrap().vm_on);
    w.assert_saved(&i);
    assert_ne!(
        w.mgr.capacity().1,
        Committed::default(),
        "it holds its slot"
    );
}

#[test]
fn tick_without_admit_holds_the_queue() {
    let w = world(1);
    let a = running(&w, "a");
    let b = w.spawn("b").id;
    w.mgr.stop(&a, false).unwrap();
    assert!(w.mgr.tick_with(false).is_empty());
    assert_eq!(state(&w, &b), BoxState::Queued);
    assert!(ops(&w, &b).is_empty());
    assert_eq!(
        w.mgr.tick_with(true),
        vec![change(&b, BoxState::Queued, BoxState::Starting, "admitted")]
    );
}

#[test]
fn tick_without_admit_still_takes_power_away() {
    let w = world(2);
    let s = w.spawn("s").id;
    let r = running(&w, "r");
    w.mgr.guest_event(&r, GuestEvent::TurnFinished).unwrap();
    w.advance(BOOT_TIMEOUT_SECS);
    let changes = w.mgr.tick_with(false);
    assert_eq!(
        changes,
        vec![
            change(
                &s,
                BoxState::Starting,
                BoxState::Discarded,
                "boot timed out"
            ),
            change(&r, BoxState::Running, BoxState::Done, "turn finished"),
        ]
    );
}

#[test]
fn ready_without_prompt_holds_it_until_an_admitting_tick() {
    let w = world(1);
    let r = w.spawn("do it");
    let c = w
        .mgr
        .guest_event_with(&r.id, GuestEvent::Ready, false)
        .unwrap();
    assert_eq!(
        c,
        Some(change(
            &r.id,
            BoxState::Starting,
            BoxState::Running,
            "ready"
        ))
    );
    assert!(w.guest.prompts().is_empty());
    assert_eq!(
        w.mgr.get(&r.id).unwrap().pending_prompt.as_deref(),
        Some("do it")
    );
    w.assert_saved(&r.id);
    w.advance(5);
    assert!(w.mgr.tick_with(false).is_empty());
    assert!(w.guest.prompts().is_empty());
    assert!(w.mgr.tick().is_empty());
    assert_eq!(w.guest.prompts(), vec![(r.id.clone(), "do it".to_string())]);
    let g = w.mgr.get(&r.id).unwrap();
    assert_eq!(g.pending_prompt, None);
    assert_eq!(g.last_activity, w.now());
    w.assert_saved(&r.id);
    w.mgr.tick();
    assert_eq!(w.guest.prompts().len(), 1, "sent once");
}

#[test]
fn gc_goes_on_past_a_box_it_cannot_remove() {
    let w = world(1);
    w.vmm.fail_next(VmOp::Boot, "no kvm");
    let stuck = w.spawn("a").id;
    w.vmm.fail_next(VmOp::Boot, "no kvm");
    let next = w.spawn("b").id;
    let orphan = Store::open(w.root.clone()).unwrap().claim_id().unwrap();
    // Without its marker the store refuses to remove the dir.
    std::fs::remove_file(w.root.join(stuck.as_str()).join(".saiife-box")).unwrap();
    let rep = w.mgr.gc();
    assert_eq!(rep.removed, vec![next.clone(), orphan.clone()]);
    assert!(rep.error.is_some(), "{rep:?}");
    assert!(w.mgr.get(&stuck).is_ok(), "the stuck box stays");
    assert!(!w.root.join(next.as_str()).exists());
    assert!(!w.root.join(orphan.as_str()).exists());
}

/// R41: a destroy that fails (a VMM still stopping) keeps `vm`; the next
/// tick retries it and clears `vm` (and the destroy failure in `error`)
/// once it succeeds. A finished retry is not tried again.
#[test]
fn tick_retries_a_failed_destroy_until_it_succeeds() {
    let w = world(1);
    let r = w.spawn("a");
    w.vmm.fail_next(VmOp::Destroy, "the VMM is still stopping");
    w.advance(BOOT_TIMEOUT_SECS);
    assert_eq!(w.mgr.tick().len(), 1);
    let g = w.mgr.get(&r.id).unwrap();
    assert_eq!(g.state, BoxState::Discarded);
    assert!(g.vm.is_some(), "a failed destroy keeps the handle");
    assert_eq!(count(&w, &r.id, VmOp::Destroy), 1);
    // the next tick retries it, fails again, keeps the handle
    w.vmm.fail_next(VmOp::Destroy, "the VMM is still stopping");
    assert!(w.mgr.tick().is_empty());
    assert_eq!(count(&w, &r.id, VmOp::Destroy), 2);
    assert!(w.mgr.get(&r.id).unwrap().vm.is_some());
    // R44: not again before its backoff elapses
    assert!(w.mgr.tick().is_empty());
    assert_eq!(count(&w, &r.id, VmOp::Destroy), 2);
    // then it succeeds: vm cleared, the destroy failure dropped, saved
    w.advance(DESTROY_RETRY_FIRST_SECS);
    assert!(w.mgr.tick().is_empty());
    assert_eq!(count(&w, &r.id, VmOp::Destroy), 3);
    let g = w.mgr.get(&r.id).unwrap();
    assert_eq!(g.vm, None);
    assert_eq!(g.state, BoxState::Discarded);
    assert_eq!(g.error.as_deref(), Some("boot timed out"));
    w.assert_saved(&r.id);
    // nothing left to retry
    assert!(w.mgr.tick().is_empty());
    assert_eq!(count(&w, &r.id, VmOp::Destroy), 3);
}

/// R41: a discard whose destroy failed is retried by the tick too.
#[test]
fn tick_retries_a_failed_discard_destroy() {
    let w = world(1);
    let a = running(&w, "a");
    w.mgr.done(&a).unwrap();
    w.vmm.fail_next(VmOp::Destroy, "busy");
    w.mgr.discard(&a).unwrap();
    assert!(w.mgr.get(&a).unwrap().vm.is_some());
    assert!(w.mgr.tick().is_empty());
    let g = w.mgr.get(&a).unwrap();
    assert_eq!(g.vm, None);
    assert_eq!(g.error, None);
    w.assert_saved(&a);
    assert_eq!(
        w.mgr.gc(),
        GcReport {
            removed: vec![a.clone()],
            error: None,
        }
    );
    assert_eq!(count(&w, &a, VmOp::Destroy), 2);
}

/// A done box whose discard's destroy fails for good (its VMM never
/// confirms its exit): Discarded, still holding its VM.
fn wedged(w: &World, task: &str) -> BoxId {
    let b = running(w, task);
    w.mgr.done(&b).unwrap();
    w.vmm.wedge(&b, true);
    w.mgr.discard(&b).unwrap();
    let g = w.mgr.get(&b).unwrap();
    assert_eq!(g.state, BoxState::Discarded);
    assert!(g.vm.is_some());
    assert_eq!(count(w, &b, VmOp::Destroy), 1);
    b
}

/// R44: the tick retries a wedged record's destroy at once, then waits
/// `DESTROY_RETRY_FIRST_SECS`, doubling after each failure up to
/// `DESTROY_RETRY_MAX_SECS`; a tick before the wait is over skips it. It
/// stays Discarded with its VM throughout (fail closed).
#[test]
fn tick_backs_off_a_destroy_that_keeps_failing() {
    let w = world(1);
    let a = wedged(&w, "a");
    assert_eq!(w.mgr.destroy_retry_at(&a), None);
    assert!(w.mgr.tick().is_empty());
    assert_eq!(
        count(&w, &a, VmOp::Destroy),
        2,
        "the first tick retries at once"
    );
    let mut n = 2;
    for wait in [5, 10, 20, 40, 80, 160, 300, 300, 300] {
        assert_eq!(w.mgr.destroy_retry_at(&a), Some(w.now() + wait));
        w.advance(wait - 1);
        assert!(w.mgr.tick().is_empty());
        assert_eq!(count(&w, &a, VmOp::Destroy), n, "skipped before {wait} s");
        w.advance(1);
        assert!(w.mgr.tick().is_empty());
        n += 1;
        assert_eq!(count(&w, &a, VmOp::Destroy), n, "retried after {wait} s");
        let g = w.mgr.get(&a).unwrap();
        assert_eq!(g.state, BoxState::Discarded);
        assert!(g.vm.is_some(), "never treated as gone unconfirmed");
    }
}

/// R44: one record's backoff holds back nothing else in the tick: a
/// failed destroy of another record is retried on the next tick, and a
/// boot timeout due while the wedged record waits is handled.
#[test]
fn a_backed_off_record_leaves_the_others_alone() {
    let w = world(3);
    let a = wedged(&w, "a");
    let c = w.spawn("c").id;
    let t0 = w.now();
    // a fails at t0, +5, +15, +35, +75: next try at +155
    for at in [0, 5, 15, 35, 75] {
        w.clock.store(t0 + at, std::sync::atomic::Ordering::SeqCst);
        assert!(w.mgr.tick().is_empty());
    }
    assert_eq!(count(&w, &a, VmOp::Destroy), 6);
    let b = running(&w, "b");
    w.mgr.done(&b).unwrap();
    w.vmm.fail_next(VmOp::Destroy, "busy");
    w.mgr.discard(&b).unwrap();
    assert!(w.mgr.get(&b).unwrap().vm.is_some());
    w.clock
        .store(t0 + BOOT_TIMEOUT_SECS, std::sync::atomic::Ordering::SeqCst);
    let out = w.mgr.tick();
    assert_eq!(count(&w, &a, VmOp::Destroy), 6, "a still waits");
    assert_eq!(count(&w, &b, VmOp::Destroy), 2, "b is retried at once");
    assert_eq!(w.mgr.get(&b).unwrap().vm, None);
    assert_eq!(w.mgr.destroy_retry_at(&b), None);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].id, c);
    assert_eq!(out[0].why, "boot timed out");
}

/// R44: once the exit is confirmed the backoff is gone: by the tick's own
/// retry, or by gc's (which a backoff never holds back).
#[test]
fn a_confirmed_exit_ends_the_backoff() {
    let w = world(2);
    let a = wedged(&w, "a");
    for _ in 0..4 {
        w.mgr.tick();
        w.advance(DESTROY_RETRY_MAX_SECS);
    }
    assert!(w.mgr.destroy_retry_at(&a).is_some());
    w.vmm.wedge(&a, false);
    w.mgr.tick();
    let g = w.mgr.get(&a).unwrap();
    assert_eq!(g.vm, None);
    assert_eq!(g.error, None);
    assert_eq!(w.mgr.destroy_retry_at(&a), None);
    let n = count(&w, &a, VmOp::Destroy);
    w.mgr.tick();
    assert_eq!(count(&w, &a, VmOp::Destroy), n, "nothing left to retry");

    // gc confirms a backed-off record's exit and removes it
    let b = wedged(&w, "b");
    w.mgr.tick();
    w.mgr.tick();
    assert_eq!(count(&w, &b, VmOp::Destroy), 2, "the second tick waits");
    w.vmm.wedge(&b, false);
    let rep = w.mgr.gc();
    assert!(rep.removed.contains(&b), "{rep:?}");
    assert_eq!(w.mgr.destroy_retry_at(&b), None);
    w.mgr.tick();
    assert_eq!(count(&w, &b, VmOp::Destroy), 3);
}

/// R44: the backoff is in memory only: after a restart the tick retries a
/// wedged record at once. A clock set back further than the cap does not
/// stall the retries either.
#[test]
fn a_restart_or_a_clock_set_back_retries_at_once() {
    let mut w = world(1);
    let a = wedged(&w, "a");
    w.mgr.tick();
    w.mgr.tick();
    assert_eq!(count(&w, &a, VmOp::Destroy), 2);
    w.reopen();
    assert_eq!(w.mgr.destroy_retry_at(&a), None);
    w.mgr.tick();
    assert_eq!(count(&w, &a, VmOp::Destroy), 3, "retried at once");
    // a clock set back an hour: the 5 s wait is not stretched to an hour
    w.clock
        .store(w.now() - 3600, std::sync::atomic::Ordering::SeqCst);
    w.mgr.tick();
    assert_eq!(count(&w, &a, VmOp::Destroy), 4);
    assert_eq!(w.mgr.destroy_retry_at(&a), Some(w.now() + 10));
}

#[test]
fn note_error_appends() {
    let w = world(1);
    let b = w.spawn("t").id;
    w.mgr.note_error(&b, "guest: setup failed").unwrap();
    assert_eq!(
        w.mgr.get(&b).unwrap().error.as_deref(),
        Some("guest: setup failed")
    );
    w.mgr.note_error(&b, "more").unwrap();
    assert_eq!(
        w.mgr.get(&b).unwrap().error.as_deref(),
        Some("guest: setup failed; more")
    );
    assert!(matches!(
        w.mgr.note_error(&id("b99"), "x"),
        Err(BoxError::NotFound)
    ));
}

#[test]
fn stop_if_starting_only_stops_a_starting_box() {
    let w = world(2);
    let b = w.spawn("t").id;
    let c = w
        .mgr
        .stop_if_starting(&b, "agent gone", "why")
        .unwrap()
        .unwrap();
    assert_eq!(c, change(&b, BoxState::Starting, BoxState::Done, "why"));
    let r = w.mgr.get(&b).unwrap();
    assert!(!r.vm_on);
    assert!(r.vm.is_some(), "the VM is kept");
    assert_eq!(r.error.as_deref(), Some("agent gone"));
    assert_eq!(count(&w, &b, VmOp::Stop), 1);
    assert_eq!(count(&w, &b, VmOp::Destroy), 0);
    let run = running(&w, "u");
    assert_eq!(w.mgr.stop_if_starting(&run, "x", "why").unwrap(), None);
    assert_eq!(state(&w, &run), BoxState::Running);
}

#[test]
fn ready_clears_keep() {
    let w = world(1);
    let i = running(&w, "a");
    w.mgr.stop(&i, true).unwrap();
    assert!(w.mgr.get(&i).unwrap().keep);
    w.mgr.revise(&i, "again").unwrap();
    w.mgr.tick();
    assert_eq!(state(&w, &i), BoxState::Starting);
    w.mgr.guest_event(&i, GuestEvent::Ready).unwrap();
    assert!(!w.mgr.get(&i).unwrap().keep);
}

/// A guest whose prompts take `delay` (the guest controls a real send's
/// timing): records each prompt once it is through.
struct SlowGuest {
    delay: std::time::Duration,
    prompts: Mutex<Vec<(BoxId, String)>>,
    started: std::sync::atomic::AtomicUsize,
    /// Each prompt fails once its delay is over (the VM went away).
    fail: bool,
}

impl SlowGuest {
    fn new(delay_ms: u64) -> Arc<SlowGuest> {
        Arc::new(SlowGuest {
            delay: std::time::Duration::from_millis(delay_ms),
            prompts: Mutex::new(Vec::new()),
            started: std::sync::atomic::AtomicUsize::new(0),
            fail: false,
        })
    }
    /// A guest whose prompts fail after `delay_ms`.
    fn failing(delay_ms: u64) -> Arc<SlowGuest> {
        Arc::new(SlowGuest {
            delay: std::time::Duration::from_millis(delay_ms),
            prompts: Mutex::new(Vec::new()),
            started: std::sync::atomic::AtomicUsize::new(0),
            fail: true,
        })
    }
    fn prompts(&self) -> Vec<(BoxId, String)> {
        self.prompts.lock().unwrap().clone()
    }
    fn started(&self) -> usize {
        self.started.load(std::sync::atomic::Ordering::SeqCst)
    }
    /// Waits until `n` prompts have started.
    fn wait_started(&self, n: usize) {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while self.started() < n {
            assert!(std::time::Instant::now() < end, "no prompt started");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
}

impl saiife_boxes::guest::GuestLink for SlowGuest {
    fn prompt(&self, id: &BoxId, text: &str) -> Result<(), saiife_boxes::guest::GuestError> {
        self.started
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::thread::sleep(self.delay);
        if self.fail {
            return Err(saiife_boxes::guest::GuestError::NotConnected);
        }
        self.prompts
            .lock()
            .unwrap()
            .push((id.clone(), text.to_string()));
        Ok(())
    }
    fn terminal(
        &self,
        _id: &BoxId,
        _after: Option<u64>,
    ) -> Result<saiife_wire::source::TermBatch, saiife_boxes::guest::GuestError> {
        Err(saiife_boxes::guest::GuestError::NotConnected)
    }
    fn diff(
        &self,
        _id: &BoxId,
    ) -> Result<saiife_wire::source::DiffSummary, saiife_boxes::guest::GuestError> {
        Err(saiife_boxes::guest::GuestError::NotConnected)
    }
}

/// `w`'s store under a new manager whose guest is `g`.
fn slow_manager(w: &World, g: &Arc<SlowGuest>) -> Arc<Manager> {
    let guest: Arc<dyn saiife_boxes::guest::GuestLink> = g.clone();
    Arc::new(Manager::open(w.init(guest)).unwrap().manager)
}

fn quick<T>(what: &str, f: impl FnOnce() -> T) -> T {
    let t0 = std::time::Instant::now();
    let v = f();
    let took = t0.elapsed();
    assert!(
        took < std::time::Duration::from_millis(200),
        "{what} took {took:?}"
    );
    v
}

/// I2: a prompt the guest holds for 2 s does not hold the manager: reads of
/// another box, the list and a tick answer at once, and the tick does not
/// send the prompt that is already out a second time.
#[test]
fn a_slow_prompt_does_not_block_the_manager() {
    let w = world(2);
    let a = w.spawn("task a").id;
    let b = w.spawn("task b").id;
    let g = SlowGuest::new(2000);
    let mgr = slow_manager(&w, &g);
    let m2 = mgr.clone();
    let a2 = a.clone();
    let t = std::thread::spawn(move || m2.guest_event(&a2, GuestEvent::Ready).unwrap());
    g.wait_started(1);
    let r = quick("get", || mgr.get(&b).unwrap());
    assert_eq!(r.state, BoxState::Starting);
    assert_eq!(quick("list", || mgr.list()).len(), 2);
    // The box runs, its prompt is out: it is still pending, and a tick
    // (which sends held prompts) leaves it to the send in flight.
    let ra = quick("get a", || mgr.get(&a).unwrap());
    assert_eq!(ra.state, BoxState::Running);
    assert_eq!(ra.pending_prompt.as_deref(), Some("task a"));
    quick("tick", || mgr.tick());
    assert_eq!(
        t.join().unwrap(),
        Some(change(&a, BoxState::Starting, BoxState::Running, "ready"))
    );
    assert_eq!(g.prompts(), vec![(a.clone(), "task a".to_string())]);
    assert_eq!(g.started(), 1, "the prompt was sent twice");
    let ra = mgr.get(&a).unwrap();
    assert_eq!(ra.pending_prompt, None);
    assert_eq!(ra.error, None);
    let saved = Store::open(w.root.clone())
        .unwrap()
        .load(&a)
        .unwrap()
        .unwrap();
    assert_eq!(saved.pending_prompt, None);
    // say: checked under the lock, sent with it released.
    let m3 = mgr.clone();
    let a3 = a.clone();
    let t = std::thread::spawn(move || m3.say(&a3, "steer"));
    g.wait_started(2);
    quick("get during say", || mgr.get(&b).unwrap());
    t.join().unwrap().unwrap();
}

/// I2: a box stopped and requeued (with a newer prompt: the held one, then
/// the comment) while its earlier prompt was out keeps the newer prompt:
/// the late outcome changes nothing.
#[test]
fn a_late_prompt_outcome_never_touches_a_box_that_moved_on() {
    let w = world(1);
    let a = w.spawn("first").id;
    let g = SlowGuest::new(1000);
    let mgr = slow_manager(&w, &g);
    let m2 = mgr.clone();
    let a2 = a.clone();
    let t = std::thread::spawn(move || m2.guest_event(&a2, GuestEvent::Ready).unwrap());
    g.wait_started(1);
    mgr.stop(&a, false).unwrap();
    mgr.revise(&a, "second").unwrap();
    t.join().unwrap();
    let r = mgr.get(&a).unwrap();
    assert_eq!(r.pending_prompt.as_deref(), Some("first\n\nsecond"));
    assert_eq!(r.error, None);
}

/// Plan 38 R25: a box stopped while its prompt was out keeps the prompt
/// (the send failed because the VM went away) and records no error.
#[test]
fn a_prompt_lost_to_a_stop_is_kept_without_an_error() {
    let w = world(1);
    let a = w.spawn("the task").id;
    let g = SlowGuest::failing(1000);
    let mgr = slow_manager(&w, &g);
    let m2 = mgr.clone();
    let a2 = a.clone();
    let t = std::thread::spawn(move || m2.guest_event(&a2, GuestEvent::Ready).unwrap());
    g.wait_started(1);
    mgr.stop(&a, false).unwrap();
    t.join().unwrap();
    let r = mgr.get(&a).unwrap();
    assert!(!r.vm_on, "{r:?}");
    assert_eq!(r.pending_prompt.as_deref(), Some("the task"));
    assert_eq!(r.error, None);
    let saved = Store::open(w.root.clone())
        .unwrap()
        .load(&a)
        .unwrap()
        .unwrap();
    assert_eq!(saved.pending_prompt.as_deref(), Some("the task"));
}

/// A prompt that fails while the box still runs is cleared and its error
/// recorded, as before.
#[test]
fn a_prompt_failing_on_a_running_box_records_the_error() {
    let w = world(1);
    let a = w.spawn("the task").id;
    let g = SlowGuest::failing(10);
    let mgr = slow_manager(&w, &g);
    mgr.guest_event(&a, GuestEvent::Ready).unwrap();
    let r = mgr.get(&a).unwrap();
    assert_eq!(r.state, BoxState::Running);
    assert_eq!(r.pending_prompt, None);
    assert!(
        r.error
            .as_deref()
            .is_some_and(|e| e.starts_with("prompt failed")),
        "{:?}",
        r.error
    );
}

/// I2: a revise whose box was stopped while the comment was out is not
/// revived (the box stays Done, VM off).
#[test]
fn revise_does_not_revive_a_box_stopped_meanwhile() {
    let w = world(1);
    let a = running(&w, "a");
    w.mgr.done(&a).unwrap();
    let g = SlowGuest::new(1000);
    let mgr = slow_manager(&w, &g);
    let m2 = mgr.clone();
    let a2 = a.clone();
    let t = std::thread::spawn(move || m2.revise(&a2, "more"));
    g.wait_started(1);
    // A second revise while the first comment is out is refused.
    assert!(matches!(
        quick("second revise", || mgr.revise(&a, "again")),
        Err(BoxError::Unavailable(_))
    ));
    mgr.stop(&a, false).unwrap();
    assert_eq!(
        t.join().unwrap(),
        Err(BoxError::WrongState {
            state: BoxState::Done
        })
    );
    let r = mgr.get(&a).unwrap();
    assert_eq!(r.state, BoxState::Done);
    assert!(!r.vm_on);
}

/// One prompt the [`GateGuest`] holds until the test releases it.
struct Held {
    id: BoxId,
    text: String,
    /// `true`: the send succeeds; `false`: it fails (the VM went away).
    release: std::sync::mpsc::Sender<bool>,
}

/// A guest whose every prompt waits for the test: it reports the prompt on
/// a channel and returns only once the test releases it (no timing).
struct GateGuest {
    started: Mutex<std::sync::mpsc::Sender<Held>>,
    delivered: Mutex<Vec<(BoxId, String)>>,
}

const GATE_BOUND: std::time::Duration = std::time::Duration::from_secs(30);

fn gate_guest() -> (Arc<GateGuest>, std::sync::mpsc::Receiver<Held>) {
    let (tx, rx) = std::sync::mpsc::channel();
    let g = Arc::new(GateGuest {
        started: Mutex::new(tx),
        delivered: Mutex::new(Vec::new()),
    });
    (g, rx)
}

impl GateGuest {
    fn delivered(&self) -> Vec<(BoxId, String)> {
        self.delivered.lock().unwrap().clone()
    }
}

impl saiife_boxes::guest::GuestLink for GateGuest {
    fn prompt(&self, id: &BoxId, text: &str) -> Result<(), saiife_boxes::guest::GuestError> {
        let (tx, rx) = std::sync::mpsc::channel();
        self.started
            .lock()
            .unwrap()
            .send(Held {
                id: id.clone(),
                text: text.to_string(),
                release: tx,
            })
            .unwrap();
        let ok = rx
            .recv_timeout(GATE_BOUND)
            .expect("the test never released a prompt");
        if !ok {
            return Err(saiife_boxes::guest::GuestError::NotConnected);
        }
        self.delivered
            .lock()
            .unwrap()
            .push((id.clone(), text.to_string()));
        Ok(())
    }
    fn terminal(
        &self,
        _id: &BoxId,
        _after: Option<u64>,
    ) -> Result<saiife_wire::source::TermBatch, saiife_boxes::guest::GuestError> {
        Err(saiife_boxes::guest::GuestError::NotConnected)
    }
    fn diff(
        &self,
        _id: &BoxId,
    ) -> Result<saiife_wire::source::DiffSummary, saiife_boxes::guest::GuestError> {
        Err(saiife_boxes::guest::GuestError::NotConnected)
    }
}

fn gate_manager(w: &World, g: &Arc<GateGuest>) -> Arc<Manager> {
    let guest: Arc<dyn saiife_boxes::guest::GuestLink> = g.clone();
    Arc::new(Manager::open(w.init(guest)).unwrap().manager)
}

/// The next prompt the guest got.
fn next_prompt(rx: &std::sync::mpsc::Receiver<Held>) -> Held {
    rx.recv_timeout(GATE_BOUND).expect("no prompt started")
}

/// No prompt started (every call that could send one has returned).
fn no_prompt(rx: &std::sync::mpsc::Receiver<Held>) {
    if let Ok(h) = rx.try_recv() {
        panic!("an unexpected prompt to {}: {:?}", h.id.as_str(), h.text);
    }
}

/// `Ready` for `id`, on a thread: its prompt waits for the test.
fn ready_on_thread(mgr: &Arc<Manager>, id: &BoxId) -> std::thread::JoinHandle<()> {
    let (m, i) = (mgr.clone(), id.clone());
    std::thread::spawn(move || {
        m.guest_event(&i, GuestEvent::Ready).unwrap();
    })
}

/// R25/N1: a box paused while its task prompt was out keeps the prompt
/// (no error); once it runs again the tick sends it, once.
#[test]
fn a_prompt_kept_after_a_pause_mid_send_is_sent_once_when_the_box_runs_again() {
    let w = world(1);
    let a = w.spawn("the task").id;
    let (g, rx) = gate_guest();
    let mgr = gate_manager(&w, &g);
    let t = ready_on_thread(&mgr, &a);
    let s = next_prompt(&rx);
    assert_eq!(s.text, "the task");
    mgr.pause(&a).unwrap();
    s.release.send(false).unwrap();
    t.join().unwrap();
    let r = mgr.get(&a).unwrap();
    assert_eq!(r.state, BoxState::Paused);
    assert_eq!(r.pending_prompt.as_deref(), Some("the task"));
    assert_eq!(r.error, None);
    // Paused: nothing is sent.
    mgr.tick();
    no_prompt(&rx);
    mgr.resume(&a).unwrap();
    let m2 = mgr.clone();
    let t = std::thread::spawn(move || m2.tick());
    let s = next_prompt(&rx);
    assert_eq!((s.id.clone(), s.text.as_str()), (a.clone(), "the task"));
    s.release.send(true).unwrap();
    t.join().unwrap();
    let r = mgr.get(&a).unwrap();
    assert_eq!(r.pending_prompt, None);
    assert_eq!(r.error, None);
    mgr.tick();
    no_prompt(&rx);
    assert_eq!(g.delivered(), vec![(a.clone(), "the task".to_string())]);
}

/// R25/N1: a box stopped while its task prompt was out keeps the prompt;
/// the only way back to `Ready` is a revise, a follow-up comment: the next
/// `Ready` sends the held task then the comment, once, as one prompt (the
/// note says so for the record).
#[test]
fn a_revise_after_a_stop_sends_the_held_task_then_the_comment_at_ready() {
    let w = world(1);
    let a = w.spawn("the task").id;
    let (g, rx) = gate_guest();
    let mgr = gate_manager(&w, &g);
    let t = ready_on_thread(&mgr, &a);
    let s = next_prompt(&rx);
    mgr.stop(&a, false).unwrap();
    s.release.send(false).unwrap();
    t.join().unwrap();
    let r = mgr.get(&a).unwrap();
    assert_eq!(r.pending_prompt.as_deref(), Some("the task"));
    assert_eq!(r.error, None);
    assert_eq!(
        mgr.revise_noted(&a, "the new text").unwrap(),
        (
            change(&a, BoxState::Done, BoxState::Queued, "requeue"),
            Some(HELD_PROMPT_SENT_FIRST)
        )
    );
    assert_eq!(
        mgr.get(&a).unwrap().pending_prompt.as_deref(),
        Some("the task\n\nthe new text")
    );
    assert_eq!(
        mgr.tick(),
        vec![change(&a, BoxState::Queued, BoxState::Starting, "admitted")]
    );
    no_prompt(&rx);
    let t = ready_on_thread(&mgr, &a);
    let s = next_prompt(&rx);
    assert_eq!(s.text, "the task\n\nthe new text");
    s.release.send(true).unwrap();
    t.join().unwrap();
    assert_eq!(mgr.get(&a).unwrap().pending_prompt, None);
    mgr.tick();
    no_prompt(&rx);
    assert_eq!(
        g.delivered(),
        vec![(a.clone(), "the task\n\nthe new text".to_string())]
    );
}

/// N1: a revise while the old task prompt is still out (the box was
/// stopped meanwhile, so the agent that may get it is gone) wins: the old
/// send's late outcome, a success or a failure, changes nothing, and the
/// next `Ready` sends the task then the comment exactly once.
#[test]
fn a_revise_during_an_in_flight_send_sends_the_task_once_with_the_comment() {
    for late_ok in [true, false] {
        let w = world(1);
        let a = w.spawn("the task").id;
        let (g, rx) = gate_guest();
        let mgr = gate_manager(&w, &g);
        let t1 = ready_on_thread(&mgr, &a);
        let s1 = next_prompt(&rx);
        assert_eq!(s1.text, "the task");
        mgr.stop(&a, false).unwrap();
        let (_, note) = mgr.revise_noted(&a, "new").unwrap();
        assert_eq!(note, Some(HELD_PROMPT_SENT_FIRST));
        mgr.tick();
        no_prompt(&rx);
        // The box boots again while the old send is still out.
        let t2 = ready_on_thread(&mgr, &a);
        let s2 = next_prompt(&rx);
        assert_eq!(s2.text, "the task\n\nnew");
        s1.release.send(late_ok).unwrap();
        t1.join().unwrap();
        let r = mgr.get(&a).unwrap();
        assert_eq!(
            r.pending_prompt.as_deref(),
            Some("the task\n\nnew"),
            "late {late_ok}"
        );
        assert_eq!(r.error, None);
        s2.release.send(true).unwrap();
        t2.join().unwrap();
        let r = mgr.get(&a).unwrap();
        assert_eq!(r.pending_prompt, None);
        assert_eq!(r.error, None);
        mgr.tick();
        no_prompt(&rx);
        let sent: Vec<String> = g.delivered().into_iter().map(|(_, t)| t).collect();
        let want: Vec<String> = if late_ok {
            vec!["the task".into(), "the task\n\nnew".into()]
        } else {
            vec!["the task\n\nnew".into()]
        };
        assert_eq!(sent, want, "late {late_ok}");
    }
}

/// N1: a send that failed while the box went Done with its VM still on
/// (a finish raced the Ready prompt) keeps the prompt; a VM-on revise then
/// sends it first and the comment after (noted), and nothing is left for
/// the tick to send after the comment.
#[test]
fn a_vm_on_revise_sends_the_held_prompt_then_the_comment() {
    let w = world(1);
    let a = w.spawn("the task").id;
    let (g, rx) = gate_guest();
    let mgr = gate_manager(&w, &g);
    let t = ready_on_thread(&mgr, &a);
    let s = next_prompt(&rx);
    mgr.done(&a).unwrap();
    s.release.send(false).unwrap();
    t.join().unwrap();
    let r = mgr.get(&a).unwrap();
    assert!(r.vm_on);
    assert_eq!(r.pending_prompt.as_deref(), Some("the task"));
    let m2 = mgr.clone();
    let a2 = a.clone();
    let t = std::thread::spawn(move || m2.revise_noted(&a2, "more"));
    let s = next_prompt(&rx);
    assert_eq!(s.text, "the task");
    // The comment waits for the held prompt's send, under the same token:
    // nothing else can send meanwhile.
    no_prompt(&rx);
    assert!(matches!(
        mgr.say(&a, "steer"),
        Err(BoxError::WrongState { .. })
    ));
    s.release.send(true).unwrap();
    let s = next_prompt(&rx);
    assert_eq!(s.text, "more");
    s.release.send(true).unwrap();
    assert_eq!(
        t.join().unwrap().unwrap(),
        (
            change(&a, BoxState::Done, BoxState::Running, "revise"),
            Some(HELD_PROMPT_SENT_FIRST)
        )
    );
    assert_eq!(mgr.get(&a).unwrap().pending_prompt, None);
    mgr.tick();
    no_prompt(&rx);
    assert_eq!(
        g.delivered(),
        vec![
            (a.clone(), "the task".to_string()),
            (a.clone(), "more".to_string())
        ]
    );
    // A revise with nothing held notes nothing.
    mgr.done(&a).unwrap();
    let m2 = mgr.clone();
    let a2 = a.clone();
    let t = std::thread::spawn(move || m2.revise_noted(&a2, "again"));
    next_prompt(&rx).release.send(true).unwrap();
    assert_eq!(t.join().unwrap().unwrap().1, None);
}

/// N1: a prompt held by lockdown on a box later marked done goes out ahead
/// of a VM-on revise's comment too.
#[test]
fn a_lockdown_held_prompt_goes_ahead_of_a_vm_on_revise() {
    let w = world(1);
    let a = w.spawn("the task").id;
    let (g, rx) = gate_guest();
    let mgr = gate_manager(&w, &g);
    mgr.guest_event_with(&a, GuestEvent::Ready, false).unwrap();
    mgr.done(&a).unwrap();
    let m2 = mgr.clone();
    let a2 = a.clone();
    let t = std::thread::spawn(move || m2.revise_noted(&a2, "more"));
    next_prompt(&rx).release.send(true).unwrap();
    next_prompt(&rx).release.send(true).unwrap();
    assert_eq!(t.join().unwrap().unwrap().1, Some(HELD_PROMPT_SENT_FIRST));
    mgr.tick();
    no_prompt(&rx);
    assert_eq!(
        g.delivered(),
        vec![
            (a.clone(), "the task".to_string()),
            (a.clone(), "more".to_string())
        ]
    );
}

/// N1: a VM-on revise whose held prompt went out but whose comment send
/// failed returns the error and moves the box to Running, since the agent
/// works on the delivered held prompt, which is not held any more. A held send that fails sends no
/// comment and keeps it held.
#[test]
fn a_vm_on_revise_whose_comment_fails_still_counts_the_held_prompt_delivered() {
    for held_ok in [true, false] {
        let w = world(1);
        let a = w.spawn("the task").id;
        let (g, rx) = gate_guest();
        let mgr = gate_manager(&w, &g);
        mgr.guest_event_with(&a, GuestEvent::Ready, false).unwrap();
        mgr.done(&a).unwrap();
        let m2 = mgr.clone();
        let a2 = a.clone();
        let t = std::thread::spawn(move || m2.revise_noted(&a2, "more"));
        let s = next_prompt(&rx);
        assert_eq!(s.text, "the task");
        s.release.send(held_ok).unwrap();
        if held_ok {
            let s = next_prompt(&rx);
            assert_eq!(s.text, "more");
            s.release.send(false).unwrap();
        }
        let e = t.join().unwrap().unwrap_err();
        // Delivered, the held prompt is the agent's work: the box runs
        // again (not shown as Done), and the error says to re-send the
        // comment. Not delivered, nothing changed.
        assert_eq!(
            e.to_string().contains("send the comment again"),
            held_ok,
            "held {held_ok}: {e}"
        );
        no_prompt(&rx);
        let r = mgr.get(&a).unwrap();
        let state = if held_ok {
            BoxState::Running
        } else {
            BoxState::Done
        };
        assert_eq!(r.state, state, "held {held_ok}");
        if held_ok {
            assert_eq!(r.turn_finished_at, None);
        }
        let want = (!held_ok).then_some("the task");
        assert_eq!(r.pending_prompt.as_deref(), want, "held {held_ok}");
        if held_ok {
            // The comment goes again as a steer to the running box.
            let m2 = mgr.clone();
            let a2 = a.clone();
            let t = std::thread::spawn(move || m2.say(&a2, "more"));
            let s = next_prompt(&rx);
            assert_eq!(s.text, "more");
            s.release.send(true).unwrap();
            t.join().unwrap().unwrap();
        }
    }
}

/// I1: VM off, the held task and the comment become one prompt, checked
/// as a whole against [`MAX_REVISED_PROMPT_BYTES`]: over it, the revise is
/// refused and nothing changes; at it, the revise goes through.
#[test]
fn a_vm_off_revise_whose_combined_prompt_is_too_long_is_refused() {
    let w = world(1);
    let task = "t".repeat(saiife_wire::source::MAX_TASK_BYTES);
    let a = w.spawn(&task).id;
    w.mgr.stop(&a, false).unwrap();
    let before = w.mgr.get(&a).unwrap();
    assert_eq!(before.pending_prompt.as_deref(), Some(task.as_str()));
    // The comment alone is within its limit; with the task and the
    // separator it is 2 bytes over.
    let long = "c".repeat(saiife_wire::source::MAX_STEER_BYTES);
    let e = w.mgr.revise_noted(&a, &long).unwrap_err();
    assert!(
        matches!(&e, BoxError::Invalid(m) if m.contains("shorten the comment")),
        "{e}"
    );
    let r = w.mgr.get(&a).unwrap();
    assert_eq!(r.state, BoxState::Done);
    assert_eq!(r.queue_seq, None);
    assert_eq!(r.pending_prompt.as_deref(), Some(task.as_str()));
    // Exactly at the limit.
    let fits = "c".repeat(MAX_REVISED_PROMPT_BYTES - task.len() - 2);
    let (c, note) = w.mgr.revise_noted(&a, &fits).unwrap();
    assert_eq!(c, change(&a, BoxState::Done, BoxState::Queued, "requeue"));
    assert_eq!(note, Some(HELD_PROMPT_SENT_FIRST));
    let joined = w.mgr.get(&a).unwrap().pending_prompt.unwrap();
    assert_eq!(joined.len(), MAX_REVISED_PROMPT_BYTES);
    assert_eq!(joined, format!("{task}\n\n{fits}"));
}

/// R26: a steer cannot overtake the task prompt: `say` is Unavailable
/// while the box's prompt is out or held, and goes through once it is
/// delivered.
#[test]
fn say_waits_until_the_task_prompt_is_delivered() {
    let w = world(1);
    let a = w.spawn("the task").id;
    let (g, rx) = gate_guest();
    let mgr = gate_manager(&w, &g);
    let t = ready_on_thread(&mgr, &a);
    let s = next_prompt(&rx);
    assert!(matches!(
        mgr.say(&a, "steer"),
        Err(BoxError::Unavailable(_))
    ));
    s.release.send(true).unwrap();
    t.join().unwrap();
    let m2 = mgr.clone();
    let a2 = a.clone();
    let t = std::thread::spawn(move || m2.say(&a2, "steer"));
    let s = next_prompt(&rx);
    assert_eq!(s.text, "steer");
    s.release.send(true).unwrap();
    t.join().unwrap().unwrap();
    assert_eq!(
        g.delivered(),
        vec![
            (a.clone(), "the task".to_string()),
            (a.clone(), "steer".to_string())
        ]
    );
    // Held by lockdown: refused too.
    let w = world(1);
    let b = w.spawn("other").id;
    let (_g, rx) = gate_guest();
    let mgr = gate_manager(&w, &_g);
    mgr.guest_event_with(&b, GuestEvent::Ready, false).unwrap();
    assert!(matches!(
        mgr.say(&b, "steer"),
        Err(BoxError::Unavailable(m)) if m.contains("steer again once it is")
    ));
    no_prompt(&rx);
}

/// m2: a paused box whose prompt is held sends it only once it runs, so
/// its steer refusal says to resume the box first. Held by lockdown `all`
/// (as here), it also waits for lockdown to lift, and the refusal says so.
#[test]
fn a_paused_box_with_a_held_prompt_refuses_a_steer_until_resumed() {
    let w = world(1);
    let a = w.spawn("the task").id;
    let (g, rx) = gate_guest();
    let mgr = gate_manager(&w, &g);
    mgr.guest_event_with(&a, GuestEvent::Ready, false).unwrap();
    mgr.pause(&a).unwrap();
    let e = mgr.say(&a, "steer").unwrap_err();
    assert!(
        matches!(&e, BoxError::Unavailable(m)
            if m.contains("resume the box first") && m.contains("lockdown to lift")),
        "{e}"
    );
    no_prompt(&rx);
    mgr.resume(&a).unwrap();
    // Resumed, still under lockdown `all`: the prompt keeps waiting.
    mgr.tick_with(false);
    no_prompt(&rx);
    assert!(mgr.say(&a, "steer").is_err());
    no_prompt(&rx);
    let m2 = mgr.clone();
    let t = std::thread::spawn(move || m2.tick());
    next_prompt(&rx).release.send(true).unwrap();
    t.join().unwrap();
    let m2 = mgr.clone();
    let a2 = a.clone();
    let t = std::thread::spawn(move || m2.say(&a2, "steer"));
    next_prompt(&rx).release.send(true).unwrap();
    t.join().unwrap().unwrap();
    assert_eq!(
        g.delivered(),
        vec![
            (a.clone(), "the task".to_string()),
            (a.clone(), "steer".to_string())
        ]
    );
}
