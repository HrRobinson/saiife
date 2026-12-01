//! Where boxes, images and the VMM live on disk (V5, V6).

use crate::paths::{BoxPaths, BASE_MANIFEST, REPO_DISK};
use saiife_wire::source::BoxId;
use std::path::{Path, PathBuf};

/// The box records under a state dir: `<state_dir>/boxes`, the daemon's
/// box store root (daemon-only, R37). Not a VMM runtime root: that is
/// [`Layout::boxes`].
pub fn boxes_in(state_dir: &Path) -> PathBuf {
    state_dir.join("boxes")
}

/// The personal image store under a state dir: `<state_dir>/images`, the
/// VMM-readable half of the image store (raw disks and kernels). The
/// daemon keeps the image manifests apart, in its own records dir.
pub fn images_in(state_dir: &Path) -> PathBuf {
    state_dir.join("images")
}

/// The daemon-only half of the image store (the manifests and `default`,
/// plan 36 R24) under a daemon state dir: personal `<state>/image-records`
/// (apart from the VMM-readable [`images_in`]), locked `<state>/images`
/// (`/var/lib/saiife/images`, apart from [`Layout::locked`]'s images).
pub fn image_records_in(state_dir: &Path, locked: bool) -> PathBuf {
    if locked {
        state_dir.join("images")
    } else {
        state_dir.join("image-records")
    }
}

/// Daemon-trusted state: where the daemon stages a repo disk and its base
/// manifest a CLI passed (plan 37), under the box store (record) root. The daemon
/// reads the manifest there, so it is the daemon's own 0700 dir, opened
/// `O_NOFOLLOW` with an owner check; gc sweeps it.
pub fn incoming_in(boxes_root: &Path) -> PathBuf {
    boxes_root.join(saiife_boxes::place::INCOMING)
}

/// Box `id`'s record dir, `<records_root>/<id>` (the box store's,
/// daemon-only, R37): its base manifest, its terminal recording
/// (`paths::TERM_CAST`, R15), the model placeholder (plan 40) and, until
/// create, its repo disk.
pub fn record_dir(records_root: &Path, id: &BoxId) -> PathBuf {
    records_root.join(id.as_str())
}

/// Where spawn places a box's repo disk and base manifest (plan 37): its
/// [`record_dir`] (R37, R40). `ChVmm::create` hands the disk on to the
/// runtime dir by fd; the manifest never leaves the record.
pub fn record_disk_place(records_root: &Path, id: &BoxId) -> saiife_boxes::manager::DiskPlace {
    let dir = record_dir(records_root, id);
    saiife_boxes::manager::DiskPlace {
        repo_image: dir.join(REPO_DISK),
        base_manifest: dir.join(BASE_MANIFEST),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    pub boxes: PathBuf,
    pub images: PathBuf,
    pub vmm: PathBuf,
    /// Daemon-owned, never VMM-writable: snapshot markers, verified
    /// snapshot copies and pid records (S3).
    pub vault: PathBuf,
    pub locked: bool,
}

impl Layout {
    /// The locked (system-owned) layout.
    pub fn locked() -> Layout {
        Layout {
            boxes: PathBuf::from("/var/lib/saiife-box/boxes"),
            images: PathBuf::from("/var/lib/saiife-box/images"),
            vmm: PathBuf::from("/opt/saiife/vmm"),
            vault: PathBuf::from("/var/lib/saiife-box/vault"),
            locked: true,
        }
    }

    /// [`Layout::locked`] with every path under `root` (tests: no test
    /// reads the host's install, M1).
    pub fn locked_under(root: &Path) -> Layout {
        let at = |p: PathBuf| root.join(p.strip_prefix("/").unwrap_or(&p));
        let l = Layout::locked();
        Layout {
            boxes: at(l.boxes),
            images: at(l.images),
            vmm: at(l.vmm),
            vault: at(l.vault),
            locked: true,
        }
    }

    /// The personal layout under the user's state dir and XDG data home.
    ///
    /// `boxes` is the VMM's runtime root, `<state>/box-run` (R37), apart from
    /// the daemon's record dirs (`<state>/boxes`, the box store's). The VMM
    /// runs as the user here, so its Landlock rules are the boundary: they
    /// cover only its runtime dir, the disks and (read-only) its vault copy,
    /// never the record dirs.
    pub fn personal(state_dir: &Path, data_home: &Path) -> Layout {
        Layout {
            boxes: state_dir.join("box-run"),
            images: images_in(state_dir),
            vmm: data_home.join("saiife").join("vmm"),
            vault: state_dir.join("box-vault"),
            locked: false,
        }
    }

    /// The locked calculator layout (plan 52 R52-8): `boxes` is the calc
    /// dir `/var/lib/saiife-box/calc`, a dir of its own apart from the agent
    /// boxes; the images, VMM and vault are the locked layout's.
    pub fn calc_locked() -> Layout {
        Layout {
            boxes: PathBuf::from("/var/lib/saiife-box/calc"),
            ..Layout::locked()
        }
    }

    /// The personal calculator layout: `boxes` is `<state>/calc-run`, apart
    /// from the agent boxes' `box-run`; the rest as [`Layout::personal`]
    /// (the data home does not matter for the dirs a calc VMM may touch
    /// besides the VMM files, so it is given as `data_home`).
    pub fn calc_personal(state_dir: &Path, data_home: &Path) -> Layout {
        Layout {
            boxes: state_dir.join("calc-run"),
            ..Layout::personal(state_dir, data_home)
        }
    }

    /// The VMM-side files of box `id` ([`BoxPaths::of`] under this layout's
    /// runtime root).
    pub fn box_paths(&self, id: &BoxId) -> BoxPaths {
        BoxPaths::of(&self.boxes, id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_locked_paths() {
        let l = Layout::locked();
        assert_eq!(l.boxes, PathBuf::from("/var/lib/saiife-box/boxes"));
        assert_eq!(l.images, PathBuf::from("/var/lib/saiife-box/images"));
        assert_eq!(l.vmm, PathBuf::from("/opt/saiife/vmm"));
        assert_eq!(l.vault, PathBuf::from("/var/lib/saiife-box/vault"));
        assert!(l.locked);
    }

    #[test]
    fn layout_locked_under_a_root() {
        let l = Layout::locked_under(Path::new("/t/r"));
        assert_eq!(l.boxes, PathBuf::from("/t/r/var/lib/saiife-box/boxes"));
        assert_eq!(l.vmm, PathBuf::from("/t/r/opt/saiife/vmm"));
        assert_eq!(l.vault, PathBuf::from("/t/r/var/lib/saiife-box/vault"));
        assert!(l.locked);
    }

    #[test]
    fn layout_personal_paths() {
        let l = Layout::personal(Path::new("/s/state"), Path::new("/s/data"));
        assert_eq!(l.boxes, PathBuf::from("/s/state/box-run"));
        assert_eq!(l.images, PathBuf::from("/s/state/images"));
        assert_eq!(l.vmm, PathBuf::from("/s/data/saiife/vmm"));
        assert_eq!(l.vault, PathBuf::from("/s/state/box-vault"));
        assert!(!l.locked);
    }

    #[test]
    fn calc_layouts_swap_only_the_boxes_dir() {
        let c = Layout::calc_locked();
        assert_eq!(c.boxes, PathBuf::from("/var/lib/saiife-box/calc"));
        assert_eq!(
            Layout {
                boxes: Layout::locked().boxes,
                ..c
            },
            Layout::locked()
        );
        let (s, d) = (Path::new("/s/state"), Path::new("/s/data"));
        let p = Layout::calc_personal(s, d);
        assert_eq!(p.boxes, PathBuf::from("/s/state/calc-run"));
        assert_ne!(p.boxes, Layout::personal(s, d).boxes);
        assert_eq!(
            Layout {
                boxes: Layout::personal(s, d).boxes,
                ..p
            },
            Layout::personal(s, d)
        );
    }

    #[test]
    fn records_and_runtime_dirs_are_apart() {
        let id = saiife_wire::source::BoxId::parse("b7").unwrap();
        let state = Path::new("/s/state");
        let l = Layout::personal(state, Path::new("/s/data"));
        assert_eq!(boxes_in(state), PathBuf::from("/s/state/boxes"));
        assert_ne!(boxes_in(state), l.boxes);
        assert_eq!(images_in(state), l.images);
        assert_eq!(
            image_records_in(state, false),
            PathBuf::from("/s/state/image-records")
        );
        assert_eq!(
            image_records_in(Path::new("/var/lib/saiife"), true),
            PathBuf::from("/var/lib/saiife/images")
        );
        assert_ne!(
            image_records_in(Path::new("/var/lib/saiife"), true),
            Layout::locked().images
        );
        assert_eq!(
            incoming_in(&boxes_in(state)),
            PathBuf::from("/s/state/boxes/.incoming")
        );
        assert_eq!(l.box_paths(&id).dir, PathBuf::from("/s/state/box-run/b7"));
        let place = record_disk_place(&boxes_in(state), &id);
        assert_eq!(
            place.repo_image,
            PathBuf::from("/s/state/boxes/b7/repo.img")
        );
        assert_eq!(
            place.base_manifest,
            PathBuf::from("/s/state/boxes/b7/base.json")
        );
        let l = Layout::locked();
        assert_eq!(
            l.box_paths(&id).dir,
            PathBuf::from("/var/lib/saiife-box/boxes/b7")
        );
    }
}
