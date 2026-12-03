//! The calculator box fixture (plan 53), shared by the Data Shield tests
//! through `#[path]` (each includer also has `mod bins`): the debug seams
//! that boot `saiife-fake-ch` with the debug `--stdio` guest, and shield
//! images in a test image store. The seams are environment variables, so
//! an includer runs its box tests one at a time.
#![allow(dead_code)]

use saiife_boxhost::image::ubuntu::UBUNTU_CLOUD_FPR;
use saiife_boxhost::image::{
    image_id, sign, Manifest, ManifestBoot, ManifestPin, ManifestUbuntu, ManifestVmm,
    Store as ImageStore, SHIELD_CALC,
};
use saiife_boxhost::pins::sha256_file;
use saiife_daemon::blind::calc::CALC_SEAM;
use saiife_daemon::blind::calcbox::{CH_SEAM, IDLE_SEAM, NO_KVM_SEAM, WAIT_SEAM};
use saiife_daemon::box_images::ImagePaths;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// The release key of these tests (plan 52's test seed).
pub const SEED: [u8; 32] = [7u8; 32];
/// A key nobody trusts.
pub const OTHER_SEED: [u8; 32] = [9u8; 32];

/// Every knob a test may set, cleared before each.
pub const KNOBS: &[&str] = &[
    "FAKE_CH_CALC_PONG_BUMP",
    "FAKE_CH_CALC_HANG_JOB",
    "FAKE_CH_EXIT_AT_START",
    "FAKE_CH_STDERR",
    IDLE_SEAM,
    WAIT_SEAM,
    NO_KVM_SEAM,
    "SAIIFE_TEST_BOX_ROOT",
    "SAIIFE_TEST_BLIND_NO_LANDLOCK",
];

pub fn hex(c: char) -> String {
    c.to_string().repeat(64)
}

pub fn public_hex(seed: &[u8; 32]) -> String {
    sign::public_key(seed)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// `[blind.calc]` lines that trust [`SEED`].
pub fn trust_seed() -> String {
    format!("image_keys = [\"{}\"]\n", public_hex(&SEED))
}

/// The seams of every test, pointed into `root`.
pub fn seams(root: &Path) {
    for k in KNOBS {
        std::env::remove_var(k);
    }
    let fake_ch = crate::bins::built(
        "saiife-fake-ch",
        "cargo build -p saiife-boxhost --features fake --bin saiife-fake-ch",
    );
    std::env::set_var(CH_SEAM, &fake_ch);
    std::env::set_var("FAKE_CH_CALC_GUEST", crate::bins::saiife());
    std::env::set_var(CALC_SEAM, crate::bins::saiife());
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

/// The image store paths under a daemon state dir.
pub fn image_paths(state: &Path) -> ImagePaths {
    ImagePaths {
        records: state.join("image-records"),
        images: state.join("images"),
    }
}

/// A shield-calc manifest for a raw image with digest `sha`.
pub fn shield_manifest(sha: &str, built_at: &str) -> Manifest {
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

/// A shield image in the store; its id.
pub fn add_image(
    root: &Path,
    paths: &ImagePaths,
    content: &str,
    signer: Option<[u8; 32]>,
) -> String {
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

/// The box dirs under `<state>/calc-run`.
pub fn box_dirs(state: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(state.join("calc-run"))
        .map(|rd| {
            rd.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}
