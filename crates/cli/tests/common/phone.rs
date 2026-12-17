//! A personal broker with a phone already paired that can approve commands:
//! the two files a pairing leaves (the device and its attested touch key),
//! written before the broker starts. Also a local security key (the soft key
//! seam), a `PATH` with this `saiife` and a fake `claude`, and projects.
#![allow(dead_code)]

use super::personal::TestBroker;
use saiife_touch::soft::SoftAuthenticator;
use saiife_touch::{AppKeyAttestation, CredentialFile, KeySecurity};
use saiife_wire::b64;
use saiife_wire::sig::TestDevice;
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

pub const LOCAL: &str = ".claude/settings.local.json";
pub const SHARED: &str = ".claude/settings.json";

pub struct World {
    pub b: TestBroker,
    /// Each paired phone: its device id and its touch key's id.
    pub phones: Vec<(String, String)>,
}

impl World {
    /// `phones` paired phones, a local key, Claude Code 2.1.346 and a
    /// running broker.
    pub fn new(phones: usize) -> World {
        let mut w = World::prepare(phones);
        w.b.spawn_and_wait();
        w
    }

    /// [`World::new`] with the broker not started yet.
    pub fn prepare(phones: usize) -> World {
        let b = TestBroker::prepare();
        fs::create_dir_all(b.path().join("bin")).unwrap();
        let mut w = World {
            b,
            phones: Vec::new(),
        };
        std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_saiife"), w.bin().join("saiife")).unwrap();
        w.claude("echo '2.1.346 (Claude Code)'");
        let uid = super::daemon::own_uid();
        let local = SoftAuthenticator::new_es256();
        let (_, pkcs8, id, counter) = local.parts();
        fs::write(
            w.key(),
            json!({"alg": "es256", "pkcs8": b64::enc(&pkcs8), "credential_id": b64::enc(&id),
                   "counter": counter})
            .to_string(),
        )
        .unwrap();
        let mut creds = vec![local.credential(saiife_touch::LOCAL_RP_ID, uid, "key")];
        let mut devices = Vec::new();
        for n in 0..phones {
            let mut c = SoftAuthenticator::new_es256().credential(
                saiife_touch::APP_RP_ID,
                uid,
                &format!("phone {n}"),
            );
            c.app_attest = Some(AppKeyAttestation {
                security: KeySecurity::Tee,
                user_auth: true,
            });
            let d = TestDevice::generate();
            let key = b64::enc(&c.id);
            devices.push(json!({
                "id": d.device_id(), "label": format!("phone {n}"), "owner_user": "alice",
                "public_key": b64::enc(&d.public_raw()), "state": "active", "added_at": 1,
                "touch_credentials": [key],
            }));
            w.phones.push((d.device_id(), key));
            creds.push(c);
        }
        let dir = |name: &str| {
            let d = w.b.state_dir().join("state").join(name);
            fs::create_dir_all(&d).unwrap();
            for p in d.ancestors().take_while(|p| *p != w.b.path().join("s")) {
                fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap();
            }
            d
        };
        CredentialFile {
            v: 1,
            credentials: creds,
        }
        .save(&dir("touch").join("credentials.json"))
        .unwrap();
        let path = dir("workspace").join("devices.json");
        fs::write(&path, json!({"v": 1, "devices": devices}).to_string()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        w
    }

    pub fn devices_dir(&self) -> PathBuf {
        self.b.state_dir().join("state/workspace")
    }

    pub fn bin(&self) -> PathBuf {
        self.b.path().join("bin")
    }

    /// The local key's file (`SAIIFE_TEST_TOUCH_SOFT`).
    pub fn key(&self) -> PathBuf {
        self.b.path().join("soft.json")
    }

    /// Puts a `claude` on PATH that runs `body`.
    pub fn claude(&self, body: &str) {
        super::fake_exe(&self.bin(), "claude", body);
    }

    /// A repository with its own saiife config, not set up yet.
    pub fn project(&self, name: &str) -> PathBuf {
        let p = self.b.path().join(name);
        fs::create_dir_all(p.join(".saiife")).unwrap();
        fs::write(p.join(".saiife/config.toml"), "").unwrap();
        git(&p, &["init", "-q"]);
        fs::canonicalize(p).unwrap()
    }

    /// [`World::project`] after `saiife init --agent claude`.
    pub fn ready(&self, name: &str) -> PathBuf {
        let p = self.project(name);
        let o = self.init(&p);
        assert_eq!(super::code(&o), 0, "{}", both(&o));
        p
    }

    pub fn cmd(&self, dir: &Path, args: &[&str]) -> Command {
        let mut c = self.b.cli(args);
        c.current_dir(dir)
            .env("PATH", format!("{}:/usr/bin:/bin", self.bin().display()))
            .env("SAIIFE_TEST_TOUCH_SOFT", self.key())
            .env(
                "SAIIFE_TEST_CLAUDE_MANAGED_DIRS",
                self.b.path().join("managed"),
            )
            .env(
                "SAIIFE_TEST_CLAUDE_PROFILES_DIR",
                self.b.path().join("profiles"),
            )
            .env_remove("CLAUDE_CONFIG_DIR");
        c
    }

    pub fn run(&self, dir: &Path, args: &[&str]) -> Output {
        self.cmd(dir, args).output().unwrap()
    }

    pub fn init(&self, dir: &Path) -> Output {
        self.run(dir, &["init", "--agent", "claude"])
    }
}

pub fn git(dir: &Path, args: &[&str]) {
    let o = Command::new("git")
        .args([
            "-c",
            "user.name=alice",
            "-c",
            "user.email=alice@example.com",
        ])
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    assert!(o.status.success(), "git {args:?}: {}", both(&o));
}

pub fn both(o: &Output) -> String {
    super::stdout(o) + &super::stderr(o)
}

/// Whether `project`'s personal settings file holds exactly the entry.
pub fn has_entry(project: &Path) -> bool {
    use saiife_agents::claude_blocking::{state, EntryState};
    match state(project).unwrap() {
        EntryState::Exact => true,
        EntryState::Absent => false,
        EntryState::Changed => panic!("the entry is changed"),
    }
}

/// `saiife init`'s record of `project`, with its path.
pub fn record(w: &World, project: &Path) -> (PathBuf, Value) {
    for e in fs::read_dir(w.b.path().join("hookdata/projects")).unwrap() {
        let p = e.unwrap().path();
        let v: Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        if v["project"] == project.display().to_string() {
            return (p, v);
        }
    }
    panic!("no record of {}", project.display());
}
