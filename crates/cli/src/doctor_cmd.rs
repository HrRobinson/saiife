//! `saiife doctor [--user <name>] [--json]`: checks the machine locked mode
//! relies on (spec §5.6, §6.16). Exit 0 all pass, 1 a warning, 2 a failure.
//! Read-only: it changes nothing on the host.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

#[cfg(unix)]
use saiife_policy::{Directory, Getent};
use saiife_system::doctor::{self, DoctorOptions, TouchSupport};
use saiife_system::{host_for, Layout};

use crate::next_step::{next_step, touch_state_for, NextCtx, TouchState};
use crate::text::sanitize;

/// How long the next step waits for the daemon or broker's `touch.list`.
const TOUCH_PROBE: Duration = Duration::from_secs(2);

pub fn run(user: Option<String>, json: bool, root: Option<PathBuf>) -> ExitCode {
    let layout = root.map(Layout::under).unwrap_or_else(Layout::system);
    let host = match host_for(&layout) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("saiife: doctor: {}", sanitize(&e.to_string()));
            return ExitCode::from(2);
        }
    };
    #[cfg(unix)]
    let dir = Getent;
    #[cfg(unix)]
    if let Some(name) = &user {
        let me = dir.name_of(rustix::process::getuid().as_raw());
        if me.as_deref() != Some(name.as_str()) && host.euid() != 0 {
            eprintln!("saiife: --user {} needs root", sanitize(name));
            return ExitCode::from(2);
        }
    }
    #[cfg(unix)]
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|h| h.is_absolute());
    #[cfg(windows)]
    let dir = saiife_policy::WinDirectory::system();
    #[cfg(windows)]
    let user = match windows_user(user, host.elevated()) {
        Ok(u) => u,
        Err(name) => {
            eprintln!(
                "saiife: --user {}: {}",
                sanitize(&name),
                saiife_system::supported::NOT_ELEVATED
            );
            return ExitCode::from(2);
        }
    };
    // The profile comes from the registry by SID: the environment is the caller's.
    #[cfg(windows)]
    let home = None;
    // Read once: on Linux it may start the key helper (seconds when it is slow).
    let support = crate::touch_cmd::support();
    let key_usable = crate::next_step::key_usable(&support);
    let mut report = doctor::run(
        &layout,
        host.as_ref(),
        &dir,
        &DoctorOptions {
            user,
            home,
            touch: touch_support(support),
            boxes_enabled: cfg!(feature = "boxes"),
        },
    );
    let locked = !matches!(
        saiife_policy::installed::read_installed(&layout.at(saiife_system::layout::INSTALLED)),
        Ok(None)
    );
    // In locked mode `config.valid` fails on it. In developer mode the project
    // hook still reads the file, and no other check looks at it.
    if !locked {
        let config = layout.at(saiife_system::layout::CONFIG);
        if let Some(p) = crate::system_view::config_problem(&config) {
            report.checks.push(doctor::Check::new(
                p.check,
                if p.closed {
                    doctor::Status::Warn
                } else {
                    doctor::Status::Info
                },
                "system config",
                p.for_person,
            ));
        }
    }
    for line in refused_templates(locked, &layout) {
        report.checks.push(doctor::Check::new(
            "boxes.templates",
            doctor::Status::Warn,
            "box templates",
            line,
        ));
    }
    let project = std::env::current_dir()
        .ok()
        .and_then(|d| saiife_agents::config::find_project_root(&d));
    if let Some(dir) = project {
        use doctor::Status::{Info, Warn};
        let notes = crate::project::config_notes(&dir, locked);
        for (status, lines) in [(Warn, notes.unused), (Info, notes.dropped)] {
            for l in lines {
                report.checks.push(doctor::Check::new(
                    "project.config",
                    status,
                    "project config",
                    l,
                ));
            }
        }
    }
    let guarded = std::env::current_dir()
        .map(|d| crate::next_step::guarded(&d))
        .unwrap_or(false);
    // The key's state decides the next step only for a guarded project with
    // no problem to fix; only then is the daemon or broker asked (bounded).
    let touch = if guarded && report.first_problem().is_none() {
        touch_state_for(key_usable, None, TOUCH_PROBE)
    } else {
        TouchState::Unreachable
    };
    let next = next_step(
        Some(&report),
        &NextCtx {
            locked,
            guarded,
            touch,
        },
    );
    if json {
        let mut v = report.to_json();
        v["next_step"] = serde_json::Value::String(next);
        outln!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
    } else {
        out!("{}", report.to_text());
        outln!("Next: {next}");
    }
    ExitCode::from(report.exit_code())
}

/// The box templates the running daemon or personal broker refused.
#[cfg(any(unix, windows))]
fn refused_templates(locked: bool, layout: &Layout) -> Vec<String> {
    let target = if locked {
        crate::broker::locked(&layout.at(saiife_system::layout::CONFIG))
    } else {
        crate::broker::personal(&|k| std::env::var_os(k))
    };
    let deadline = std::time::Instant::now() + Duration::from_millis(500);
    target
        .ok()
        .and_then(|t| crate::broker::connect(&t, deadline).ok())
        .map(|mut c| crate::status_cmd::refused_templates(&mut c))
        .unwrap_or_default()
}

#[cfg(not(any(unix, windows)))]
fn refused_templates(_locked: bool, _layout: &Layout) -> Vec<String> {
    Vec::new()
}

/// The key support the `touch-*` checks report (plan 41 Task 4).
fn touch_support(support: crate::touch_cmd::KeySupport) -> TouchSupport {
    use crate::touch_cmd::KeySupport;
    match support {
        KeySupport::Soft | KeySupport::InProcess => TouchSupport::InProcess,
        KeySupport::Helper { version, .. } => TouchSupport::Helper { version },
        KeySupport::HelperBroken(why) => TouchSupport::HelperBroken(why),
        #[cfg(target_os = "linux")]
        KeySupport::None => TouchSupport::HelperMissing,
        #[cfg(not(target_os = "linux"))]
        KeySupport::None => TouchSupport::None,
    }
}

/// The agent user to check on Windows. Elevated: `--user`, or every scoped user when it is
/// `None`. From a plain shell: the caller only, and `--user` may name no one else. `Err`
/// holds a name that needs an elevated terminal.
#[cfg(windows)]
fn windows_user(user: Option<String>, elevated: bool) -> Result<Option<String>, String> {
    use saiife_win::ffi::{account, token};
    if elevated {
        return Ok(user);
    }
    let me = token::current()
        .ok()
        .and_then(|t| account::lookup_sid(&t.sid).ok());
    match user {
        None => Ok(me),
        Some(name) if me.as_deref().is_some_and(|m| same_account(m, &name)) => Ok(Some(name)),
        Some(name) => Err(name),
    }
}

/// `DOMAIN\\name` against `name` or `DOMAIN\\name`, as Windows compares names.
#[cfg(windows)]
fn same_account(me: &str, name: &str) -> bool {
    let bare = |s: &str| {
        s.rsplit_once('\\')
            .map_or(s.to_string(), |(_, n)| n.to_string())
    };
    me.eq_ignore_ascii_case(name) || (!name.contains('\\') && bare(me).eq_ignore_ascii_case(name))
}
