//! `saiife status`: is this project still guarded? Runs the tamper checks
//! of spec §7.5 and exits 1 if any fails, so it can run in scripts and CI.

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

use saiife_agents::claude_path::{self, EnvFinding};
use saiife_agents::config::{self, CONFIG_REL};
use saiife_agents::detect::which;
use saiife_agents::fingerprint::sha256_hex;
use saiife_agents::integrity::{self, Integrity};
use saiife_agents::{lock, Agent, HookBlocker};
use saiife_audit::store::{self, Filter};
use saiife_audit::Record;
use saiife_policy::installed::{read_installed, FileKind, Installed};
use saiife_policy::{load_system, PackInfo};
#[cfg(unix)]
use saiife_system::doctor::system::{unpinned_saiife, SAIIFE_LISTED_UNPINNED};
use saiife_system::layout::{CONFIG, INSTALLED};
use saiife_system::wintrust::Trust;
use saiife_system::Layout;
use saiife_system::{host_for, Host};
use saiifeguard::canon::PathVars;
use saiifeguard::Pack;
use time::OffsetDateTime;

use crate::project::{config_notes, project_packs, project_root};
use crate::text::sanitize;

/// Month files `status` reads at most when looking for each agent's last call.
const SCAN_MONTHS: usize = 12;

/// Directory entries the nested-config scan reads at most.
const SCAN_LIMIT: usize = 20_000;

/// Directories the nested-config scan never enters.
const SCAN_SKIP: [&str; 3] = [".git", "target", "node_modules"];

/// A path as status prints it: sanitized, since directory names (and the
/// paths built from them) are anything anyone can create.
fn shown(path: &Path) -> String {
    sanitize(&saiife_win::display::shown(path))
}

/// The fix for a removed or changed hook or config: `init` in the project
/// status reported on (`project_root`, the same rule `init` uses).
fn restore(root: &Path) -> String {
    format!("run `saiife init` in {} to restore it", shown(root))
}

/// The integrity record of `dir`: `Ok(None)` when there is none, `Err`
/// (the reason) when it cannot be located or read.
fn load_record(dir: &Path) -> Result<Option<Integrity>, String> {
    match integrity::record_path(dir) {
        Ok(Some(p)) => Integrity::load(&p).map_err(|e| e.to_string()),
        Ok(None) => Err("could not determine the data directory".to_string()),
        Err(e) => Err(e.to_string()),
    }
}

/// One failed check: what is wrong, and what to do.
pub(crate) struct Problem {
    pub(crate) what: String,
    pub(crate) fix: String,
}

/// One line when the personal broker answers hello on its own socket
/// (plan 16); nothing otherwise. Never on a locked host.
///
/// Returns the box templates it refused ([`refused_templates`]).
#[cfg(any(unix, windows))]
fn personal_broker_line() -> Vec<String> {
    let client = crate::broker::personal(&|k| std::env::var_os(k))
        .ok()
        .and_then(|t| {
            let deadline = std::time::Instant::now() + Duration::from_millis(500);
            crate::broker::connect(&t, deadline).ok()
        });
    let Some(mut c) = client else {
        return Vec::new();
    };
    outln!("  personal broker: running (not a security boundary)");
    refused_templates(&mut c)
}

#[cfg(not(any(unix, windows)))]
fn personal_broker_line() -> Vec<String> {
    Vec::new()
}

/// The box template files the running daemon refused at its start, one line
/// each, safe to print. None when it has no boxes or does not answer.
#[cfg(any(unix, windows))]
pub(crate) fn refused_templates(c: &mut saiife_ipc::client::Client) -> Vec<String> {
    use serde_json::{Map, Value};
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let Ok(a) = c.call(saiife_ipc::msg::OP_BOX_TEMPLATES, Map::new(), deadline) else {
        return Vec::new();
    };
    let text = |w: &Value, k: &str| sanitize(w.get(k).and_then(Value::as_str).unwrap_or(""));
    a.get("warnings")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .map(|w| {
            format!(
                "box template refused: {}: {}. No box starts from it until it is fixed and the daemon restarted",
                text(w, "file"),
                text(w, "reason")
            )
        })
        .collect()
}

/// The `[guard]` keys of the personal broker's config that the developer hook
/// does not use, whether or not the broker runs. A config that does not load
/// is the broker's to report.
fn personal_config_notes() {
    let Some(config) = crate::dev_ask::config_path() else {
        return;
    };
    let (Ok(l), Ok(Some(raw))) = (
        load_system(&config),
        saiife_policy::read_config_table(&config),
    ) else {
        return;
    };
    for w in saiife_daemon::personal::unused_guard_keys(&l.config, &raw) {
        outln!("  note: {}", sanitize(&w));
    }
}

/// Refused box templates, already printed, count as one failed check.
fn templates_problem(refused: &[String]) -> Option<Problem> {
    (!refused.is_empty()).then(|| Problem {
        what: "the box template warning above.".into(),
        fix: String::new(),
    })
}

/// `system_root`: the hidden `--root` (tests); the real `/` otherwise.
pub fn run(builtin: &[Pack], system_root: Option<PathBuf>) -> ExitCode {
    let Ok(cwd) = std::env::current_dir() else {
        eprintln!("saiife: cannot read the current directory");
        return ExitCode::from(2);
    };
    let root = project_root(&cwd);
    outln!("saiife status for {}", shown(&root));
    let layout = system_root
        .map(Layout::under)
        .unwrap_or_else(Layout::system);
    let locked = locked_block(&layout, builtin);
    let is_locked = locked.is_some();
    let mut bad_config = false;
    let mut bad_templates = locked
        .as_ref()
        .map(|l| l.refused_templates.clone())
        .unwrap_or_default();
    if !is_locked {
        bad_templates = personal_broker_line();
        personal_config_notes();
        // Locked mode refuses such a config above; the project hook reads it
        // in developer mode too.
        if let Some(p) = crate::system_view::config_problem(&layout.at(CONFIG)) {
            bad_config = p.closed;
            outln!("  WARNING: {}", sanitize(&p.text));
        }
    }
    for t in &bad_templates {
        outln!("  WARNING: {t}");
    }
    let locked_failed = locked.as_ref().is_some_and(|l| l.failed);
    // Agents with a managed hook need no project hook (spec §7 `init`).
    let managed = locked.map(|l| l.managed).unwrap_or_default();

    let record = match load_record(&root) {
        Ok(Some(r)) => r,
        Ok(None) if !managed.is_empty() => {
            outln!(
                "\n  project hooks: none (`saiife init` was not run here); the managed hooks guard {}",
                managed.join(", ")
            );
            // The managed hooks still read this project's packs and the
            // nearest nested config: check them as for a hooked project.
            let mut problems = Vec::new();
            let mut notes = Vec::new();
            check_project_packs(
                &root,
                builtin,
                &layout,
                is_locked,
                &mut problems,
                &mut notes,
            );
            check_nested_configs(&root, &mut problems, &mut notes);
            for n in &notes {
                outln!("\nNote: {n}");
            }
            for p in &problems {
                if p.fix.is_empty() {
                    outln!("\nWARNING: {}", p.what);
                } else {
                    outln!("\nWARNING: {}\n  Fix: {}", p.what, p.fix);
                }
            }
            problems.extend(templates_problem(&bad_templates));
            return if locked_failed || !problems.is_empty() {
                if locked_failed {
                    outln!("\nLocked mode check(s) failed.");
                }
                if !problems.is_empty() {
                    outln!("{} check(s) failed.", problems.len());
                }
                ExitCode::from(1)
            } else {
                outln!("\nAll checks passed.");
                ExitCode::SUCCESS
            };
        }
        Ok(None) => {
            outln!(
                "\nWARNING: saiife is not set up for this project on this machine \
                 (no integrity record).\n  Fix: run `saiife init` in {}",
                shown(&root)
            );
            return ExitCode::from(1);
        }
        Err(e) => {
            outln!("\nWARNING: the integrity record cannot be read: {e}\n  Fix: run `saiife init` to write a new one");
            return ExitCode::from(1);
        }
    };

    let mut problems = Vec::new();
    let mut notes = Vec::new();
    // Only a hooked agent can have a last call to look for.
    let hooked: Vec<&str> = record
        .hooks
        .iter()
        .filter(|(_, h)| h.error.is_none())
        .map(|(a, _)| a.as_str())
        .collect();
    let (last_calls, scan) = last_calls(&root, &hooked, &mut problems, &mut notes);
    let home = saiife_win::profile::home_dir();

    for agent in Agent::ALL {
        let rel = agent.config_rel();
        let found = agent.entries(&root);
        let Some(rec) = record.hooks.get(agent.name()) else {
            if found.is_ok_and(|f| !f.is_empty()) {
                problems.push(Problem {
                    what: format!(
                        "{rel} has a saiife hook for {} that `saiife init` did not record.",
                        agent.label()
                    ),
                    fix: "run `saiife init` to record it".into(),
                });
            } else {
                outln!("  {:<7} not set up", agent.name());
            }
            continue;
        };
        if let (Some(e), true) = (&rec.error, rec.off_failed) {
            if let Some(target) = &rec.off_outside {
                problems.push(if rec.init_failed {
                    Problem {
                        what: format!(
                            "{rel} is a symlink to {target}, outside the project, so `saiife init --off` did not change it. The earlier `saiife init` for {} failed, so the saiife hook may still be in place.",
                            agent.label()
                        ),
                        fix: format!(
                            "check {target} by hand and remove the saiife hook entry (the `saiife check` command) if it is there"
                        ),
                    }
                } else {
                    Problem {
                        what: format!(
                            "{rel} is a symlink to {target}, outside the project, so `saiife init --off` did not change it and the saiife hook is still in place."
                        ),
                        fix: format!(
                            "remove the saiife hook entry (the `saiife check` command) from {target} by hand"
                        ),
                    }
                });
                continue;
            }
            problems.push(Problem {
                what: format!(
                    "`saiife init --off` could not remove its hook from {rel}: {e}. Fix the file's permissions and run `saiife init --off` again."
                ),
                fix: String::new(),
            });
            continue;
        }
        if let Some(e) = &rec.error {
            problems.push(Problem {
                what: format!("`saiife init` could not set up {}: {e}", agent.label()),
                fix: format!("repair {rel}, then run `saiife init`"),
            });
            continue;
        }
        match found {
            Err(e) => problems.push(Problem {
                what: format!("{} cannot be checked: {e}", agent.label()),
                fix: format!("repair {rel}, then {}", restore(&root)),
            }),
            Ok(f) if f.contains(&rec.sha256) && rec.sha256 != agent.expected_entry() => {
                if agent == Agent::Claude
                    && saiife_agents::claude::project_matcher(&root)
                        .is_some_and(|m| saiife_agents::claude::matcher_is_outdated(&m))
                {
                    problems.push(Problem {
                        what: format!(
                            "The saiife hook for {} in {rel}: hook matcher predates the PowerShell tool; run saiife init to update",
                            agent.label()
                        ),
                        fix: String::new(),
                    });
                    continue;
                }
                // Where the hook never waits, the general line below is right.
                if crate::check::PLATFORM_MAY_WAIT
                    && agent == Agent::Claude
                    && claude_cannot_wait(saiife_agents::claude::project_command(&root).as_deref())
                {
                    problems.push(Problem {
                        what: cannot_wait_text(rel),
                        fix: String::new(),
                    });
                    continue;
                }
                problems.push(Problem {
                    what: format!(
                        "The saiife hook for {} in {rel} was written by an older saiife and does not cover every tool this version guards.",
                        agent.label()
                    ),
                    fix: "run `saiife init` to update it".into(),
                })
            }
            Ok(f) if f.contains(&rec.sha256) => {
                let last = last_calls
                    .iter()
                    .filter(|r| r.agent == agent.name())
                    .filter_map(Record::timestamp)
                    .max();
                outln!(
                    "  {:<7} hooked   {rel:<22} last hook call: {}",
                    agent.name(),
                    last.map(ago).unwrap_or_else(|| match scan {
                        Scan::Unreadable => "unknown (audit log could not be read)".into(),
                        Scan::CutShort => format!("no call in the last {SCAN_MONTHS} months"),
                        Scan::Complete => "no call yet".into(),
                    })
                );
                if agent == Agent::Claude {
                    check_after_run(&root, &record, &mut problems, &mut notes);
                    check_path_check(&root, &record, &mut problems, &mut notes);
                }
            }
            Ok(f) if f.is_empty() => problems.push(Problem {
                what: format!(
                    "The saiife hook for {} was removed from {rel}.",
                    agent.label()
                ),
                fix: restore(&root),
            }),
            Ok(_) => problems.push(Problem {
                what: format!(
                    "The saiife hook for {} in {rel} was changed.",
                    agent.label()
                ),
                fix: restore(&root),
            }),
        }
        for b in agent.blockers(&root, home.as_deref()) {
            problems.push(blocker_problem(agent, &b));
        }
    }

    #[cfg(unix)]
    {
        use crate::claude_blocking_cmd::StatusLine;
        match crate::claude_blocking_cmd::status(&root, &record) {
            None => {}
            Some(StatusLine::Blocks) => outln!(
                "  {:<7} blocks tool calls when saiife cannot start, crashes or times out ({})",
                "claude",
                saiife_agents::claude_blocking::LOCAL_REL
            ),
            Some(StatusLine::Note(n)) => notes.push(sanitize(&n)),
            Some(StatusLine::Problem(what, fix)) => problems.push(Problem {
                what: sanitize(&what),
                fix,
            }),
        }
    }

    // A hook `init --off` could not remove may still guard; otherwise no
    // successful hook means nothing is protected, failed entries or not.
    if managed.is_empty()
        && !record
            .hooks
            .values()
            .any(|h| h.error.is_none() || h.off_failed)
    {
        problems.push(Problem {
            what: "no agent is hooked in this project, so saiife guards nothing here.".into(),
            fix: "run `saiife init --agent <claude|codex|gemini>`".into(),
        });
    }
    problems.extend(config_drift(
        &root,
        &record.config_sha256,
        CONFIG_REL,
        "`saiife init`",
        restore(&root),
    ));
    check_project_packs(
        &root,
        builtin,
        &layout,
        is_locked,
        &mut problems,
        &mut notes,
    );
    check_nested_configs(&root, &mut problems, &mut notes);
    check_binary(&record, &mut problems);

    if !notes.is_empty() {
        outln!();
        for n in &notes {
            outln!("Note: {n}");
        }
    }
    for p in &problems {
        if p.fix.is_empty() {
            outln!("\nWARNING: {}", p.what);
        } else {
            outln!("\nWARNING: {}\n  Fix: {}", p.what, p.fix);
        }
    }
    if managed.is_empty() {
        outln!(
            "\nsaiife v1 catches mistakes and makes a switched-off guard visible; it cannot stop a \
             determined agent running as your user."
        );
    }
    problems.extend(templates_problem(&bad_templates));
    if bad_config {
        problems.push(Problem {
            what: "the system config warning above.".into(),
            fix: String::new(),
        });
    }
    if locked_failed {
        problems.push(Problem {
            what: "the locked mode checks above failed.".into(),
            fix: String::new(),
        });
    }
    if problems.is_empty() {
        outln!("All checks passed.");
        ExitCode::SUCCESS
    } else {
        outln!("{} check(s) failed.", problems.len());
        ExitCode::from(1)
    }
}

/// The check after a failed call (`PostToolUseFailure`) in the personal file,
/// and a Claude Code on `PATH` older than the event (a downgrade since
/// `init`): it ignores that whole file, the blocking entry with it. A failed
/// check; an unknown version says nothing.
fn failure_entry_too_new(root: &Path, problems: &mut Vec<Problem>) {
    use saiife_agents::claude::{after_failure_entries, FAILURE_MIN_VERSION};
    use saiife_agents::claude_blocking::LOCAL_REL;
    if !after_failure_entries(root).is_ok_and(|f| !f.is_empty()) {
        return;
    }
    let Some(v) = claude_version() else {
        return;
    };
    if v < FAILURE_MIN_VERSION {
        problems.push(Problem {
            what: format!(
                "Claude Code {v} does not know the PostToolUseFailure hook in {LOCAL_REL}, so it ignores every hook in that file, saiife's blocking entry too (it needs {FAILURE_MIN_VERSION} or later)."
            ),
            fix: format!("run `saiife init` again in {}", shown(root)),
        });
    }
}

/// The version of the Claude Code on `PATH`, when it says one.
fn claude_version() -> Option<saiife_agents::claude_blocking::Version> {
    saiife_agents::detect::which("claude")
        .and_then(|p| version_line(&p))
        .and_then(|l| saiife_agents::claude_blocking::parse_version_output(&l))
}

/// The check after a failed call, in the personal settings file. Once `init`
/// wrote it (the record has its fingerprint), missing, changed or unreadable
/// is a failed check, as for the check after the run. A record from before
/// this entry, with a Claude Code that knows the event: a note.
fn check_after_failure(
    root: &Path,
    record: &Integrity,
    problems: &mut Vec<Problem>,
    notes: &mut Vec<String>,
) {
    use saiife_agents::claude::{after_failure_entries, FAILURE_MIN_VERSION};
    use saiife_agents::claude_blocking::LOCAL_REL;
    let Some(want) = &record.claude_after_failure else {
        if record.claude_after_run.is_some()
            && claude_version().is_some_and(|v| v >= FAILURE_MIN_VERSION)
        {
            notes.push(format!(
                "saiife can also check a Claude Code call that failed. To switch it on, run `saiife init` in {}",
                shown(root)
            ));
        }
        return;
    };
    let word = match after_failure_entries(root) {
        Ok(f) if f.contains(want) => return,
        Ok(f) if f.is_empty() => "was removed from",
        Ok(_) => "was changed in",
        Err(_) => "cannot be read in",
    };
    problems.push(Problem {
        what: format!(
            "The saiife hook that checks what Claude Code ran in a call that failed {word} {LOCAL_REL}."
        ),
        fix: format!("run `saiife init` again in {}", shown(root)),
    });
}

/// Claude Code's second entry, the check after the run, in the personal
/// settings file. Once `init` wrote it (the record says so), missing or
/// changed is a failed check, as for the guard hook. Never written here (an
/// older saiife's project, a teammate who has not run `init`): a note.
fn check_after_run(
    root: &Path,
    record: &Integrity,
    problems: &mut Vec<Problem>,
    notes: &mut Vec<String>,
) {
    use saiife_agents::claude::{
        after_run_entries, after_run_expected, shared_after_run_entries, SETTINGS_REL,
    };
    use saiife_agents::claude_blocking::LOCAL_REL;
    failure_entry_too_new(root, problems);
    check_after_failure(root, record, problems, notes);
    let found = after_run_entries(root);
    if found
        .as_ref()
        .is_ok_and(|f| f.contains(&after_run_expected()))
    {
        outln!(
            "  {:<7} also checks after each run that the checked command is the one that ran",
            "claude"
        );
        return;
    }
    if record.claude_after_run.is_none() {
        let note = if shared_after_run_entries(root).is_ok_and(|f| !f.is_empty()) {
            format!(
                "The check after each run is in {SETTINGS_REL}, where a teammate's older saiife runs it too. To move it to {LOCAL_REL}, run `saiife init` in {}",
                shown(root)
            )
        } else {
            format!(
                "saiife can also check after each run that Claude Code ran the command saiife checked. To switch it on, run `saiife init` in {}",
                shown(root)
            )
        };
        notes.push(note);
        return;
    }
    let word = match found {
        Ok(f) if f.is_empty() => "was removed from",
        _ => "was changed in",
    };
    problems.push(Problem {
        what: format!("The saiife hook that checks what Claude Code ran {word} {LOCAL_REL}."),
        fix: restore(root),
    });
}

/// What a setting that stops `agent`'s hooks means, and what to do.
pub(crate) fn blocker_problem(agent: Agent, b: &HookBlocker) -> Problem {
    if let Some(e) = &b.error {
        return Problem {
            what: format!(
                "{} cannot be read, so saiife cannot tell whether it switches off {}'s hooks: {e}",
                shown(&b.path),
                agent.label()
            ),
            fix: if b.managed {
                format!(
                    "ask your administrator to make {} (managed settings) a readable {}",
                    shown(&b.path),
                    if agent == Agent::Codex {
                        "TOML file"
                    } else {
                        "JSON object"
                    }
                )
            } else {
                "make it readable so saiife can check it".into()
            },
        };
    }
    Problem {
        what: format!(
            "{} sets {}, which stops {}'s hooks: saiife does not run there.",
            shown(&b.path),
            b.setting,
            agent.label()
        ),
        fix: if b.managed {
            format!(
                "ask your administrator: {} (managed settings) stops hooks on this machine",
                b.setting
            )
        } else {
            format!("remove `{}` from {}", b.setting, shown(&b.path))
        },
    }
}

/// Why init writes no path check for a saiife whose path a shell could misread.
pub(crate) const UNNAMEABLE: &str = "the path of this saiife has a space or a special character, so nothing checks which saiife Claude Code's PATH finds; install saiife in a folder with a plain name";

/// The path check blocks every call while this is so.
pub(crate) fn data_in_project(root: &Path) -> Option<Problem> {
    let dir = crate::path_check::data_in_project(root)?;
    Some(Problem {
        what: format!(
            "saiife's data folder {} is in this project, where the project can change it, so Claude Code's calls are blocked.",
            shown(&dir)
        ),
        fix: format!(
            "set SAIIFE_DATA_DIR (or HOME, XDG_DATA_HOME) to a folder outside the project, then run `saiife init` in {}",
            shown(root)
        ),
    })
}

/// What Claude Code's settings for `root` set that saiife's hook does not survive.
pub(crate) fn env_findings(root: &Path) -> Vec<EnvFinding> {
    let config_dir = std::env::var_os("CLAUDE_CONFIG_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let home = saiife_win::profile::home_dir();
    let mut found = claude_path::env_findings(root, home.as_deref(), config_dir.as_deref());
    // A file that cannot be read is reported once.
    let reported = Agent::Claude.blockers(root, home.as_deref());
    found.retain(|f| {
        f.error.is_none()
            || !reported
                .iter()
                .any(|b| b.error.is_some() && b.path == f.path)
    });
    found
}

pub(crate) fn env_what(f: &EnvFinding) -> String {
    if let Some(e) = &f.error {
        return format!(
            "{} cannot be read, so saiife cannot tell what it sets for Claude Code's hooks: {}",
            shown(&f.path),
            sanitize(e)
        );
    }
    format!(
        "{} sets {} (under \"env\") for every program Claude Code starts, so its hooks may run another program than this saiife, or saiife may not find its files: do not count on the guard here.",
        shown(&f.path),
        sanitize(&f.name)
    )
}

pub(crate) fn env_fix(f: &EnvFinding) -> String {
    if f.error.is_some() {
        return "make it a readable JSON object (no comments), or remove it".into();
    }
    format!(
        "remove {} from \"env\" in {}, unless you know why it is there; then start Claude Code again",
        sanitize(&f.name),
        shown(&f.path)
    )
}

/// Claude Code's path check ([`saiife_agents::claude_path`]). Missing or changed
/// is a failed check, also in a project that an older saiife set up: without it
/// nothing notices another `saiife` in front on `PATH`. Where it cannot be
/// written, a note says so.
fn check_path_check(
    root: &Path,
    record: &Integrity,
    problems: &mut Vec<Problem>,
    notes: &mut Vec<String>,
) {
    use saiife_agents::claude_blocking::{place, LOCAL_REL};
    problems.extend(data_in_project(root));
    for f in env_findings(root) {
        problems.push(Problem {
            what: env_what(&f),
            fix: env_fix(&f),
        });
    }
    let Some(rec) = &record.claude_path_check else {
        let home = saiife_win::profile::home_dir();
        if let Err(skip) = place(root, home.as_deref()) {
            notes.push(sanitize(&format!(
                "Claude Code runs the first saiife on its PATH, and nothing checks here that it is this one: {}",
                skip.why()
            )));
        } else if claude_path::this_saiife()
            .and_then(|p| claude_path::command(&p))
            .is_none()
        {
            notes.push(UNNAMEABLE.to_string());
        } else {
            problems.push(Problem {
                what: "Claude Code runs the first saiife on its PATH, and nothing checks here that it is this one.".into(),
                fix: format!("run `saiife init` in {} to add the check", shown(root)),
            });
        }
        return;
    };
    let word = match claude_path::entries(root) {
        Ok(f) if f == [rec.sha256.clone()] => {
            if !Path::new(&rec.saiife).is_file() {
                problems.push(Problem {
                    what: format!(
                        "{} is gone, so nothing checks which saiife Claude Code's PATH finds.",
                        shown(Path::new(&rec.saiife))
                    ),
                    fix: format!("if you moved saiife, run `saiife init` in {}", shown(root)),
                });
            }
            return;
        }
        Ok(f) if f.is_empty() => "was removed from",
        Ok(_) => "was changed in",
        Err(_) => "cannot be read in",
    };
    problems.push(Problem {
        what: format!("The saiife hook that checks which saiife PATH finds {word} {LOCAL_REL}."),
        fix: restore(root),
    });
}

/// How far `last_calls` got through the audit log.
#[derive(Clone, Copy)]
enum Scan {
    /// Every month file was read: no record means no call yet.
    Complete,
    /// Older month files were left unread (`ReadResult::cut_short`).
    CutShort,
    /// The audit dir could not be determined or listed.
    Unreadable,
}

/// Audit records of this project (by its literal and canonical path).
/// An unreadable audit trail is a failed check (spec §1.2 rule 5).
fn last_calls(
    root: &Path,
    hooked: &[&str],
    problems: &mut Vec<Problem>,
    notes: &mut Vec<String>,
) -> (Vec<Record>, Scan) {
    let Some(dir) = store::default_dir() else {
        problems.push(Problem {
            what: "the audit directory cannot be determined, so no decision is recorded".into(),
            fix: format!("set {}", store::DIR_ENV),
        });
        return (Vec::new(), Scan::Unreadable);
    };
    let canonical_root = integrity::canonical_project(root).ok();
    let mut roots = vec![root.display().to_string()];
    if let Some(c) = &canonical_root {
        roots.push(c.display().to_string());
    }
    let filters: Vec<Filter> = roots
        .into_iter()
        .map(|p| Filter {
            project: Some(p),
            ..Default::default()
        })
        .collect();
    // An agent may report its cwd through a symlink to the project: compare
    // each distinct recorded path canonicalized too (once per path). A path
    // that no longer exists, or a relative one (it would resolve against
    // status's own cwd), is only compared literally.
    let mut canonical: HashMap<String, Option<PathBuf>> = HashMap::new();
    let mut is_ours = |r: &Record| {
        if filters.iter().any(|f| f.matches(r)) {
            return true;
        }
        let Some(croot) = &canonical_root else {
            return false;
        };
        canonical
            .entry(r.project.clone())
            .or_insert_with(|| {
                Path::new(&r.project)
                    .is_absolute()
                    .then(|| std::fs::canonicalize(&r.project).ok())
                    .flatten()
            })
            .as_ref()
            .is_some_and(|p| p.starts_with(croot))
    };
    // Newest month files first; stop once every hooked agent has a call.
    let mut missing: Vec<&str> = hooked.to_vec();
    let all = store::read_recent(&dir, SCAN_MONTHS, |r| {
        if missing.is_empty() {
            return false;
        }
        if is_ours(r) {
            missing.retain(|a| *a != r.agent);
        }
        !missing.is_empty()
    });
    if let Some(e) = &all.dir_error {
        problems.push(Problem {
            what: format!("the audit log at {} cannot be read: {e}", shown(&dir)),
            fix: "make the directory readable by your user again".into(),
        });
    }
    if all.unreadable_files > 0 {
        problems.push(Problem {
            what: format!(
                "{} file(s) in the audit log at {} are not regular files or cannot be read",
                all.unreadable_files,
                shown(&dir)
            ),
            fix: "check the audit directory for files you did not create".into(),
        });
    }
    if all.skipped_lines > 0 {
        notes.push(format!(
            "{} unreadable audit line(s) skipped (a crash mid-write, or a hand edit)",
            all.skipped_lines
        ));
    }
    let scan = if all.dir_error.is_some() {
        Scan::Unreadable
    } else if all.cut_short {
        Scan::CutShort
    } else {
        Scan::Complete
    };
    let ours = all.records.iter().filter(|r| is_ours(r)).collect();
    let ours = saiife_audit::one_per_call(ours);
    (ours.into_iter().cloned().collect(), scan)
}

/// Compare the config in `dir` with the hash `init` recorded. `shown` is
/// the config path as printed, `init` the init command to suggest (both
/// already safe to print), `restore_fix` the fix for a removed config.
fn config_drift(
    dir: &Path,
    recorded: &str,
    shown: &str,
    init: &str,
    restore_fix: String,
) -> Option<Problem> {
    match config::read_config_bytes(dir) {
        Ok(None) => Some(Problem {
            what: format!("{shown} was removed."),
            fix: restore_fix,
        }),
        Err(e) => Some(Problem {
            what: format!("{shown} cannot be read: {}", sanitize(&e.to_string())),
            fix: "make it readable so saiife can check it".into(),
        }),
        Ok(Some(bytes)) if sha256_hex(&bytes) != recorded => Some(Problem {
            what: format!("{shown} was changed since `saiife init`."),
            fix: format!(
                "if you made this change, run {init} to record it; otherwise restore the file and run {init}"
            ),
        }),
        Ok(_) => None,
    }
}

/// The project's packs: unknown ids are problems; the packs line and the
/// rules whose variables are unbound are printed. What else in the config
/// does nothing is a note.
fn check_project_packs(
    root: &Path,
    builtin: &[Pack],
    layout: &Layout,
    locked: bool,
    problems: &mut Vec<Problem>,
    notes: &mut Vec<String>,
) {
    let project = project_packs(root, builtin);
    if let Some(dir) = &project.used {
        notes.extend(config_notes(dir, locked).all());
    }
    for w in project.warnings {
        problems.push(Problem {
            what: w,
            fix: format!("fix {CONFIG_REL} (`saiife packs` lists the pack ids)"),
        });
    }
    let active: Vec<Pack> = builtin
        .iter()
        .filter(|p| p.default_on || project.enabled.contains(&p.id))
        .cloned()
        .collect();
    let ids: Vec<&str> = active.iter().map(|p| p.id.as_str()).collect();
    outln!("{}", packs_line(root, project.used.as_deref(), &ids));
    let vars = crate::paths::path_vars(Some(root), Some(root));
    out!("{}", inactive_lines(&active, &vars));
    for n in rules_notes(layout) {
        outln!("{n}");
    }
}

/// One note per imported rules file that changed or is gone (plan 33): for
/// each user pack in the personal dir, and in the locked dir when it can be
/// read. A note never changes the exit code. Everything printed from a pack
/// goes through the shared sanitizer.
fn rules_notes(layout: &Layout) -> Vec<String> {
    use crate::rules_cmd::extract::clean;
    use crate::rules_cmd::list::{source_state, SourceState};
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(t) = crate::broker::personal(&|k| std::env::var_os(k)) {
        dirs.push(crate::rules_cmd::store::packs_dir(&t));
    }
    if let Some(parent) = layout.at(CONFIG).parent() {
        dirs.push(parent.join("policy.d").join(saiife_policy::USER_PACKS_DIR));
    }
    let mut notes = Vec::new();
    for dir in dirs {
        let Ok(files) = saiife_policy::userpacks::read_user_packs(&dir, &mut Vec::new()) else {
            continue;
        };
        for f in files {
            let Ok(v) = saiifeguard::userpack::view(&f.text) else {
                continue;
            };
            let Some(i) = &v.import else { continue };
            let name = Path::new(&i.file)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| i.file.clone());
            let (file, id) = (clean(&name), clean(&v.id));
            match source_state(i) {
                SourceState::Same => {}
                SourceState::Changed => notes.push(format!(
                    "rules: {file} changed since it was imported ({id}); run saiife rules sync"
                )),
                SourceState::Gone => notes.push(format!(
                    "rules: {file} is gone; its rules stay in force ({id})"
                )),
            }
        }
    }
    notes
}

/// `SCAN_LIMIT`; debug builds (tests) may lower it with `SAIIFE_SCAN_LIMIT`.
fn scan_limit() -> usize {
    #[cfg(debug_assertions)]
    if let Some(n) = std::env::var("SAIIFE_SCAN_LIMIT")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        return n;
    }
    SCAN_LIMIT
}

/// Check `.saiife/` directories below `root`: the hook's own lookup takes
/// the nearest config, so hooks run under a nested one ignore this
/// project's. A config `saiife init` did not set up (no integrity record)
/// fails; one with a record is held to its recorded hash like the project's
/// own (changed, removed, or a record that cannot be read all fail). Paths
/// are directory names anyone can create, so they are printed sanitized.
fn check_nested_configs(root: &Path, problems: &mut Vec<Problem>, notes: &mut Vec<String>) {
    let limit = scan_limit();
    let scan = nested_configs(root, limit);
    for dir in scan.found {
        let abs = root.join(&dir);
        let rel = sanitize(&relative_text(&dir.display().to_string(), cfg!(windows)));
        match load_record(&abs) {
            Ok(Some(record)) => problems.extend(config_drift(
                &abs,
                &record.config_sha256,
                &format!("{rel}/{CONFIG_REL}"),
                &format!("`saiife init` in {rel}"),
                format!("run `saiife init` in {rel} to restore it"),
            )),
            // A stray `.saiife/` without a config or a record is harmless.
            Ok(None) if !config::has_config(&abs) => {}
            Ok(None) if config::load(&abs).is_err() => problems.push(Problem {
                what: format!(
                    "{rel}/{CONFIG_REL} is not usable; hooks run in {rel} that fail closed block every call they judge, the others use the config above it."
                ),
                fix: "delete or repair it".into(),
            }),
            Ok(None) => problems.push(Problem {
                what: format!(
                    "{rel}/{CONFIG_REL} is a separate saiife config that was not set up with saiife init; hooks run in {rel} use it instead of this project's config."
                ),
                fix: format!("delete it, or run saiife init in {rel}"),
            }),
            Err(e) => problems.push(Problem {
                what: format!(
                    "the integrity record for {rel} cannot be read, so {rel}/{CONFIG_REL} cannot be checked: {}",
                    sanitize(&e)
                ),
                fix: format!("run `saiife init` in {rel} to restore it"),
            }),
        }
    }
    if scan.cut_short {
        notes.push(format!("nested-config scan stopped after {limit} entries"));
    }
}

/// A directory below the project as status prints it, with the `/` every other
/// path in these messages has (`sub/.saiife/config.toml`). On Windows that is a
/// separator it can print without changing what it names; on Linux and macOS a
/// backslash is part of the name.
fn relative_text(rel: &str, windows: bool) -> String {
    if windows {
        rel.replace('\\', "/")
    } else {
        rel.to_string()
    }
}

struct NestedScan {
    /// Directories below the root (relative to it) holding a `.saiife/`
    /// directory (with or without a config file in it), or an entry that the
    /// hook takes for a config it cannot use.
    found: Vec<PathBuf>,
    /// The walk stopped at the entry limit.
    cut_short: bool,
}

/// Breadth-first walk of `root`'s subdirectories (sorted, so the output is
/// stable), reading at most `limit` directory entries. Symlinks are never
/// followed, `SCAN_SKIP` directories and unreadable ones are skipped. The
/// root's own config is not nested.
fn nested_configs(root: &Path, limit: usize) -> NestedScan {
    let mut found = Vec::new();
    let mut queue = std::collections::VecDeque::from([PathBuf::new()]);
    let mut seen = 0usize;
    while let Some(rel) = queue.pop_front() {
        let dir = root.join(&rel);
        // Followed like the hook's own lookup (a `.saiife` symlink counts,
        // also one that leads nowhere). A folder nobody may look into holds
        // no hook run either.
        let there = std::fs::symlink_metadata(dir.join(".saiife")).is_ok();
        if !rel.as_os_str().is_empty()
            && there
            && (dir.join(".saiife").is_dir() || config::has_config(&dir))
        {
            found.push(rel.clone());
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut subdirs = Vec::new();
        for e in entries {
            if seen == limit {
                found.sort();
                return NestedScan {
                    found,
                    cut_short: true,
                };
            }
            seen += 1;
            let Ok(e) = e else { continue };
            // `DirEntry::file_type` does not follow symlinks.
            if !e.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let name = e.file_name();
            if SCAN_SKIP.iter().any(|s| name == *s) {
                continue;
            }
            subdirs.push(rel.join(name));
        }
        subdirs.sort();
        queue.extend(subdirs);
    }
    found.sort();
    NestedScan {
        found,
        cut_short: false,
    }
}

/// The `packs …` line. When the config it was read from sits in another
/// directory than the project in the header, the line says where from.
fn packs_line(root: &Path, config_root: Option<&Path>, ids: &[&str]) -> String {
    match config_root {
        Some(dir) if dir != root => format!(
            "  packs (from {}/{CONFIG_REL}): {}",
            shown(dir),
            ids.join(", ")
        ),
        _ => format!("  packs   {}", ids.join(", ")),
    }
}

/// The `inactive here: …` lines under the packs line (empty when every path
/// rule of the active packs has a value on this machine).
fn inactive_lines(active: &[Pack], vars: &PathVars) -> String {
    crate::packs_cmd::inactive_summary(active, vars)
}

/// The `saiife` on PATH must be the binary that ran `init` (path + version).
fn check_binary(record: &Integrity, problems: &mut Vec<Problem>) {
    let fix =
        "if you moved, upgraded or reinstalled saiife yourself, run `saiife init` to record it";
    let Some(on_path) = which("saiife") else {
        problems.push(Problem {
            what: "`saiife` is not on PATH, so the agents cannot run the hook.".into(),
            fix: "put saiife back in a PATH directory, then run `saiife init`".into(),
        });
        return;
    };
    let on_path = std::fs::canonicalize(&on_path).unwrap_or(on_path);
    if on_path.as_path() != Path::new(&record.saiife_path) {
        problems.push(Problem {
            what: format!(
                "the saiife on PATH ({}) is not the one that ran `saiife init` ({}).",
                shown(&on_path),
                shown(Path::new(&record.saiife_path))
            ),
            fix: fix.into(),
        });
        return;
    }
    if let (true, Some(e)) = (record.saiife_sha256.is_empty(), &record.saiife_sha256_error) {
        problems.push(Problem {
            what: format!(
                "`saiife init` could not compute the SHA-256 of the saiife binary ({e}), so a replaced binary cannot be detected."
            ),
            fix: "make the saiife binary readable, then run `saiife init`".into(),
        });
    } else if record.saiife_sha256.is_empty() {
        outln!("  note: this record has no binary hash (made by an older saiife); run `saiife init` to add it");
    } else {
        match std::fs::read(&on_path) {
            Ok(b) if sha256_hex(&b) == record.saiife_sha256 => {}
            Ok(_) => {
                problems.push(Problem {
                    what: format!(
                        "the saiife binary at {} was replaced since `saiife init` (its contents changed).",
                        shown(&on_path)
                    ),
                    fix: fix.into(),
                });
                return;
            }
            Err(e) => {
                problems.push(Problem {
                    what: format!(
                        "the saiife binary at {} cannot be read: {e}",
                        shown(&on_path)
                    ),
                    fix: fix.into(),
                });
                return;
            }
        }
    }
    match binary_version(&on_path) {
        Some(v) if v == record.saiife_version => {
            outln!("  binary  {} ({v})", shown(&on_path));
        }
        Some(v) => problems.push(Problem {
            what: format!(
                "the saiife on PATH is version {v}; `saiife init` ran with {}.",
                record.saiife_version
            ),
            fix: fix.into(),
        }),
        None => problems.push(Problem {
            what: format!("could not read the version of {}.", shown(&on_path)),
            fix: fix.into(),
        }),
    }
}

/// The version after "saiife " in [`version_line`].
fn binary_version(path: &Path) -> Option<String> {
    version_line(path)?
        .trim()
        .strip_prefix("saiife ")
        .map(str::to_string)
}

/// The first line of `<path> --version`. Gives up after 2 s, also when a grandchild keeps the output pipe open: the first line is read
/// on a helper thread (at most 4 KiB) and waited for with a deadline.
pub(crate) fn version_line(path: &Path) -> Option<String> {
    use std::io::{BufRead, BufReader};

    let mut child = Command::new(path)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let r = BufReader::new(stdout.take(4096)).read_line(&mut line);
        let _ = tx.send(r.ok().map(|_| line));
    });
    let got = rx.recv_timeout(Duration::from_secs(2)).ok().flatten();
    let _ = child.kill();
    let _ = child.wait();
    got
}

fn ago(t: OffsetDateTime) -> String {
    let secs = (OffsetDateTime::now_utc() - t).whole_seconds().max(0);
    match secs {
        0..=59 => format!("{secs}s ago"),
        60..=3599 => format!("{}m ago", secs / 60),
        3600..=86_399 => format!("{}h ago", secs / 3600),
        _ => format!("{}d ago", secs / 86_400),
    }
}

// ------------------------------------------------------------ locked mode

/// What the `Locked mode` block found.
struct LockedState {
    /// Something makes every managed hook call fail or the install differ
    /// from its record: status exits 1.
    failed: bool,
    /// Agents whose managed hook replaces the project hook (written and
    /// lockable: [`lock::replaces_project_hook`]).
    managed: Vec<String>,
    /// See [`refused_templates`].
    refused_templates: Vec<String>,
}

/// The `Locked mode` block (spec §7 `status`), printed when
/// `<root>/etc/saiife/installed.toml` exists; `None` otherwise (developer
/// mode). Pending approvals and lockdown come in plan 11.
/// Spec section 10, verbatim.
const WORDING_RULE: &str = "note: the agent never holds a credential for a brokered service; it holds its own model-provider login unless you run a local model";

/// The text an administrator runs to mend an install.
#[cfg(not(windows))]
const INSTALL_FIX: &str = "`sudo saiife system install`";
#[cfg(not(windows))]
const INSTALL_OR_DOCTOR_FIX: &str = "`sudo saiife system install` (or `sudo saiife doctor`)";
#[cfg(windows)]
const INSTALL_FIX: &str = "`saiife system install` from an elevated terminal";
#[cfg(windows)]
const INSTALL_OR_DOCTOR_FIX: &str =
    "`saiife system install` (or `saiife doctor`) from an elevated terminal";

/// The doctor's rule, until doctor runs on Windows (Task 8).
#[cfg(windows)]
const SAIIFE_LISTED_UNPINNED: &str = "MCP server saiife is listed: on Codex and Gemini CLI any server named saiife is allowed, and nothing pins its command";
#[cfg(windows)]
fn unpinned_saiife(agent: &str) -> bool {
    agent != "claude"
}

/// Whether `status` has a locked block to print, and what fails in it. On Windows a record
/// on a tree that is not ours is no install: developer mode, with a warning. On our tree
/// one that fails the DACL check is locked mode, failed.
fn record_gate(trust: Trust, path: &Path) -> Option<Option<String>> {
    match trust {
        Trust::Absent | Trust::Trusted => Some(None),
        Trust::Damaged(why) => Some(Some(why)),
        Trust::NotOurs(why) => {
            let line = crate::win_locked::not_protected(path, &why);
            crate::warn(&format!("{}; ignored", sanitize(&line)));
            None
        }
    }
}

fn locked_block(layout: &Layout, builtin: &[Pack]) -> Option<LockedState> {
    let installed_path = layout.at(INSTALLED);
    // A dangling or symlinked record still means locked mode (and fails).
    std::fs::symlink_metadata(&installed_path).ok()?;
    let damaged = record_gate(
        crate::win_locked::system_file_trust(&installed_path),
        &installed_path,
    )?;
    let mut st = LockedState {
        failed: false,
        managed: Vec::new(),
        refused_templates: Vec::new(),
    };
    outln!("\nLocked mode");
    outln!("  {WORDING_RULE}");
    let read = match damaged {
        Some(why) => Err(crate::win_locked::not_protected(&installed_path, &why)),
        None => read_installed(&installed_path),
    };
    let installed = match read {
        Ok(Some(i)) => {
            outln!(
                "  mode: locked (installed {}, saiife {})",
                sanitize(&i.installed_at),
                sanitize(&i.saiife)
            );
            Some(i)
        }
        Ok(None) => None,
        Err(e) => {
            st.failed = true;
            outln!(
                "  mode: locked (the install record cannot be read: {}); ask your administrator to run {INSTALL_FIX}",
                sanitize(&e)
            );
            None
        }
    };

    let config_path = layout.at(CONFIG);
    let config =
        crate::win_locked::check_trusted(&crate::win_locked::system_file_trust, &config_path)
            .and_then(|()| load_system(&config_path).map_err(|e| e.to_string()))
            .and_then(|l| {
                if l.config.locked {
                    Ok(l)
                } else {
                    Err(format!("{CONFIG}: locked is not true"))
                }
            });
    let host = host_for(layout);
    let daemon = match &host {
        Ok(h) => daemon_status(layout, h.as_ref(), config.as_ref().ok().map(|l| &l.config)),
        Err(e) => Err(e.to_string()),
    };
    match daemon {
        Ok((line, lockdown, pending, mcp, refused)) => {
            st.refused_templates = refused;
            outln!("  daemon: running, {line}");
            outln!("  lockdown: {}", lockdown_line(&lockdown));
            // Spec §7 `status`: the caller's pending approvals, the count
            // and the newest 3 ids.
            if let Some(ids) = pending {
                outln!("  approvals: {}", pending_line(&ids));
            }
            for l in mcp_lines(&mcp) {
                outln!("  {l}");
            }
        }
        Err(e) => {
            st.failed = true;
            outln!(
                "  daemon: not answering ({}): every managed hook call is denied",
                sanitize(&e)
            );
        }
    }
    match &config {
        Ok(l) => {
            let catalog: Vec<PackInfo> = builtin
                .iter()
                .map(|p| PackInfo {
                    id: p.id.clone(),
                    version: p.version,
                    default_on: p.default_on,
                    rules: Vec::new(),
                    sha256: None,
                })
                .collect();
            for (env, hash) in saiife_policy::env_hashes(&l.config, &catalog) {
                match env {
                    None => outln!("  policy: {hash}"),
                    Some(e) => outln!("  policy (env {}): {hash}", sanitize(&e)),
                }
            }
        }
        Err(e) => {
            st.failed = true;
            outln!(
                "  policy: invalid ({}): every managed hook call is denied and nothing is recorded; ask your administrator to correct the file, then run `saiife policy reload`",
                sanitize(e)
            );
        }
    }
    if let Some(i) = &installed {
        for a in &i.agents {
            let wording = Agent::from_name(&a.agent)
                .map(|ag| lock::label(ag).wording())
                .unwrap_or("unknown agent");
            // The same rule as the project hook (`system_view`): only a
            // written, holding managed hook makes the project hook quiet.
            if lock::replaces_project_hook(&a.agent, &a.sha256) {
                outln!("  agent {}: managed hook, {wording}", sanitize(&a.agent));
                st.managed.push(a.agent.clone());
            } else if a.sha256.is_empty() {
                outln!(
                    "  agent {}: managed hook not written (install did not finish); its project hook still judges its calls",
                    sanitize(&a.agent)
                );
            } else {
                outln!(
                    "  agent {}: managed hook, {wording}; its project hook still judges its calls",
                    sanitize(&a.agent)
                );
            }
        }
        for problem in fingerprint_problems(layout, i) {
            st.failed = true;
            outln!(
                "  WARNING: {}\n    Fix: ask your administrator to run {INSTALL_OR_DOCTOR_FIX}",
                sanitize(&problem)
            );
        }
    }
    if let Ok(l) = &config {
        // A listed `saiife` changes nothing on Claude Code (pinned by
        // command there). On Codex and Gemini CLI it allows any server a
        // project or user config registers under that name.
        let unpinned = installed
            .as_ref()
            .is_some_and(|i| i.agents.iter().any(|a| unpinned_saiife(&a.agent)));
        for s in &l.config.guard.mcp.allow_servers {
            if s != "saiife" {
                outln!(
                    "  warning: MCP server {} bypasses saiife: its requests are not brokered or limited",
                    sanitize(s)
                );
            } else if unpinned {
                outln!("  warning: {SAIIFE_LISTED_UNPINNED}");
            }
        }
    }
    Some(st)
}

/// The lockdown flag from the daemon's `status` answer, for one line.
/// `none pending`, or `N pending (#c #b #a)` with the newest 3 ids.
fn pending_line(ids: &[u64]) -> String {
    if ids.is_empty() {
        return "none pending".into();
    }
    let mut newest: Vec<u64> = ids.to_vec();
    newest.sort_unstable_by(|a, b| b.cmp(a));
    let shown: Vec<String> = newest.iter().take(3).map(|i| format!("#{i}")).collect();
    format!("{} pending ({})", ids.len(), shown.join(" "))
}

/// One line per gateway server from the daemon's `mcp` status list:
/// `MCP server <name>: brokered, <state> (<n> tools)`.
fn mcp_lines(mcp: &serde_json::Value) -> Vec<String> {
    let Some(list) = mcp.as_array() else {
        return Vec::new();
    };
    list.iter()
        .map(|s| {
            let text = |k: &str| sanitize(s.get(k).and_then(|v| v.as_str()).unwrap_or("unknown"));
            let tools = s.get("tools").and_then(|v| v.as_u64()).unwrap_or(0);
            format!(
                "MCP server {}: brokered, {} ({tools} tools)",
                text("name"),
                text("state")
            )
        })
        .collect()
}

fn lockdown_line(l: &serde_json::Value) -> String {
    let Some(o) = l.as_object() else {
        return "off".into();
    };
    let s = |k: &str| sanitize(o.get(k).and_then(|v| v.as_str()).unwrap_or(""));
    let uid = o.get("by_uid").and_then(|v| v.as_u64()).unwrap_or(0);
    let reason = s("reason");
    let reason = if reason.is_empty() {
        String::new()
    } else {
        format!(": {reason}")
    };
    format!(
        "ON (scope {}) since {} by uid {uid}{reason}",
        s("scope"),
        s("since")
    )
}

/// `chain <id>, head seq <n>, last checkpoint seq <m>` from the daemon's
/// The daemon's `status` line, its lockdown flag (`null` when off) and the
/// ids of the caller's pending approval requests (`None`: not listed), its
/// MCP servers and the box templates it refused.
type DaemonStatus = (
    String,
    serde_json::Value,
    Option<Vec<u64>>,
    serde_json::Value,
    Vec<String>,
);

/// `status`, its lockdown flag and the caller's pending requests, or why
/// it did not answer.
fn daemon_status(
    layout: &Layout,
    host: &dyn Host,
    cfg: Option<&saiife_policy::SystemConfig>,
) -> Result<DaemonStatus, String> {
    use saiife_ipc::msg::OP_STATUS;
    use serde_json::{Map, Value};
    use std::time::Instant;
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut c = status_client(layout, host, cfg, deadline)?;
    let m = c
        .call(OP_STATUS, Map::new(), deadline)
        .map_err(|e| e.to_string())?;
    // The caller's own pending requests; `None` when they cannot be listed.
    let mut args = Map::new();
    args.insert("states".into(), serde_json::json!(["pending"]));
    args.insert("own".into(), true.into());
    let pending = c
        .call(saiife_ipc::msg::OP_APPROVAL_LIST, args, deadline)
        .ok()
        .and_then(|a| {
            a.get("items")?
                .as_array()?
                .iter()
                .map(|i| i.get("id")?.as_u64())
                .collect::<Option<Vec<u64>>>()
        });
    let refused = refused_templates(&mut c);
    let show = |k: &str| match m.get(k) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => "none".to_string(),
        Some(v) => v.to_string(),
    };
    Ok((
        format!(
            "chain {}, head seq {}, last checkpoint seq {}",
            show("chain"),
            show("head_seq"),
            show("last_checkpoint_seq")
        ),
        m.get("lockdown").cloned().unwrap_or(Value::Null),
        pending,
        m.get("mcp").cloned().unwrap_or(Value::Null),
        refused,
    ))
}

/// The pipe, whatever the config says (W11).
#[cfg(windows)]
fn status_client(
    _layout: &Layout,
    _host: &dyn Host,
    _cfg: Option<&saiife_policy::SystemConfig>,
    deadline: std::time::Instant,
) -> Result<saiife_ipc::client::Client, String> {
    crate::broker::system_client(Path::new(""), 0, deadline).map_err(|e| e.to_string())
}

/// The socket the config names.
#[cfg(not(windows))]
fn status_client(
    layout: &Layout,
    host: &dyn Host,
    cfg: Option<&saiife_policy::SystemConfig>,
    deadline: std::time::Instant,
) -> Result<saiife_ipc::client::Client, String> {
    use saiife_ipc::client::Client;
    use saiife_system::layout::RUN_DIR;
    // The §5.2 (§5.3 on macOS) default lies under the layout's root;
    // any other value is taken as written (as `doctor` does).
    let configured = |value: &Path, default: &str| {
        if value == Path::new(layout.logical(default)) {
            layout.at(default)
        } else {
            value.to_path_buf()
        }
    };
    let (user, dir) = match cfg {
        Some(c) => (
            c.daemon.user.clone(),
            configured(&c.daemon.socket_dir, RUN_DIR),
        ),
        None => (layout.daemon_user().to_string(), layout.at(RUN_DIR)),
    };
    let Some(uid) = host.user(&user).map(|u| u.uid) else {
        return Err("the daemon user that the config names does not exist".to_string());
    };
    Client::connect(&dir, uid, deadline).map_err(|e| e.to_string())
}

/// Installed files whose fingerprint differs from `installed.toml`: the
/// binary, the unit and the managed agent configs. The config is the
/// admin's to edit, and the vault key has no digest on record.
fn fingerprint_problems(layout: &Layout, i: &Installed) -> Vec<String> {
    let mut out = Vec::new();
    let mut check = |listed: &Path, got: Result<Option<String>, String>, want: &str| {
        let shown = listed.display();
        match got {
            Ok(Some(g)) if g == want => {}
            Ok(Some(_)) => out.push(format!("{shown}: changed since install")),
            Ok(None) => out.push(format!("{shown}: missing")),
            Err(e) => out.push(format!("{shown}: cannot be checked: {e}")),
        }
    };
    let file_sha = |listed: &Path| -> Result<Option<String>, String> {
        let at = layout.try_at(listed).map_err(|e| e.to_string())?;
        match std::fs::symlink_metadata(&at) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.to_string()),
            Ok(m) if !m.is_file() => return Err("not a regular file".into()),
            Ok(_) => {}
        }
        std::fs::read(&at)
            .map(|b| Some(sha256_hex(&b)))
            .map_err(|e| e.to_string())
    };
    for f in &i.files {
        if matches!(f.kind, FileKind::Config | FileKind::VaultKey) {
            continue;
        }
        if let Some(want) = &f.sha256 {
            check(&f.path, file_sha(&f.path), want);
        }
    }
    for a in &i.agents {
        let got = if a.whole_file {
            file_sha(&a.path)
        } else {
            layout
                .try_at(&a.path)
                .map_err(|e| e.to_string())
                .and_then(|at| {
                    match a.agent.as_str() {
                        "codex" => saiife_agents::codex::managed_entry(&at),
                        "gemini" => saiife_agents::gemini::managed_entry(&at),
                        other => return Err(format!("unknown managed agent {other:?}")),
                    }
                    .map_err(|e| e.to_string())
                })
        };
        check(&a.path, got, &a.sha256);
    }
    out
}

/// Whether a Claude Code hook `command` lacks the `SAIIFE_HOOK_TIMEOUT=`
/// prefix (an entry written before the phone wait). No command: no.
fn claude_cannot_wait(command: Option<&str>) -> bool {
    command.is_some_and(|c| !c.starts_with("SAIIFE_HOOK_TIMEOUT="))
}

/// The line for a Claude Code hook in `rel` that cannot wait.
fn cannot_wait_text(rel: &str) -> String {
    format!("The saiife hook for Claude Code in {rel} cannot wait for a phone approval yet; run saiife init to update")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_nested_directory_prints_with_the_separator_of_the_messages() {
        assert_eq!(relative_text(r"sub\deep", true), "sub/deep");
        assert_eq!(relative_text("sub/deep", true), "sub/deep");
        // On Linux and macOS a backslash is part of the name.
        assert_eq!(relative_text(r"sub\deep", false), r"sub\deep");
    }

    #[test]
    fn status_prints_gateway_line() {
        let mcp = serde_json::json!([
            {"name":"fs","state":"running","tools":3,"since":"t","last_error":null},
            {"name":"bad\u{1b}[31m","state":"failed","tools":0,"since":"t","last_error":"x"}
        ]);
        let lines = mcp_lines(&mcp);
        assert_eq!(lines[0], "MCP server fs: brokered, running (3 tools)");
        assert!(!lines[1].contains('\u{1b}'), "{lines:?}");
        assert!(mcp_lines(&serde_json::Value::Null).is_empty());
    }

    /// A Claude Code entry without the timeout prefix (written by an older
    /// saiife) gets its own line (printed on Linux only).
    #[test]
    fn an_old_claude_entry_cannot_wait() {
        assert!(claude_cannot_wait(Some(
            "saiife check --hook-exit --agent claude"
        )));
        assert!(!claude_cannot_wait(Some(
            "SAIIFE_HOOK_TIMEOUT=150 saiife check --hook-exit --agent claude"
        )));
        assert!(!claude_cannot_wait(None));
        assert_eq!(
            cannot_wait_text(".claude/settings.json"),
            "The saiife hook for Claude Code in .claude/settings.json cannot wait for a phone approval yet; run saiife init to update"
        );
    }

    #[test]
    fn pending_line_counts_and_shows_the_newest_three() {
        assert_eq!(pending_line(&[]), "none pending");
        assert_eq!(pending_line(&[7]), "1 pending (#7)");
        assert_eq!(pending_line(&[3, 9, 4, 12]), "4 pending (#12 #9 #4)");
    }

    #[test]
    fn inactive_lines_name_the_unbound_variable_and_its_packs() {
        let (packs, _) = saiifeguard::builtins::builtin_packs();
        let active: Vec<Pack> = packs.into_iter().filter(|p| p.default_on).collect();
        // A Windows host calls `/home/u` relative, so the value would not bind.
        let abs = |p: &str| {
            if cfg!(windows) {
                format!("C:{p}")
            } else {
                p.to_string()
            }
        };
        let bound = PathVars::new()
            .with_var("HOME", abs("/home/u"))
            .with_var("PROJECT", abs("/home/u/app"))
            .with_var("SAIIFE_DATA_DIR", abs("/home/u/.local/share/saiife"))
            .with_var("CLAUDE_CONFIG_DIR", abs("/home/u/.claude"))
            .with_var("CODEX_HOME", abs("/home/u/.codex"))
            .with_var("SAIIFE_BIN", abs("/usr/bin/saiife"))
            .with_var("SAIIFE_SHADOW", abs("/usr/local/bin/saiife"))
            .with_var("XDG_CONFIG_HOME", abs("/home/u/.config"));
        let text = inactive_lines(&active, &bound);
        assert!(
            text.starts_with("inactive here: $SAIIFE_AUDIT_DIR is not set: "),
            "{text}"
        );
        assert!(text.contains("core.self"), "{text}");
        let all = bound.with_var("SAIIFE_AUDIT_DIR", abs("/home/u/.local/share/saiife/audit"));
        assert_eq!(inactive_lines(&active, &all), "");
    }
}
