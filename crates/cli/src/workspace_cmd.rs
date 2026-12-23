//! `saiife workspace pair | devices | revoke | hub release | serve |
//! activity` (plan 29, Task 5; T-R1): the machine side of the Workspace link. `pair`, `devices`,
//! `revoke` and `hub release` call the daemon's control-socket ops
//! (`workspace.*`); `serve` runs
//! `saiife-link`, the user-process half between a browser or phone and the
//! daemon's `link.sock`. Unix only: on Windows the command says so and
//! exits 5. Exit codes as `lockdown`: 0 ok, 2 refused or cancelled, 5 the
//! daemon cannot be reached (or this system has no Workspace link).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Subcommand;

/// The default port of the localhost UI.
const DEFAULT_PORT: u16 = 47810;

#[derive(Subcommand)]
pub enum WorkspaceAction {
    /// Pair a browser or a phone with this machine (shows a QR code and a
    /// link). Say which page pairs: --local or --hosted.
    Pair {
        /// A note on this pairing offer, written to its audit record.
        #[arg(long)]
        label: Option<String>,
        /// Pair the localhost page (`saiife workspace serve` running here).
        #[arg(long, conflicts_with = "hosted")]
        local: bool,
        /// Pair the hosted page, workspace.saiife.com. It reaches this machine
        /// only through the hub: run `saiife workspace serve --hub
        /// wss://relay.hub.saiife.com` here first.
        #[arg(long)]
        hosted: bool,
        /// Say that you expect a phone. It skips no question: you still
        /// confirm the phone, and a browser that answers instead is named.
        #[arg(long)]
        phone: bool,
        /// The port of the localhost UI (with --local).
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
    },
    /// List paired browsers and phones.
    Devices,
    /// Remove a paired browser or phone.
    Revoke {
        /// The device id (`d-…`, as `saiife workspace devices` shows it).
        device: String,
    },
    /// Run the Workspace link: the localhost UI, and the hub if --hub is given.
    Serve {
        /// The port of the localhost UI (127.0.0.1 only).
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
        /// A hub to connect to: a wss:// URL.
        #[arg(long)]
        hub: Option<String>,
    },
    /// This machine's claim on the hub.
    Hub {
        #[command(subcommand)]
        action: HubAction,
    },
    /// Content-free activity counts to your saiife account (a `type = "hub"`
    /// audit target in the machine's config; root on a locked host).
    Activity {
        #[command(subcommand)]
        action: ActivityAction,
    },
    /// Whether Claude Code blocks a tool call when saiife cannot run, once a
    /// phone that can approve commands is paired (on by default). Turn it off
    /// before you uninstall saiife.
    BlockOnFailure {
        #[command(subcommand)]
        action: BlockOnFailure,
    },
}

#[derive(Subcommand, Clone, Copy, PartialEq, Eq, Debug)]
pub enum BlockOnFailure {
    /// Add the entry to your projects' .claude/settings.local.json.
    On,
    /// Remove it from every project, and do not add it again.
    Off {
        /// Do not ask.
        #[arg(long)]
        yes: bool,
    },
    /// Say whether it is on.
    Status,
}

#[derive(Subcommand, Clone, Copy, PartialEq, Eq, Debug)]
pub enum ActivityAction {
    /// Send activity counts (no commands, files or data); only new activity.
    On,
    /// Stop sending activity counts.
    Off,
    /// Say whether activity counts are on, and who owns the activity.
    Status,
}

#[derive(Subcommand)]
pub enum HubAction {
    /// Give up the hub account's claim on this machine (whichever account
    /// holds it), so it can be paired to your account again. The machine key
    /// signs it; `saiife workspace serve --hub` must be connected.
    Release,
}

#[cfg(unix)]
/// The link a browser opens to pair. The offer travels in the URL
/// fragment: a browser never sends a fragment to a server.
pub fn pair_url(local: bool, port: u16, fragment: &str) -> String {
    if local {
        format!("http://localhost:{port}/#pair={fragment}")
    } else {
        format!("https://workspace.saiife.com/#pair={fragment}")
    }
}

#[cfg(unix)]
/// The origin of the hosted Workspace.
const HUB_ORIGIN: &str = "https://workspace.saiife.com";

#[cfg(unix)]
/// Printed before a hosted pairing link: the hosted page reaches the machine only
/// through a running hub link, which `pair` cannot see.
pub const HOSTED_NEEDS_HUB: &str = "This link works only while `saiife workspace serve --hub \
     wss://relay.hub.saiife.com` runs on this machine, and only for a machine your saiife \
     account has claimed.";

#[cfg(unix)]
/// Which page a `pair` is for: `Ok(true)` the localhost page, `Ok(false)` the hosted
/// one. No hub is configured anywhere on the machine (`--hub` is a `serve` flag), so a
/// plain `pair` cannot know whether the hosted page could reach it: it is refused
/// with both choices spelled out, never answered with a link that may lead nowhere.
pub fn page_choice(local: bool, hosted: bool) -> Result<bool, String> {
    match (local, hosted) {
        (true, _) => Ok(true),
        (false, true) => Ok(false),
        (false, false) => Err("say which page pairs: --local for the localhost page \
             (run saiife workspace serve here first), or --hosted for workspace.saiife.com \
             (run saiife workspace serve --hub wss://relay.hub.saiife.com here first)"
            .into()),
    }
}

#[cfg(unix)]
/// What to tell the owner when the hosted Workspace's origin is not in the
/// machine's effective `[workspace] origins` (touches from there would be
/// refused). None when it is there. The daemon's built-in origins stay
/// localhost-only; this only prints the line to add. `pair` prints it before
/// the URL: the pairing's passkey is checked against the origins at
/// pair.finish, so a pairing made before the change has no touches.
pub fn origins_hint(origins: &[String]) -> Option<String> {
    if origins.iter().any(|o| o == HUB_ORIGIN) {
        return None;
    }
    let list: Vec<String> = origins
        .iter()
        .map(String::as_str)
        .chain(std::iter::once(HUB_ORIGIN))
        // TOML string quoting (Rust's Debug quoting is not TOML).
        .map(|o| toml::Value::String(o.to_string()).to_string())
        .collect();
    Some(format!(
        "Touches from workspace.saiife.com need this in the machine's config:\n\
         Add to your [workspace] table:\n\
         origins = [{}]\n\
         Add it, reload the daemon, then run saiife workspace pair --hosted again. \
         A pairing made without it has no touches.",
        list.join(", ")
    ))
}

#[cfg(unix)]
/// The QR code of `url` as terminal text (two modules per character row,
/// with the quiet zone). A URL too long for a QR code gives an empty string.
pub fn qr_text(url: &str) -> String {
    use qrcode::render::unicode::Dense1x2;
    match qrcode::QrCode::new(url.as_bytes()) {
        Ok(code) => code.render::<Dense1x2>().quiet_zone(true).build(),
        Err(_) => String::new(),
    }
}

#[cfg(not(unix))]
pub fn run(_config: Option<PathBuf>, _action: WorkspaceAction) -> ExitCode {
    eprintln!("saiife: the Workspace link is not available on Windows yet");
    ExitCode::from(5)
}

#[cfg(unix)]
pub fn run(config: Option<PathBuf>, action: WorkspaceAction) -> ExitCode {
    imp::run(config, action)
}

#[cfg(unix)]
mod imp {
    use super::{
        origins_hint, page_choice, pair_url, qr_text, ActivityAction, HubAction, WorkspaceAction,
        HOSTED_NEEDS_HUB,
    };
    use crate::activity_cfg::{self, ApplyError};
    use crate::broker::{self, Target};
    use crate::secret_cmd::linux::{call_to, Stop};
    use crate::text::sanitize;
    use saiife_ipc::msg::{
        OP_STATUS, OP_TOUCH_BEGIN, OP_WORKSPACE_DEVICES, OP_WORKSPACE_HUB_RELEASE,
        OP_WORKSPACE_PAIR_BEGIN, OP_WORKSPACE_PAIR_CONFIRM, OP_WORKSPACE_PAIR_STATUS,
        OP_WORKSPACE_REVOKE,
    };
    use saiife_touch::TouchRequest;
    use serde_json::{json, Map, Value};
    use std::io::{BufRead, IsTerminal, Write};
    use std::path::PathBuf;
    use std::process::ExitCode;
    use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    /// A hub pairing was accepted and its claim goes to the hub. The accepter
    /// may be the confirmed activity owner already (one more device).
    pub const CLAIM_PENDING: &str = "This pairing's claim goes to the hub. If this machine \
         has no activity owner yet, you are it once the hub confirms the claim; `saiife \
         workspace activity status` shows where that stands.";
    /// Nobody owns the activity. Also after a restart of the daemon between
    /// the hub's claim and the report of it: then the machine is claimed, and
    /// pairing once more repairs it.
    pub const NO_OWNER: &str = "No activity is sent until you pair over the hub (`saiife \
         workspace pair --hosted`) and accept that pairing yourself. If you did so before, \
         pair once more.";
    /// The daemon could not save the owner that the hub confirmed.
    pub const NOT_SAVED: &str = "The hub confirmed this machine, but the daemon could not \
         save the activity owner, so no activity is sent; the daemon's log says why. It is \
         tried again for up to 10 minutes after the pairing. After that, pair again (`saiife \
         workspace pair --hosted`).";
    /// An accept for another user's pairing: the claim makes no activity owner.
    pub const CLAIM_SENT: &str = "The claim goes to the hub, but no activity is sent \
         until a user pairs over the hub and accepts that pairing themselves.";
    /// The hub refused the claim or did not answer it. It gives no reason.
    pub const NOT_CONFIRMED: &str = "The hub did not confirm this machine. Pair again \
         (`saiife workspace pair --hosted`), check your plan, or run `saiife workspace hub \
         release` as an admin. If you updated saiife, restart `saiife workspace serve --hub`.";

    /// A control call: `(op, args)` to the daemon.
    type Call<'a> = dyn FnMut(&str, Map<String, Value>) -> Result<Map<String, Value>, Stop> + 'a;

    pub fn run(config: Option<PathBuf>, action: WorkspaceAction) -> ExitCode {
        let done = match action {
            WorkspaceAction::Serve { port, hub } => return serve(config, port, hub),
            WorkspaceAction::BlockOnFailure { action } => {
                return crate::claude_blocking_cmd::run(action)
            }
            WorkspaceAction::Pair {
                label,
                local,
                hosted,
                phone,
                port,
            } => page_choice(local, hosted)
                .map_err(Stop::Refused)
                .and_then(|local| {
                    resolve(config).and_then(|t| pair(&t, label, local, port, phone))
                }),
            WorkspaceAction::Devices => resolve(config).and_then(|t| devices(&t)),
            WorkspaceAction::Revoke { device } => resolve(config).and_then(|t| revoke(&t, &device)),
            WorkspaceAction::Hub {
                action: HubAction::Release,
            } => resolve(config).and_then(|t| hub_release(&t)),
            WorkspaceAction::Activity { action } => {
                resolve(config).and_then(|t| activity(&t, action))
            }
        };
        match done {
            Ok(()) => ExitCode::SUCCESS,
            Err(stop) => {
                let (code, m) = exit_of(stop);
                eprintln!("saiife: {m}");
                ExitCode::from(code)
            }
        }
    }

    fn resolve(config: Option<PathBuf>) -> Result<Target, Stop> {
        broker::resolve_here(config.as_deref()).map_err(Stop::Unavailable)
    }

    /// The exit code and message for a stop, as `lockdown`: refusals 2;
    /// an unreachable daemon, or a change made but not on record, 5. The
    /// message is the daemon's text: sanitized.
    fn exit_of(stop: Stop) -> (u8, String) {
        match stop {
            Stop::Refused(m) | Stop::Forbidden(m) => (2, sanitize(&m)),
            Stop::Unavailable(m) | Stop::NotFound(m) | Stop::Unrecorded(m) => (5, sanitize(&m)),
        }
    }

    /// A call to the daemon. Granting power (accepting a pairing, revoking)
    /// may ask a non-root user for a password: re-authentication is
    /// prepared first (as `lockdown off`) and kept until the daemon answers.
    fn caller(
        t: &Target,
    ) -> impl FnMut(&str, Map<String, Value>) -> Result<Map<String, Value>, Stop> + '_ {
        move |op, mut args| {
            let grants = op == OP_WORKSPACE_REVOKE
                || (op == OP_WORKSPACE_PAIR_CONFIRM
                    && args.get("accept").and_then(Value::as_bool) == Some(true));
            let _held = if grants && !crate::win_locked::own_is_root() {
                let what = if op == OP_WORKSPACE_REVOKE {
                    "revoking a device"
                } else {
                    "pairing a device"
                };
                eprintln!("saiife: {what} (you may be asked for your password)");
                crate::approvals_cmd::prepare_reauth(&mut args)
                    .map_err(|e| eprintln!("saiife: warning: {e}"))
                    .ok()
            } else {
                None
            };
            call_to(t, op, args)
        }
    }

    fn pair(
        t: &Target,
        label: Option<String>,
        local: bool,
        port: u16,
        phone: bool,
    ) -> Result<(), Stop> {
        let tty = std::io::stdout().is_terminal();
        let stdin = std::io::stdin();
        let cancel = Arc::new(Cancel::default());
        watch_interrupt(Arc::clone(&cancel));
        let mut call = caller(t);
        let mut out = std::io::stdout();
        let mut err = std::io::stderr();
        let mut input = stdin.lock();
        let mut touch = touch_with_local_key;
        let mut io = PairIo {
            out: &mut out,
            err: &mut err,
            input: &mut input,
            tty,
            now: &now_secs,
            sleep: &|| std::thread::sleep(Duration::from_secs(1)),
            discard_typed: &|| discard_typed(std::io::stdin()),
            cancel: &cancel,
            touch: &mut touch,
        };
        let id = pair_flow(&mut call, &mut io, label, local, port, phone)?;
        // From here a Ctrl-C leaves a finished pairing: exit 0.
        cancel.after.store(AFTER_PAIRED, Ordering::SeqCst);
        // The device id is the daemon's text: sanitized.
        outln!("Paired {}", sanitize(&id));
        // No project is left with an entry and no record of it by a Ctrl-C.
        cancel.after.store(AFTER_WRITING, Ordering::SeqCst);
        crate::claude_blocking_cmd::after_pairing(t);
        cancel.after.store(AFTER_PAIRED, Ordering::SeqCst);
        // Ask once, after a hosted pairing, with a person at the terminal,
        // while activity counts are off.
        if !local && tty && stdin.is_terminal() {
            let off = std::fs::read_to_string(t.config())
                .ok()
                .and_then(|text| activity_cfg::state(&text).ok())
                == Some(false);
            if off {
                cancel.after.store(AFTER_ASKING, Ordering::SeqCst);
                let mut set = || {
                    // The write and the reload finish (and clean up their
                    // temp copy) before a Ctrl-C ends the command.
                    cancel.after.store(AFTER_WRITING, Ordering::SeqCst);
                    let done = activity_cfg::set(t, true);
                    cancel.after.store(AFTER_PAIRED, Ordering::SeqCst);
                    done
                };
                offer_activity(&mut out, &mut input, &mut set);
            }
        }
        Ok(())
    }

    /// The touch of a local security key over `r` (the one
    /// `approvals_cmd` uses), as the assertion's JSON. A touch error stops
    /// here: nothing is paired.
    fn touch_with_local_key(r: &TouchRequest) -> Result<Value, Stop> {
        let key = crate::touch_cmd::pick().map_err(Stop::Unavailable)?;
        let asr = key
            .request(r)
            .map_err(|e| Stop::Refused(format!("the touch failed: {e}; nothing is paired")))?;
        serde_json::to_value(asr)
            .map_err(|e| Stop::Unavailable(format!("cannot encode the touch: {e}")))
    }

    /// The opt-in question after a hosted pairing: an empty answer is yes,
    /// anything but yes or an empty answer is no, and so is end of input.
    /// The pairing stands whatever happens here.
    pub fn offer_activity(
        out: &mut dyn Write,
        input: &mut dyn BufRead,
        set: &mut dyn FnMut() -> Result<String, ApplyError>,
    ) {
        if !activity_cfg::consent(out, input) {
            let _ = writeln!(
                out,
                "Activity counts stay off; turn them on later: saiife workspace activity on"
            );
            return;
        }
        match set() {
            Ok(m) => {
                let _ = writeln!(out, "{m}");
            }
            Err(e) => eprintln!("saiife: {}", sanitize(e.message())),
        }
    }

    /// `saiife workspace activity on|off|status`. `status` also shows the
    /// activity owner; without an answer from the daemon it still says what
    /// the config says.
    fn activity(t: &Target, action: ActivityAction) -> Result<(), Stop> {
        let line = match action {
            ActivityAction::Status => activity_cfg::status_line(t.config()),
            ActivityAction::On => activity_cfg::set(t, true),
            ActivityAction::Off => activity_cfg::set(t, false),
        }
        .map_err(|e| Stop::Refused(e.message().to_string()))?;
        outln!("{line}");
        if action == ActivityAction::Status {
            outln!(
                "{}",
                owner_line(call_to(t, OP_STATUS, Map::new()).ok().as_ref())
            );
        }
        Ok(())
    }

    /// Where the activity ownership stands, from the daemon's `status` answer
    /// (`workspace.activity`; `None` when there is no answer). Anything this
    /// version cannot read is "not known", never a state: an older daemon
    /// sends no such key.
    pub fn owner_line(answer: Option<&Map<String, Value>>) -> String {
        let activity = answer
            .and_then(|a| a.get("workspace"))
            .and_then(|w| w.get("activity"));
        let text = |k: &str| activity.and_then(|a| a.get(k)).and_then(Value::as_str);
        let what = match (text("state"), text("user")) {
            (Some("none"), _) => format!("none. {NO_OWNER}"),
            (Some("waiting"), _) => "waiting for the hub".to_string(),
            (Some("on"), Some(user)) => format!("{} (confirmed by the hub)", sanitize(user)),
            (Some("on"), None) => "a user of this machine (confirmed by the hub; only that user \
                                   and admins see the name, and not while user lookups are slow)"
                .to_string(),
            (Some("not_confirmed"), _) => format!("not confirmed. {NOT_CONFIRMED}"),
            (Some("not_saved"), _) => format!("not saved. {NOT_SAVED}"),
            _ if answer.is_none() => "not known (the daemon did not answer)".to_string(),
            _ => "not known (the running daemon does not say; if you updated saiife, restart \
                  the daemon)"
                .to_string(),
        };
        format!("activity owner: {what}")
    }

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    /// [`Cancel::after`]: still pairing.
    const AFTER_NONE: u8 = 0;
    /// Paired; nothing else under way.
    const AFTER_PAIRED: u8 = 1;
    /// Paired; the activity question is open.
    const AFTER_ASKING: u8 = 2;
    /// Paired; activity counts or project files are being written: Ctrl-C waits.
    const AFTER_WRITING: u8 = 3;

    /// What Ctrl-C needs to say.
    #[derive(Default)]
    pub struct Cancel {
        /// The accept has been sent: the device may be paired.
        committing: AtomicBool,
        /// After the pairing: one of the `AFTER_*` values.
        after: AtomicU8,
    }

    /// The exit code and line for a Ctrl-C in this state.
    fn interrupted(cancel: &Cancel) -> (i32, &'static str) {
        match cancel.after.load(Ordering::SeqCst) {
            AFTER_ASKING => (0, "paired; activity counts stay off"),
            AFTER_NONE if cancel.committing.load(Ordering::SeqCst) => (
                2,
                "interrupted while confirming; check `saiife workspace devices`",
            ),
            AFTER_NONE => (2, "cancelled; nothing is paired"),
            _ => (0, "paired"),
        }
    }

    /// Ctrl-C ends `pair` with exit 2 (0 once the device is paired). A thread waits for SIGINT (tokio's
    /// signal handling; no unsafe, no new crate).
    fn watch_interrupt(cancel: Arc<Cancel>) {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
        let spawned = std::thread::Builder::new()
            .name("interrupt".into())
            .spawn(move || {
                rt.block_on(async {
                    let Ok(mut sig) =
                        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                    else {
                        let _ = ready_tx.send(());
                        return std::future::pending::<()>().await;
                    };
                    let _ = ready_tx.send(());
                    loop {
                        sig.recv().await;
                        if cancel.after.load(Ordering::SeqCst) != AFTER_WRITING {
                            break;
                        }
                    }
                });
                let (code, line) = interrupted(&cancel);
                eprintln!("\nsaiife: {line}");
                std::process::exit(code);
            });
        // The handler is in place before the offer is made.
        if spawned.is_ok() {
            let _ = ready_rx.recv();
        }
    }

    /// The seams of the pair flow, so a test can drive it.
    pub struct PairIo<'a> {
        pub out: &'a mut dyn Write,
        /// Warnings (stderr).
        pub err: &'a mut dyn Write,
        pub input: &'a mut dyn BufRead,
        /// stdout is a terminal (the QR code is only drawn then).
        pub tty: bool,
        pub now: &'a dyn Fn() -> u64,
        /// One poll interval.
        pub sleep: &'a dyn Fn(),
        /// Drops what was typed before the question showed
        /// ([`discard_typed`]).
        pub discard_typed: &'a dyn Fn(),
        pub cancel: &'a Cancel,
        /// A touch of one of the user's local security keys over the
        /// request, as the assertion's JSON (asked only when the daemon
        /// says a pairing needs it).
        pub touch: &'a mut dyn FnMut(&TouchRequest) -> Result<Value, Stop>,
    }

    /// Drops input typed at a terminal and not read yet, so that only an
    /// answer typed after the question counts. A pipe or file is left as it
    /// is: its answer was written on purpose.
    fn discard_typed(input: impl std::os::fd::AsFd) {
        use rustix::termios::{isatty, tcflush, QueueSelector};
        if isatty(&input) {
            let _ = tcflush(&input, QueueSelector::IFlush);
        }
    }

    /// What wants to pair, as the daemon verified it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Wants {
        Browser,
        Phone { can_approve_commands: bool },
    }

    /// `None` when the daemon does not say (an older one) or says something
    /// this saiife does not know: the user then cannot be asked the right
    /// question.
    fn wants(status: &Map<String, Value>) -> Option<Wants> {
        let commands = status
            .get("can_approve_commands")
            .and_then(Value::as_bool)?;
        match status.get("kind").and_then(Value::as_str)? {
            "browser" if !commands => Some(Wants::Browser),
            "phone" => Some(Wants::Phone {
                can_approve_commands: commands,
            }),
            _ => None,
        }
    }

    const KIND_UNKNOWN: &str = "the saiife daemon did not say whether a browser or a phone \
         wants to pair, so nothing is paired. It is probably older than this saiife: restart \
         it, then pair again";
    const PHONE_REFUSED: &str =
        "the phone was not accepted (only typing the word phone accepts one); nothing is paired";
    const EXPECTED_PHONE: &str =
        "You started this pairing for a phone (--phone), but a BROWSER wants to pair.";
    const EXPECTED_NO_PHONE: &str = "You did not start this pairing with --phone.";

    /// The prompt shown when a phone asks to pair: what it is, what it will
    /// be able to do, its own label (sanitized) and the code. Only the word
    /// `phone` accepts it.
    pub fn phone_prompt(
        label: &str,
        short_code: &str,
        can_approve_commands: bool,
        attest_note: Option<&str>,
    ) -> String {
        let power = if can_approve_commands {
            "It will be able to approve commands on this machine.".to_string()
        } else {
            let why = attest_note
                .map(|n| format!(" Why: {}.", sanitize(n)))
                .unwrap_or_default();
            format!(
                "It cannot approve commands on this machine (its key is not verified as \
                 hardware-backed), but it may approve other requests.{why}"
            )
        };
        format!(
            "A PHONE wants to pair. {power}\n\
             Phone \"{}\" shows: {}. If you did not expect a phone, press Enter to refuse.\n\
             Same code, and you want this phone? Type phone to accept it: ",
            sanitize(label),
            sanitize(short_code)
        )
    }

    /// The prompt shown when a browser asks to pair. The label is the
    /// browser's own text: sanitized.
    pub fn confirm_prompt(label: &str, short_code: &str) -> String {
        format!(
            "Browser \"{}\" shows: {}. Same code? [y/N] ",
            sanitize(label),
            sanitize(short_code)
        )
    }

    /// begin, show the offer, poll, ask, confirm. Returns the device id.
    pub fn pair_flow(
        call: &mut Call<'_>,
        io: &mut PairIo<'_>,
        label: Option<String>,
        local: bool,
        port: u16,
        expect_phone: bool,
    ) -> Result<String, Stop> {
        let mut args = Map::new();
        if let Some(l) = label {
            args.insert("label".into(), json!(l));
        }
        let offer = call(OP_WORKSPACE_PAIR_BEGIN, args)?;
        let text = |m: &Map<String, Value>, k: &str| {
            m.get(k)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| Stop::Unavailable(format!("the daemon's answer has no {k}")))
        };
        let pair_id = text(&offer, "pair_id")?;
        let fragment = text(&offer, "fragment")?;
        let expires_at = offer.get("expires_at").and_then(Value::as_u64).unwrap_or(0);
        let url = pair_url(local, port, &fragment);
        // Before the QR code and the URL: a pairing made before the origin is
        // in the config has no touches.
        if !local {
            let origins: Option<Vec<String>> = offer
                .get("origins")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(sanitize).collect());
            if let Some(h) = origins.and_then(|o| origins_hint(&o)) {
                let _ = writeln!(io.out, "{h}");
            }
            let _ = writeln!(io.out, "{HOSTED_NEEDS_HUB}");
        }
        // The fragment is a secret: it is shown here, once, inside the URL.
        if io.tty {
            let _ = write!(io.out, "{}", qr_text(&url));
        }
        let _ = writeln!(io.out, "{url}");
        let awaited = if expect_phone { "phone" } else { "browser" };
        let _ = writeln!(io.out, "Waiting for the {awaited} (5 min)…");
        let _ = io.out.flush();
        let (label, code, wants, note) = loop {
            let mut a = Map::new();
            a.insert("pair_id".into(), json!(pair_id));
            let st = call(OP_WORKSPACE_PAIR_STATUS, a)?;
            match st.get("state").and_then(Value::as_str) {
                Some("requested") => {
                    let s = |k: &str| st.get(k).and_then(Value::as_str).unwrap_or("").to_string();
                    let note = st
                        .get("attest_note")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    break (s("label"), s("short_code"), wants(&st), note);
                }
                Some("expired") => {
                    return Err(Stop::Refused(
                        "the pairing expired; nothing is paired".into(),
                    ))
                }
                _ => {}
            }
            if (io.now)() >= expires_at {
                return Err(Stop::Refused(
                    "the pairing expired; nothing is paired".into(),
                ));
            }
            (io.sleep)();
        };
        let Some(wants) = wants else {
            // Drop the offer; the reason to show is ours either way.
            let mut a = Map::new();
            a.insert("pair_id".into(), json!(pair_id));
            a.insert("accept".into(), json!(false));
            let _ = call(OP_WORKSPACE_PAIR_CONFIRM, a);
            return Err(Stop::Refused(KIND_UNKNOWN.into()));
        };
        let (unexpected, prompt) = match wants {
            Wants::Browser => (
                expect_phone.then_some(EXPECTED_PHONE),
                confirm_prompt(&label, &code),
            ),
            Wants::Phone {
                can_approve_commands,
            } => (
                (!expect_phone).then_some(EXPECTED_NO_PHONE),
                phone_prompt(&label, &code, can_approve_commands, note.as_deref()),
            ),
        };
        if let Some(u) = unexpected {
            let _ = writeln!(io.out, "{u}");
        }
        (io.discard_typed)();
        let _ = write!(io.out, "{prompt}");
        let _ = io.out.flush();
        let mut line = String::new();
        let answered = io.input.read_line(&mut line).is_ok();
        let answer = line.trim().to_ascii_lowercase();
        let phone = wants != Wants::Browser;
        let accept = answered
            && if phone {
                answer == "phone"
            } else {
                matches!(answer.as_str(), "y" | "yes")
            };
        let mut a = Map::new();
        a.insert("pair_id".into(), json!(pair_id));
        a.insert("accept".into(), json!(accept));
        if accept && phone {
            a.insert("accept_phone".into(), json!(true));
        }
        if accept {
            if let Some(t) = pair_touch(call, io, &pair_id)? {
                a.insert("touch".into(), t);
            }
            io.cancel.committing.store(true, Ordering::SeqCst);
        }
        let done = call(OP_WORKSPACE_PAIR_CONFIRM, a);
        io.cancel.committing.store(false, Ordering::SeqCst);
        let done = done?;
        if !accept {
            return Err(Stop::Refused(
                if phone {
                    PHONE_REFUSED
                } else {
                    "pairing rejected; nothing is paired"
                }
                .into(),
            ));
        }
        // Paired on this machine all the same: a warning, not a failure.
        if let Some(w) = done.get("warning").and_then(Value::as_str) {
            let _ = writeln!(io.err, "saiife: warning: {}", sanitize(w));
        } else {
            let _ = match done.get("hub_claim").and_then(Value::as_str) {
                Some("pending") => writeln!(io.out, "{CLAIM_PENDING}"),
                Some("sent") => writeln!(io.out, "{CLAIM_SENT}"),
                Some("not_sent") => {
                    writeln!(io.err, "saiife: warning: the hub claim was not sent")
                }
                _ => Ok(()),
            };
        }
        text(&done, "device_id")
    }

    /// Whether the daemon needs a touch of a local security key to pair
    /// (`touch.begin {purpose: "pair"}`; the personal broker, once you have
    /// a touch credential), and that touch when it does.
    fn pair_touch(
        call: &mut Call<'_>,
        io: &mut PairIo<'_>,
        pair_id: &str,
    ) -> Result<Option<Value>, Stop> {
        let mut a = Map::new();
        a.insert("purpose".into(), json!("pair"));
        a.insert("pair_id".into(), json!(pair_id));
        let b = call(OP_TOUCH_BEGIN, a)?;
        if b.get("needed").and_then(Value::as_bool) != Some(true) {
            return Ok(None);
        }
        let class = sanitize(b.get("class").and_then(Value::as_str).unwrap_or_default());
        let r: TouchRequest = serde_json::from_value(Value::Object(b)).map_err(|e| {
            Stop::Unavailable(format!(
                "the saiife daemon sent a touch answer this saiife cannot read: {e}"
            ))
        })?;
        let _ = writeln!(
            io.out,
            "saiife: touch needed ({class}) to {}; code {}; check that the same code shows wherever you started this",
            sanitize(&r.summary),
            sanitize(&r.short_code)
        );
        let _ = io.out.flush();
        (io.touch)(&r).map(Some)
    }

    fn devices(t: &Target) -> Result<(), Stop> {
        let a = call_to(t, OP_WORKSPACE_DEVICES, Map::new())?;
        let list = a.get("devices").and_then(Value::as_array);
        let Some(list) = list.filter(|l| !l.is_empty()) else {
            outln!("no paired browsers or phones");
            return Ok(());
        };
        for d in list {
            let s = |k: &str| sanitize(d.get(k).and_then(Value::as_str).unwrap_or(""));
            // M3: a phone app's touch key, as the machine attested it.
            let key = match d.get("touch_key").and_then(Value::as_str) {
                Some("hardware_uv") => {
                    "  touch key: hardware-backed, user verification (biometric or device PIN)"
                }
                Some("hardware_no_uv") => {
                    "  touch key: hardware-backed, no user verification (cannot approve what needs it)"
                }
                Some("app_attested_uv") => {
                    "  touch key: iPhone app verified by Apple App Attest; reports a Secure Enclave \
                     key with Face ID or passcode (not proven by Apple)"
                }
                Some("app_attested_no_uv") => {
                    "  touch key: iPhone app verified by Apple App Attest, no user verification \
                     (cannot approve what needs it)"
                }
                Some(_) => {
                    "  touch key: not hardware-backed (cannot approve what needs user verification)"
                }
                None => "",
            };
            outln!(
                "{}  {}  {}  {}{key}",
                s("id"),
                s("state"),
                s("owner_user"),
                s("label")
            );
        }
        Ok(())
    }

    fn revoke(t: &Target, device: &str) -> Result<(), Stop> {
        crate::claude_blocking_cmd::around(t, || {
            let mut call = caller(t);
            let mut a = Map::new();
            a.insert("device_id".into(), json!(device));
            call(OP_WORKSPACE_REVOKE, a)?;
            outln!("Revoked {}", sanitize(device));
            Ok(())
        })
    }

    /// `saiife workspace hub release`: the daemon queues a machine-signed
    /// release for the hub link and waits for the hub to confirm it.
    fn hub_release(t: &Target) -> Result<(), Stop> {
        // The daemon waits up to 30 s for the hub.
        let a = crate::secret_cmd::linux::call_within(
            t,
            OP_WORKSPACE_HUB_RELEASE,
            Map::new(),
            Duration::from_secs(40),
        )?;
        if a.get("released").and_then(Value::as_bool) == Some(true) {
            outln!("Released: the hub no longer counts this machine as any account's.");
            outln!("Pair it again (`saiife workspace pair`) to claim it for your account.");
            Ok(())
        } else {
            Err(Stop::Unavailable(
                "the hub has not confirmed the release yet: it stays queued for 10 minutes \
                 and goes out while `saiife workspace serve --hub` is connected; run this \
                 again to check"
                    .into(),
            ))
        }
    }

    fn serve(config: Option<PathBuf>, port: u16, hub: Option<String>) -> ExitCode {
        let (socket_dir, daemon_uid) = match resolve(config) {
            Ok(Target::Locked {
                socket_dir,
                owner_uid,
                ..
            })
            | Ok(Target::Personal {
                socket_dir,
                owner_uid,
                ..
            }) => (socket_dir, owner_uid),
            Err(stop) => {
                let (code, m) = exit_of(stop);
                eprintln!("saiife: {m}");
                return ExitCode::from(code);
            }
        };
        if let Some(h) = &hub {
            if !h.starts_with("wss://") {
                eprintln!("saiife: --hub must be a wss:// URL");
                return ExitCode::from(2);
            }
        }
        let rt = match tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                eprintln!("saiife: cannot start the runtime: {e}");
                return ExitCode::from(5);
            }
        };
        outln!("Workspace on http://localhost:{port}/");
        let cfg = saiife_link::LinkConfig {
            socket_dir,
            daemon_uid,
            port,
            hub,
            hub_roots: None,
        };
        match rt.block_on(saiife_link::run(cfg)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("saiife: {e}");
                ExitCode::from(2)
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn pair_prints_the_origins_hint_before_the_url() {
            let mut calls = Vec::new();
            let mut call = |op: &str, _a: Map<String, Value>| -> Result<Map<String, Value>, Stop> {
                calls.push(op.to_string());
                let v = if op == OP_WORKSPACE_PAIR_BEGIN {
                    json!({"pair_id": "p1", "fragment": "frag", "expires_at": 10,
                           "origins": ["http://localhost:47810"]})
                } else {
                    json!({"state": "expired"})
                };
                Ok(v.as_object().unwrap().clone())
            };
            for local in [false, true] {
                let mut out = Vec::new();
                let mut input = std::io::Cursor::new(Vec::new());
                let cancel = Cancel::default();
                let mut touch = |_: &TouchRequest| -> Result<Value, Stop> {
                    panic!("no touch before a device asked to pair")
                };
                let mut err = Vec::new();
                let mut io = PairIo {
                    out: &mut out,
                    err: &mut err,
                    input: &mut input,
                    tty: false,
                    now: &|| 0,
                    sleep: &|| {},
                    discard_typed: &|| {},
                    cancel: &cancel,
                    touch: &mut touch,
                };
                assert!(pair_flow(&mut call, &mut io, None, local, 47810, false).is_err());
                let text = String::from_utf8(out).unwrap();
                let hint = text.find("Touches from workspace.saiife.com");
                let url = text.find("#pair=frag").unwrap();
                let needs_hub = text.find(HOSTED_NEEDS_HUB);
                if local {
                    assert_eq!(hint, None, "{text}");
                    assert_eq!(needs_hub, None, "{text}");
                } else {
                    assert!(hint.unwrap() < url, "{text}");
                    assert!(needs_hub.unwrap() < url, "{text}");
                    assert!(
                        text.contains("A pairing made without it has no touches."),
                        "{text}"
                    );
                }
            }
            assert_eq!(calls[0], OP_WORKSPACE_PAIR_BEGIN);
        }

        /// A daemon that has a device waiting and answers `touch.begin`
        /// with `touch`; records every call with its args.
        fn waiting_daemon(
            touch: Value,
            calls: &mut Vec<(String, Map<String, Value>)>,
        ) -> impl FnMut(&str, Map<String, Value>) -> Result<Map<String, Value>, Stop> + '_ {
            move |op: &str, a: Map<String, Value>| {
                calls.push((op.to_string(), a));
                let v = match op {
                    OP_WORKSPACE_PAIR_BEGIN => {
                        json!({"pair_id": "p1", "fragment": "frag", "expires_at": 10})
                    }
                    OP_WORKSPACE_PAIR_STATUS => json!({"state": "requested", "label": "phone",
                        "short_code": "123 456", "device_id": "d-1",
                        "kind": "browser", "can_approve_commands": false}),
                    OP_TOUCH_BEGIN => touch.clone(),
                    _ => json!({"device_id": "d-1", "state": "active"}),
                };
                Ok(v.as_object().unwrap().clone())
            }
        }

        fn run_flow(
            call: &mut Call<'_>,
            touch: &mut dyn FnMut(&TouchRequest) -> Result<Value, Stop>,
        ) -> (Result<String, Stop>, String) {
            let mut out = Vec::new();
            let mut input = std::io::Cursor::new(b"y\n".to_vec());
            let cancel = Cancel::default();
            let mut err = Vec::new();
            let mut io = PairIo {
                out: &mut out,
                err: &mut err,
                input: &mut input,
                tty: false,
                now: &|| 0,
                sleep: &|| {},
                discard_typed: &|| {},
                cancel: &cancel,
                touch,
            };
            let r = pair_flow(call, &mut io, None, true, 47810, false);
            (r, String::from_utf8(out).unwrap())
        }

        /// A pairing the daemon made locally but whose hub claim it did not
        /// send: still paired (the device id), the warning on stderr.
        #[test]
        fn pair_flow_prints_the_hub_claim_warning() {
            let mut call = |op: &str, _a: Map<String, Value>| -> Result<Map<String, Value>, Stop> {
                let v = match op {
                    OP_WORKSPACE_PAIR_BEGIN => {
                        json!({"pair_id": "p1", "fragment": "frag", "expires_at": 10})
                    }
                    OP_WORKSPACE_PAIR_STATUS => json!({"state": "requested", "label": "phone",
                        "short_code": "123 456", "device_id": "d-1",
                        "kind": "browser", "can_approve_commands": false}),
                    OP_TOUCH_BEGIN => json!({"needed": false}),
                    _ => json!({"device_id": "d-1", "state": "active",
                        "hub_claim": "not_sent",
                        "warning": "the hub claim was not sent: \u{1b}[31mx"}),
                };
                Ok(v.as_object().unwrap().clone())
            };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let mut input = std::io::Cursor::new(b"y\n".to_vec());
            let cancel = Cancel::default();
            let mut touch = |_: &TouchRequest| -> Result<Value, Stop> { panic!("no touch") };
            let mut io = PairIo {
                out: &mut out,
                err: &mut err,
                input: &mut input,
                tty: false,
                now: &|| 0,
                sleep: &|| {},
                discard_typed: &|| {},
                cancel: &cancel,
                touch: &mut touch,
            };
            let r = pair_flow(&mut call, &mut io, None, true, 47810, false);
            assert_eq!(r.ok().as_deref(), Some("d-1"));
            let err = String::from_utf8(err).unwrap();
            assert!(
                err.starts_with("saiife: warning: the hub claim was not sent"),
                "{err}"
            );
            assert!(!err.contains('\u{1b}'), "sanitized: {err:?}");
            assert!(!String::from_utf8(out).unwrap().contains("warning"));
        }

        /// What `pair` says for the daemon's answer `confirm`: (stdout,
        /// stderr) after the prompt.
        fn pair_says(confirm: Value) -> (String, String) {
            let mut calls = Vec::new();
            let mut base = waiting_daemon(json!({"needed": false}), &mut calls);
            let mut call = |op: &str, a: Map<String, Value>| {
                let r = base(op, a);
                if op == OP_WORKSPACE_PAIR_CONFIRM {
                    return Ok(confirm.as_object().unwrap().clone());
                }
                r
            };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let mut input = std::io::Cursor::new(b"y\n".to_vec());
            let cancel = Cancel::default();
            let mut touch = |_: &TouchRequest| -> Result<Value, Stop> { panic!("no touch") };
            let mut io = PairIo {
                out: &mut out,
                err: &mut err,
                input: &mut input,
                tty: false,
                now: &|| 0,
                sleep: &|| {},
                discard_typed: &|| {},
                cancel: &cancel,
                touch: &mut touch,
            };
            let r = pair_flow(&mut call, &mut io, None, true, 47810, false);
            assert_eq!(r.ok().as_deref(), Some("d-1"));
            let out = String::from_utf8(out).unwrap();
            let (_, after) = out.split_once("[y/N] ").unwrap();
            (after.to_string(), String::from_utf8(err).unwrap())
        }

        /// `hub_claim` of the confirm answer: waiting for the hub, sent
        /// without an owner, or not sent (a warning, with or without the
        /// daemon's text). Anything else says nothing.
        #[test]
        fn pair_says_where_the_hub_claim_stands() {
            let done = |extra: Value| {
                let mut v = json!({"device_id": "d-1", "state": "active"});
                for (k, x) in extra.as_object().unwrap() {
                    v[k] = x.clone();
                }
                pair_says(v)
            };
            let (out, err) = done(json!({"hub_claim": "pending"}));
            assert_eq!((out.trim_end(), err.as_str()), (CLAIM_PENDING, ""));
            assert!(out.contains("saiife workspace activity status"), "{out}");
            // It fits a first pairing and one more of the confirmed owner.
            assert!(
                out.contains("If this machine has no activity owner yet"),
                "{out}"
            );
            let (out, err) = done(json!({"hub_claim": "sent"}));
            assert_eq!((out.trim_end(), err.as_str()), (CLAIM_SENT, ""));
            let (out, err) = done(json!({"hub_claim": "not_sent", "warning": "why"}));
            assert_eq!((out.as_str(), err.as_str()), ("", "saiife: warning: why\n"));
            let (out, err) = done(json!({"hub_claim": "not_sent"}));
            assert_eq!(
                (out.as_str(), err.as_str()),
                ("", "saiife: warning: the hub claim was not sent\n")
            );
            // An older daemon, or one that says something new.
            for other in [
                json!({}),
                json!({"hub_claim": "x"}),
                json!({"hub_claim": 1}),
            ] {
                assert_eq!(done(other), (String::new(), String::new()));
            }
        }

        /// One line for each state the daemon names, and "not known" for
        /// anything else (an older daemon, no answer).
        #[test]
        fn activity_owner_line_says_where_it_stands() {
            let line = |activity: Value| {
                let a = json!({"workspace": {"refused_unsigned": 0, "activity": activity}});
                owner_line(a.as_object())
            };
            let l = line(json!({"state": "none"}));
            assert_eq!(l, format!("activity owner: none. {NO_OWNER}"));
            assert!(l.contains("No activity is sent"), "{l}");
            assert!(l.contains("`saiife workspace pair --hosted`"), "{l}");
            let l = line(json!({"state": "not_saved"}));
            assert_eq!(l, format!("activity owner: not saved. {NOT_SAVED}"));
            assert!(l.contains("the daemon's log"), "{l}");
            assert!(l.contains("`saiife workspace pair --hosted`"), "{l}");
            assert_eq!(
                line(json!({"state": "waiting"})),
                "activity owner: waiting for the hub"
            );
            assert_eq!(
                line(json!({"state": "on", "user": "al\u{1b}ice"})),
                format!(
                    "activity owner: {} (confirmed by the hub)",
                    sanitize("al\u{1b}ice")
                )
            );
            assert_eq!(
                line(json!({"state": "on"})),
                "activity owner: a user of this machine (confirmed by the hub; only that user \
                 and admins see the name, and not while user lookups are slow)"
            );
            let l = line(json!({"state": "not_confirmed"}));
            assert_eq!(l, format!("activity owner: not confirmed. {NOT_CONFIRMED}"));
            for c in [
                "saiife workspace pair --hosted",
                "saiife workspace hub release",
                "saiife workspace serve --hub",
            ] {
                assert!(l.contains(&format!("`{c}`")), "{l}");
            }
            // An older daemon, an answer this CLI does not know, no daemon.
            let unknown = [
                owner_line(json!({"workspace": {"refused_unsigned": 0}}).as_object()),
                owner_line(json!({}).as_object()),
                line(json!({"state": "later"})),
                line(json!("on")),
                line(Value::Null),
                owner_line(None),
            ];
            for l in unknown {
                assert!(l.starts_with("activity owner: not known ("), "{l}");
            }
        }

        #[test]
        fn pair_flow_sends_the_touch_when_needed() {
            let tr = TouchRequest {
                rp_id: "saiife.local".into(),
                challenge: [7; 32],
                allow: vec![vec![1, 2, 3]],
                uv: true,
                summary: "pair browser 123 456".into(),
                short_code: "654321".into(),
            };
            let mut answer = serde_json::to_value(&tr).unwrap();
            answer["needed"] = json!(true);
            answer["class"] = json!("touch_enrol");
            answer["expires_at"] = json!(99);
            let mut calls = Vec::new();
            let mut asked = Vec::new();
            let r = {
                let mut call = waiting_daemon(answer, &mut calls);
                let mut touch = |r: &TouchRequest| -> Result<Value, Stop> {
                    asked.push(r.clone());
                    Ok(json!({"the": "assertion"}))
                };
                run_flow(&mut call, &mut touch)
            };
            let (done, text) = r;
            assert_eq!(done.ok().as_deref(), Some("d-1"));
            assert_eq!(asked, vec![tr]);
            assert!(
                text.contains("touch needed (touch_enrol) to pair browser 123 456; code 654321"),
                "{text}"
            );
            let ops: Vec<&str> = calls.iter().map(|(o, _)| o.as_str()).collect();
            assert_eq!(
                ops,
                [
                    OP_WORKSPACE_PAIR_BEGIN,
                    OP_WORKSPACE_PAIR_STATUS,
                    OP_TOUCH_BEGIN,
                    OP_WORKSPACE_PAIR_CONFIRM
                ]
            );
            assert_eq!(calls[2].1["purpose"], "pair");
            assert_eq!(calls[2].1["pair_id"], "p1");
            assert_eq!(calls[3].1["touch"], json!({"the": "assertion"}));
            assert_eq!(calls[3].1["accept"], true);
        }

        #[test]
        fn pair_flow_skips_the_touch_when_not_needed() {
            let mut calls = Vec::new();
            let r = {
                let mut call = waiting_daemon(json!({"needed": false}), &mut calls);
                let mut touch = |_: &TouchRequest| -> Result<Value, Stop> {
                    panic!("no touch when the daemon needs none")
                };
                run_flow(&mut call, &mut touch)
            };
            assert_eq!(r.0.ok().as_deref(), Some("d-1"));
            let confirm = &calls.last().unwrap();
            assert_eq!(confirm.0, OP_WORKSPACE_PAIR_CONFIRM);
            assert!(confirm.1.get("touch").is_none(), "{:?}", confirm.1);
            assert!(!r.1.contains("touch needed"), "{}", r.1);
        }

        #[test]
        fn pair_flow_stops_when_the_touch_fails() {
            let mut answer = serde_json::to_value(TouchRequest {
                rp_id: "saiife.local".into(),
                challenge: [7; 32],
                allow: vec![vec![1]],
                uv: true,
                summary: "pair browser 123 456".into(),
                short_code: "654321".into(),
            })
            .unwrap();
            answer["needed"] = json!(true);
            let mut calls = Vec::new();
            let r = {
                let mut call = waiting_daemon(answer, &mut calls);
                let mut touch = |_: &TouchRequest| -> Result<Value, Stop> {
                    Err(Stop::Refused("the touch failed".into()))
                };
                run_flow(&mut call, &mut touch)
            };
            assert!(r.0.is_err());
            assert!(calls.iter().all(|(o, _)| o != OP_WORKSPACE_PAIR_CONFIRM));
        }

        /// `pair` with `answer` typed, against a daemon whose status adds
        /// `status`: the result, the text, the args of each confirm.
        fn answered(
            status: &Value,
            answer: &str,
            expect_phone: bool,
        ) -> (Result<String, Stop>, String, Vec<Map<String, Value>>) {
            let mut confirms = Vec::new();
            let mut call = |op: &str, a: Map<String, Value>| -> Result<Map<String, Value>, Stop> {
                let v = match op {
                    OP_WORKSPACE_PAIR_BEGIN => {
                        json!({"pair_id": "p1", "fragment": "frag", "expires_at": 10})
                    }
                    OP_WORKSPACE_PAIR_STATUS => {
                        let mut v = json!({"state": "requested", "label": "Browser\u{1b}[2J",
                            "short_code": "123 456", "device_id": "d-1"});
                        for (k, x) in status.as_object().unwrap() {
                            v[k] = x.clone();
                        }
                        v
                    }
                    OP_TOUCH_BEGIN => json!({"needed": false}),
                    _ => {
                        confirms.push(a);
                        json!({"device_id": "d-1", "state": "active"})
                    }
                };
                Ok(v.as_object().unwrap().clone())
            };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let mut input = std::io::Cursor::new(answer.as_bytes().to_vec());
            let cancel = Cancel::default();
            let discards = std::cell::Cell::new(0);
            let mut touch = |_: &TouchRequest| -> Result<Value, Stop> { panic!("no touch") };
            let mut io = PairIo {
                out: &mut out,
                err: &mut err,
                input: &mut input,
                tty: false,
                now: &|| 0,
                sleep: &|| {},
                discard_typed: &|| discards.set(discards.get() + 1),
                cancel: &cancel,
                touch: &mut touch,
            };
            let r = pair_flow(&mut call, &mut io, None, true, 47810, expect_phone);
            // Typed before the question: dropped once, if one is asked.
            let asked = String::from_utf8_lossy(&out).contains("Same code");
            assert_eq!(discards.get(), u32::from(asked));
            (r, String::from_utf8(out).unwrap(), confirms)
        }

        /// Only the word `phone` accepts a phone, with or without --phone;
        /// y, yes, Enter and end of input (a script) refuse it.
        #[test]
        fn a_phone_is_accepted_only_by_typing_phone() {
            let st = json!({"kind": "phone", "can_approve_commands": true});
            for expect in [false, true] {
                for no in [
                    "y\n",
                    "yes\n",
                    "Y\n",
                    "\n",
                    "",
                    "phones\n",
                    "y phone\n",
                    "y\nphone\n",
                ] {
                    let (r, _, confirms) = answered(&st, no, expect);
                    assert!(matches!(r, Err(Stop::Refused(_))), "{no:?}");
                    assert_eq!(confirms.len(), 1, "{no:?}");
                    assert_eq!(confirms[0]["accept"], false, "{no:?}");
                    assert!(confirms[0].get("accept_phone").is_none(), "{no:?}");
                }
                let (r, text, confirms) = answered(&st, "phone\n", expect);
                assert_eq!(r.ok().as_deref(), Some("d-1"));
                assert_eq!(confirms[0]["accept"], true);
                assert_eq!(confirms[0]["accept_phone"], true);
                assert!(
                    text.contains(
                        "A PHONE wants to pair. It will be able to approve commands on this machine.\n"
                    ),
                    "{text}"
                );
                assert!(text.contains(" shows: 123 456. "), "{text}");
                assert!(
                    !text.contains("[y/N]") && !text.contains('\u{1b}'),
                    "{text:?}"
                );
                assert_eq!(text.contains(EXPECTED_NO_PHONE), !expect, "{text}");
            }
        }

        /// On a real terminal an answer typed too early is gone, and one
        /// typed afterwards is read. A pipe keeps its answer.
        #[cfg(target_os = "linux")]
        #[test]
        fn an_answer_typed_before_the_question_is_dropped() {
            use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};
            let user = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
            grantpt(&user).unwrap();
            unlockpt(&user).unwrap();
            let name = ptsname(&user, Vec::new()).unwrap();
            let term = rustix::fs::open(
                name.as_c_str(),
                rustix::fs::OFlags::RDWR | rustix::fs::OFlags::NOCTTY,
                rustix::fs::Mode::empty(),
            )
            .unwrap();
            let mut user = std::fs::File::from(user);
            let term = std::fs::File::from(term);
            user.write_all(b"phone\n").unwrap();
            discard_typed(&term);
            user.write_all(b"later\n").unwrap();
            let mut line = String::new();
            std::io::BufReader::new(&term).read_line(&mut line).unwrap();
            assert_eq!(line, "later\n");

            let (r, w) = rustix::pipe::pipe().unwrap();
            std::fs::File::from(w).write_all(b"phone\n").unwrap();
            discard_typed(&r);
            let mut line = String::new();
            std::io::BufReader::new(std::fs::File::from(r))
                .read_line(&mut line)
                .unwrap();
            assert_eq!(line, "phone\n");
        }

        #[test]
        fn a_phone_that_cannot_approve_commands_is_said_to_be_one() {
            let st = json!({"kind": "phone", "can_approve_commands": false});
            let (r, text, _) = answered(&st, "y\n", true);
            assert!(r.is_err());
            assert!(
                text.contains("A PHONE wants to pair. It cannot approve commands"),
                "{text}"
            );
            assert!(answered(&st, "phone\n", true).0.is_ok());
        }

        /// The machine's reason for not attesting the key is shown,
        /// sanitized.
        #[test]
        fn a_phone_prompt_says_why_its_key_is_not_attested() {
            let st = json!({"kind": "phone", "can_approve_commands": false,
                            "attest_note": "the authData extensions hold an unknown entry\u{1b}[31m"});
            let (_, text, _) = answered(&st, "\n", true);
            assert!(
                text.contains("Why: the authData extensions hold an unknown entry"),
                "{text}"
            );
            assert!(!text.contains('\u{1b}'), "{text}");
            let p = phone_prompt("p", "123", true, Some("ignored"));
            assert!(!p.contains("Why:"), "{p}");
        }

        /// A browser keeps its prompt; --phone only adds that it is not
        /// what was expected, and `phone` is no yes to it.
        #[test]
        fn a_browser_keeps_its_prompt() {
            let st = json!({"kind": "browser", "can_approve_commands": false});
            for expect in [false, true] {
                let (r, text, confirms) = answered(&st, "y\n", expect);
                assert!(r.is_ok());
                assert!(confirms[0].get("accept_phone").is_none());
                assert!(
                    text.ends_with("shows: 123 456. Same code? [y/N] "),
                    "{text}"
                );
                assert!(!text.contains("PHONE"), "{text}");
                assert_eq!(text.contains(EXPECTED_PHONE), expect, "{text}");
                assert!(answered(&st, "phone\n", expect).0.is_err());
            }
        }

        /// An older daemon names no kind (or one says something new): the
        /// offer is dropped unasked, whatever is typed.
        #[test]
        fn an_unknown_kind_pairs_nothing() {
            for st in [
                json!({}),
                json!({"kind": "browser"}),
                json!({"kind": "phone"}),
                json!({"kind": "browser", "can_approve_commands": true}),
                json!({"kind": "watch", "can_approve_commands": false}),
            ] {
                for a in ["y\n", "phone\n"] {
                    let (r, text, confirms) = answered(&st, a, false);
                    let Err(Stop::Refused(m)) = r else {
                        panic!("{st}: must be refused");
                    };
                    assert!(m.contains("restart"), "{m}");
                    assert!(!text.contains("Same code"), "{text}");
                    assert_eq!(confirms.len(), 1);
                    assert_eq!(confirms[0]["accept"], false);
                }
            }
        }

        #[test]
        fn confirm_prompt_sanitizes_label() {
            let p = confirm_prompt("\x1b[2J evil", "123 456");
            assert!(!p.contains('\x1b'), "{p:?}");
            assert!(p.starts_with("Browser \""), "{p:?}");
            assert!(p.ends_with("shows: 123 456. Same code? [y/N] "), "{p:?}");
        }

        #[test]
        fn activity_on_without_permission_refuses_and_changes_nothing() {
            use std::os::unix::fs::PermissionsExt;
            if rustix::process::geteuid().is_root() {
                // Root writes anywhere: nothing to refuse here.
                return;
            }
            let d = tempfile::tempdir().unwrap();
            let dir = d.path().join("etc");
            std::fs::create_dir(&dir).unwrap();
            let config = dir.join("config.toml");
            let text = "version = 2\n# the owner's note\n";
            std::fs::write(&config, text).unwrap();
            /// Gives the dir its mode back even when an assert fails, so the
            /// tempdir can be removed.
            struct Writable<'a>(&'a std::path::Path);
            impl Drop for Writable<'_> {
                fn drop(&mut self) {
                    let _ =
                        std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(0o755));
                }
            }
            let _restore = Writable(&dir);
            // As a locked host's /etc/saiife looks to a non-root user.
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
            let t = Target::Personal {
                config: config.clone(),
                socket_dir: d.path().join("no-daemon"),
                owner_uid: 0,
            };
            let Err(stop) = activity(&t, ActivityAction::On) else {
                panic!("a write without permission must be refused");
            };
            let (code, m) = exit_of(stop);
            assert_eq!(code, 2, "{m}");
            assert!(
                m.contains("run it as root: sudo saiife workspace activity on"),
                "{m}"
            );
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(std::fs::read_to_string(&config).unwrap(), text);
            let names: Vec<_> = std::fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(names, ["config.toml"], "no temp file is left");
            // Off on a config that is already off changes nothing and needs no root.
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
            assert!(activity(&t, ActivityAction::Off).is_ok());
            assert!(activity(&t, ActivityAction::Status).is_ok());
        }

        #[test]
        fn ctrl_c_after_pairing_exits_0() {
            let c = Cancel::default();
            assert_eq!(interrupted(&c), (2, "cancelled; nothing is paired"));
            c.committing.store(true, Ordering::SeqCst);
            assert_eq!(interrupted(&c).0, 2);
            c.after.store(AFTER_ASKING, Ordering::SeqCst);
            assert_eq!(interrupted(&c), (0, "paired; activity counts stay off"));
            c.after.store(AFTER_PAIRED, Ordering::SeqCst);
            assert_eq!(interrupted(&c), (0, "paired"));
        }

        #[test]
        fn pair_offer_defaults_to_yes_and_needs_a_yes() {
            for (answer, turned_on) in [
                ("\n", true),
                ("y\n", true),
                ("YES\n", true),
                ("n\n", false),
                ("maybe\n", false),
                ("", false),
            ] {
                let mut out = Vec::new();
                let mut input = std::io::Cursor::new(answer.as_bytes().to_vec());
                let mut calls = 0;
                let mut set = || {
                    calls += 1;
                    Ok("activity counts are on".to_string())
                };
                offer_activity(&mut out, &mut input, &mut set);
                assert_eq!(calls == 1, turned_on, "{answer:?}");
                let text = String::from_utf8(out).unwrap();
                assert!(
                    text.starts_with(&format!("{} [Y/n] ", activity_cfg::QUESTION)),
                    "{text}"
                );
            }
        }

        #[test]
        fn exit_codes_follow_lockdown() {
            assert_eq!(exit_of(Stop::Refused("x".into())).0, 2);
            assert_eq!(exit_of(Stop::Forbidden("x".into())).0, 2);
            assert_eq!(exit_of(Stop::Unavailable("x".into())).0, 5);
            // The daemon's text is sanitized.
            let (_, m) = exit_of(Stop::Refused("bad\x1b[2J\nnews".into()));
            assert!(!m.contains('\x1b') && !m.contains('\n'), "{m:?}");
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn pair_url_is_workspace_origin() {
        let local = pair_url(true, 47810, "abc_-");
        assert_eq!(local, "http://localhost:47810/#pair=abc_-");
        let hub = pair_url(false, 47810, "abc_-");
        assert_eq!(hub, "https://workspace.saiife.com/#pair=abc_-");
        for u in [&local, &hub] {
            let (before, after) = u.split_once('#').unwrap();
            assert_eq!(after, "pair=abc_-");
            assert!(!before.contains("abc_-") && !before.contains('?'), "{u}");
        }
    }

    /// No hub is configured anywhere on the machine (`--hub` is a `serve` flag), so
    /// `pair` cannot tell whether the hosted page can reach it: the user says which
    /// page pairs, and a plain `pair` explains both.
    #[test]
    fn pair_needs_local_or_hosted() {
        assert!(matches!(page_choice(true, false), Ok(true)));
        assert!(matches!(page_choice(false, true), Ok(false)));
        let Err(m) = page_choice(false, false) else {
            panic!("a plain pair must be refused");
        };
        assert!(m.contains("--local") && m.contains("--hosted"), "{m}");
        assert!(m.contains("saiife workspace serve --hub wss://"), "{m}");
    }

    #[test]
    fn pair_url_hint_when_origin_missing() {
        let h = origins_hint(&["http://localhost:47810".to_string()]).unwrap();
        let lines: Vec<&str> = h.lines().collect();
        assert_eq!(
            lines,
            [
                "Touches from workspace.saiife.com need this in the machine's config:",
                "Add to your [workspace] table:",
                r#"origins = ["http://localhost:47810", "https://workspace.saiife.com"]"#,
                "Add it, reload the daemon, then run saiife workspace pair --hosted again. \
                 A pairing made without it has no touches.",
            ],
            "{h}"
        );
    }

    #[test]
    fn pair_url_hint_line_is_toml() {
        // TOML string escaping, not Rust Debug quoting (which writes
        // `\u{301}`, not TOML).
        let odd = ["http://a\"b\\c".to_string(), "http://e\u{301}".to_string()];
        let h = origins_hint(&odd).unwrap();
        let line = h.lines().find(|l| l.starts_with("origins = ")).unwrap();
        let t: toml::Table = toml::from_str(line).unwrap_or_else(|e| panic!("{line}: {e}"));
        let got: Vec<&str> = t["origins"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(
            got,
            [
                odd[0].as_str(),
                odd[1].as_str(),
                "https://workspace.saiife.com"
            ]
        );
    }

    #[test]
    fn no_hint_when_present() {
        let o = vec![
            "http://localhost:47810".to_string(),
            "https://workspace.saiife.com".to_string(),
        ];
        assert_eq!(origins_hint(&o), None);
    }

    #[test]
    fn qr_text_is_nonempty_unicode() {
        let q = qr_text(&pair_url(true, 47810, "abc"));
        assert!(q.lines().count() > 8, "{q}");
        assert!(!q.is_ascii(), "{q}");
        assert!(q.contains('\u{2588}') || q.contains('\u{2580}') || q.contains('\u{2584}'));
    }
}
