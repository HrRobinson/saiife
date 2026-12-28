//! saiife CLI.
//!
//! - `saiife test "<cmd>"` -> exit 0 allow / exit 1 deny (reason to stderr)
//! - `saiife explain "<cmd>"` / `--read <path>` / `--write <path>` -> decision trace to stdout, always exit 0
//! - `saiife check` -> read agent pre-tool JSON on stdin, audit, answer the hook (silent allow / block); FAIL OPEN on error.
//! - `saiife check --managed` -> locked mode: guard in a worker, record through the daemon; FAIL CLOSED on error.
//! - `saiife init [--off]` -> hook the agents into this project (or remove exactly that)
//! - `saiife status` -> tamper checks; exit 1 if any fails
//! - `saiife packs [ID]` -> list packs and which are on here, or one pack's rules
//! - `saiife audit` -> the audit log as a table
//! - `saiife daemon --system` -> saiifed, the locked-mode daemon (Linux, macOS or Windows, as the daemon user)
//! - `saiife daemon --user` -> the personal broker, as the logged-in user (Linux, macOS or Windows; not a security boundary)
//! - `saiife system install|uninstall` -> set up or remove locked mode (Linux, macOS or Windows; root or an elevated admin)
//! - `saiife secret add|list|rotate|remove|import` -> the vault, through the locked daemon or the personal broker (admin)
//! - `saiife api <service> <operation> [k=v ...]` / `--list` / `result <id>` -> connector calls through the locked daemon or the personal broker
//! - `saiife policy check|test <file>` / `show` / `reload` -> check and test a policy file; show or reload the one in force
//! - `saiife doctor [--json]` -> locked-mode host checks; exit 0 pass / 1 warning / 2 failure

#![forbid(unsafe_code)]

use std::io::Write;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[macro_use]
mod out;

mod account_rules_cmd;
#[cfg(unix)]
mod activity_cfg;
mod after_run;
mod api_cmd;
mod approvals_cmd;
mod audit_cmd;
mod audit_locked;
// `__blind-calc`, the Data Shield calculator process (plan 45).
#[cfg(target_os = "linux")]
mod blind_calc;
// `__calc-guest`, the Data Shield calculator VM's server (plan 52).
#[cfg(target_os = "linux")]
mod calc_guest;
// `saiife blind ask | status | audit`: Data Shield (plan 48; Linux only).
mod blind_cmd;
#[cfg(unix)]
mod box_attach;
mod box_cmd;
mod box_image_cmd;
// `box diff | land | apply | push` and the land commit (plan 39).
#[cfg(unix)]
mod box_land_cmd;
// The repo disk of `box spawn` (plan 37).
#[cfg(unix)]
mod box_repo;
mod box_vmm_cmd;
mod box_vmm_helper;
#[cfg(any(unix, windows))]
mod broker;
mod check;
mod check_managed;
#[cfg(unix)]
mod claude_blocking_cmd;
mod collection;
mod connect_cmd;
mod deadline_scale;
mod dev_ask;
mod dev_cmd;
mod dev_park;
#[cfg(any(unix, windows))]
mod doctor_cmd;
#[cfg(any(unix, windows))]
mod env_cmd;
mod eval;
#[cfg(debug_assertions)]
mod fake_mcp;
mod hook_timing;
#[cfg(unix)]
mod import_cmd;
mod init_cmd;
mod lockdown_cmd;
mod mcp_cmd;
mod mcp_pins_cmd;
#[cfg(target_os = "linux")]
mod mcp_spawn;
mod next_step;
mod packs_cmd;
mod path_check;
mod paths;
mod policy_cmd;
mod project;
#[cfg(debug_assertions)]
mod read_segments_cmd;
mod rejudge;
mod report;
mod report_html;
mod rules_cmd;
mod run_cmd;
mod secret_cmd;
mod setup_cmd;
mod status_cmd;
#[cfg(any(unix, windows))]
mod system_cmd;
mod system_view;
mod text;
mod touch_cmd;
#[cfg(any(unix, windows))]
mod tty;
mod win_locked;
mod workspace_cmd;

use saiifeguard::builtins::builtin_packs;
use saiifeguard::engine::{AllowTrace, Decision, Engine};
use saiifeguard::pathrule::Access;
use saiifeguard::profile::{select_active, Profile};

#[derive(Parser)]
#[command(
    name = "saiife",
    version,
    about = "Guard and audit for AI coding agents",
    before_help = "New here? Run: saiife setup",
    arg_required_else_help = true
)]
struct Cli {
    /// Enable an opt-in pack by id (repeatable), e.g. `--pack cloud.gcloud`.
    /// Default-on packs (core.*) are always active.
    #[arg(long = "pack", global = true, value_name = "PACK_ID")]
    packs: Vec<String>,

    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Judge a command: exit 0 = allow, exit 1 = deny.
    Test { command: String },
    /// Print the full decision trace for a command, or for a file tool
    /// reading or writing a path (always exit 0).
    #[command(group(clap::ArgGroup::new("what").required(true).args(["command", "read", "write"])))]
    Explain {
        command: Option<String>,
        /// Explain a read tool (Read, read_file, …) opening this path.
        #[arg(long, value_name = "PATH")]
        read: Option<String>,
        /// Explain a write tool (Write, Edit, apply_patch, …) changing this path.
        #[arg(long, value_name = "PATH")]
        write: Option<String>,
        /// Judge as the host (default) or as inside a box: the box profile
        /// leaves out user rules marked `where = "host"`.
        #[arg(long, value_parser = ["host", "box"], default_value = "host")]
        profile: String,
    },
    /// Hook mode: read a pre-tool JSON payload on stdin, decide, audit, respond.
    Check {
        /// Deny via exit code 2 + stderr reason (universal agent contract)
        /// instead of the JSON permissionDecision payload.
        #[arg(long = "hook-exit")]
        hook_exit: bool,
        /// Which agent is calling (claude, codex, gemini); recorded in the audit log.
        #[arg(long = "agent", default_value = "unknown")]
        agent: String,
        /// Locked mode (Linux, macOS, Windows): judge in a worker process, record through
        /// the saiife daemon, fail closed on every error. Implies --hook-exit.
        #[arg(long)]
        managed: bool,
        /// The system config (default /etc/saiife/config.toml). The
        /// developer hook reads which agents are managed and whether to
        /// fail closed from it.
        #[arg(long = "system-config", hide = true)]
        system_config: Option<std::path::PathBuf>,
        /// The hook event when it is not a tool call (Claude Code's
        /// ConfigChange hook: `config-change`). Locked mode only.
        #[arg(long, value_parser = ["config-change"], requires = "managed")]
        event: Option<String>,
        /// Judge as the host (default) or as inside a box: the box profile
        /// leaves out user rules marked `where = "host"`.
        #[arg(long, hide = true, value_parser = ["host", "box"], default_value = "host")]
        profile: String,
        /// This run is Claude Code's personal entry that blocks the call when
        /// saiife fails; the value is that entry's timeout in seconds.
        #[arg(
            long = "blocking-entry",
            hide = true,
            value_name = "SECS",
            conflicts_with = "managed"
        )]
        blocking_entry: Option<String>,
        /// Claude Code's PostToolUse hook: compare the tool call that ran with
        /// the one saiife judged. Never blocks; always exits 0.
        #[arg(
            long = "after-run",
            hide = true,
            conflicts_with_all = ["managed", "blocking_entry", "event"]
        )]
        after_run: bool,
        /// Claude Code's personal entry with this saiife's whole path: judges
        /// the call when the shared entry would run another saiife, or none.
        #[arg(
            long = "path-check",
            hide = true,
            conflicts_with_all = ["managed", "blocking_entry", "event", "after_run"]
        )]
        path_check: bool,
    },
    /// Turn saiife on for this project: write the guard hook into each
    /// agent's project config and create .saiife/config.toml.
    Init {
        /// Agent to set up (claude, codex, gemini; repeatable). Default: every
        /// supported agent found on PATH.
        #[arg(long = "agent", value_name = "AGENT")]
        agents: Vec<String>,
        /// Remove exactly what `saiife init` added.
        #[arg(long, conflicts_with = "agents")]
        off: bool,
        /// Read the locked-mode tree under this directory (tests).
        #[arg(long, hide = true, value_name = "DIR")]
        root: Option<std::path::PathBuf>,
    },
    /// Set saiife up for this project in one go: find the agents, guard
    /// the project, offer packs and never-rules, show one real block, and
    /// print the one next step.
    Setup {
        /// Agent to set up (claude, codex, gemini; repeatable). Default: every
        /// supported agent found on PATH.
        #[arg(long = "agent", value_name = "AGENT")]
        agents: Vec<String>,
        /// Take every default without asking.
        #[arg(long)]
        yes: bool,
        /// Skip the demo block.
        #[arg(long = "no-demo")]
        no_demo: bool,
        /// Print one JSON object: each step's result and the next step.
        #[arg(long)]
        json: bool,
        /// Read the locked-mode tree under this directory (tests).
        #[arg(long, hide = true, value_name = "DIR")]
        root: Option<std::path::PathBuf>,
    },
    /// Check that this project is still guarded; exit 1 if any check fails.
    Status {
        /// Read the locked-mode tree under this directory (tests).
        #[arg(long, hide = true, value_name = "DIR")]
        root: Option<std::path::PathBuf>,
    },
    /// List packs: id, on by default, on here, rule count, summary. With a
    /// pack id: that pack's command and path rules.
    Packs {
        /// Show the rules of this pack.
        #[arg(value_name = "ID")]
        id: Option<String>,
        /// Print the built-in catalog as JSON (id, default_on, rule ids,
        /// summary), for account rules.
        #[arg(long, conflicts_with = "id")]
        json: bool,
    },
    /// Show the audit log: every allowed, blocked and fail-open decision.
    #[command(args_conflicts_with_subcommands = true)]
    Audit {
        #[command(subcommand)]
        action: Option<AuditAction>,
        /// Only records newer than this, e.g. 30m, 24h, 7d.
        #[arg(long)]
        since: Option<String>,
        /// Only records from this project directory (or below it).
        #[arg(long)]
        project: Option<String>,
        /// Only records from this agent (claude, codex, gemini).
        #[arg(long)]
        agent: Option<String>,
        /// Only blocked actions.
        #[arg(long)]
        blocked: bool,
        /// Only records of this kind: connector, approval, guard, or hook (a hook
        /// call that ended without a verdict, or whose allow the service denied).
        #[arg(long, value_parser = ["connector", "approval", "guard", "hook"])]
        kind: Option<String>,
        /// Only records of this connector service (locked mode).
        #[arg(long, value_name = "NAME")]
        service: Option<String>,
        /// The system config (default /etc/saiife/config.toml).
        #[arg(long = "system-config", hide = true)]
        system_config: Option<std::path::PathBuf>,
        /// The personal broker's log ($XDG_DATA_HOME/saiife/broker/audit;
        /// not a security boundary).
        #[arg(long, conflicts_with = "system_config")]
        broker: bool,
        /// Write a self-contained HTML report instead of the table (default name: saiife-report-YYYY-MM-DD.html here).
        #[arg(long, value_name = "PATH", num_args = 0..=1, default_missing_value = "")]
        report: Option<String>,
    },
    /// Run saiifed: the locked-mode daemon (--system, as the `[daemon] user`) or the personal broker (--user) (Linux, macOS, Windows).
    Daemon {
        /// System daemon mode (locked mode).
        #[arg(long, conflicts_with = "user")]
        system: bool,
        /// Personal broker mode, as your own user ($XDG_RUNTIME_DIR/saiife/;
        /// not a security boundary).
        #[arg(long)]
        user: bool,
        /// With --user: print the systemd user unit or the launchd plist
        /// for this binary and exit (writes no file, runs no service manager).
        #[arg(long = "print-unit", value_name = "KIND", requires = "user", value_parser = ["systemd", "launchd"])]
        print_unit: Option<String>,
        /// With --user (Windows): start the personal broker at logon (a value under
        /// HKCU\...\Run) or stop doing so.
        #[cfg(windows)]
        #[arg(long, value_name = "on|off", requires = "user", conflicts_with = "print_unit", value_parser = ["on", "off"])]
        autostart: Option<String>,
        /// Test seam (debug builds): the locked-host marker to check.
        #[cfg(debug_assertions)]
        #[arg(long = "locked-marker", value_name = "PATH", hide = true)]
        locked_marker: Option<std::path::PathBuf>,
        /// The system config (default /etc/saiife/config.toml).
        #[arg(long, value_name = "FILE")]
        config: Option<std::path::PathBuf>,
        /// Where the signing key lives (default $STATE_DIRECTORY, else /var/lib/saiife).
        #[arg(long = "state-dir", value_name = "DIR")]
        state_dir: Option<std::path::PathBuf>,
        /// Where `vault-key` lives (default $CREDENTIALS_DIRECTORY; macOS:
        /// `vault.key` in /var/db/saiife/keys).
        #[arg(long = "credentials-dir", value_name = "DIR", hide = true)]
        credentials_dir: Option<std::path::PathBuf>,
    },
    /// Check the machine locked mode relies on: exit 0 all pass, 1 a
    /// warning, 2 a failure.
    Doctor {
        /// Check this agent user (root only, unless it is you).
        #[arg(long, value_name = "NAME")]
        user: Option<String>,
        /// Machine-readable output.
        #[arg(long)]
        json: bool,
        /// Check the locked-mode tree under this directory (tests).
        #[arg(long, hide = true, value_name = "DIR")]
        root: Option<std::path::PathBuf>,
    },
    /// The locked-mode guard worker (`check --managed` spawns it). With
    /// `--serve`, the service's warm re-judge worker (plan 21).
    #[command(name = "__eval", hide = true)]
    Eval {
        #[arg(long)]
        serve: bool,
    },
    /// The MCP gateway's spawn helper (the daemon runs it): reads a spawn
    /// spec on stdin, confines itself, execs the server.
    #[command(name = "__mcp-spawn", hide = true)]
    McpSpawn,
    /// The Data Shield calculator (the daemon runs it, plan 45): reads one
    /// job frame on stdin, confines itself, runs the method on the
    /// read-only snapshot, writes one answer frame. Linux only.
    #[command(name = "__blind-calc", hide = true)]
    BlindCalc,
    /// The Data Shield calculator VM's server (plan 52): serves PING and JOB
    /// connections, one `__blind-calc` child per job. Linux only.
    #[command(name = "__calc-guest", hide = true)]
    CalcGuest {
        /// Debug builds only: one connection on stdin and stdout.
        #[cfg(debug_assertions)]
        #[arg(long, requires = "data")]
        stdio: bool,
        /// Debug builds only: the snapshot file `GUEST_SNAPSHOT` maps to.
        #[cfg(debug_assertions)]
        #[arg(long, requires = "stdio")]
        data: Option<std::path::PathBuf>,
    },
    /// The box VMM launcher (the daemon runs it): checks a box's vm.json,
    /// then execs the pinned Cloud Hypervisor. Unix only.
    #[command(name = "__box-vmm", hide = true)]
    BoxVmm {
        dir: std::path::PathBuf,
        /// The locked layout (system install) instead of the user's own.
        #[arg(long)]
        locked: bool,
        /// A calculator box (plan 52): its dir is in the calc layout, not
        /// the agent boxes'.
        #[arg(long)]
        calc: bool,
    },
    /// The box guest init and its helpers (inside the box VM only).
    #[command(name = "__guest", hide = true)]
    Guest {
        #[command(subcommand)]
        cmd: GuestCmd,
    },
    /// Test seam (debug builds): a scripted MCP stdio server.
    #[cfg(debug_assertions)]
    #[command(name = "__fake-mcp-server", hide = true)]
    FakeMcpServer(fake_mcp::FakeArgs),
    /// Test seam (debug builds): what the shell readers took each line to be,
    /// for scripts/differential-windows.ps1. A JSON file in, a JSON file out.
    #[cfg(debug_assertions)]
    #[command(name = "__read-segments", hide = true)]
    ReadSegments {
        input: std::path::PathBuf,
        output: std::path::PathBuf,
    },
    /// Locked mode or the personal broker (Linux, macOS, Windows, admin): add, list, rotate or
    /// remove the secrets in the daemon's vault. Values never leave the daemon.
    Secret {
        /// The system config (default /etc/saiife/config.toml).
        #[arg(long = "system-config", hide = true, global = true)]
        system_config: Option<std::path::PathBuf>,
        #[command(subcommand)]
        action: secret_cmd::SecretAction,
    },
    /// Locked mode or the personal broker (Linux, macOS, Windows, admin): set up a connector service. Stores its
    /// secret and writes policy.d/<service>.toml with every operation
    /// commented out (deny-all until you edit it).
    Connect(connect_cmd::ConnectArgs),
    /// Locked mode or the personal broker (Linux, macOS, Windows): run one allowed, root-owned command with a
    /// secret in its environment; its output is masked.
    ///
    /// Trust boundary: any process of the agent's uid can lease a listed
    /// secret from the daemon; the executable check binds only this honest
    /// client. The boundary is the uid plus its scope. The command runs as
    /// you and holds the value while it runs. Prefer a connector wherever
    /// one exists, and list only purpose-built, argument-constrained
    /// programs in run_allow.
    ///
    /// `--cloud <service>` (STS mode) instead puts AWS session credentials
    /// for that service in the command's environment: at most 15 minutes,
    /// scoped by a session policy built from the saiife policy. As with
    /// `--secret`, any process of your uid can obtain these credentials
    /// from the daemon; the executable check binds only this client.
    #[command(group(
        clap::ArgGroup::new("lease")
            .required(true)
            .args(["secrets", "cloud"])
    ))]
    Run {
        /// The system config (default /etc/saiife/config.toml).
        #[arg(long = "system-config", hide = true)]
        system_config: Option<std::path::PathBuf>,
        /// The secret and the variable to set: NAME or NAME:ENV_VAR.
        #[arg(long = "secret", value_name = "NAME[:ENV_VAR]")]
        secrets: Vec<String>,
        /// STS mode: short AWS credentials for this service (`mode = "sts"`).
        /// Any process of your uid can obtain them from the daemon; the
        /// executable check binds only this client.
        #[arg(long = "cloud", value_name = "SERVICE")]
        cloud: Option<String>,
        /// The command and its arguments, after `--`.
        #[arg(last = true, required = true, value_name = "CMD")]
        command: Vec<String>,
    },
    /// Locked mode or the personal broker (Linux, macOS, Windows): call a connector operation through the
    /// daemon, list the ones you may call (--list), or fetch the result of an
    /// approved request (`saiife api result <id>`). The credential never reaches you.
    Api(api_cmd::ApiArgs),
    /// Locked mode or the personal broker (Linux, macOS, Windows): an MCP server on stdio that offers the
    /// connector operations you may call as tools, each call brokered by
    /// the daemon like `saiife api`.
    Mcp(mcp_cmd::McpArgs),
    /// Locked mode or the personal broker (Linux, macOS, Windows): list, show and decide ask-gated requests.
    /// `approvals [list] [--all|--pending] [--json]`, `approvals show <id>`.
    Approvals {
        /// The system config (default /etc/saiife/config.toml).
        #[arg(long = "system-config", hide = true, global = true)]
        system_config: Option<std::path::PathBuf>,
        #[command(flatten)]
        list: approvals_cmd::ListArgs,
        #[command(subcommand)]
        action: Option<approvals_cmd::ApprovalsAction>,
    },
    /// Locked mode and the personal broker (Linux, macOS): your account's signed rules chain:
    /// create it, pin this machine to it, sign drafts, accept loosening, turn it off.
    AccountRules {
        /// The system config (default /etc/saiife/config.toml).
        #[arg(long = "system-config", hide = true, global = true)]
        system_config: Option<std::path::PathBuf>,
        #[command(subcommand)]
        action: account_rules_cmd::AccountRulesAction,
    },
    /// Locked mode and the personal broker: enrol, list, remove and test the FIDO2 keys your touch approvals use.
    Touch {
        /// The system config (default /etc/saiife/config.toml).
        #[arg(long = "system-config", hide = true, global = true)]
        system_config: Option<std::path::PathBuf>,
        #[command(subcommand)]
        action: touch_cmd::TouchAction,
    },
    /// Locked mode or the personal broker (Linux, macOS, Windows, approver): approve request <id>. For your own
    /// request (`same_user = "reauth"`) you are asked to authenticate.
    /// A touch-class request asks you to touch your enrolled key (saiife touch).
    Approve {
        /// The system config (default /etc/saiife/config.toml).
        #[arg(long = "system-config", hide = true)]
        system_config: Option<std::path::PathBuf>,
        /// The request's id.
        id: u64,
        /// A note, recorded with the decision.
        #[arg(long)]
        note: Option<String>,
        /// Approve a request whose body is over 1 MiB and was shown cut.
        #[arg(long)]
        accept_truncated: bool,
    },
    /// Locked mode or the personal broker (Linux, macOS, Windows, approver): reject request <id>.
    Reject {
        /// The system config (default /etc/saiife/config.toml).
        #[arg(long = "system-config", hide = true)]
        system_config: Option<std::path::PathBuf>,
        /// The request's id.
        id: u64,
        /// A note, recorded with the decision.
        #[arg(long)]
        note: Option<String>,
    },
    /// Locked mode (Linux, macOS, Windows, admin or approver): `on` denies every connector
    /// request (`--scope connectors`) or also every hook call (`--scope
    /// all`); `off` lifts it; no subcommand shows the state.
    Lockdown {
        /// The system config (default /etc/saiife/config.toml).
        #[arg(long = "system-config", hide = true, global = true)]
        system_config: Option<std::path::PathBuf>,
        #[command(subcommand)]
        action: Option<lockdown_cmd::LockdownAction>,
    },
    /// The Workspace link (Linux, macOS): pair a browser, list or remove
    /// paired browsers, run the localhost UI and the hub client.
    Workspace {
        /// The system config (default /etc/saiife/config.toml).
        #[arg(long = "system-config", hide = true, global = true)]
        system_config: Option<std::path::PathBuf>,
        #[command(subcommand)]
        action: workspace_cmd::WorkspaceAction,
    },
    /// Check and test a policy kept in a file (`check`, `test`), show the
    /// one in force (`show`: locked mode, else the system config file), or
    /// reload it (`reload`: locked mode or the personal broker).
    Policy {
        /// The system config (default /etc/saiife/config.toml).
        #[arg(long = "system-config", hide = true, global = true)]
        system_config: Option<std::path::PathBuf>,
        #[command(subcommand)]
        action: policy_cmd::PolicyAction,
    },
    /// Environments (`[environments.<name>]`): list them, or choose the
    /// one that applies (locked mode: root rebinds a scope).
    Env {
        /// The system config (default /etc/saiife/config.toml).
        #[arg(long = "system-config", hide = true, global = true)]
        system_config: Option<std::path::PathBuf>,
        #[command(subcommand)]
        action: env_cmd::EnvAction,
    },
    /// Boxes: sandboxed VMs where an agent works on a copy of a repo (preview).
    Box {
        /// The system config (default /etc/saiife/config.toml).
        #[arg(long = "system-config", hide = true, global = true)]
        system_config: Option<std::path::PathBuf>,
        #[command(subcommand)]
        action: box_cmd::BoxAction,
    },
    /// Data Shield (Linux): ask questions about a local dataset; only
    /// stand-ins and synthetic rows reach the cloud planner.
    Blind {
        /// The system config (default /etc/saiife/config.toml).
        #[arg(long = "system-config", hide = true, global = true)]
        system_config: Option<std::path::PathBuf>,
        #[command(subcommand)]
        action: blind_cmd::BlindAction,
    },
    /// Local dev environments: compose stacks behind one HTTPS proxy (preview).
    Dev {
        #[command(subcommand)]
        action: dev_cmd::DevAction,
    },
    /// Never-rules from CLAUDE.md, AGENTS.md, GEMINI.md and rules files, as enforced packs.
    Rules {
        #[arg(
            long = "config",
            visible_alias = "system-config",
            value_name = "FILE",
            global = true
        )]
        config: Option<std::path::PathBuf>,
        #[command(subcommand)]
        action: Option<rules_cmd::RulesAction>,
    },
    /// Locked mode: install or uninstall the system setup (root, or an elevated
    /// administrator on Windows).
    #[cfg(any(unix, windows))]
    System {
        #[command(subcommand)]
        action: system_cmd::SystemAction,
    },
}

#[derive(Subcommand)]
enum GuestCmd {
    /// The guest service (saiife-guest.service): hello, setup, the agent.
    Init,
    /// Report an event to the guest init; the Stop hook sends `turn-finished`.
    Event { name: String },
}

#[derive(Subcommand)]
enum AuditAction {
    /// Check that the audit log has not been edited, reordered or cut.
    Verify {
        /// A forwarded copy (one JSONL file, or a dir of month files): the
        /// local log must hold every checkpoint it has and reach its end.
        #[arg(long, value_name = "FILE|DIR")]
        external: Option<std::path::PathBuf>,
        /// The system config (default /etc/saiife/config.toml).
        #[arg(long = "system-config", hide = true)]
        system_config: Option<std::path::PathBuf>,
        /// Check the personal broker's log instead (not a security boundary).
        #[arg(long, conflicts_with_all = ["system_config", "external"])]
        broker: bool,
    },
}

/// What Windows still cannot do, as the spec's refusal says it. `None`: the command runs.
#[cfg(windows)]
fn windows_refusal(cmd: &Cmd) -> Option<&'static str> {
    /// W18: no sandbox for a gateway's children.
    const NO_GATEWAY: &str = "saiife: locked mode is not supported here: the MCP gateway needs Linux. Developer mode works as before.";
    match cmd {
        Cmd::McpSpawn => Some(NO_GATEWAY),
        Cmd::BoxVmm { .. } => Some("saiife: __box-vmm: boxes need Linux or macOS"),
        Cmd::Guest { .. } => Some("saiife: __guest: runs inside a box VM"),
        Cmd::AccountRules { .. } => {
            Some("saiife: account-rules: this version runs on Linux and macOS")
        }
        // `daemon --system` and `daemon --user` both run on Windows (plan 19b).
        Cmd::Daemon { .. } => None,
        // No wildcard: a new subcommand must be put on one side or the other here, or this
        // does not compile.
        // Says itself that it needs Linux (exit 5).
        Cmd::BlindCalc
        | Cmd::CalcGuest { .. }
        | Cmd::Blind { .. }
        | Cmd::System { .. }
        | Cmd::Doctor { .. }
        | Cmd::Audit { .. }
        | Cmd::Approvals { .. }
        | Cmd::Touch { .. }
        | Cmd::Approve { .. }
        | Cmd::Reject { .. }
        | Cmd::Check { .. }
        | Cmd::Eval { .. }
        | Cmd::Secret { .. }
        | Cmd::Connect(..)
        | Cmd::Run { .. }
        | Cmd::Api(_)
        | Cmd::Mcp(_)
        | Cmd::Lockdown { .. }
        | Cmd::Workspace { .. }
        | Cmd::Env { .. }
        | Cmd::Box { .. }
        | Cmd::Dev { .. }
        | Cmd::Rules { .. }
        | Cmd::Policy { .. }
        | Cmd::Test { .. }
        | Cmd::Explain { .. }
        | Cmd::Init { .. }
        | Cmd::Setup { .. }
        | Cmd::Status { .. }
        | Cmd::Packs { .. } => None,
        #[cfg(debug_assertions)]
        Cmd::FakeMcpServer(_) | Cmd::ReadSegments { .. } => None,
    }
}

fn main() -> ExitCode {
    // W28: first thing, before anything can load a DLL. The hook denies without it; any
    // other command says so and goes on.
    #[cfg(windows)]
    let dll_problem = saiife_win::ffi::process::harden_dll_search().err();
    #[cfg(not(windows))]
    let dll_problem: Option<std::io::Error> = None;

    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => return arg_error(e),
    };

    #[cfg(windows)]
    if let Some(line) = windows_refusal(&cli.command) {
        eprintln!("{line}");
        return ExitCode::from(2);
    }
    if let Some(e) = &dll_problem {
        let managed_hook = matches!(&cli.command, Cmd::Check { managed: true, .. });
        if !managed_hook {
            warn(&format!("cannot restrict the DLL search: {e}"));
        }
    }

    // Hook mode compiles only the packs it needs (it runs on every agent
    // tool call); every other command lists or judges across all packs.
    if let Cmd::Check {
        hook_exit,
        agent,
        managed,
        system_config,
        event,
        profile,
        blocking_entry,
        after_run,
        path_check,
    } = &cli.command
    {
        if *managed {
            let config = system_config
                .as_deref()
                .unwrap_or(std::path::Path::new(check_managed::SYSTEM_CONFIG));
            if let Some(e) = dll_problem {
                let why = format!("cannot restrict the DLL search: {e}");
                return check_managed::run_denied(agent, config, event.as_deref(), why);
            }
            return check_managed::run(agent, config, event.as_deref());
        }
        if *after_run {
            return after_run::run(agent, system_config.as_deref());
        }
        if *path_check {
            return path_check::run(&cli.packs, agent, system_config.as_deref());
        }
        return check::run(
            &cli.packs,
            *hook_exit,
            agent,
            system_config.as_deref(),
            Profile::from_name(profile).unwrap_or_default(),
            match blocking_entry {
                None => check::Entry::Base,
                Some(v) => check::Entry::Blocking(dev_park::hook_timeout(Some(v.as_ref()))),
            },
        );
    }
    if let Cmd::Eval { serve } = cli.command {
        return match serve {
            true => eval::serve_main(),
            false => eval::worker_main(),
        };
    }
    if let Cmd::BoxVmm { dir, locked, calc } = cli.command {
        return box_vmm_helper::run(dir, locked, calc);
    }
    if let Cmd::Guest { cmd } = cli.command {
        return guest_cmd(cmd);
    }
    // Before any config is read: the calculator needs none.
    if let Cmd::BlindCalc = cli.command {
        #[cfg(target_os = "linux")]
        return blind_calc::run();
        #[cfg(not(target_os = "linux"))]
        {
            eprintln!("saiife: Data Shield runs on Linux in this release");
            return ExitCode::from(5);
        }
    }
    if let Cmd::CalcGuest { .. } = cli.command {
        #[cfg(target_os = "linux")]
        return {
            #[cfg(debug_assertions)]
            let Cmd::CalcGuest { stdio, data } = cli.command
            else {
                unreachable!()
            };
            #[cfg(debug_assertions)]
            let code = calc_guest::run(stdio, data);
            #[cfg(not(debug_assertions))]
            let code = calc_guest::run();
            code
        };
        #[cfg(not(target_os = "linux"))]
        {
            eprintln!("saiife: Data Shield runs on Linux in this release");
            return ExitCode::from(5);
        }
    }
    if let Cmd::McpSpawn = cli.command {
        #[cfg(target_os = "linux")]
        return mcp_spawn::run();
        #[cfg(not(target_os = "linux"))]
        {
            eprintln!("saiife: __mcp-spawn: the MCP gateway needs Linux");
            return ExitCode::from(126);
        }
    }
    #[cfg(debug_assertions)]
    if let Cmd::FakeMcpServer(args) = cli.command {
        return fake_mcp::run(args);
    }
    #[cfg(debug_assertions)]
    if let Cmd::ReadSegments { input, output } = cli.command {
        return read_segments_cmd::run(&input, &output);
    }
    #[cfg(unix)]
    if let Cmd::Daemon {
        system,
        user,
        print_unit,
        #[cfg(debug_assertions)]
        locked_marker,
        config,
        state_dir,
        credentials_dir,
    } = cli.command
    {
        // Release builds have no `--locked-marker`: always the real one.
        #[cfg(not(debug_assertions))]
        let locked_marker: Option<std::path::PathBuf> = None;
        return cmd_daemon(DaemonArgs {
            system,
            user,
            print_unit,
            locked_marker,
            config,
            state_dir,
            credentials_dir,
        });
    }
    #[cfg(windows)]
    if let Cmd::Daemon {
        system,
        user,
        print_unit,
        autostart,
        #[cfg(debug_assertions)]
        locked_marker,
        config,
        state_dir,
        credentials_dir,
    } = cli.command
    {
        if user {
            #[cfg(not(debug_assertions))]
            let locked_marker: Option<std::path::PathBuf> = None;
            return cmd_daemon_user(UserArgs {
                print_unit,
                autostart,
                locked_marker,
                paths_given: config.is_some() || state_dir.is_some() || credentials_dir.is_some(),
            });
        }
        if !system {
            eprintln!(
                "saiife: use `saiife daemon --system` (locked mode) or `saiife daemon --user` (personal broker)"
            );
            return ExitCode::from(2);
        }
        return win_daemon::run(win_daemon::Paths {
            config,
            state_dir,
            credentials_dir,
        });
    }
    if let Cmd::Secret {
        system_config,
        action,
    } = cli.command
    {
        return secret_cmd::run(system_config, action);
    }
    if let Cmd::Connect(args) = cli.command {
        return connect_cmd::run(args);
    }
    if let Cmd::Run {
        system_config,
        secrets,
        cloud,
        command,
    } = cli.command
    {
        return run_cmd::run(run_cmd::RunArgs {
            system_config,
            secrets,
            cloud,
            command,
        });
    }
    if let Cmd::Lockdown {
        system_config,
        action,
    } = cli.command
    {
        return lockdown_cmd::run(system_config, action);
    }
    if let Cmd::Workspace {
        system_config,
        action,
    } = cli.command
    {
        return workspace_cmd::run(system_config, action);
    }
    if let Cmd::Approvals {
        system_config,
        list,
        action,
    } = cli.command
    {
        return approvals_cmd::run(system_config, list, action);
    }
    if let Cmd::Touch {
        system_config,
        action,
    } = cli.command
    {
        return touch_cmd::run(system_config, action);
    }
    if let Cmd::AccountRules {
        system_config,
        action,
    } = cli.command
    {
        return account_rules_cmd::run(system_config, action);
    }
    if let Cmd::Approve {
        system_config,
        id,
        note,
        accept_truncated,
    } = cli.command
    {
        return approvals_cmd::decide(
            system_config,
            approvals_cmd::Decision::Approve {
                id,
                note,
                accept_truncated,
            },
        );
    }
    if let Cmd::Reject {
        system_config,
        id,
        note,
    } = cli.command
    {
        return approvals_cmd::decide(system_config, approvals_cmd::Decision::Reject { id, note });
    }
    if let Cmd::Api(a) = cli.command {
        return api_cmd::run(a);
    }
    if let Cmd::Mcp(a) = cli.command {
        return mcp_cmd::run(a);
    }
    if let Cmd::Policy {
        system_config,
        action,
    } = cli.command
    {
        return policy_cmd::run(system_config, action);
    }
    if let Cmd::Env {
        system_config,
        action,
    } = cli.command
    {
        return env_cmd::run(system_config, action);
    }
    if let Cmd::Box {
        system_config,
        action,
    } = cli.command
    {
        return box_cmd::run(system_config, action);
    }
    if let Cmd::Blind {
        system_config,
        action,
    } = cli.command
    {
        return blind_cmd::run(system_config, action);
    }
    if let Cmd::Dev { action } = cli.command {
        return dev_cmd::run(action);
    }
    if let Cmd::Rules { config, action } = cli.command {
        return rules_cmd::run(config, cli.packs, action);
    }
    #[cfg(any(unix, windows))]
    if let Cmd::System { action } = cli.command {
        return system_cmd::run(action);
    }
    #[cfg(any(unix, windows))]
    if let Cmd::Doctor { user, json, root } = cli.command {
        return doctor_cmd::run(user, json, root);
    }
    // Load the shipped built-in packs. Warnings are surfaced on stderr but are
    // never fatal (fail open). The default profile is default-on packs only;
    // `--pack <id>` additively enables opt-in packs.
    let (packs, warnings) = builtin_packs();
    for w in &warnings {
        warn(&format!("pack warning ({}): {}", w.source, w.message));
    }
    // `test`/`explain` resolve relative paths against this directory, like
    // a hook resolves them against the agent's.
    let cwd = std::env::current_dir().ok();
    let project = cwd
        .as_deref()
        .and_then(saiife_agents::config::find_project_root);
    let vars = || paths::path_vars(cwd.as_deref(), project.as_deref());
    // The developer's own user packs follow the built-ins in `test`,
    // `explain` and `packs`. One that does not load is reported and left
    // out, as the developer hook does.
    let profile = match &cli.command {
        Cmd::Explain { profile, .. } => Profile::from_name(profile).unwrap_or_default(),
        _ => Profile::Host,
    };
    // The packs `.saiife/config.toml` turns on, read once by the one loader
    // `test`, `explain` and `packs` share; its warnings are shown once.
    let (user, project_cfg) = match &cli.command {
        Cmd::Test { .. } | Cmd::Explain { .. } | Cmd::Packs { .. } => {
            let start = cwd.clone().unwrap_or_default();
            let found = project::project_packs(&start, &packs);
            for w in &found.warnings {
                warn(w);
            }
            (dev_user_pack_list(profile), found)
        }
        Cmd::Setup { .. } => (
            dev_user_pack_list(profile),
            project::ProjectPacks::default(),
        ),
        _ => (Vec::new(), project::ProjectPacks::default()),
    };
    let enabled: Vec<String> = cli
        .packs
        .iter()
        .chain(&project_cfg.enabled)
        .cloned()
        .collect();
    let active = || {
        let mut a = select_active(packs.clone(), &enabled);
        a.extend(user.iter().cloned());
        a
    };
    let engine = || Engine::new(active()).with_paths(vars());

    match cli.command {
        Cmd::Test { command } => cmd_test(&engine(), &command),
        Cmd::Explain {
            command,
            read,
            write,
            ..
        } => match (command, read, write) {
            (_, Some(path), _) => {
                cmd_explain_path(&engine(), &active(), &vars(), Access::Read, &path)
            }
            (_, _, Some(path)) => {
                cmd_explain_path(&engine(), &active(), &vars(), Access::Write, &path)
            }
            (command, _, _) => {
                cmd_explain(&engine(), &active(), &vars(), &command.unwrap_or_default())
            }
        },
        #[cfg(debug_assertions)]
        Cmd::FakeMcpServer(_) | Cmd::ReadSegments { .. } => unreachable!("handled above"),
        Cmd::Check { .. }
        | Cmd::Eval { .. }
        | Cmd::McpSpawn
        | Cmd::BlindCalc
        | Cmd::CalcGuest { .. }
        | Cmd::BoxVmm { .. }
        | Cmd::Guest { .. }
        | Cmd::Daemon { .. }
        | Cmd::System { .. }
        | Cmd::Secret { .. }
        | Cmd::Connect(..)
        | Cmd::Run { .. }
        | Cmd::Api(_)
        | Cmd::Mcp(_)
        | Cmd::Lockdown { .. }
        | Cmd::Workspace { .. }
        | Cmd::Approvals { .. }
        | Cmd::Touch { .. }
        | Cmd::AccountRules { .. }
        | Cmd::Policy { .. }
        | Cmd::Env { .. }
        | Cmd::Box { .. }
        | Cmd::Blind { .. }
        | Cmd::Dev { .. }
        | Cmd::Rules { .. }
        | Cmd::Approve { .. }
        | Cmd::Reject { .. }
        | Cmd::Doctor { .. } => {
            unreachable!("handled above")
        }
        Cmd::Init {
            off: true, root, ..
        } => init_cmd::off(root),
        Cmd::Init {
            agents,
            off: false,
            root,
        } => init_cmd::run(&packs, &agents, &cli.packs, root),
        Cmd::Setup {
            agents,
            yes,
            no_demo,
            json,
            root,
        } => {
            let args = setup_cmd::SetupArgs {
                agents,
                yes,
                no_demo,
                json,
            };
            setup_cmd::run(&packs, args, root, judge_of(engine()))
        }
        Cmd::Status { root } => status_cmd::run(&packs, root),
        Cmd::Packs { json: true, .. } => packs_cmd::run_json(&packs),
        Cmd::Packs { id, json: false } => packs_cmd::run(
            &packs,
            &user,
            &project_cfg,
            &cli.packs,
            &vars(),
            id.as_deref(),
        ),
        Cmd::Audit {
            action:
                Some(AuditAction::Verify {
                    external,
                    system_config,
                    broker,
                }),
            ..
        } => audit_cmd::verify(external.as_deref(), system_config.as_deref(), broker),
        Cmd::Audit {
            action: None,
            since,
            project,
            agent,
            blocked,
            kind,
            service,
            system_config,
            broker,
            report,
        } => audit_cmd::run(
            audit_cmd::RunArgs {
                since: since.as_deref(),
                project: project.as_deref(),
                agent: agent.as_deref(),
                blocked,
                kind: kind.as_deref(),
                service: service.as_deref(),
                report: report.as_deref(),
                system_config,
                broker,
            },
            &packs,
        ),
    }
}

/// `saiife __guest`: the box guest init, or one event to it.
fn guest_cmd(cmd: GuestCmd) -> ExitCode {
    let env = saiife_guest::GuestEnv::system();
    let r = match cmd {
        GuestCmd::Init => saiife_guest::run_init(&env),
        GuestCmd::Event { name } => match name.as_str() {
            "turn-finished" => {
                saiife_guest::send_local_event(&env, &saiife_guest::Event::TurnFinished)
            }
            other => {
                eprintln!("saiife: __guest event: unknown event {other:?} (known: turn-finished)");
                return ExitCode::from(2);
            }
        },
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("saiife: __guest: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `saiife daemon --system` on Windows (W10): inside the service dispatcher when the
/// service manager started this process, else on its own, where Ctrl+C stops it.
#[cfg(windows)]
mod win_daemon {
    use saiife_system::layout::{Layout, CONFIG, DAEMON_LOG, KEYS_DIR, STATE_DIR};
    use saiife_win::ffi::service::{run_as_service, ServiceCtl, NOT_A_SERVICE};
    use std::path::PathBuf;
    use std::process::ExitCode;
    use std::sync::Mutex;

    /// The flags; each default comes from the W9 layout, never from the environment.
    pub struct Paths {
        pub config: Option<PathBuf>,
        pub state_dir: Option<PathBuf>,
        pub credentials_dir: Option<PathBuf>,
    }

    /// `run_as_service` takes a plain function, so what it runs waits here.
    static PATHS: Mutex<Option<Paths>> = Mutex::new(None);

    fn options(paths: Paths) -> saiife_daemon::DaemonOptions {
        let layout = Layout::system();
        // Debug builds only: a test pipe, owned by this process's SID.
        #[cfg(debug_assertions)]
        let test_pipe = std::env::var("SAIIFE_TEST_PIPE").ok();
        #[cfg(not(debug_assertions))]
        let test_pipe = None;
        let config = paths.config.unwrap_or_else(|| layout.at(CONFIG));
        saiife_daemon::DaemonOptions {
            rejudge: crate::rejudge::for_system_daemon(&config),
            config,
            state_dir: paths.state_dir.unwrap_or_else(|| layout.at(STATE_DIR)),
            credentials_dir: Some(paths.credentials_dir.unwrap_or_else(|| layout.at(KEYS_DIR))),
            catalog: super::daemon_catalog(),
            directory: Box::new(saiife_policy::WinDirectory::system()),
            mode: saiife_daemon::DaemonMode::System,
            test_pipe,
        }
    }

    fn take_paths() -> Option<Paths> {
        PATHS.lock().unwrap_or_else(|p| p.into_inner()).take()
    }

    fn service_main(ctl: ServiceCtl) -> i32 {
        let Some(paths) = take_paths() else {
            return 2;
        };
        let log = Layout::system().at(DAEMON_LOG);
        saiife_daemon::run_service(options(paths), &log, ctl)
    }

    pub fn run(paths: Paths) -> ExitCode {
        *PATHS.lock().unwrap_or_else(|p| p.into_inner()) = Some(paths);
        match run_as_service(saiife_system::layout::WIN_SERVICE, service_main) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) if e.raw_os_error() == Some(NOT_A_SERVICE) => match take_paths() {
                Some(paths) => saiife_daemon::run(options(paths)),
                None => ExitCode::from(2),
            },
            Err(e) => {
                eprintln!("saiife: the service dispatcher failed: {e}");
                ExitCode::from(2)
            }
        }
    }
}

/// The `saiife daemon --user` flags on Windows.
#[cfg(windows)]
struct UserArgs {
    print_unit: Option<String>,
    /// `--autostart on|off`.
    autostart: Option<String>,
    /// `--locked-marker` (debug builds); `None` is the real marker.
    locked_marker: Option<std::path::PathBuf>,
    /// A `--config`, `--state-dir` or `--credentials-dir` was given.
    paths_given: bool,
}

/// `saiife daemon --user` on Windows (plan 19b, Task 11): the personal broker, as the
/// logged-in user, with its vault key in Credential Manager and its control pipe named
/// by the user's SID. `--autostart on|off` edits the logon `Run` value and exits.
#[cfg(windows)]
fn cmd_daemon_user(a: UserArgs) -> ExitCode {
    use saiife_system::layout::{Layout, INSTALLED};
    if a.print_unit.is_some() {
        eprintln!(
            "saiife: --print-unit is for systemd and launchd; on Windows use `saiife daemon --user --autostart on`"
        );
        return ExitCode::from(2);
    }
    if let Some(v) = &a.autostart {
        return user_autostart(v == "on");
    }
    if a.paths_given {
        eprintln!(
            "saiife: daemon --user takes no --config, --state-dir or --credentials-dir: its paths are fixed (%LOCALAPPDATA%\\saiife\\personal)"
        );
        return ExitCode::from(2);
    }
    let home = saiife_win::profile::home_dir();
    let paths =
        match saiife_system::personal::personal_paths(&|k| std::env::var_os(k), home.as_deref()) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("saiife: {e}");
                return ExitCode::from(2);
            }
        };
    // Debug builds only: a test pipe, owned by this process's SID.
    #[cfg(debug_assertions)]
    let test_pipe = std::env::var("SAIIFE_TEST_PIPE").ok();
    #[cfg(not(debug_assertions))]
    let test_pipe: Option<String> = None;
    let locked_marker = a
        .locked_marker
        .unwrap_or_else(|| Layout::system().at(INSTALLED));
    // An elevated admin, SYSTEM or a service account, a locked host or a locked config
    // are refused before the keychain is touched.
    if let Some(why) = saiife_daemon::personal_identity_problem(test_pipe.is_some()) {
        eprintln!("saiife: {why}");
        return ExitCode::from(2);
    }
    if let Err(e) =
        saiife_daemon::personal_preflight(&paths.config, &paths.socket_dir, &locked_marker)
    {
        eprintln!("saiife: {e}");
        return ExitCode::from(2);
    }
    let keychain: Box<dyn saiife_keychain::Keychain> = match saiife_keychain::from_env() {
        Ok(k) => k,
        Err(e) => Box::new(saiife_daemon::UnavailableKeychain(e)),
    };
    saiife_daemon::run(saiife_daemon::DaemonOptions {
        config: paths.config,
        state_dir: paths.state_dir,
        credentials_dir: None,
        catalog: daemon_catalog(),
        directory: Box::new(saiife_policy::WinDirectory::system()),
        rejudge: None,
        mode: saiife_daemon::DaemonMode::Personal {
            socket_dir: paths.socket_dir,
            audit_dir: paths.audit_dir,
            keychain,
            locked_marker,
        },
        test_pipe,
    })
}

/// `saiife daemon --user --autostart on|off`: the logon `Run` value for this binary.
#[cfg(windows)]
fn user_autostart(on: bool) -> ExitCode {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("saiife: cannot find this binary: {e}");
            return ExitCode::from(2);
        }
    };
    match saiife_system::user_unit::autostart(&mut saiife_system::user_unit::HkcuRun, &exe, on) {
        Ok(changed) => {
            let what = match (on, changed) {
                (true, _) => "on: the personal broker starts at logon",
                (false, true) => "off",
                (false, false) => "off (it was not on)",
            };
            println!("saiife: autostart {what}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("saiife: {e}");
            ExitCode::from(2)
        }
    }
}

#[cfg(unix)]
/// The `saiife daemon` flags.
struct DaemonArgs {
    system: bool,
    user: bool,
    print_unit: Option<String>,
    /// `--locked-marker` (debug builds); `None` is the real marker.
    locked_marker: Option<std::path::PathBuf>,
    config: Option<std::path::PathBuf>,
    state_dir: Option<std::path::PathBuf>,
    credentials_dir: Option<std::path::PathBuf>,
}

#[cfg(unix)]
/// `saiife daemon --system`: the system daemon, as the `[daemon] user`.
/// `saiife daemon --user`: the personal broker, as the logged-in user.
fn cmd_daemon(a: DaemonArgs) -> ExitCode {
    if a.system == a.user {
        eprintln!(
            "saiife: use `saiife daemon --system` (locked mode) or `saiife daemon --user` (personal broker)"
        );
        return ExitCode::from(2);
    }
    if a.user {
        return cmd_daemon_user(a);
    }
    let DaemonArgs {
        config,
        state_dir,
        credentials_dir,
        ..
    } = a;
    let platform = saiife_system::layout::Platform::current()
        .unwrap_or(saiife_system::layout::Platform::Linux);
    // systemd's StateDirectory= may list several dirs, colon-separated.
    let state_dir = state_dir
        .or_else(|| {
            std::env::var_os("STATE_DIRECTORY")
                .and_then(|v| v.to_str().and_then(|s| s.split(':').next()).map(Into::into))
                .filter(|p: &std::path::PathBuf| !p.as_os_str().is_empty())
        })
        .unwrap_or_else(|| daemon_default_dirs(platform).0.into());
    let config = config.unwrap_or_else(|| daemon_default_config(platform).into());
    saiife_daemon::run(saiife_daemon::DaemonOptions {
        rejudge: rejudge::for_system_daemon(&config),
        config,
        state_dir,
        credentials_dir: credentials_dir
            .or_else(|| std::env::var_os("CREDENTIALS_DIRECTORY").map(Into::into))
            .filter(|p: &std::path::PathBuf| !p.as_os_str().is_empty())
            .or_else(|| daemon_default_dirs(platform).1.map(Into::into)),
        catalog: daemon_catalog(),
        directory: Box::new(saiife_policy::Getent),
        mode: saiife_daemon::DaemonMode::System,
    })
}

#[cfg(unix)]
/// `saiife daemon --system`'s config when `--config` does not name one:
/// the platform's `layout::CONFIG`.
fn daemon_default_config(p: saiife_system::layout::Platform) -> &'static str {
    use saiife_system::layout::{macos_path, Platform, CONFIG};
    match p {
        Platform::Linux | Platform::Windows => CONFIG,
        Platform::Macos => macos_path(CONFIG).unwrap_or(CONFIG),
    }
}

#[cfg(unix)]
/// `saiife daemon --system`'s state and credentials dirs when neither a
/// flag nor systemd (`$STATE_DIRECTORY`, `$CREDENTIALS_DIRECTORY`) names
/// them. launchd sets neither, so macOS has both (spec 5.3).
fn daemon_default_dirs(p: saiife_system::layout::Platform) -> (&'static str, Option<&'static str>) {
    use saiife_system::layout::{macos_path, Platform, KEYS_DIR, STATE_DIR};
    match p {
        Platform::Linux | Platform::Windows => (STATE_DIR, None),
        Platform::Macos => (
            macos_path(STATE_DIR).unwrap_or(STATE_DIR),
            macos_path(KEYS_DIR),
        ),
    }
}

#[cfg(unix)]
/// `saiife daemon --user` (plan 16): the personal paths, the refusals that
/// need nothing opened, then the keychain. A keychain that cannot be
/// opened still starts the broker, with the vault unavailable.
fn cmd_daemon_user(a: DaemonArgs) -> ExitCode {
    if let Some(kind) = &a.print_unit {
        return print_unit(kind);
    }
    if !cfg!(any(target_os = "linux", target_os = "macos")) {
        eprintln!("{}", saiife_daemon::PERSONAL_UNSUPPORTED);
        return ExitCode::from(2);
    }
    if a.config.is_some() || a.state_dir.is_some() || a.credentials_dir.is_some() {
        eprintln!(
            "saiife: daemon --user takes no --config, --state-dir or --credentials-dir: its paths are fixed (XDG)"
        );
        return ExitCode::from(2);
    }
    let home = saiife_win::profile::home_dir();
    let paths =
        match saiife_system::personal::personal_paths(&|k| std::env::var_os(k), home.as_deref()) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("saiife: {e}");
                return ExitCode::from(2);
            }
        };
    let locked_marker = a
        .locked_marker
        .unwrap_or_else(|| saiife_system::layout::INSTALLED.into());
    // A locked host, root or a bad runtime dir is refused before the
    // keychain is touched.
    if let Err(e) =
        saiife_daemon::personal_preflight(&paths.config, &paths.socket_dir, &locked_marker)
    {
        eprintln!("saiife: {e}");
        return ExitCode::from(2);
    }
    let keychain: Box<dyn saiife_keychain::Keychain> = match saiife_keychain::from_env() {
        Ok(k) => k,
        Err(e) => Box::new(saiife_daemon::UnavailableKeychain(e)),
    };
    saiife_daemon::run(saiife_daemon::DaemonOptions {
        config: paths.config,
        state_dir: paths.state_dir,
        credentials_dir: None,
        catalog: daemon_catalog(),
        directory: Box::new(saiife_policy::Getent),
        rejudge: None,
        mode: saiife_daemon::DaemonMode::Personal {
            socket_dir: paths.socket_dir,
            audit_dir: paths.audit_dir,
            keychain,
            locked_marker,
        },
    })
}

#[cfg(unix)]
/// `saiife daemon --user --print-unit systemd|launchd`: the text for this
/// binary on stdout.
fn print_unit(kind: &str) -> ExitCode {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("saiife: cannot find this binary: {e}");
            return ExitCode::from(2);
        }
    };
    let text = match kind {
        "systemd" => saiife_system::user_unit::user_unit_text(&exe),
        _ => saiife_system::user_unit::launchd_plist_text(&exe),
    };
    match text {
        Ok(t) => {
            print!("{t}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("saiife: {e}");
            ExitCode::from(2)
        }
    }
}

#[cfg(any(unix, windows))]
/// The built-in packs as the daemon's policy catalog.
fn daemon_catalog() -> Vec<saiife_policy::PackInfo> {
    let (packs, warnings) = saiifeguard::builtins::builtin_packs_every_rule();
    for w in &warnings {
        warn(&format!("pack warning ({}): {}", w.source, w.message));
    }
    packs
        .iter()
        .map(|p| saiife_policy::PackInfo {
            id: p.id.clone(),
            version: p.version,
            default_on: p.default_on,
            rules: p.deny_rules().iter().filter_map(|r| r.id.clone()).collect(),
            sha256: None,
        })
        .collect()
}

/// Bad arguments. In hook mode (`saiife check …`) clap's usual exit 2 would
/// read as "block" to every agent, e.g. after a newer saiife wrote a hook
/// flag this binary does not know: warn and fail open, silently on stdout
/// (the blocking entry's run blocks, [`check::arg_error`]).
/// Everything else (and `--help` / `--version`) keeps clap's behavior.
fn arg_error(e: clap::Error) -> ExitCode {
    use clap::error::ErrorKind;
    let args: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let hook_mode = args.get(1).is_some_and(|a| a == "check");
    let help = matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion);
    // Help exits 0, which would let the blocking entry's call through.
    if hook_mode && (!help || check::names_blocking_entry(&args)) {
        let first = e.to_string();
        let first = first
            .lines()
            .next()
            .unwrap_or("")
            .trim_start_matches("error: ");
        // Locked mode never falls back to allow, not even on a flag this
        // binary does not know.
        if args.iter().any(|a| a == "--managed") {
            return check_managed::run_bad_args(&args, first);
        }
        // After the run there is nothing to allow or block.
        if args.iter().any(|a| a == "--after-run") && !check::names_blocking_entry(&args) {
            return after_run::arg_error();
        }
        // `--event` belongs to managed hooks only: a hook that passes it
        // without `--managed` is miswritten, not from a newer saiife.
        if args
            .iter()
            .any(|a| a == "--event" || a.starts_with("--event="))
        {
            e.exit()
        }
        return check::arg_error(&args, first);
    }
    e.exit()
}

/// The personal user packs compiled for `profile`. A failure is a warning:
/// the packs are left out.
fn dev_user_pack_list(profile: Profile) -> Vec<saiifeguard::Pack> {
    let files = match check::dev_user_packs() {
        Ok(f) => f,
        Err(e) => {
            warn(&format!("{e} (not loaded)"));
            return Vec::new();
        }
    };
    match check::compile_user_packs(&files, profile) {
        Ok(p) => p,
        Err(e) => {
            warn(&format!("{} (not loaded)", e));
            Vec::new()
        }
    }
}

/// The verdict `saiife test` gives, as `saiife setup`'s demo needs it:
/// `Some("<pack>: <reason>")` when `engine` blocks a command, `None` when it
/// allows it.
fn judge_of(engine: Engine) -> setup_cmd::Judge {
    Box::new(move |command| match engine.evaluate(command) {
        Decision::Deny { pack, reason, .. } => Some(format!("{pack}: {reason}")),
        Decision::Allow { .. } => None,
    })
}

fn cmd_test(engine: &Engine, command: &str) -> ExitCode {
    match engine.evaluate(command) {
        Decision::Deny {
            pack,
            reason,
            via_inline,
            ..
        } => {
            let where_ = via_inline
                .as_deref()
                .map(|i| format!(" (inline: {i})"))
                .unwrap_or_default();
            warn(&format!("BLOCKED by {pack}: {reason}{where_}"));
            ExitCode::from(1)
        }
        Decision::Allow { .. } => ExitCode::SUCCESS,
    }
}

fn cmd_explain(
    engine: &Engine,
    active: &[saiifeguard::Pack],
    vars: &saiifeguard::canon::PathVars,
    command: &str,
) -> ExitCode {
    let decision = engine.evaluate(command);
    out!(
        "command: {command}\n{}{}",
        trace(decision),
        packs_cmd::inactive_summary(active, vars)
    );
    ExitCode::SUCCESS
}

fn cmd_explain_path(
    engine: &Engine,
    active: &[saiifeguard::Pack],
    vars: &saiifeguard::canon::PathVars,
    access: Access,
    path: &str,
) -> ExitCode {
    let decision = engine.evaluate_path(access, path);
    let resolved = engine
        .resolve_path(path)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "(cannot be resolved)".into());
    out!(
        "path:     {path}\nresolved: {resolved}\naccess:   {}\n{}{}",
        access.label(),
        trace(decision),
        packs_cmd::inactive_summary(active, vars)
    );
    ExitCode::SUCCESS
}

/// The decision part of an `explain` trace.
fn trace(decision: Decision) -> String {
    let mut out = String::new();
    match decision {
        Decision::Deny {
            pack,
            pattern,
            reason,
            via_inline,
        } => {
            out.push_str("decision: DENY\n");
            out.push_str(&format!("pack:     {pack}\n"));
            out.push_str(&format!("rule:     {pattern}\n"));
            out.push_str(&format!("reason:   {reason}\n"));
            if let Some(inner) = via_inline {
                out.push_str(&format!("matched inside inline payload: {inner}\n"));
            }
        }
        Decision::Allow { trace } => {
            out.push_str("decision: ALLOW\n");
            match trace {
                AllowTrace::NoMatch => {
                    out.push_str("reason:   no pack deny rule matched\n");
                }
                AllowTrace::AllowRule {
                    pack,
                    pattern,
                    reason,
                } => {
                    out.push_str(&format!("allowed by pack: {pack}\n"));
                    out.push_str(&format!("allow rule:      {pattern}\n"));
                    out.push_str(&format!("reason:          {reason}\n"));
                }
                AllowTrace::FailedOpenTimeout => {
                    out.push_str("reason:   guard exceeded its latency budget; failed open\n");
                }
                AllowTrace::Unjudgeable { reason } => {
                    out.push_str(&format!("reason:   not judged ({reason}); failed open\n"));
                }
            }
        }
    }
    out
}

pub(crate) fn warn(msg: &str) {
    let _ = writeln!(std::io::stderr(), "saiife: {msg}");
}

#[cfg(test)]
mod judge_tests {
    use super::*;

    /// The judge `saiife setup` gets is the engine `saiife test` uses: the
    /// default packs block `rm -rf ~` and allow `ls`.
    #[test]
    fn judge_blocks_what_test_blocks() {
        let (packs, _) = builtin_packs();
        let cwd = std::env::current_dir().ok();
        let vars = paths::path_vars(cwd.as_deref(), None);
        let judge = judge_of(Engine::new(select_active(packs, &[])).with_paths(vars));
        let why = judge("rm -rf ~").expect("rm -rf ~ must be blocked");
        assert!(why.starts_with("core."), "{why}");
        assert_eq!(judge("ls -la"), None);
    }
}

#[cfg(all(test, unix))]
mod daemon_default_tests {
    use super::{daemon_default_config, daemon_default_dirs};
    use saiife_system::layout::Platform;

    #[test]
    fn daemon_defaults_per_platform() {
        assert_eq!(
            daemon_default_dirs(Platform::Linux),
            ("/var/lib/saiife", None)
        );
        assert_eq!(
            daemon_default_dirs(Platform::Macos),
            ("/var/db/saiife", Some("/var/db/saiife/keys"))
        );
        assert_eq!(
            daemon_default_config(Platform::Linux),
            "/etc/saiife/config.toml"
        );
        assert_eq!(
            daemon_default_config(Platform::Macos),
            "/etc/saiife/config.toml"
        );
    }
}
