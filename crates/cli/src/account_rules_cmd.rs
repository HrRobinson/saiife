//! `saiife account-rules create | enable | repin | status | accept | sign |
//! disable`: the owner's personal rules chain from this
//! machine. The daemon talks to the hub (`account_rules.*` control ops, for
//! root and `[admin] groups`); this command holds the FIDO2 key.
//!
//! - `create` enrols a key as the chain's signer, makes a recovery key whose
//!   code is shown once, signs the genesis and sends it.
//! - `enable` shows the chain the hub holds (verified here from its genesis,
//!   and again by the daemon) with its short code and signers (UX only),
//!   then requires the chain's fingerprint, typed at the prompt or given
//!   with `--fingerprint` (read with `status` on a machine that already
//!   uses these rules, or in the saiife app; never from a web page), writes
//!   `[account_rules]` and pins it. `repin` does the same for another chain,
//!   after `disable`. `--yes` alone never pins.
//! - `create` and `status` print `fingerprint: … @ seq N` of the machine's
//!   own verified head.
//! - `sign` shows what a draft changes (loosening first) and signs it.
//! - `accept` takes a local touch for the loosening items that wait.
//!
//! Exit codes: 0 done, 2 refused (by the daemon, the hub, the key or a no
//! at the prompt), 5 the daemon, the hub or the key cannot be reached.

// The commands are Unix only in this version; the helpers below are theirs.
#![cfg_attr(not(unix), allow(dead_code))]

use std::path::PathBuf;
#[cfg(not(unix))]
use std::process::ExitCode;

use clap::{Subcommand, ValueEnum};
use saiife_policy::account::{Bundle, Changes, Item, ItemKind};
use saiife_policy::SameUser;
use toml_edit::{value, DocumentMut, Item as TomlItem, Table};

/// `[account_rules] loosen`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum LoosenArg {
    /// Loosening signed with your key applies at once (personal default).
    Signed,
    /// Loosening waits for `saiife account-rules accept` here (locked default).
    Local,
    /// Loosening never applies on this machine.
    Never,
}

impl LoosenArg {
    fn name(self) -> &'static str {
        match self {
            LoosenArg::Signed => "signed",
            LoosenArg::Local => "local",
            LoosenArg::Never => "never",
        }
    }
}

#[derive(Subcommand)]
pub enum AccountRulesAction {
    /// Create your account's rules chain: enrol the plugged-in FIDO2 key as
    /// its signer and show its recovery code (once).
    Create {
        /// A name for the key in the chain.
        #[arg(long, default_value = "saiife CLI key")]
        label: String,
    },
    /// Pin this machine to your account's rules chain and apply its rules.
    Enable {
        /// How loosening rules apply here (default: signed; local on a locked host).
        #[arg(long, value_enum)]
        loosen: Option<LoosenArg>,
        /// The chain's fingerprint (abcde-fghij-klmno-pqrst): run
        /// `saiife account-rules status` on a machine that already uses
        /// these rules, or read it in the saiife app. Never copy it from a
        /// web page.
        #[arg(long, value_name = "FINGERPRINT")]
        fingerprint: Option<String>,
        /// Do not ask for a y; needs --fingerprint.
        #[arg(long, requires = "fingerprint")]
        yes: bool,
    },
    /// Pin this machine to the chain the hub holds now (a new or recovered
    /// chain): turns account rules off first.
    Repin {
        /// How loosening rules apply here (default: signed; local on a locked host).
        #[arg(long, value_enum)]
        loosen: Option<LoosenArg>,
        /// The chain's fingerprint (abcde-fghij-klmno-pqrst): run
        /// `saiife account-rules status` on a machine that already uses
        /// these rules, or read it in the saiife app. Never copy it from a
        /// web page.
        #[arg(long, value_name = "FINGERPRINT")]
        fingerprint: Option<String>,
        /// Do not ask for a y; needs --fingerprint.
        #[arg(long, requires = "fingerprint")]
        yes: bool,
    },
    /// Show the pinned chain, its version and what waits.
    Status {
        /// Machine-readable output: one JSON object.
        #[arg(long)]
        json: bool,
    },
    /// Accept the loosening rules that wait for a touch on this machine.
    Accept,
    /// Sign a draft with your key. Without --draft or --file: list the open drafts.
    Sign {
        /// The draft's id (from the list).
        #[arg(long, conflicts_with = "file")]
        draft: Option<String>,
        /// A rule bundle in a JSON file.
        #[arg(long, value_name = "FILE")]
        file: Option<PathBuf>,
        /// Do not ask; the changes shown are signed.
        #[arg(long)]
        yes: bool,
    },
    /// Turn account rules off on this machine (its own config stays).
    Disable {
        /// Do not ask.
        #[arg(long)]
        yes: bool,
    },
}

/// Where the admin reads the fingerprint (shown at the prompt).
pub(crate) const FINGERPRINT_WHERE: &str = "On a machine that already uses these rules run `saiife account-rules status`, or read it in the saiife app. Never copy it from a web page.";

/// `fingerprint: … @ seq N` from a `status` answer, when it names one.
pub(crate) fn fingerprint_line(m: &serde_json::Map<String, serde_json::Value>) -> Option<String> {
    let fp = m.get("fingerprint")?.as_str()?;
    let seq = m.get("head")?.as_u64()?;
    Some(format!(
        "fingerprint: {} @ seq {seq}",
        crate::text::sanitize(fp)
    ))
}

#[cfg(not(unix))]
pub fn run(_config: Option<PathBuf>, _action: AccountRulesAction) -> ExitCode {
    eprintln!("saiife: account-rules: this version runs on Linux and macOS");
    ExitCode::from(5)
}

#[cfg(unix)]
pub use cmd::run;

// ------------------------------------------------------------ recovery code

/// Crockford base32 (no I, L, O, U).
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Crockford base32 of `bytes`, most significant bit first; the last
/// character is padded with zero bits.
pub(crate) fn base32(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in bytes {
        acc = (acc << 8) | u32::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(CROCKFORD[((acc >> bits) & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(CROCKFORD[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// The bytes of a Crockford base32 text: any case, `-` and spaces ignored,
/// `O` read as `0`, `I` and `L` as `1`. `None` for any other character or
/// padding bits that are not zero.
/// (The tests prove the round trip; recovery will read codes with it.)
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn unbase32(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.chars().filter(|c| *c != '-' && !c.is_whitespace()) {
        let c = match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        };
        let v = CROCKFORD.iter().position(|x| *x as char == c)? as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
        acc &= (1 << bits) - 1;
    }
    (acc == 0).then_some(out)
}

/// `code` in groups of four, joined by `-`.
pub(crate) fn grouped(code: &str) -> String {
    code.as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join("-")
}

// ------------------------------------------------------------ config edit

/// `text` with `[account_rules]` set to `chain` and `head` (and `loosen` when
/// given; else the one there stays). Every other byte, comments included,
/// stays. A config pinned to another chain is refused unless `repin`.
pub(crate) fn set_account_rules(
    text: &str,
    chain: &str,
    head: &str,
    loosen: Option<&str>,
    repin: bool,
) -> Result<String, String> {
    let mut doc: DocumentMut = text
        .parse()
        .map_err(|e| format!("the config is not valid TOML: {e}"))?;
    if let Some(old) = doc.get("account_rules") {
        let t = old
            .as_table_like()
            .ok_or("[account_rules] in the config is not a table")?;
        let pinned = t.get("chain").and_then(TomlItem::as_str);
        if let Some(p) = pinned.filter(|p| *p != chain && !repin) {
            return Err(format!(
                "this machine is pinned to chain {} ([account_rules]); saiife account-rules repin pins another",
                short(p)
            ));
        }
    }
    if !doc.get("account_rules").is_some_and(TomlItem::is_table) {
        // An inline table becomes a plain one, keeping its keys.
        let mut t = Table::new();
        if let Some(old) = doc.get("account_rules").and_then(TomlItem::as_table_like) {
            for (k, v) in old.iter() {
                t.insert(k, v.clone());
            }
        }
        doc.insert("account_rules", TomlItem::Table(t));
    }
    let t = doc["account_rules"]
        .as_table_mut()
        .ok_or("[account_rules] in the config is not a table")?;
    t["chain"] = value(chain);
    t["head"] = value(head);
    if let Some(l) = loosen {
        t["loosen"] = value(l);
    }
    Ok(doc.to_string())
}

/// `text` without `[account_rules]`; every other byte stays.
pub(crate) fn remove_account_rules(text: &str) -> Result<String, String> {
    let mut doc: DocumentMut = text
        .parse()
        .map_err(|e| format!("the config is not valid TOML: {e}"))?;
    doc.remove("account_rules");
    Ok(doc.to_string())
}

/// `[account_rules] loosen` in `text`, if set.
pub(crate) fn loosen_in(text: &str) -> Option<String> {
    let doc: DocumentMut = text.parse().ok()?;
    doc.get("account_rules")?
        .as_table_like()?
        .get("loosen")?
        .as_str()
        .map(str::to_string)
}

/// The first six hex digits of a `sha256:` id (the chain's short code).
/// Only ASCII hex digits are kept: whatever text a chain id carries is
/// never printed through here.
pub(crate) fn short(id: &str) -> String {
    id.strip_prefix("sha256:")
        .unwrap_or(id)
        .chars()
        .take(6)
        .filter(char::is_ascii_hexdigit)
        .collect()
}

// ------------------------------------------------------------ changes

/// What `new` changes against `base` for every machine of the account: the
/// account layer alone (no machine's own config), so a pack another
/// machine also turns on still counts as turned off.
pub(crate) fn changes(base: &Bundle, new: &Bundle) -> Changes {
    let mut c = Changes::default();
    let mut push = |loosen: bool, kind: ItemKind, key: &str| {
        let item = Item {
            kind,
            key: key.to_string(),
        };
        if loosen {
            c.loosen.push(item);
        } else {
            c.tighten.push(item);
        }
    };
    for p in new.packs.difference(&base.packs) {
        push(false, ItemKind::PackOn, p);
    }
    for p in base.packs.difference(&new.packs) {
        push(true, ItemKind::PackOff, p);
    }
    for (id, text) in &new.acct_packs {
        match base.acct_packs.get(id) {
            None => push(false, ItemKind::AcctAdd, id),
            Some(old) if old != text => push(true, ItemKind::AcctChange, id),
            Some(_) => {}
        }
    }
    for id in base.acct_packs.keys() {
        if !new.acct_packs.contains_key(id) {
            push(true, ItemKind::AcctRemove, id);
        }
    }
    for e in new.ask.difference(&base.ask) {
        push(true, ItemKind::AskAdd, e);
    }
    for e in base.ask.difference(&new.ask) {
        push(false, ItemKind::AskRemove, e);
    }
    for (kind, key, old, now) in [
        (ItemKind::Timeout, "timeout", base.timeout, new.timeout),
        (
            ItemKind::GrantTtl,
            "grant_ttl",
            base.grant_ttl,
            new.grant_ttl,
        ),
    ] {
        match (old, now) {
            (None, Some(_)) => push(false, kind, key),
            (Some(_), None) => push(true, kind, key),
            (Some(a), Some(b)) if b < a => push(false, kind, key),
            (Some(a), Some(b)) if b > a => push(true, kind, key),
            _ => {}
        }
    }
    // Only `deny` from the account is stricter than a machine's own setting.
    let deny = |s: Option<SameUser>| s == Some(SameUser::Deny);
    if deny(base.same_user) != deny(new.same_user) {
        push(deny(base.same_user), ItemKind::SameUser, "same_user");
    }
    c
}

fn seconds(v: Option<u64>) -> String {
    v.map_or_else(|| "the machine's own".to_string(), |s| format!("{s} s"))
}

fn same_user_name(v: Option<SameUser>) -> &'static str {
    match v {
        Some(SameUser::Deny) => "deny",
        Some(SameUser::Reauth) => "reauth",
        None => "the machine's own",
    }
}

/// One line for `item` (hub text sanitized).
fn describe(item: &Item, base: &Bundle, new: &Bundle) -> String {
    let k = crate::text::sanitize(&item.key);
    match item.kind {
        ItemKind::PackOn => format!("turn on pack {k}"),
        ItemKind::PackOff => format!("turn off pack {k}"),
        ItemKind::AcctAdd => format!("add account pack {k}"),
        ItemKind::AcctRemove => format!("remove account pack {k}"),
        ItemKind::AcctChange => format!("change account pack {k}"),
        ItemKind::AskAdd => format!("ask for approval instead of denying: {k}"),
        ItemKind::AskRemove => format!("deny again instead of asking: {k}"),
        ItemKind::Timeout => format!(
            "approval timeout: {} -> {}",
            seconds(base.timeout),
            seconds(new.timeout)
        ),
        ItemKind::GrantTtl => format!(
            "approval grant lifetime: {} -> {}",
            seconds(base.grant_ttl),
            seconds(new.grant_ttl)
        ),
        ItemKind::SameUser => format!(
            "approving your own requests: {} -> {}",
            same_user_name(base.same_user),
            same_user_name(new.same_user)
        ),
    }
}

/// The lines `sign` shows: loosening first, then tightening.
pub(crate) fn render(base: &Bundle, new: &Bundle) -> Vec<String> {
    let c = changes(base, new);
    let mut out = Vec::new();
    if !c.loosen.is_empty() {
        out.push("These make machines less strict:".to_string());
        out.extend(
            c.loosen
                .iter()
                .map(|i| format!("  - {}", describe(i, base, new))),
        );
    }
    if !c.tighten.is_empty() {
        out.push("These make machines stricter:".to_string());
        out.extend(
            c.tighten
                .iter()
                .map(|i| format!("  + {}", describe(i, base, new))),
        );
    }
    if base.min_saiife != new.min_saiife {
        out.push(format!(
            "Machines older than saiife {} refuse these rules.",
            crate::text::sanitize(&new.min_saiife)
        ));
    }
    if out.is_empty() {
        out.push("No rule changes.".to_string());
    }
    out
}

// ------------------------------------------------------------ the commands

#[cfg(unix)]
mod cmd {
    use std::io::{BufRead, IsTerminal, Write};
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use ring::rand::{SecureRandom, SystemRandom};
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
    use saiife_daemon::account_rules::ops::verify_probe;
    use saiife_ipc::msg::{
        OP_ACCOUNT_RULES_ACCEPT_BEGIN, OP_ACCOUNT_RULES_ACCEPT_COMMIT, OP_ACCOUNT_RULES_DISABLE,
        OP_ACCOUNT_RULES_DRAFT, OP_ACCOUNT_RULES_DRAFTS, OP_ACCOUNT_RULES_ENABLE,
        OP_ACCOUNT_RULES_PROBE, OP_ACCOUNT_RULES_STATUS, OP_ACCOUNT_RULES_SUBMIT, OP_POLICY_RELOAD,
    };
    use saiife_org::personal::{genesis, next_policy, OWNER_ID};
    use saiife_org::rp::RP_CLI;
    use saiife_org::verify::{verify_genesis, verify_next, Head};
    use saiife_org::{pin, OrgError, OrgSig, SignedStatement, Statement};
    use saiife_policy::account::{
        bundle_sha256, canonical_bytes, parse_bundle_value, parse_canonical, Bundle,
    };
    use saiife_touch::{EnrolRequest, Touch, TouchRequest};
    use saiife_wire::b64;
    use saiife_wire::rules::RulesItem;
    use serde_json::{json, Map, Value};
    use zeroize::Zeroizing;

    use super::{
        base32, fingerprint_line, grouped, loosen_in, remove_account_rules, render,
        set_account_rules, short, AccountRulesAction, LoosenArg, FINGERPRINT_WHERE,
    };
    use crate::approvals_cmd::client::{answer, call_raw, connect, finish, target, Stop};
    use crate::broker::Target;
    use crate::text::sanitize;

    /// A daemon that predates account rules.
    const NO_DAEMON_SUPPORT: &str = "this saiife daemon has no account rules support; update it";
    /// The account rules dir below the config dir.
    const DIR: &str = saiife_policy::ACCOUNT_RULES_DIR;
    /// The signer's record (the daemon's `enable` and `disable` keep it).
    const SIGNER: &str = "signer.json";
    /// The largest bundle file `sign --file` reads.
    const MAX_FILE: u64 = 1 << 20;

    pub fn run(config: Option<PathBuf>, action: AccountRulesAction) -> ExitCode {
        finish(target(config).and_then(|t| match action {
            AccountRulesAction::Create { label } => create(&t, &label),
            AccountRulesAction::Enable {
                loosen,
                fingerprint,
                yes,
            } => enable(&t, loosen, fingerprint, yes, false),
            AccountRulesAction::Repin {
                loosen,
                fingerprint,
                yes,
            } => enable(&t, loosen, fingerprint, yes, true),
            AccountRulesAction::Status { json } => status(&t, json),
            AccountRulesAction::Accept => accept(&t),
            AccountRulesAction::Sign { draft, file, yes } => sign(&t, draft, file, yes),
            AccountRulesAction::Disable { yes } => disable(&t, yes),
        }))
    }

    fn refused(m: impl Into<String>) -> Stop {
        Stop::Refused(vec![m.into()])
    }

    fn unreadable(what: &str) -> Stop {
        Stop::Unavailable(format!(
            "the saiife daemon sent {what} this saiife cannot read"
        ))
    }

    fn unix_now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    /// One `account_rules.*` (or `policy.reload`) op on a new connection.
    fn op(t: &Target, name: &str, args: Value) -> Result<Map<String, Value>, Stop> {
        let Value::Object(args) = args else {
            unreachable!("op arguments are an object")
        };
        let mut c = connect(t)?;
        let ans = call_raw(&mut c, name, args)?;
        if ans.get("error").and_then(Value::as_str) == Some("unknown_op") {
            return Err(Stop::Unavailable(NO_DAEMON_SUPPORT.into()));
        }
        answer(ans)
    }

    fn s<'a>(m: &'a Map<String, Value>, k: &str) -> &'a str {
        m.get(k).and_then(Value::as_str).unwrap_or_default()
    }

    /// The hub's `rules_refused` as a refusal line.
    fn hub_refusal(m: &Map<String, Value>) -> Stop {
        let reason = sanitize(s(m, "reason"));
        let head = m.get("head").and_then(Value::as_u64);
        refused(match reason.as_str() {
            "stale" => format!(
                "the chain moved on (it is at version {}): rebase your draft and sign again",
                head.map_or_else(|| "?".to_string(), |h| h.to_string())
            ),
            "chain_exists" => "your account already has a rules chain".to_string(),
            "no_chain" => {
                "your account has no rules chain yet: saiife account-rules create".to_string()
            }
            "no_draft" => {
                "no open draft has that id (saiife account-rules sign lists them)".to_string()
            }
            _ => format!("the hub refused it ({reason})"),
        })
    }

    /// The hub's answer of kind `want`, or why not.
    fn expect(m: Map<String, Value>, want: &str) -> Result<Map<String, Value>, Stop> {
        match s(&m, "t") {
            t if t == want => Ok(m),
            "rules_refused" => Err(hub_refusal(&m)),
            _ => Err(unreadable("a hub answer")),
        }
    }

    /// Root, for what changes the system config of a locked host.
    fn needs_root(t: &Target, verb: &str) -> Result<(), Stop> {
        if t.is_locked() && !rustix::process::geteuid().is_root() {
            return Err(refused(format!(
                "{verb} changes the system config of this locked host; run it as root: sudo saiife account-rules {verb}"
            )));
        }
        Ok(())
    }

    fn key() -> Result<Box<dyn Touch>, Stop> {
        crate::touch_cmd::pick().map_err(Stop::Unavailable)
    }

    /// Asks `question`; `--yes` skips it, and without a terminal a typed
    /// answer is needed. Only `y` or `yes` is a yes.
    fn confirm(question: &str, yes: bool) -> Result<(), Stop> {
        if yes {
            return Ok(());
        }
        let stdin = std::io::stdin();
        if !stdin.is_terminal() {
            return Err(refused(
                "this needs a typed y: run it in a terminal, or add --yes",
            ));
        }
        eprint!("{question} [y/N] ");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        let _ = stdin.lock().read_line(&mut line);
        match line.trim().to_ascii_lowercase().as_str() {
            "y" | "yes" => Ok(()),
            _ => Err(refused("nothing changed")),
        }
    }

    /// The chain's fingerprint: `--fingerprint`, else typed at a terminal
    /// (that typing is the confirmation: `confirmed` true). A flag value
    /// still needs the `y`, or `--yes`.
    fn typed_fingerprint(flag: Option<String>, chain: &str) -> Result<(String, bool), Stop> {
        if let Some(f) = flag {
            return Ok((f, false));
        }
        let stdin = std::io::stdin();
        if !stdin.is_terminal() {
            return Err(refused(format!(
                "this needs the chain's fingerprint: run it in a terminal, or add --fingerprint. {FINGERPRINT_WHERE}"
            )));
        }
        eprintln!("saiife: {FINGERPRINT_WHERE}");
        eprint!(
            "Type the fingerprint of chain {} to pin this machine to it: ",
            short(chain)
        );
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        let _ = stdin.lock().read_line(&mut line);
        let line = line.trim().to_string();
        if line.is_empty() {
            return Err(refused("nothing changed"));
        }
        Ok((line, true))
    }

    /// `Head::pin` of the verified head on the typed fingerprint, before
    /// anything changes here (the daemon checks it again).
    fn check_fingerprint(head: &Head, typed: &str) -> Result<(), Stop> {
        let seq = head.statement.seq;
        match Head::pin(
            head.statement.clone(),
            head.org_id.clone(),
            typed,
            unix_now(),
        ) {
            Ok(_) => Ok(()),
            Err(OrgError::PinMismatch) => Err(refused(format!(
                "that is not this chain's fingerprint: re-read the fingerprint at seq {seq}. {FINGERPRINT_WHERE}"
            ))),
            Err(e) => Err(refused(format!(
                "the chain's head at seq {seq} cannot be pinned ({e})"
            ))),
        }
    }

    // -------------------------------------------------------- probe

    /// A probe's `rules` answer.
    struct Probed {
        org: String,
        chain: Option<String>,
        /// The hub's head seq.
        head: Option<u64>,
        items: Vec<RulesItem>,
    }

    fn b64_list(m: &Map<String, Value>, k: &str) -> Result<Vec<Option<Vec<u8>>>, Stop> {
        let a = m
            .get(k)
            .and_then(Value::as_array)
            .ok_or_else(|| unreadable("a rules page"))?;
        a.iter()
            .map(|v| match v {
                Value::Null => Ok(None),
                Value::String(x) => b64::dec(x)
                    .map(Some)
                    .map_err(|_| unreadable("a rules page")),
                _ => Err(unreadable("a rules page")),
            })
            .collect()
    }

    fn probe(t: &Target) -> Result<Probed, Stop> {
        let m = expect(op(t, OP_ACCOUNT_RULES_PROBE, json!({}))?, "rules")?;
        let statements = b64_list(&m, "statements")?;
        let bundles = b64_list(&m, "bundles")?;
        let refused_list = m
            .get("refused")
            .and_then(Value::as_array)
            .ok_or_else(|| unreadable("a rules page"))?;
        if statements.len() != bundles.len() || statements.len() != refused_list.len() {
            return Err(unreadable("a rules page"));
        }
        let mut items = Vec::with_capacity(statements.len());
        for ((st, b), r) in statements.into_iter().zip(bundles).zip(refused_list) {
            let st = st.ok_or_else(|| unreadable("a rules page"))?;
            items.push((st, b, r.as_str().map(str::to_string)));
        }
        Ok(Probed {
            org: s(&m, "org").to_string(),
            chain: m.get("chain").and_then(Value::as_str).map(str::to_string),
            head: m.get("head").and_then(Value::as_u64),
            items,
        })
    }

    /// The probed chain, verified from its genesis (as `enable` does in the
    /// daemon); refused when the hub holds none or it does not verify.
    fn verified(p: &Probed) -> Result<(String, saiife_daemon::account_rules::ops::Verified), Stop> {
        let chain = p.chain.clone().ok_or_else(|| {
            refused("your account has no rules chain yet: saiife account-rules create")
        })?;
        let v = verify_probe(&p.items, &chain, unix_now()).map_err(|m| {
            refused(format!(
                "the hub's rules chain does not verify: {}",
                sanitize(&m)
            ))
        })?;
        Ok((chain, v))
    }

    /// Refused unless the verified chain (head `seq`) reaches the hub's
    /// head: this saiife `doing` (e.g. "pins only") from the latest only.
    fn at_head(p: &Probed, seq: u64, doing: &str) -> Result<(), Stop> {
        match p.head.filter(|h| *h != seq) {
            None => Ok(()),
            Some(h) => Err(refused(format!(
                "the hub sent the chain up to version {seq} of {h}; this saiife {doing} the latest"
            ))),
        }
    }

    /// Whether two verified probes end at the same head of the same chain.
    fn same_head(a: &Head, b: &Head) -> bool {
        a.org_id == b.org_id && a.hash == b.hash
    }

    /// The signers a head lists: `label (rp)`.
    fn signers(head: &Head) -> Vec<String> {
        head.statement
            .state
            .members
            .iter()
            .flat_map(|m| m.credentials.iter())
            .map(|c| format!("{} ({})", sanitize(&c.label), sanitize(&c.rp_id)))
            .collect()
    }

    // -------------------------------------------------------- create

    /// A fresh recovery key: its code (shown once, never stored) and its
    /// public key for the genesis.
    pub(crate) struct Recovery {
        pub(crate) code: Zeroizing<String>,
        pub(crate) public: String,
    }

    /// ring's P-256 PKCS#8 document: 138 bytes, the private scalar at 36..68.
    const PKCS8_LEN: usize = 138;
    const SCALAR: std::ops::Range<usize> = 36..68;

    pub(crate) fn recovery_key(rng: &dyn SecureRandom) -> Result<Recovery, String> {
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, rng)
            .map_err(|_| "cannot make a recovery key".to_string())?;
        recovery_of(doc.as_ref(), rng)
    }

    /// The recovery code and public key of a ring P-256 PKCS#8 document. The
    /// scalar taken must make the same key again, or nothing is shown.
    pub(crate) fn recovery_of(pkcs8: &[u8], rng: &dyn SecureRandom) -> Result<Recovery, String> {
        let bad = || "cannot read the recovery key".to_string();
        if pkcs8.len() != PKCS8_LEN {
            return Err(bad());
        }
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, rng)
            .map_err(|_| bad())?;
        let public = pair.public_key().as_ref();
        let scalar = Zeroizing::new(pkcs8[SCALAR].to_vec());
        EcdsaKeyPair::from_private_key_and_public_key(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            &scalar,
            public,
            rng,
        )
        .map_err(|_| bad())?;
        Ok(Recovery {
            code: Zeroizing::new(base32(&scalar)),
            public: b64::enc(public),
        })
    }

    fn random<const N: usize>(rng: &dyn SecureRandom) -> Result<[u8; N], Stop> {
        let mut b = [0u8; N];
        rng.fill(&mut b)
            .map_err(|_| Stop::Unavailable("no random bytes".into()))?;
        Ok(b)
    }

    fn now_rfc3339() -> String {
        time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default()
    }

    fn is_personal_org(org: &str) -> bool {
        org.strip_prefix("acct_").is_some_and(|h| {
            h.len() == 32
                && h.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    }

    fn create(t: &Target, label: &str) -> Result<(), Stop> {
        needs_root(t, "create")?;
        saiife_touch::check_label(label).map_err(|e| refused(format!("--label: {e}")))?;
        let p = probe(t)?;
        if let Some(c) = &p.chain {
            return Err(refused(format!(
                "your account already has a rules chain ({}); pin this machine to it: saiife account-rules enable",
                short(c)
            )));
        }
        if !is_personal_org(&p.org) {
            return Err(unreadable("an account id"));
        }
        let k = key()?;
        let rng = SystemRandom::new();
        let er = EnrolRequest {
            rp_id: RP_CLI.into(),
            rp_name: "saiife account rules".into(),
            user_id: random::<16>(&rng)?.to_vec(),
            user_name: label.to_string(),
            challenge: random::<32>(&rng)?,
            exclude: Vec::new(),
        };
        eprintln!("saiife: touch your key to make it the signer of your account rules");
        let auth_data = k.enrol(&er).map_err(Stop::Touch)?;
        let cred = saiife_touch::credential_from_attestation(
            &auth_data,
            RP_CLI,
            label,
            0,
            None,
            &now_rfc3339(),
        )
        .map_err(Stop::Touch)?;
        let rec = recovery_key(&rng).map_err(Stop::Unavailable)?;
        let now = unix_now();
        let st = genesis(&p.org, cred.clone(), rec.public.clone(), now);
        let signed = sign_with(&*k, st, vec![cred.id.clone()], "create your account rules")?;
        verify_genesis(&signed, now).map_err(|e| {
            refused(format!(
                "the signed chain does not verify ({e}); nothing was sent"
            ))
        })?;
        let chain = signed.statement.hash();
        let fp = pin::fingerprint(&chain, &signed.statement).map_err(|e| {
            refused(format!(
                "the signed chain has no fingerprint ({e}); nothing was sent"
            ))
        })?;
        let sent = submit(t, &signed, None, None);
        if matches!(&sent, Ok(_) | Err(Stop::Unavailable(_))) {
            if let Err(e) = save_signer(t, &chain, &cred) {
                eprintln!("saiife: warning: cannot keep the signer's record: {e}");
            }
        }
        let show = |first: &str| {
            outln!("{first}");
            outln!("fingerprint: {fp} @ seq 0");
            outln!("recovery code: {}", grouped(&rec.code));
            outln!("write this down; it is shown once");
        };
        match sent {
            Ok(m) => {
                show(&format!(
                    "account rules chain {} created (version {})",
                    short(&chain),
                    m.get("seq").and_then(Value::as_u64).unwrap_or(0)
                ));
                outln!("next: saiife account-rules enable");
                Ok(())
            }
            Err(Stop::Unavailable(why)) => {
                // Perhaps sent: the code is all that could recover the chain.
                show(&format!(
                    "chain {} may or may not have been created; if it was, this is its recovery code",
                    short(&chain)
                ));
                Err(Stop::Unavailable(format!(
                    "{why}; saiife account-rules enable shows whether the chain exists"
                )))
            }
            Err(e) => Err(e),
        }
    }

    /// The owner's touch over `st` with one of `allow`.
    fn sign_with(
        k: &dyn Touch,
        st: Statement,
        allow: Vec<Vec<u8>>,
        what: &str,
    ) -> Result<SignedStatement, Stop> {
        let bad =
            |e: saiife_org::OrgError| refused(format!("the statement cannot be signed ({e})"));
        let challenge = st.challenge().map_err(bad)?;
        let code = st.short_code().map_err(bad)?;
        eprintln!("saiife: {what}: touch your key (code {code})");
        let asr = k
            .request(&TouchRequest {
                rp_id: RP_CLI.into(),
                challenge,
                allow,
                uv: true,
                summary: what.to_string(),
                short_code: code,
            })
            .map_err(Stop::Touch)?;
        Ok(SignedStatement {
            statement: st,
            sigs: vec![OrgSig::Touch {
                member: OWNER_ID.into(),
                assertion: asr,
            }],
        })
    }

    /// `account_rules.submit`: the hub's `rules_submitted` (refused content
    /// is a refusal line after the version is shown).
    fn submit(
        t: &Target,
        signed: &SignedStatement,
        bundle: Option<&[u8]>,
        draft: Option<&str>,
    ) -> Result<Map<String, Value>, Stop> {
        let bytes = serde_json::to_vec(signed)
            .map_err(|e| refused(format!("the statement cannot be written ({e})")))?;
        let m = expect(
            op(
                t,
                OP_ACCOUNT_RULES_SUBMIT,
                json!({
                    "statement": b64::enc(&bytes),
                    "bundle": bundle.map(b64::enc),
                    "hash": signed.statement.hash(),
                    "draft": draft,
                }),
            )?,
            "rules_submitted",
        )?;
        if let Some(r) = m.get("refused").and_then(Value::as_str) {
            outln!(
                "version {} is stored, but refused",
                m.get("seq").and_then(Value::as_u64).unwrap_or(0)
            );
            return Err(refused(format!(
                "the hub refused its rules ({}): machines keep the rules they have",
                sanitize(r)
            )));
        }
        Ok(m)
    }

    fn rules_dir(t: &Target) -> PathBuf {
        t.config()
            .parent()
            .unwrap_or_else(|| Path::new(""))
            .join(DIR)
    }

    /// `dir` as a real dir (created with `mode` when missing; a link or a
    /// file is refused).
    fn real_dir(dir: &Path, mode: u32) -> Result<(), String> {
        match std::fs::symlink_metadata(dir) {
            Ok(m) if m.file_type().is_dir() => Ok(()),
            Ok(_) => Err(format!(
                "{} is not a directory (links are not followed)",
                dir.display()
            )),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => std::fs::DirBuilder::new()
                .mode(mode)
                .create(dir)
                .map_err(|e| format!("{}: {e}", dir.display())),
            Err(e) => Err(format!("{}: {e}", dir.display())),
        }
    }

    /// `<config dir>/account-rules/signer.json`: the chain and the
    /// signer's credential (id and public key), so the key can be named.
    /// Locked: root's, readable; personal: the user's alone.
    fn save_signer(t: &Target, chain: &str, cred: &saiife_touch::Credential) -> Result<(), String> {
        let (dmode, fmode) = if t.is_locked() {
            (0o755, 0o644)
        } else {
            (0o700, 0o600)
        };
        let dir = rules_dir(t);
        real_dir(&dir, dmode)?;
        let path = dir.join(SIGNER);
        let body = serde_json::to_vec_pretty(&json!({"chain": chain, "credential": cred}))
            .map_err(|e| e.to_string())?;
        let tmp = dir.join(format!(".signer.json.tmp-{}", std::process::id()));
        let wrote = (|| {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(fmode)
                .open(&tmp)?;
            f.write_all(&body)?;
            f.sync_all()?;
            std::fs::rename(&tmp, &path)
        })();
        if wrote.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        wrote.map_err(|e| format!("{}: {e}", path.display()))
    }

    // -------------------------------------------------------- enable

    /// The config's text, never through a link.
    fn read_config(path: &Path) -> Result<String, Stop> {
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| refused(format!("{}: {e}", path.display())))?;
        if !meta.file_type().is_file() {
            return Err(refused(format!(
                "{} is not a regular file (a link?)",
                path.display()
            )));
        }
        std::fs::read_to_string(path).map_err(|e| refused(format!("{}: {e}", path.display())))
    }

    fn write_config(path: &Path, text: &str) -> Result<(), Stop> {
        crate::env_cmd::write_atomic(path, text.as_bytes()).map_err(|e| {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                refused(format!(
                    "cannot change {}: permission denied; run it as root",
                    path.display()
                ))
            } else {
                refused(format!("{}: {e}", path.display()))
            }
        })
    }

    /// The account rules dir the daemon writes: locked, owned by the daemon
    /// user, `0755` (the hook reads it as the calling user); personal,
    /// `0700`.
    fn prepare_dir(t: &Target) -> Result<(), Stop> {
        let dir = rules_dir(t);
        let fail = |e: String| refused(format!("cannot prepare the account rules dir: {e}"));
        match t {
            Target::Locked { owner_uid, .. } => {
                real_dir(&dir, 0o755).map_err(fail)?;
                std::os::unix::fs::lchown(&dir, Some(*owner_uid), None)
                    .map_err(|e| fail(format!("{}: {e}", dir.display())))?;
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))
                    .map_err(|e| fail(format!("{}: {e}", dir.display())))
            }
            Target::Personal { .. } => {
                real_dir(&dir, 0o700).map_err(fail)?;
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                    .map_err(|e| fail(format!("{}: {e}", dir.display())))
            }
        }
    }

    fn reload(t: &Target) -> Result<(), Stop> {
        let m = op(t, OP_POLICY_RELOAD, json!({}))?;
        if s(&m, "result") == "loaded" {
            return Ok(());
        }
        Err(refused(format!(
            "the daemon did not load the changed config: {}",
            sanitize(s(&m, "reason"))
        )))
    }

    /// What a repin that stopped after removing the old chain's section
    /// leaves: the rules are off once the daemon `reloaded` the config
    /// without it; else the daemon keeps the old rules.
    fn repin_off_note(reloaded: bool) -> &'static str {
        if reloaded {
            "saiife: account rules are off on this machine now: run saiife account-rules repin again"
        } else {
            "saiife: the config no longer names [account_rules], but the daemon keeps the old rules until a reload succeeds: run saiife account-rules repin again"
        }
    }

    fn enable(
        t: &Target,
        loosen: Option<LoosenArg>,
        fingerprint: Option<String>,
        yes: bool,
        repin: bool,
    ) -> Result<(), Stop> {
        let verb = if repin { "repin" } else { "enable" };
        needs_root(t, verb)?;
        if yes && fingerprint.is_none() {
            return Err(refused(format!(
                "--yes needs --fingerprint: the chain's fingerprint is what pins it. {FINGERPRINT_WHERE}"
            )));
        }
        let text = read_config(t.config())?;
        let st = op(t, OP_ACCOUNT_RULES_STATUS, json!({}))?;
        let on = st.get("enabled") == Some(&Value::Bool(true));
        if on && !repin {
            return Err(refused(format!(
                "account rules are already on (chain {}); saiife account-rules repin pins the chain again",
                short(s(&st, "chain"))
            )));
        }
        let p = probe(t)?;
        let (chain, v) = verified(&p)?;
        let head = &v.chain.head;
        at_head(&p, head.statement.seq, "pins only")?;
        let new_text = set_account_rules(
            &text,
            &chain,
            &head.hash,
            loosen.map(LoosenArg::name),
            repin,
        )
        .map_err(refused)?;
        let mode = loosen
            .map(|l| l.name().to_string())
            .or_else(|| loosen_in(&new_text))
            .unwrap_or_else(|| if t.is_locked() { "local" } else { "signed" }.to_string());
        let code = head
            .statement
            .short_code()
            .unwrap_or_else(|_| "?".to_string());
        outln!(
            "account rules chain {} at version {} (code {code}; the code does not pin it, the fingerprint does)",
            short(&chain),
            head.statement.seq
        );
        outln!("signers:");
        for line in signers(head) {
            outln!("  {line}");
        }
        outln!("loosening: {mode}");
        if !v.recoveries.is_empty() {
            let seqs: Vec<String> = v.recoveries.iter().map(u64::to_string).collect();
            eprintln!(
                "saiife: warning: statements {} were signed with the recovery key",
                seqs.join(", ")
            );
        }
        if let Err(reason) = &v.target {
            outln!(
                "its current rules cannot apply here ({reason}): this machine keeps no account rules until a newer version"
            );
        }
        let (typed, confirmed) = typed_fingerprint(fingerprint, &chain)?;
        check_fingerprint(head, &typed)?;
        if !confirmed {
            confirm(
                &format!(
                    "Pin this machine to chain {}? Its rules then apply here",
                    short(&chain)
                ),
                yes,
            )?;
        }
        // The prompt may have waited long: probe again right before anything
        // changes, so the daemon holds a fresh probe and the hub still serves
        // the head the fingerprint was checked on (else nothing changes).
        let p_now = probe(t)?;
        let (chain_now, v_now) = verified(&p_now)?;
        at_head(&p_now, v_now.chain.head.statement.seq, "pins only")?;
        if chain_now != chain || !same_head(&v_now.chain.head, head) {
            return Err(refused(
                "the hub's rules chain moved while you confirmed; nothing was changed: run the command again",
            ));
        }
        let disabled = repin && on;
        // The config as it is on disk from here on.
        let mut on_disk = text.clone();
        if disabled {
            // The old chain's section goes first: a locked daemon drops the
            // layer only once the config no longer names it.
            let off = remove_account_rules(&text).map_err(refused)?;
            if off != text {
                write_config(t.config(), &off)?;
                on_disk = off;
            }
            if let Err(e) = reload(t) {
                if on_disk != text {
                    eprintln!("{}", repin_off_note(false));
                }
                return Err(e);
            }
            if let Err(e) = op(t, OP_ACCOUNT_RULES_DISABLE, json!({})) {
                if on_disk != text {
                    eprintln!("{}", repin_off_note(true));
                }
                return Err(e);
            }
        }
        let mut written = false;
        let done = (|| {
            prepare_dir(t)?;
            if new_text != on_disk {
                write_config(t.config(), &new_text)?;
                written = true;
            }
            reload(t)?;
            op(
                t,
                OP_ACCOUNT_RULES_ENABLE,
                json!({"chain": chain, "fingerprint": typed}),
            )
        })();
        let m = match done {
            Ok(m) => m,
            Err(e) => {
                if disabled {
                    eprintln!("{}", repin_off_note(true));
                }
                if written || new_text == on_disk {
                    eprintln!(
                        "saiife: the config pins chain {} ([account_rules]): run saiife account-rules {verb} again, or saiife account-rules disable to undo it",
                        short(&chain)
                    );
                }
                return Err(e);
            }
        };
        let outcome = s(&m, "outcome");
        outln!(
            "pinned chain {} at version {}: {}",
            short(&chain),
            m.get("head").and_then(Value::as_u64).unwrap_or(0),
            sanitize(outcome)
        );
        report_outcome(&m);
        Ok(())
    }

    /// The reason or the loosening items that wait, after an outcome.
    fn report_outcome(m: &Map<String, Value>) {
        if let Some(r) = m.get("reason").and_then(Value::as_str) {
            outln!("reason: {}", sanitize(r));
        }
        let pending = m.get("pending_loosen").and_then(Value::as_u64).unwrap_or(0);
        if pending > 0 {
            outln!(
                "{pending} loosening items wait: saiife account-rules accept (or loosen = \"signed\")"
            );
        }
    }

    // -------------------------------------------------------- disable

    fn disable(t: &Target, yes: bool) -> Result<(), Stop> {
        needs_root(t, "disable")?;
        let text = read_config(t.config())?;
        let new_text = remove_account_rules(&text).map_err(refused)?;
        confirm(
            "Turn account rules off on this machine? The account's rules stop applying here",
            yes,
        )?;
        // The config first: a locked daemon drops the layer only once the
        // config no longer names `[account_rules]` (then the policy already
        // ignores the account rules dir).
        if new_text != text {
            write_config(t.config(), &new_text)?;
        }
        reload(t)?;
        let m = op(t, OP_ACCOUNT_RULES_DISABLE, json!({}))?;
        outln!(
            "account rules are off ({} files removed)",
            m.get("removed").and_then(Value::as_u64).unwrap_or(0)
        );
        Ok(())
    }

    // -------------------------------------------------------- status

    fn when(secs: u64) -> String {
        i64::try_from(secs)
            .ok()
            .and_then(|s| time::OffsetDateTime::from_unix_timestamp(s).ok())
            .and_then(|d| {
                d.format(&time::format_description::well_known::Rfc3339)
                    .ok()
            })
            .unwrap_or_else(|| secs.to_string())
    }

    fn status(t: &Target, as_json: bool) -> Result<(), Stop> {
        let mut m = op(t, OP_ACCOUNT_RULES_STATUS, json!({}))?;
        m.remove("ok");
        m.remove("id");
        let stale = m.get("stale") == Some(&Value::Bool(true));
        if as_json {
            outln!("{}", Value::Object(m));
        } else {
            let on = m.get("enabled") == Some(&Value::Bool(true));
            outln!("account rules: {}", if on { "on" } else { "off" });
            if let Some(c) = m.get("chain").and_then(Value::as_str) {
                outln!("chain: {} ({})", short(c), sanitize(c));
            }
            let num = |k: &str| m.get(k).and_then(Value::as_u64);
            if let Some(h) = num("head") {
                let applied = num("applied_seq").map_or_else(|| "none".into(), |a| a.to_string());
                outln!("version: {h} (rules applied from version {applied})");
            }
            if let Some(line) = fingerprint_line(&m) {
                outln!("{line}");
            }
            if let Some(o) = m.get("outcome").and_then(Value::as_str) {
                outln!("last outcome: {}", sanitize(o));
            }
            if let Some(r) = m.get("reason").and_then(Value::as_str) {
                outln!("reason: {}", sanitize(r));
            }
            if let Some(l) = m.get("loosen").and_then(Value::as_str) {
                outln!("loosening: {}", sanitize(l));
            }
            let pending = m
                .get("pending")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if !pending.is_empty() {
                outln!("waiting to loosen (saiife account-rules accept):");
                for p in &pending {
                    outln!(
                        "  {} {}",
                        sanitize(p["kind"].as_str().unwrap_or_default()),
                        sanitize(p["key"].as_str().unwrap_or_default())
                    );
                }
            }
            if let Some(at) = num("last_rules_at") {
                outln!("last answer from the hub: {}", when(at));
            }
        }
        if stale {
            eprintln!(
                "saiife: warning: no rules answer from the hub for over 7 days; this machine keeps its last rules (is saiife workspace serve running?)"
            );
        }
        Ok(())
    }

    // -------------------------------------------------------- accept

    fn accept(t: &Target) -> Result<(), Stop> {
        needs_root(t, "accept")?;
        let b = op(t, OP_ACCOUNT_RULES_ACCEPT_BEGIN, json!({}))?;
        let tr: TouchRequest = b
            .get("touch")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .ok_or_else(|| unreadable("a touch request"))?;
        let seq = b.get("seq").and_then(Value::as_u64).unwrap_or(0);
        let count = b.get("count").and_then(Value::as_u64).unwrap_or(0);
        let k = key()?;
        eprintln!(
            "saiife: accept {count} loosening items of version {seq}: touch your enrolled key (code {})",
            sanitize(&tr.short_code)
        );
        let asr = k.request(&tr).map_err(Stop::Touch)?;
        let assertion = serde_json::to_value(&asr).unwrap_or(Value::Null);
        let m = op(
            t,
            OP_ACCOUNT_RULES_ACCEPT_COMMIT,
            json!({"assertion": assertion}),
        )?;
        outln!(
            "accepted: version {} is {}",
            m.get("seq").and_then(Value::as_u64).unwrap_or(seq),
            sanitize(s(&m, "outcome"))
        );
        report_outcome(&m);
        Ok(())
    }

    // -------------------------------------------------------- sign

    fn drafts(t: &Target) -> Result<(), Stop> {
        let m = expect(op(t, OP_ACCOUNT_RULES_DRAFTS, json!({}))?, "rules_drafts")?;
        let list = m
            .get("drafts")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if list.is_empty() {
            outln!("no open drafts");
            return Ok(());
        }
        outln!("ID                                    VERSION  CODE    SIZE  CREATED");
        for d in &list {
            let n = |k: &str| d[k].as_u64().unwrap_or(0);
            outln!(
                "{:<36}  {:>7}  {:<6}  {:>4}  {}",
                sanitize(d["id"].as_str().unwrap_or_default()),
                n("base_seq"),
                sanitize(d["short_code"].as_str().unwrap_or_default()),
                n("size"),
                when(n("created_at"))
            );
        }
        outln!("sign one: saiife account-rules sign --draft <id>");
        Ok(())
    }

    /// A bundle's canonical bytes, its draft id, the version it was made on.
    type ToSign = (Vec<u8>, Option<String>, Option<u64>);

    /// The canonical bytes of the bundle to sign, its draft id and the
    /// version the draft was made on.
    fn bundle_to_sign(
        t: &Target,
        draft: Option<String>,
        file: Option<PathBuf>,
    ) -> Result<ToSign, Stop> {
        if let Some(id) = draft {
            let m = expect(
                op(t, OP_ACCOUNT_RULES_DRAFT, json!({"id": id}))?,
                "rules_draft",
            )?;
            let bytes = b64::dec(s(&m, "bundle")).map_err(|_| unreadable("a draft"))?;
            parse_canonical(&bytes)
                .map_err(|e| refused(format!("the draft is not a valid rule bundle ({e})")))?;
            return Ok((bytes, Some(id), m.get("base_seq").and_then(Value::as_u64)));
        }
        let path = file.unwrap_or_default();
        let shown = path.display().to_string();
        let f = std::fs::File::open(&path).map_err(|e| refused(format!("{shown}: {e}")))?;
        let mut raw = Vec::new();
        std::io::Read::read_to_end(&mut std::io::Read::take(f, MAX_FILE + 1), &mut raw)
            .map_err(|e| refused(format!("{shown}: {e}")))?;
        if raw.len() as u64 > MAX_FILE {
            return Err(refused(format!("{shown}: larger than 1 MiB")));
        }
        let v: Value = serde_json::from_slice(&raw)
            .map_err(|e| refused(format!("{shown}: not JSON ({e})")))?;
        let b = parse_bundle_value(&v).map_err(|e| refused(format!("{shown}: {e}")))?;
        Ok((canonical_bytes(&b), None, None))
    }

    /// The rules the chain holds now: those of the latest statement the hub
    /// did not refuse (what the hub compares a draft against).
    fn effective(items: &[RulesItem]) -> Result<Bundle, Stop> {
        let sha = items
            .iter()
            .rev()
            .find(|i| i.2.is_none())
            .and_then(|i| serde_json::from_slice::<SignedStatement>(&i.0).ok())
            .and_then(|s| s.statement.state.policy_sha256);
        let Some(sha) = sha else {
            return Ok(Bundle::empty());
        };
        let bytes = items
            .iter()
            .filter_map(|i| i.1.as_deref())
            .find(|b| bundle_sha256(b) == sha)
            .ok_or_else(|| refused("the hub sent no bundle for the chain's current rules"))?;
        parse_canonical(bytes)
            .map_err(|e| refused(format!("the chain's current rules do not read ({e})")))
    }

    fn sign(
        t: &Target,
        draft: Option<String>,
        file: Option<PathBuf>,
        yes: bool,
    ) -> Result<(), Stop> {
        if draft.is_none() && file.is_none() {
            return drafts(t);
        }
        let (bytes, draft, base_seq) = bundle_to_sign(t, draft, file)?;
        let bundle = parse_canonical(&bytes)
            .map_err(|e| refused(format!("the bundle is not valid ({e})")))?;
        let p = probe(t)?;
        let (chain, v) = verified(&p)?;
        let head = v.chain.head;
        let seq = head.statement.seq;
        at_head(&p, seq, "signs only from")?;
        if let Some(b) = base_seq.filter(|b| *b != seq) {
            return Err(refused(format!(
                "the draft was made on version {b}, the chain is at version {seq}: rebase your draft"
            )));
        }
        let sha = bundle_sha256(&bytes);
        if head.statement.state.policy_sha256.as_deref() == Some(sha.as_str()) {
            return Err(refused(
                "the chain already holds these rules: nothing to sign",
            ));
        }
        let base = effective(&p.items)?;
        let st = next_policy(&head.statement, Some(sha), unix_now());
        let code = st
            .short_code()
            .map_err(|e| refused(format!("the statement cannot be signed ({e})")))?;
        outln!("chain {}: version {} (code {code})", short(&chain), st.seq);
        for line in render(&base, &bundle) {
            outln!("{line}");
        }
        let allow: Vec<Vec<u8>> = head
            .statement
            .state
            .members
            .iter()
            .filter(|m| m.id == OWNER_ID)
            .flat_map(|m| m.credentials.iter())
            .filter(|c| c.rp_id == RP_CLI)
            .map(|c| c.id.clone())
            .collect();
        if allow.is_empty() {
            return Err(refused("the chain names no key this command can sign with"));
        }
        confirm("Sign these rules with your key?", yes)?;
        let k = key()?;
        let now = unix_now();
        let signed = sign_with(
            &*k,
            st,
            allow,
            &format!("sign account rules version {}", seq + 1),
        )?;
        verify_next(&head, &signed, now).map_err(|e| {
            refused(format!(
                "the signed statement does not verify ({e}); nothing was sent"
            ))
        })?;
        let m = submit(t, &signed, Some(&bytes), draft.as_deref())?;
        outln!(
            "signed and sent: version {} of chain {}",
            m.get("seq").and_then(Value::as_u64).unwrap_or(seq + 1),
            short(&chain)
        );
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn account_rules_recovery_code_round_trips_to_the_public_key() {
            let rng = SystemRandom::new();
            let r = recovery_key(&rng).unwrap();
            assert_eq!(r.code.len(), 52);
            assert!(r.code.bytes().all(|c| super::super::CROCKFORD.contains(&c)));
            let shown = grouped(&r.code);
            assert_eq!(shown.split('-').count(), 13);
            assert!(shown.split('-').all(|g| g.len() == 4));
            let scalar = super::super::unbase32(&shown.to_lowercase()).unwrap();
            assert_eq!(scalar.len(), 32);
            let public = b64::dec(&r.public).unwrap();
            assert_eq!(public.len(), 65);
            assert_eq!(public[0], 0x04);
            let pair = EcdsaKeyPair::from_private_key_and_public_key(
                &ECDSA_P256_SHA256_ASN1_SIGNING,
                &scalar,
                &public,
                &rng,
            )
            .unwrap();
            assert_eq!(pair.public_key().as_ref(), public.as_slice());
        }

        #[test]
        fn account_rules_recovery_refuses_another_layout() {
            let rng = SystemRandom::new();
            let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
            let mut short_doc = doc.as_ref().to_vec();
            short_doc.pop();
            assert!(recovery_of(&short_doc, &rng).is_err());
        }

        /// A repin whose reload after removing the old section failed
        /// does not claim the rules are off: the daemon keeps them.
        #[test]
        fn account_rules_repin_note_says_what_holds() {
            let n = repin_off_note(false);
            assert!(n.contains("no longer names [account_rules]"), "{n}");
            assert!(n.contains("until a reload succeeds"), "{n}");
            assert!(n.contains("repin again"), "{n}");
            assert!(!n.contains("off on this machine"), "{n}");
            let n = repin_off_note(true);
            assert!(n.contains("off on this machine now"), "{n}");
            assert!(n.contains("repin again"), "{n}");
        }

        /// `enable`, `repin` and `sign` work only from the hub's head.
        #[test]
        fn account_rules_probe_must_reach_the_head() {
            let p = |head| Probed {
                org: String::new(),
                chain: None,
                head,
                items: Vec::new(),
            };
            assert!(at_head(&p(Some(5)), 5, "pins").is_ok());
            assert!(at_head(&p(None), 5, "pins").is_ok());
            match at_head(&p(Some(5)), 3, "pins only") {
                Err(Stop::Refused(m)) => {
                    assert_eq!(
                        m,
                        ["the hub sent the chain up to version 3 of 5; this saiife pins only the latest"]
                    );
                }
                _ => panic!("not refused"),
            }
        }

        #[test]
        fn account_rules_personal_org_shape() {
            assert!(is_personal_org("acct_0123456789abcdef0123456789abcdef"));
            assert!(!is_personal_org("acct_0123"));
            assert!(!is_personal_org("org_0123456789abcdef0123456789abcdef"));
        }

        fn item(
            statement: &SignedStatement,
            bundle: Option<&[u8]>,
            refused: Option<&str>,
        ) -> RulesItem {
            (
                serde_json::to_vec(statement).unwrap(),
                bundle.map(<[u8]>::to_vec),
                refused.map(str::to_string),
            )
        }

        /// The effective rules skip a statement the hub refused.
        #[test]
        fn account_rules_effective_skips_refused() {
            use saiife_touch::soft::SoftAuthenticator;
            let soft = SoftAuthenticator::new_es256();
            let mut pubkey = vec![7u8; 65];
            pubkey[0] = 0x04;
            let g = genesis(
                "acct_0123456789abcdef0123456789abcdef",
                soft.credential(RP_CLI, 0, "k"),
                b64::enc(&pubkey),
                1_800_000_000,
            );
            let wrap = |st: Statement| SignedStatement {
                statement: st,
                sigs: vec![],
            };
            let mut one = Bundle::empty();
            one.packs.insert("core.git".into());
            let b1 = canonical_bytes(&one);
            let mut two = one.clone();
            two.packs.clear();
            let b2 = canonical_bytes(&two);
            let s1 = next_policy(&g, Some(bundle_sha256(&b1)), 1_800_000_100);
            let s2 = next_policy(&s1, Some(bundle_sha256(&b2)), 1_800_000_200);
            let items = vec![
                item(&wrap(g.clone()), None, None),
                item(&wrap(s1.clone()), Some(&b1), None),
                item(&wrap(s2), Some(&b2), Some("pro_required")),
            ];
            assert_eq!(effective(&items).ok(), Some(one));
            assert_eq!(effective(&items[..1]).ok(), Some(Bundle::empty()));
        }

        /// The probe right before a change must end at the head the
        /// fingerprint was checked on: another hash or chain refuses.
        #[test]
        fn account_rules_same_head_needs_chain_and_hash() {
            let mut pubkey = vec![7u8; 65];
            pubkey[0] = 0x04;
            let soft = saiife_touch::soft::SoftAuthenticator::new_es256();
            let g = genesis(
                "acct_0123456789abcdef0123456789abcdef",
                soft.credential(RP_CLI, 0, "k"),
                b64::enc(&pubkey),
                1_800_000_000,
            );
            let s1 = next_policy(&g, None, 1_800_000_100);
            let head = |org: &str, st: &Statement| Head {
                org_id: org.to_string(),
                statement: st.clone(),
                hash: st.hash(),
                renewed_at: 1_800_000_000,
            };
            let a = head(&g.hash(), &s1);
            assert!(same_head(&a, &head(&g.hash(), &s1)));
            assert!(!same_head(&a, &head(&g.hash(), &g)));
            assert!(!same_head(&a, &head("sha256:other", &s1)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_rules_status_prints_fingerprint() {
        let m = |v: serde_json::Value| v.as_object().unwrap().clone();
        assert_eq!(
            fingerprint_line(&m(serde_json::json!({
                "enabled": true, "head": 4, "fingerprint": "abcde-fghij-klmno-pqrst"
            })))
            .as_deref(),
            Some("fingerprint: abcde-fghij-klmno-pqrst @ seq 4")
        );
        // Off: no fingerprint, no line.
        assert_eq!(
            fingerprint_line(&m(serde_json::json!({
                "enabled": false, "head": null, "fingerprint": null
            }))),
            None
        );
        // Daemon text is sanitized.
        let line = fingerprint_line(&m(serde_json::json!({
            "head": 1, "fingerprint": "abcde\u{1b}[2J"
        })))
        .unwrap();
        assert!(!line.contains('\u{1b}'), "{line:?}");
    }

    #[test]
    fn account_rules_base32_round_trips() {
        for n in [0usize, 1, 5, 31, 32, 33] {
            let b: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
            let code = base32(&b);
            assert_eq!(code.len(), (n * 8).div_ceil(5));
            assert_eq!(unbase32(&code).unwrap(), b, "{n}");
        }
        assert_eq!(base32(&[0xff; 32]).len(), 52);
        // Read leniently, as Crockford says.
        assert_eq!(unbase32("oO"), Some(vec![0]));
        assert_eq!(unbase32("1G"), Some(vec![12]));
        assert_eq!(unbase32("iG"), Some(vec![12]));
        assert_eq!(unbase32("l-g"), Some(vec![12]));
        assert!(unbase32("U").is_none());
        // Padding bits must be zero.
        assert!(unbase32("Z").is_none());
    }

    const CHAIN: &str = "sha256:2a1b700000000000000000000000000000000000000000000000000000000000";
    const OTHER: &str = "sha256:ffffff0000000000000000000000000000000000000000000000000000000000";
    const HEAD: &str = "sha256:1111110000000000000000000000000000000000000000000000000000000000";

    #[test]
    fn account_rules_config_edit_keeps_comments() {
        let text = "# the machine's config\nversion = 2 # inline note\n\n[guard]\n# packs we use\npacks = [\"core.git\"]\n";
        let out = set_account_rules(text, CHAIN, HEAD, Some("local"), false).unwrap();
        assert!(out.starts_with(text), "{out}");
        assert!(out.contains("# packs we use"));
        assert!(out.contains("# inline note"));
        let doc: DocumentMut = out.parse().unwrap();
        assert_eq!(doc["account_rules"]["chain"].as_str(), Some(CHAIN));
        assert_eq!(doc["account_rules"]["head"].as_str(), Some(HEAD));
        assert_eq!(doc["account_rules"]["loosen"].as_str(), Some("local"));
        // A new head for the same chain keeps loosen and the comments.
        let again = set_account_rules(&out, CHAIN, OTHER, None, false).unwrap();
        assert!(again.contains("# packs we use"));
        assert_eq!(loosen_in(&again).as_deref(), Some("local"));
        // Removing it leaves the rest as it was.
        assert_eq!(
            remove_account_rules(&again).unwrap().trim_end(),
            text.trim_end()
        );
    }

    #[test]
    fn account_rules_config_edit_keeps_comments_in_the_table() {
        let text = "version = 2\n\n# pinned by hand\n[account_rules]\n# the chain\nchain = \"sha256:2a1b700000000000000000000000000000000000000000000000000000000000\"\nhead = \"x\"\nloosen = \"never\" # keep\n";
        let out = set_account_rules(text, CHAIN, HEAD, None, false).unwrap();
        assert!(out.contains("# pinned by hand"), "{out}");
        assert!(out.contains("# the chain"), "{out}");
        assert!(out.contains("# keep"), "{out}");
        assert_eq!(loosen_in(&out).as_deref(), Some("never"));
        assert!(out.contains(HEAD));
    }

    #[test]
    fn account_rules_config_edit_refuses_another_chain_unless_repin() {
        let text = format!("version = 2\n[account_rules]\nchain = {OTHER:?}\nhead = {HEAD:?}\n");
        let e = set_account_rules(&text, CHAIN, HEAD, None, false).unwrap_err();
        assert!(e.contains("ffffff") && e.contains("repin"), "{e}");
        let out = set_account_rules(&text, CHAIN, HEAD, None, true).unwrap();
        assert!(out.contains(CHAIN));
        assert!(!out.contains(OTHER));
    }

    #[test]
    fn account_rules_config_edit_turns_an_inline_table_into_a_table() {
        let text = format!("version = 2\naccount_rules = {{ chain = {CHAIN:?}, head = \"x\", loosen = \"never\" }}\n");
        let out = set_account_rules(&text, CHAIN, HEAD, None, false).unwrap();
        let doc: DocumentMut = out.parse().unwrap();
        assert!(doc["account_rules"].is_table(), "{out}");
        assert_eq!(doc["account_rules"]["head"].as_str(), Some(HEAD));
        assert_eq!(doc["account_rules"]["loosen"].as_str(), Some("never"));
    }

    #[test]
    fn account_rules_short_code_is_six_hex() {
        assert_eq!(short(CHAIN), "2a1b70");
        // Anything but hex digits is dropped, never printed.
        assert_eq!(short("sha256:\u{1b}[2Jab"), "2ab");
        assert_eq!(short("\u{202e}abc"), "abc");
    }

    fn bundle() -> Bundle {
        Bundle::empty()
    }

    #[test]
    fn account_rules_diff_shows_loosening_first() {
        let mut base = bundle();
        base.packs.insert("core.git".into());
        base.packs.insert("core.net".into());
        base.ask.insert("core.git/old".into());
        base.timeout = Some(600);
        base.same_user = Some(SameUser::Deny);
        base.acct_packs.insert("acct.a".into(), "one".into());
        base.acct_packs.insert("acct.b".into(), "two".into());
        let mut new = bundle();
        new.packs.insert("core.git".into());
        new.packs.insert("core.fs".into());
        new.ask.insert("core.git/push".into());
        new.timeout = Some(60);
        new.grant_ttl = Some(300);
        new.same_user = Some(SameUser::Reauth);
        new.acct_packs.insert("acct.a".into(), "changed".into());
        new.acct_packs.insert("acct.c".into(), "three".into());
        let lines = render(&base, &new);
        let at = |needle: &str| {
            lines
                .iter()
                .position(|l| l.contains(needle))
                .unwrap_or_else(|| panic!("{needle} missing: {lines:#?}"))
        };
        let loose = at("These make machines less strict:");
        let strict = at("These make machines stricter:");
        assert_eq!(loose, 0, "{lines:#?}");
        assert!(loose < strict);
        for l in [
            "turn off pack core.net",
            "change account pack acct.a",
            "remove account pack acct.b",
            "ask for approval instead of denying: core.git/push",
            "approving your own requests: deny -> reauth",
        ] {
            let i = at(l);
            assert!(loose < i && i < strict, "{l}: {lines:#?}");
        }
        for l in [
            "turn on pack core.fs",
            "add account pack acct.c",
            "deny again instead of asking: core.git/old",
            "approval timeout: 600 s -> 60 s",
            "approval grant lifetime: the machine's own -> 300 s",
        ] {
            assert!(at(l) > strict, "{l}: {lines:#?}");
        }
    }

    #[test]
    fn account_rules_diff_of_equal_rules_says_so() {
        assert_eq!(render(&bundle(), &bundle()), vec!["No rule changes."]);
        let mut a = bundle();
        a.timeout = Some(60);
        let lines = render(&a, &bundle());
        assert_eq!(lines[0], "These make machines less strict:");
        assert!(lines[1].contains("approval timeout: 60 s -> the machine's own"));
    }

    #[test]
    fn account_rules_diff_sanitizes_hub_text() {
        let mut new = bundle();
        new.ask.insert("core.git/\u{1b}[31mred".into());
        let lines = render(&bundle(), &new);
        assert!(lines.iter().all(|l| !l.contains('\u{1b}')), "{lines:#?}");
    }
}
