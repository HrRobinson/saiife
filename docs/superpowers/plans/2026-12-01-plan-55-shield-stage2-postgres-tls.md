# Plan 55: Data Shield stage 2, remote Postgres over verified TLS: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let a `[[blind.dataset]]` Postgres source live on another host, read over TLS that is verified against a CA file the admin names, with channel binding, so a company server can snapshot the company's database. Stage 1 refuses any non-local host ("remote Postgres needs TLS, which is a later stage"); the owner ruled that TLS comes in stage 2 (decision D55-1 in plan 54).

**Architecture:** A small `tokio_postgres::tls::MakeTlsConnect` over the `rustls` and `tokio-rustls` the daemon already links, in a new `crates/daemon/src/blind/pg_tls.rs`. Its root store holds only the certificates of the policy's `ca_file`; the server name is the host or the policy's `server_name`; the TLS stream reports `tls-server-end-point` so `ChannelBinding::Require` works with SCRAM-SHA-256-PLUS. `pg_source` uses it when `tls` is set, `NoTls` only for a socket dir or loopback with no `tls`. Nothing else in the snapshot path changes: the session stays read only, errors stay fixed texts.

**Tech Stack:** `tokio-postgres =0.7.18`, `rustls =0.23.46` (ring), `tokio-rustls =0.26.6`; `rustls-pki-types` (already in `Cargo.lock` as a rustls dependency; its `pem::PemObject` reads the CA file, so no PEM crate is added: `rustls-pemfile` is unmaintained, RUSTSEC-2025-0134); `rcgen =0.14.10` (daemon dev-dependency already) for test certificates.

**Spec:** `docs/superpowers/specs/2026-11-17-saiife-data-shield-design.md` §2.1.1 (Postgres read-only role, password in the vault), §6.1, §9 ("fail closed everywhere"). Plan 47 R47-4 (`crates/daemon/src/blind/pg.rs`).

**Base and branches:** off `data-shield-next` after plan 49 T5, plan 51 T1 and plan 53 T1 are merged (Task 1 edits `crates/policy/src/blind.rs`). Task 2 touches only `pg.rs` and a new file, which no other plan touches. Integration branch `shield-p55`; worktrees `.worktrees/p55-tN`.

## Plan rulings

- **R55-1 TLS is required off the machine, and verified fully.** A host that is not a socket dir or loopback needs `tls`; with `tls`, the server must accept TLS (an `N` answer to the TLS request is refused), its chain must verify to a certificate in `ca_file` only (no system roots), and its name must match `server_name` or the host. TLS 1.2 or 1.3, rustls defaults. A loopback host may also use `tls`. *Safety:* the snapshot is the real data; it never crosses a network in clear or to an unverified server.
- **R55-2 Channel binding is required with TLS** (`ChannelBinding::Require`): the password is never sent to a man in the middle that holds another valid certificate of the same CA. A server that cannot do SCRAM-SHA-256-PLUS is refused with a fixed text.
- **R55-3 The CA file is the admin's.** `ca_file` is an absolute path. In locked mode the daemon refuses one that is not a regular file owned by root and writable by no one else, read at each connect (as other locked config files). At most 64 KiB and 32 certificates.
- **R55-4 Errors are fixed texts.** `TLS_UNTRUSTED = "the database's TLS certificate is not trusted (check [blind.dataset] tls.ca_file and the host name)"`, `TLS_REFUSED = "the database does not accept TLS"`, `CB_REFUSED = "the database cannot bind the login to TLS (it needs SCRAM-SHA-256-PLUS)"`, `CA_BAD = "tls.ca_file is not a usable CA file"`. Never a library's message (a server error can quote a value).

## Global Constraints

- No new crate in `Cargo.lock`. `rustls-pki-types` becomes a direct daemon dependency at the exact version `Cargo.lock` already holds, features `std`.
- Tests offline: an in-process TLS server on 127.0.0.1 that speaks only the Postgres TLS request and the handshake; no real Postgres. A real remote Postgres is owner smoke.
- **Every task** (worktree `.worktrees/p55-tN`):
  ```bash
  export TMPDIR="$(mktemp -d -p /home/jonas/projects/personal/saiife p55-tN-XXXXXX)"
  export SAIIFE_TEST_TMP="$TMPDIR" CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
  cargo test -p <crates touched> -j 4 -- --test-threads=4
  cargo fmt --all && cargo clippy --workspace --all-targets -j 4 -- -D warnings
  bash scripts/check-windows.sh -p <crates touched>
  ```
  Remove `$TMPDIR` by its literal path. Commit trailer `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. No push, no merge.

## Review Focus

1. **A server certificate from a public CA** that `ca_file` does not hold. Expected: `TLS_UNTRUSTED` (Task 2: `public_roots_are_not_trusted`).
2. **A host given by IP with a certificate for a name.** Expected: refused unless `server_name` names it (Task 2: `ip_host_needs_server_name`).
3. **A server that answers `N` to the TLS request.** Expected: `TLS_REFUSED`, no startup message, no password sent (Task 2: `plaintext_server_refused`).
4. **A group-writable or user-owned `ca_file` on a locked host.** Expected: `CA_BAD` before connecting (Task 2: `locked_ca_file_must_be_root_owned`).
5. **An empty or non-PEM `ca_file`.** Expected: `CA_BAD`, never a connect with an empty root store (Task 2: `empty_ca_file_refused`).

---

### Task 1: the policy (size S)

**Files:**
- Modify: `crates/policy/src/blind.rs` (`BlindSource::Postgres.tls: Option<PgTlsCfg>` with `#[serde(default, skip_serializing_if = "Option::is_none")]`; `PgTlsCfg { ca_file: String, #[serde(default, skip_serializing_if = "Option::is_none")] server_name: Option<String> }`, `deny_unknown_fields`; `validate`: a remote host without `tls` → `"[[blind.dataset]] {n}: a remote Postgres host needs tls.ca_file"`; `ca_file` not absolute → invalid; `server_name` empty → invalid)
- Modify: `crates/daemon/src/blind/pg.rs` only to keep compiling (the destructuring gains `tls`; behaviour in Task 2)
- Test: the policy crate's blind tests

- [ ] **Step 1: Write the failing tests:** `remote_needs_tls` (host `db.example.internal` without `tls` → the text above); `remote_with_tls_loads`; `ca_file_must_be_absolute`; `tls_unknown_key_refused`; `local_without_tls_unchanged` (stage-1 policies load and hash as before).
- [ ] **Step 2: Run** `cargo test -p saiife-policy blind` → FAIL. **Step 3: Implement** the struct and the three checks in `BlindDataset`'s existing validation (texts name the dataset and key, never the host). **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(policy): tls.ca_file for a remote Data Shield Postgres source (plan 55 T1)`.

### Task 2: the verified TLS connector (size M)

**Files:**
- Create: `crates/daemon/src/blind/pg_tls.rs` (`pub mod pg_tls;` in `blind/mod.rs`)
- Modify: `crates/daemon/src/blind/pg.rs` (`pg_source`: R55-1 choice; `cfg.ssl_mode(SslMode::Require)` and `cfg.channel_binding(ChannelBinding::Require)` with TLS; the error mapping of R55-4), `crates/daemon/Cargo.toml` (`rustls-pki-types`, exact locked version), `docs/data-shield.md` ("Postgres on another host")
- Test: `crates/daemon/tests/blind_pg_tls.rs` (Create)

**Interfaces:**
- Produces:
```rust
pub struct PgTls { /* Arc<rustls::ClientConfig>, server name */ }
pub fn load_ca(path: &Path, locked: bool) -> Result<rustls::RootCertStore, &'static str /* CA_BAD */>;
impl PgTls { pub fn new(ca: rustls::RootCertStore, server_name: &str) -> Result<PgTls, &'static str>; }
impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> tokio_postgres::tls::MakeTlsConnect<S> for PgTls { … }
// its TlsStream: tokio_postgres::tls::TlsStream with channel_binding() =
//   ChannelBinding::tls_server_end_point(sha256 of the leaf certificate DER; sha384/sha512 when the
//   certificate's signature uses them, per RFC 5929 §4.1)
pub const TLS_UNTRUSTED: &str; pub const TLS_REFUSED: &str; pub const CB_REFUSED: &str; pub const CA_BAD: &str;
```

- [ ] **Step 1: Write the failing tests** (`blind_pg_tls.rs`: a test CA and a server certificate for `db.test` and `127.0.0.1` made with `rcgen`; a tiny server that reads the 8-byte TLS request, answers `S` (or `N`), runs a `tokio-rustls` acceptor, then records whether a StartupMessage arrived and closes):
  - `verified_tls_reaches_startup` (`ca_file` = the test CA, host `127.0.0.1`, `server_name = "db.test"` → the server saw a StartupMessage over TLS; `pg_source` fails afterwards with the fixed "connection ended" text, never a library message).
  - `public_roots_are_not_trusted` (server certificate from a second CA → `TLS_UNTRUSTED`, no StartupMessage).
  - `ip_host_needs_server_name` (certificate for `db.test` only, host `127.0.0.1`, no `server_name` → `TLS_UNTRUSTED`).
  - `plaintext_server_refused` (server answers `N` → `TLS_REFUSED`, no StartupMessage).
  - `empty_ca_file_refused`, `oversized_ca_file_refused` (64 KiB + 1), `locked_ca_file_must_be_root_owned` (locked mode, a file owned by the test user → `CA_BAD`).
  - `channel_binding_endpoint` (unit test: the endpoint hash for an ECDSA-P256-SHA256 certificate equals sha256 of its DER).
  - `loopback_without_tls_unchanged` (stage-1 `blind_data` Postgres tests pass).
- [ ] **Step 2: Run** `cargo test -p saiife-daemon --test blind_pg_tls` → FAIL.
- [ ] **Step 3: Implement.** Map rustls's `InvalidCertificate`/`UnknownIssuer`/`NotValidForName` to `TLS_UNTRUSTED`, tokio-postgres's "server does not support TLS" to `TLS_REFUSED`, its channel-binding error to `CB_REFUSED`.
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(daemon): remote Postgres snapshots over CA-pinned TLS with channel binding (plan 55 T2)`.

## Order

T1 (after plan 49 T5, plan 51 T1 and plan 53 T1: the policy file's merge order is 53 T1 → 55 T1 → 54 T2) → T2. Independent of plans 52–54.

## Owner smoke

- Snapshot a dataset from a Postgres on another host with a private CA: correct CA → the build runs; another CA → `TLS_UNTRUSTED`; `ssl = off` on the server → `TLS_REFUSED`; a pgbouncer without SCRAM-PLUS → `CB_REFUSED` (decide then whether a `channel_binding = "prefer"` policy key is wanted; this plan does not add one).
