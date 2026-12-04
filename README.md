# saiife

saiife guards AI coding agents (Claude Code, Codex, Gemini CLI) on your own
machine. It blocks destructive and secret-leaking actions before the agent
runs them, and keeps an audit log that a non-developer can read.

Status: pre-release. The latest published release is v0.1.1 (developer mode on
Linux and macOS). Newer work is on `main` and not released yet: 0.2.0 (locked
mode on Linux, macOS and Windows, the connector broker, MCP, packages) and v3
(boxes, touch approvals, never-rules, the Workspace and Data Shield). Until a
release has it, build from source.

Windows locked mode is a preview for Codex and Gemini CLI, and not for Claude Code.

## Install

```sh
curl -fsSL https://github.com/HrRobinson/saiife/releases/latest/download/install.sh | sh
```

The script verifies the SHA-256 checksum and installs `saiife` to `~/.local/bin`.
More options (pinned version, all users, manual install, uninstall):
[docs/install.md](docs/install.md).

On Windows, use `install.ps1` for developer mode, or the MSI for locked mode (both
run only on CI's Windows runners so far): see [docs/windows.md](docs/windows.md).
For many machines there are `.deb`, `.rpm`, macOS `.pkg` and Windows `.msi`
packages: see [docs/fleet.md](docs/fleet.md).

To build from source instead, with Rust installed:
`cargo install --path crates/cli` (this puts `saiife` in `~/.cargo/bin`, which
must be on your `PATH`).

## Quickstart

Run these in your own terminal, in the project folder:

```sh
saiife init                         # hook your agents into this project
saiife status                       # check that the guard is in place
saiife audit                        # see what the agents did and what was blocked
saiife audit --report report.html   # the same as one HTML file to share
saiife audit verify                 # check that the audit log was not edited
```

`saiife init` finds the agents installed on your machine and tells you one
last step to do in each agent (accepting a trust prompt). `saiife init --off`
removes exactly what `init` added. It keeps `.saiife/config.toml` if you edited
it.

## The audit log

Every decision, allowed or blocked, goes into an audit log outside the project.
`saiife audit` shows it as a table (filters: `--since`, `--agent`, `--blocked`,
`--project`, and in locked mode `--kind` and `--service`), and
`saiife audit --report` writes one HTML file to share.

`saiife audit verify` checks that every audit record still follows the one
before it (each record carries the hash of the previous line). It catches
edited, deleted, inserted or reordered lines, and reports the file and line of
the first break. Exit code 0 means intact, 1 broken, 2 the log could not be
read. In developer mode there is no signing key, so it catches accidental edits
and clumsy tampering, not a deliberate rewrite by someone with your rights,
and it does not notice that the newest records were removed (see
[threat coverage](docs/threats.md)).
`saiife audit --report` shows the same chain status.

In locked mode a daemon the agent cannot touch writes the log and signs
checkpoints. Root can still rewrite it, so send a copy elsewhere
([forwarding](docs/forwarding.md)) and check it with
`saiife audit verify --external <file|dir>`.

## Brokered services

In locked mode (Linux, macOS and Windows, where locked mode is a preview for Codex and Gemini CLI), saiife can make API calls for the agent. You store a
credential in saiife's vault (`saiife secret add`, or `saiife secret import`
to move plaintext credentials out of the home), connect a service with
`saiife connect shopify|hubspot|github|aws-s3|...`, and the agent calls it through
`saiife api`. The saiife daemon checks each call against your policy, adds
the credential, sends the request and masks the answer. So the agent never
holds a credential for a brokered service; it holds its own model-provider
login unless you run a local model. Cloud connectors sign for the agent too:
Amazon S3 and STS (SigV4), Google Cloud Storage, Azure Resource Manager and
Azure Blob Storage. An opt-in STS mode for AWS hands a 15-minute credential to
one command; it is the one case where the agent's code can hold a credential,
and `doctor` warns about it. See [Connectors](docs/connectors/README.md).

## Personal broker

`saiife daemon --user` runs a broker as your own user, with the vault key in
the OS keychain (the Secret Service on Linux, the login Keychain on macOS,
Credential Manager on Windows).
It is for trying connectors on your
own machine; **not a security boundary**: a script of the same user can read
the key. The agent never holds a credential for a brokered service; it holds
its own model-provider login unless you run a local model, but in this mode
that is a workflow aid, not a control. See
[Personal broker](docs/personal-broker.md).

## Locked mode, audit forwarding and policy checks

Locked mode runs on supported Linux and, since v2.1, on macOS 15 or later
([install](docs/install.md#locked-mode-macos)). An admin installs saiife as
root (`saiife system install`): for agents labelled lockable (currently
Claude Code, on Linux) the agent cannot turn the guard off, the audit is
written by a daemon the agent cannot touch, and locked mode fails closed.
On macOS every agent is still unverified (the macOS lock check has not been
recorded), same-user approval is off (approvals need a second account), and
the MCP gateway and the egress recipe are Linux only.

Windows locked mode (v2.2) is a preview for Codex and Gemini CLI: `saiife system
install` from an elevated terminal, or the MSI
([Windows](docs/windows.md#locked-mode)). A process running as the agent's own user can
end a hook with exit 0, which the agent reads as allow, so for Codex and Gemini CLI it
does not hold against an agent that runs its own code to get past the hook. For Claude
Code it is not a preview: the service judges each call itself, and CI showed a forged
allow and a hook kill denied on `windows-2022` and `windows-2025`. Every Windows lock
label is unverified, and approvals need a second account.

The agent never holds a credential for a brokered
service; it holds its own model-provider login unless you run a local
model.

- Send a copy of the audit elsewhere, so that a cut or rewrite of records
  that were already forwarded shows: [Audit forwarding](docs/forwarding.md)
  (syslog, file, HTTPS), checked with `saiife audit verify --external
  <file|dir>`.
- Who may read the audit, and `audit.query` for everyone else:
  [Auditors](docs/auditors.md).
- For a dedicated agent account, limit where it can send data:
  [Egress recipe](docs/egress.md) (nftables, Linux).
- Stop the agents at once: `saiife lockdown on` denies every connector request
  (`--scope connectors`) or every hook call too (`--scope all`, the default);
  `saiife lockdown off` lifts it ([lockdown](docs/threats.md#lockdown-locked-mode)).
- Check a policy before you load it: `saiife policy check <config.toml>`
  validates it, including overlapping scopes, without loading it into a
  daemon; `saiife policy test <config.toml>` runs its `[[example]]` entries
  and exits 1 on a mismatch, an invalid policy or a file without examples,
  and 2 on a malformed example, an unknown user or a file it cannot read.
  In CI, where the agent accounts do not exist, give both `--passwd <file>
  --group <file>` to resolve users from files.
- `saiife policy show` prints your scope, its services and the policy hash,
  from the daemon in locked mode (exit 5 if it cannot be reached; it never
  falls back to the file there). `--user <name>` for anyone but yourself
  and `--effective` (the whole merged policy) are for admins only.
  `saiife policy reload` (admin) loads the policy again, like SIGHUP, and
  prints `loaded` or `rejected: <reason>` (exit 1; the old policy stays).

## Docs

What saiife covers, and what it does not:

- [Threat coverage](docs/threats.md): which risks saiife covers for each setup
  (developer, personal broker, locked on a person's account, locked on a
  dedicated account), and the limits of boxes, touch, the Workspace and Data Shield.

The guard:

- [Packs](docs/packs/README.md): the built-in rule sets, what each blocks and allows.
- [Never-rules](docs/never-rules.md): your own packs (`policy.d/packs`), `ask`
  rules, `saiife rules import` from CLAUDE.md, AGENTS.md and GEMINI.md, and how
  they work in boxes.
- Agents: [Claude Code](docs/agents/claude-code.md), [Codex](docs/agents/codex.md),
  [Gemini CLI](docs/agents/gemini.md). Recipe:
  [Codex with a local Ollama model](docs/recipes/codex-ollama.md).
- [Demo](docs/demo.md): three recorded agent calls, all blocked.

Install and platforms:

- [Install](docs/install.md): `install.sh`, a pinned version, all users, from
  source, locked mode on Linux, macOS and Windows, and uninstall.
- [Windows](docs/windows.md): developer mode, locked mode (a preview for Codex and
  Gemini CLI, not for Claude Code), how each shell is read, never-rules, the audit
  log and the limits.
- [Fleet install](docs/fleet.md): `.deb`, `.rpm`, macOS `.pkg` and Windows `.msi`,
  with Ansible, Jamf, Intune and GPO recipes.
- [Live lock checks](docs/lock-check.md): the harness that tests whether a
  managed hook can lock each agent (run by the owner, not CI).

The audit log:

- [Audit forwarding](docs/forwarding.md): a copy elsewhere (syslog, file, HTTPS),
  checked with `saiife audit verify --external`.
- [Auditors](docs/auditors.md): who may read the audit in locked mode.

Approvals:

- [Approvals](docs/approvals.md) and [notifications](docs/notifications.md):
  `ask` rules that wait for a person, and where saiife tells you.
- [Touch approvals](docs/touch.md): approve with a FIDO2 key (`saiife touch`).

Brokered services:

- [Connectors](docs/connectors/README.md), [environments](docs/environments.md)
  and [collections](docs/collections.md).
- [MCP](docs/mcp.md): `saiife mcp` (connectors as MCP tools) and the MCP gateway
  for third-party servers (Linux).
- [Personal broker](docs/personal-broker.md): `saiife daemon --user`.
- [Egress recipe](docs/egress.md): limit where a dedicated agent account can
  send data (nftables, Linux).

Boxes and the Workspace (preview, not in a release yet):

- [Boxes and models](docs/boxes-models.md): `saiife box`, agents in sandboxed
  VMs on a copy of a repo, and how the model key stays on the host. You review
  with `saiife box diff` and land with a touch. Linux only. Boxes need a build
  with `--features boxes`; the release builds do not include them.
- [Workspace](docs/workspace.md): steer your boxes from a browser
  (`saiife workspace`, Linux and macOS). Run it on localhost for free, or reach
  it through workspace.saiife.com. The hub relay carries only sealed messages.
  A free account reaches one machine remotely; Pro adds more machines and phone
  wake-ups, and its 14-day trial starts only when you press its button.
- [Dev environments](docs/dev.md): `saiife dev`, compose stacks behind one
  HTTPS proxy (preview).

Data Shield:

- [Data Shield](docs/data-shield.md): `saiife blind`, exact answers about a
  sensitive dataset while the cloud planner sees only its structure (Linux,
  preview).

Design: `docs/superpowers/specs/2026-10-13-saiife-cli-v1-design.md`.

## License

[Functional Source License 1.1, Apache 2.0 future license](LICENSE) (`FSL-1.1-ALv2`). You may use, change and share saiife for any purpose, including inside your company, except offering it as a competing commercial product or service. Each version becomes Apache 2.0 two years after its release. Versions published before this change remain available under MIT.
