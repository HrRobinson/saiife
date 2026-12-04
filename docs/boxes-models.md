# Boxes and models

A box is a small VM (Cloud Hypervisor, on Linux with KVM) where one coding agent works on a copy of a repo. You review what it changed and land it with a touch of your key. This page covers how to get boxes running, the commands, and how the agent reaches its model.

The agent never holds your model key. It talks to a gateway on the host (127.0.0.1:3129 in the box), which replaces a per-box placeholder with the real key and forwards the call to the provider. The key stays in the vault.

## Which builds have boxes

Boxes are a preview. Real boxes need a saiife built with the `boxes` Cargo feature:

```
cargo build --release -p saiife --features boxes
```

The release builds do not turn this feature on. On Linux their `saiife box` commands that need the daemon answer "boxes are not available in this version (boxes are not enabled in this build)" and exit 5, and `saiife doctor` says "this build has boxes disabled". macOS and Windows have no boxes.

## Getting started

1. Get the pinned Cloud Hypervisor and firmware. On a locked host: `sudo saiife system install --boxes` (it also creates the `saiife-box` user, `/var/lib/saiife-box`, the `saiife-box-<tier>@` units and a polkit rule; `--vmm-dir <dir>` copies the files from a directory instead of downloading them). In developer mode: `saiife box vmm fetch`. `saiife box vmm status` shows the pins and whether the files match.
2. Build a base image: `saiife box image build`. It needs `/dev/kvm`, `passt`, `qemu-img`, `mtools`, `curl` and `gpgv`, and puts a static saiife binary (by default the running one; `--saiife-bin` picks another) in the image. The recipe must pin the Claude Code release: a field left `UNPINNED` stops the build. `--recipe <file>` uses your own recipe.
3. Import it as the default: `saiife box image import <out-dir>/base-<sha256>.raw --default`. If boxes were unavailable when the daemon started, restart the daemon.
4. Store the model key (see [Store the key](#store-the-key)).
5. Start a box: `saiife box spawn --template claude-code --repo . --task "fix the failing test"`.

## Commands

```
saiife box spawn [--template T] [--repo DIR] [--task TEXT] [--now]   # alias: run-agent
saiife box ls [--json] [--all]          # --all: every user's boxes (admins)
saiife box attach <id>                  # watch the terminal, read-only (q quits)
saiife box say <id> "<message>"
saiife box pause <id> | resume <id> | stop <id> [--keep] | done <id>
saiife box revise <id> "<comment>"      # send a finished box back to work
saiife box diff <id> [--stat] [--json]
saiife box land <id> [--files a,b] [--allow-git-config]   # a touch; commit on saiife/box-<id>
saiife box apply <id>                   # write the commits of lands approved in the Workspace
saiife box push <id> [--remote origin]  # a touch
saiife box discard <id> [--yes] [--force]
saiife box reorder <id>...              # every queued box once, head first
saiife box templates [--json]
saiife box gc
saiife box image build | import | ls | default <id> | rm <id>
saiife box vmm fetch [--dir DIR] | status
```

A spawn queues the box when the machine is full; `--now` fails instead. Exit codes: 0 ok, 2 refused (not found, wrong state, invalid, busy, lockdown), 5 the daemon cannot be reached or has no boxes. The [Workspace](workspace.md) shows the same boxes in a browser.

Templates of your own go in `templates.d`: beside `/etc/saiife/config.toml` in locked mode (root's files only), or `~/.config/saiife/templates.d` in developer mode (your own files only). Never in a project.

## Providers and templates

| Provider | Template | Status | Vault service |
| --- | --- | --- | --- |
| Anthropic | `claude-code` | supported | `box-model-anthropic` |
| OpenAI | `codex` | beta | `box-model-openai` |
| Google | `gemini` | beta | `box-model-google` |

The `codex` and `gemini` images are built only when you pass `--with codex` or `--with gemini` to the image build, with their versions pinned in `assets/box/recipe.toml`.

A rebuilt image is not used until you import it and make it the default. The build writes `base-<sha256>.raw` and its `.json` manifest to the output directory. Then run:

```
saiife box image import <out-dir>/base-<sha256>.raw --default
```

or import it without `--default`, and then `saiife box image default base-<sha256>`. A box whose image lacks its agent refuses to boot and prints these commands. `--with` turns the agent's section on for that build even when it says `enabled = false`, but every pin in it must be set: Codex needs `version`, `url` and `sha256` in `[codex]`; Gemini needs those and `node_version`, `node_url` and `node_sha256` in `[gemini]`.

saiife's guard hooks in a box are baked into the image as each agent's root-owned managed settings: `/etc/claude-code/managed-settings.json` for Claude Code (only managed hooks and permission rules, no MCP servers, no repo helper commands, the gateway URL, provider and proxy pinned), `/etc/codex/requirements.toml` and `/etc/codex/managed_config.toml` for Codex, and `/etc/gemini-cli/settings.json` for Gemini. A repo's own `.claude/settings.json` or `.claude/settings.local.json`, or an edit of `~/.claude/settings.json`, cannot turn them off. A Claude Code box on an image built before this change is refused with "rebuild the image (saiife box image build) and import it as default". Every saiife hook in a box runs as `/usr/bin/env -i PATH=... HOME=/home/agent USER=agent LANG=C.UTF-8 /usr/local/bin/saiife ...`, so no variable a repo or the agent sets reaches the guard; the pinned and blanked variables are a floor, and the VM and its host gateway stay the boundary. Every agent starts with an explicit environment allowlist, the same for Claude Code, Codex and Gemini except each one's own model variables: `HOME`, `USER`, `LOGNAME`, `SHELL`, `PATH`, `TERM`, `LANG`, the egress proxy variables, git's forced config and the model variables the host sends. A setup that names any other variable (`LD_PRELOAD`, `BASH_ENV`, `NODE_OPTIONS`, a `GIT_*` program variable, ...) is refused. git in a box reads `/etc/saiife/gitconfig` (root-owned) as its global config and no system file, and the same keys are forced again through `GIT_CONFIG_COUNT`, which outranks a repo's `.git/config`: ssh only through the baked root-owned wrapper `/usr/local/libexec/saiife-ssh` (it runs `/usr/bin/ssh` with saiife's `/etc/ssh/saiife_ssh_config` alone: no `ProxyCommand`, `LocalCommand`, askpass or security-key library; `~/.ssh/config` is never read), no askpass or credential helper, no fsmonitor or pager, `ext::` remotes never and local or unknown protocols only when typed, signing programs `/bin/false`, editors `true`, and `core.hooksPath=/dev/null`, so repo hooks never run on the agent's git commands. `diff.external` is not forced: git has no value that turns it off, so a repo's `diff.external` (or an injected `GIT_EXTERNAL_DIFF`) still runs in the box when the agent diffs, a residual inside the boundary below. A protocol pin, where one is set, lists `git:http:https:ssh` only, so a submodule's `file://` URL is never cloned. An agent setting that can still change its tools' environment after launch pins the same values: Claude Code's managed `env` (against a repo's `.claude/settings.json` `env`) and Codex's managed `shell_environment_policy.set`. The same file gives a default commit identity (`saiife box agent <agent@box.invalid>`), which a repo's own `user.name`/`user.email` overrides; `git config --global` fails in a box (the file is root-owned), so set those in the repo's config. Images built before this change keep the earlier per-agent pins until rebuilt.

Git over ssh is not supported in boxes. A box has no network device. Its only way out is the egress gateway, an HTTP CONNECT proxy at `127.0.0.1:3128` that lets through only allow-listed host names. ssh would need a `ProxyCommand` to use it, and the wrapper turns `ProxyCommand` off, so ssh cannot reach anything. Use https remotes, which go through the gateway.

## Threat-model boundary (2026-11-17)

In-box hardening is best-effort defence in depth: the agent can already run arbitrary code in its box (passwordless sudo, FU4). What is guaranteed: the guard hook's integrity against repo config (`env -i` hooks, root-managed settings), no real credentials in the box, egress only via the gateway, and every change reviewed and landed by touch on the host. Future findings in this class are triaged against this boundary.

## The guard_skipped flag (a signal)

Each `saiife check --profile box` hook run inside a box tells the guest one guard check ran, and the host counts them per box (`guard_checks`), next to the agent's finished turns (`turns`, approximate: the guest coalesces and the host rate-limits them). When the daemon reviews a box (`saiife box diff`, a land, the Workspace Review screen) and the box has changed files but no guard check was ever reported, it sets the box's sticky `guard_skipped` flag and writes one `guard_skipped` audit record. `saiife box diff` then prints a warning before the diff, `--json` and the Workspace answer carry `"guard": {"skipped", "checks", "turns"}`, the Review screen shows a "guard skipped" badge, the box list has `guard_skipped`, and the land's audit record says `guard_skipped: true`. Landing is not blocked: the flag is advisory.

Its limits: the window is the box's whole life since spawn, so one early guard check masks a hook disabled later; a box that changed no files (a text-only run) is never flagged; the guest, and an agent with sudo in it, can send guard checks without running the hook, so the flag can be forged off; and the agent's terminal activity is not used as the "it worked" side, because a text-only turn has no tool call. The flag is judged only once the box is Done or Landed (a review of a running box could beat a guard check still on its way); a box reviewed only while it ran is judged at its land. A box on an image built before this change sends no guard checks, so every such box with changes is flagged: rebuild the image (`saiife box image build`) and import it. The VM, the egress gateway, the diff review and the touch stay the boundary.

## Store the key

```
saiife secret add anthropic --kind token --service box-model-anthropic --from-file <file>
saiife secret add openai    --kind token --service box-model-openai    --from-file <file>
saiife secret add gemini    --kind token --service box-model-google    --from-file <file>
```

Then `saiife box spawn --template claude-code|codex|gemini`. If the secret is missing, the answer names the service to use.

## Logins

Codex and Gemini take an API key only. A template that asks for `login = "subscription"` for either is refused when it is loaded:

```
login = "subscription" is not available for <kind>: only "api-key" (the gateway cannot hold its OAuth login yet; plan 42 D2)
```

ChatGPT sign-in for Codex and "Login with Google" for Gemini are not built.

Claude Code boxes use an API key too (`login = "api-key"` in the built-in template). A Claude Code template with `login = "subscription"` is refused for now: "subscription login is waiting for the owner's terms check (spec §7.9); use login = \"api-key\"".

## Gemini notice

Printed by `saiife box templates` and `saiife box spawn --template gemini`:

> Gemini: use a billing-enabled API key for private code; on the free tier Google may use prompts and responses to improve its products

## What the gateway forwards

The gateway forwards only the calls below, matched on method, exact path and query. Any other call gets 403. Each refused call is logged in the audit as `model_denied` with reason `path_not_allowed`, with its method and path. The owner smoke lists these as `model_paths_<agent>`. `{ID}` is one path segment of 1 to 128 characters from `A-Z a-z 0-9 . _ -` (not `.` or `..`). A query key not listed, a repeated key, or a value that fails its rule is refused.

| Provider | Method and path | Allowed query keys |
| --- | --- | --- |
| Anthropic | `POST /v1/messages` | `beta=true` |
| Anthropic | `POST /v1/messages/count_tokens` | `beta=true` |
| Anthropic | `GET /v1/models` | `beta=true`, `limit` (1 to 4 digits) |
| Anthropic | `GET /v1/models/{ID}` | `beta=true` |
| OpenAI | `POST /v1/responses` | none |
| OpenAI | `GET /v1/models` | `client_version` (up to 32 of `0-9 A-Z a-z . + -`) |
| OpenAI | `GET /v1/models/{ID}` | none |
| Google | `POST /v1beta/models/{ID}:streamGenerateContent` | `alt=sse` (required) |
| Google | `POST /v1beta/models/{ID}:generateContent` | none |
| Google | `POST /v1beta/models/{ID}:countTokens` | none |

When you bump the Codex pin in `assets/box/recipe.toml`, re-check this OpenAI list against the new Codex release (the owner smoke `model_paths_codex` lists the exact paths). For example `/v1/responses/compact` is not allow-listed because Codex 0.169 does not call it; a newer Codex that does would get 403 until it is added.

## Before release (TODO)

The legacy `box-model` vault service is still accepted on the Anthropic route as an alias, so an existing entry keeps working. Decide before release: drop the alias, or keep it.
