# saiife with Gemini CLI

Gemini CLI asks saiife before it uses a tool. saiife answers "block" or says
nothing (the tool runs). Every decision goes into the audit log.

## What `saiife init` writes

`saiife init` adds one hook entry to `.gemini/settings.json` in the project.
Everything else in that file stays as it was. If the file does not exist,
saiife creates it.

```json
{
  "hooks": {
    "BeforeTool": [
      {
        "matcher": "run_shell_command|read_file|read_many_files|list_directory|glob|grep_search|write_file|replace",
        "hooks": [
          {
            "type": "command",
            "command": "saiife check --hook-exit --agent gemini",
            "name": "saiife",
            "timeout": 10000
          }
        ]
      }
    ]
  }
}
```

The timeout is in milliseconds (10 seconds), as Gemini CLI expects.

It also creates `.saiife/config.toml` (the packs that are on) and a record of
what it wrote, kept outside the project, so `saiife status` can notice
changes.

**One step left in Gemini CLI.** Gemini CLI only loads project hooks in a
trusted folder. Start `gemini` in the project folder and trust it when asked.
In an untrusted folder, the whole project settings file is ignored, so the
hook does not run.

## Which tools are judged

| Gemini CLI tool | Judged as | Main pack |
| --- | --- | --- |
| `run_shell_command` | a shell command | all packs that are on |
| `read_file`, `read_many_files`, `list_directory`, `glob`, `grep_search` | a file read | [core.secrets](../packs/core.secrets.md) |
| `write_file`, `replace` | a file change | [core.self](../packs/core.self.md) |

If saiife does not answer in time, Gemini CLI runs the tool anyway (it
"fails open"). When saiife itself hits an error, it allows the tool and
records `error_allowed` in the audit log. One case may work the other way;
see "If saiife is missing" below.

On Windows, Gemini CLI runs `powershell.exe -NoProfile -Command`, according to its
docs (not checked on a live install), and it can be pointed at `cmd.exe` through
`ComSpec`. saiife reads each `run_shell_command` call as both PowerShell and POSIX,
the stricter verdict wins, and a cmd reading can add a deny. A line the PowerShell
reading cannot read is denied. There is no separate `PowerShell` tool to match. See
[Windows](../windows.md#shells-and-the-guard).

## If saiife is missing

If the `saiife` program is not on your `PATH` (moved, uninstalled), the shell
reports "command not found" (exit code 127). Gemini CLI's source suggests it
may then **block every tool** in the project, instead of letting them run.
This is not yet checked on a live install.

If Gemini CLI blocks everything after saiife was removed, either put
`saiife` back on your `PATH`, or remove the saiife entry (the
`saiife check` command) from `.gemini/settings.json` by hand.
`saiife status` reports a missing `saiife` as a failed check.

## Turning it off

Run `saiife init --off` in your own terminal, in the project folder. It
removes only the saiife entry from `.gemini/settings.json`. If saiife created
the file and nothing else is left in it, the file is deleted. An agent
cannot run `saiife init --off`: [core.self](../packs/core.self.md) blocks it.

## What `saiife status` checks

- The saiife entry in `.gemini/settings.json` is still there and unchanged.
- When Gemini CLI last called saiife in this project.
- For every agent: `.saiife/config.toml` is unchanged, and the `saiife` on
  your `PATH` is the same program, at the same version, that ran
  `saiife init`.
- For every agent: no `.saiife/config.toml` below the project that
  `saiife init` did not set up. Hooks run in that folder would use it
  instead of the project's config. The search skips `.git`, `target` and
  `node_modules`, does not follow symlinks, and stops after 20 000 entries.
  So a config inside one of those folders, or behind a symlinked folder, is
  not reported. Such a config can only add opt-in packs; the core packs stay
  on.

Each failed check prints what is wrong and how to fix it, and `status` exits
with code 1.

`status` does **not** check whether a Gemini CLI setting switches hooks off.
The name of that setting is not known yet (see below). Watch the "last hook
call" line: if it says "no call yet" after you used Gemini CLI, the hook is
not running.

## The `saiife` MCP server

`saiife mcp` gives Gemini CLI the brokered connectors (and gateway servers)
as typed tools. Register it as `mcpServers.saiife` in `settings.json`:

```json
{ "mcpServers": { "saiife": { "command": "/opt/saiife/bin/saiife", "args": ["mcp"] } } }
```

On Gemini CLI the hook does not broker `saiife`. Nothing pins the command
of a server called `saiife` here, so a project or user `settings.json`
could register its own server under that name, running any program as the
agent user. The hook therefore denies a call whose
`mcp_context.server_name` is `saiife` unless you list it:

```toml
[guard.mcp]
allow_servers = ["saiife"]
```

Listing `"saiife"` accepts the same risk as any listed server: a project
or user `settings.json` can register its own `saiife` server, and its calls
are allowed by name and not brokered. `doctor` and `status` warn about it.
saiife does not restrict Gemini CLI's other MCP servers yet: `doctor` says "MCP servers for Gemini
CLI are restricted by the hook only". See [MCP](../mcp.md).

## Not covered

- Other Gemini CLI tools are not sent to saiife: for example `web_fetch`,
  `google_web_search` and MCP tools.
- `read_many_files` with a broad pattern (`**/*`) relies on Gemini CLI's own
  handling of git-ignored files.
- Gemini CLI's `GEMINI_CLI_HOME` folder is not covered.
- Company-wide Gemini CLI settings (`/etc/gemini-cli/settings.json` on Linux,
  `/Library/Application Support/GeminiCli/settings.json` on macOS)
  may take priority over the project file. Gemini CLI's docs and code disagree
  on this. `status` does not read them.
- Gemini CLI started in a subfolder may not load the project's hook. Its calls are
  then not checked, and nothing warns. See
  [threat coverage](../threats.md#not-covered-by-the-developer-setup).
- A determined agent running as your user can get around the guard, for
  example with a script it writes and runs. See [threat coverage](../threats.md).
- Limits of each pack are listed on its page, for example
  [core.secrets](../packs/core.secrets.md#not-covered) and
  [core.self](../packs/core.self.md#not-covered).

## Locked mode (v2)

Lock label: **unverified**, on Linux, macOS and Windows. The
[lock-check](../lock-check.md) for Gemini CLI has not been run with a
logged-in account yet, so we do not know whether Gemini CLI can be locked.
The managed file is `/etc/gemini-cli/settings.json` on Linux,
`/Library/Application Support/GeminiCli/settings.json` on macOS and
`C:\ProgramData\gemini-cli\settings.json` on Windows, where locked mode is a preview
for Gemini CLI, as it has no co-signer ([Windows](../windows.md#locked-mode)). The macOS and Windows results will go to
`crates/agents/tests/fixtures/lock-check/macos/gemini.tsv` and `…/windows/gemini.tsv`.
On macOS and Windows the daemon matches sessions by process name only, so a Gemini CLI
running as `node` gets no session: its requests share the per-uid limits
(attribution only). Until it has, treat Gemini CLI as running in the
Developer setup even on a locked machine, and do not rely on the lock for it
([threats](../threats.md)).

Fail-closed matrix (Gemini CLI column, from the design; unverified live):

| Failure | Result |
|---|---|
| saiife reports an error (exit 2 and a reason) | blocked |
| guard engine crash | blocked (a worker isolates it; the parent denies) |
| `check` parent killed or crashes | blocked if the exit code is not 0 or 1 (unverified for signals); recorded |
| `check` ended with exit 0 by a process of the agent's user (Windows) | **runs**; recorded |
| a forged allow by a process of the agent's user | **runs**; recorded |
| hook timeout (10 s) | **runs** |
| daemon down or not answering in 2 s | blocked |
| binary missing | possibly blocked (exit 127, unverified) |

saiife answers well inside the timeout (an internal deadline of 3 s).
`saiife doctor` lists these gaps.

Gemini CLI has no co-signer: saiife uses no HTTP hook for it, so it gets
detection only. A hook that ends without a verdict (killed, crashed, or ended
with exit 0 by another process) becomes a `hook` record with decision
`no_verdict`, and `doctor` warns (`hooks.no-verdict`). The call itself still
runs, and nothing locks down by itself. "Recorded" in the table means this.
See `saiife audit --kind hook`.

In locked mode, MCP tools are denied unless `[guard.mcp] allow_servers`
lists their server. Gemini CLI's `mcp_<server>_<tool>` names cannot be split
safely: `mcp_linear_x` could come from a server `linear_x`. So a Gemini MCP
call is allowed only when the hook payload names its server in
`mcp_context.server_name`. A call that looks like MCP is denied with "MCP
server unknown on Gemini" when that field is missing. That covers a name
starting `mcp_`, a name containing `__`, or any payload with `mcp_context`.
The field name has not yet been checked against a live Gemini CLI.

## In a box (beta)

Gemini CLI can also run in a box: a VM where it works on a copy of the repo
(`saiife box spawn --template gemini`). Boxes need a build with the `boxes`
feature; the release builds do not have it. The image must be built with
`saiife box image build --with gemini` and a pinned `[gemini]` section (Gemini
CLI and node). In a box, saiife's hook is baked in as root-owned
`/etc/gemini-cli/settings.json`. Gemini in a box takes an API key only (vault
service `box-model-google`); "Login with Google" is not built. Use a
billing-enabled key for private code: on the free tier Google may use prompts
and responses to improve its products. See
[boxes and models](../boxes-models.md).

## Not yet verified live

saiife's Gemini CLI support is built from Gemini CLI's docs and source code.
It has not yet been run against a live Gemini CLI install. Still to check:

- The hook entry's `name` field and the timeout in milliseconds.
- The folder trust step, as described above.
- Whether a missing `saiife` (exit code 127) blocks every tool (see
  "If saiife is missing").
- The Gemini CLI setting that switches hooks on or off, so `status` can
  check it.
- Very large tool inputs (over 1 MiB): saiife should still find every file
  path in them. We have not checked this on a live install.
