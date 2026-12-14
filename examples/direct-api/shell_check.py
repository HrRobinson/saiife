"""Ask saiife about a shell command before your program runs it.

saiife checks the actions your program asks about. It does not contain the
program. A command that does not go through `run()` is not checked.

The rule: only exit code 0 with NO output is a yes. Everything else is a no:
another exit code, any text on stdout or stderr, a timeout, a crash, a missing
binary. Two things make this rule necessary:

- A deny can come with exit code 0 and JSON on stdout. Looking at the exit
  code alone would run a denied command.
- The limit you must know: in developer mode saiife "fails open". When saiife
  itself catches an error, is too slow, or cannot judge a command, it can still
  answer with a silent yes. This code cannot see that. saiife's audit log records such a call as
  `error_allowed`.

Linux and macOS, Python 3.10 or later, standard library only.
"""

import json
import os
import re
import signal
import subprocess
from dataclasses import dataclass

# The name saiife writes in its log. It is only a claim, not a proof. Never use
# the name of an agent that saiife hooks itself: those names belong to saiife's
# own hooks, and where saiife's managed hook is installed, this check is then
# not made for your program.
AGENT = "support-bot"
HOOKED_AGENTS = {"claude", "codex", "gemini"}
CHECK_TIMEOUT = 10  # seconds


@dataclass(frozen=True)
class Verdict:
    allowed: bool
    reason: str = ""
    request: int | None = None  # set when a person has to approve first


def check(command, cwd, session, agent=AGENT, saiife="saiife"):
    """Ask saiife about one shell command. Never raises for a failed check."""
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,39}", agent) or agent in HOOKED_AGENTS:
        raise ValueError(f"not a usable agent name: {agent!r}")
    try:
        payload = json.dumps({
            "hook_event_name": "PreToolUse",
            "session_id": session,  # keep it the same: an approval is bound to it
            "cwd": cwd,
            "tool_name": "Bash",  # a name saiife judges as a POSIX shell
            "tool_input": {"command": command},
        })
        done = subprocess.run(
            [saiife, "check", "--hook-exit", "--agent", agent],
            input=payload.encode(), capture_output=True, timeout=CHECK_TIMEOUT,
        )
    except Exception as e:  # missing binary, timeout, anything else: no
        return Verdict(False, f"saiife could not be asked ({type(e).__name__})")

    if done.returncode == 0 and done.stdout == b"" and done.stderr == b"":
        return Verdict(True)

    text = (done.stderr + done.stdout).decode("utf-8", "replace").strip()
    waiting = re.search(r"Needs approval: request #(\d+)\.", text)
    return Verdict(
        False,
        text or f"saiife gave no answer (exit code {done.returncode})",
        int(waiting[1]) if waiting else None,
    )


def run(command, cwd, session, timeout=60, **options):
    """Check a command and, only after a yes, run exactly that command.

    Returns (verdict, finished process or None). A command that needs approval
    is a no with `verdict.request` set. Call `run()` again with the same
    arguments after it was approved. One approval is for one run of this command
    in this folder and session.

    Raises subprocess.TimeoutExpired when the command ran too long. It was
    stopped then, but it did run in part.
    """
    try:
        plain = "\0" not in command and command.encode() != b""
    except (TypeError, AttributeError, UnicodeError):
        plain = False
    if not plain:
        return Verdict(False, "the command is not plain text"), None
    cwd = os.path.realpath(cwd)
    if not os.path.isdir(cwd):
        return Verdict(False, "the folder does not exist"), None
    verdict = check(command, cwd, session, **options)
    if not verdict.allowed:
        return verdict, None
    # The same text, the same shell language and the same folder that saiife
    # judged. A small environment: BASH_ENV, for example, could change what
    # runs, and the command does not need your model API key.
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": os.path.expanduser("~")}
    process = subprocess.Popen(
        ["bash", "--noprofile", "--norc", "-c", command],
        cwd=cwd, env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace",
        start_new_session=True,  # so that its children can be stopped with it
    )
    try:
        out, err = process.communicate(timeout=timeout)
    except BaseException:
        os.killpg(process.pid, signal.SIGKILL)
        process.communicate()
        raise
    return verdict, subprocess.CompletedProcess(process.args, process.returncode, out, err)
