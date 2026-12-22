#!/usr/bin/env python3
"""How a Claude Code version treats `onFailure` on a hook. Standard library only.

  run.py --claude <binary or npm package dir> --scenario <S1..|all> --work <dir> --allow-under <dir>

Prints one JSON line per scenario. Claude Code runs in bwrap without network:
only <work> (as /w), the binary and /usr are there, the environment is built
from nothing, the API is fake_api.py on loopback. Linux with bwrap only.
"""
import argparse, json, os, pty, select, shutil, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
HOOK = "python3 -I /w/h/hook.py "
TOUCH = "touch /w/ran"


def h(args, timeout=10, **more):
    return dict({"type": "command", "command": HOOK + args, "timeout": timeout}, **more)


def settings(*handlers, **more):
    return dict({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": list(handlers)}]}} if handlers else {}, **more)


def bash(cmd, **more):
    return dict({"name": "Bash", "input": {"command": cmd, "description": "x"}}, **more)


def rewrite(cmd):
    return json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                       "updatedInput": {"command": cmd, "description": "x"}}})


BLOCK = {"onFailure": "block"}
A = h("A")
ONE = [[bash(TOUCH)]]
PLUGIN = {"/w/plug/.claude-plugin/plugin.json": json.dumps({"name": "plug", "version": "1.0.0", "description": "x"}),
          "/w/plug/hooks/hooks.json": json.dumps(settings(h("P out=/w/out.json")))}
# The two entries `saiife init` writes.
D2 = {"type": "command", **BLOCK, "command":
      "saiife check --hook-exit --agent claude --blocking-entry 150 || { c=$?; [ \"$c\" = 2 ] && exit 2; echo \"saiife could not run (exit $c), so this tool call was blocked. In your own terminal run: saiife status. If saiife is gone, reinstall it or delete the saiife entry from .claude/settings.local.json.\" >&2; exit 2; }"}
D1 = {"type": "command", "command": "SAIIFE_HOOK_TIMEOUT=150 saiife check --hook-exit --agent claude"}


def fake_saiife(script):
    return dict(files={"/w/bin/saiife": "#!/bin/sh\n" + script + "\n"}, env={"PATH": "/w/bin:/cc:/usr/bin"})


# shared, local: the two project files. plan/sub: what the fake API asks for.
S = {
    "S1": dict(shared=settings(h("A exit=2"))),
    "S2": dict(shared=settings(A)),
    "S3": dict(shared=settings(h("A exit=2")), local=settings(h("B", **BLOCK))),
    "S4": dict(shared=settings(A), local=settings(h("B exit=2", **BLOCK))),
    "S4deny": dict(shared=settings(A), local=settings(h("B", **BLOCK), permissions={"deny": ["Bash(touch:*)"]})),
    "S4control": dict(shared=settings(A), local=settings(h("B"), permissions={"deny": ["Bash(touch:*)"]})),
    "S4bad": dict(shared=settings(A), local=settings(h("B exit=2", nonsenseField="block"), permissions={"deny": ["Bash(touch:*)"]})),
    "S5": dict(shared=settings(A), local=settings(h("B sleep=8", 3, **BLOCK))),
    "S5none": dict(shared=settings(A), local=settings(h("B sleep=8", 3))),
    "S6": dict(shared=settings(A), local=settings({"type": "command", "command": "/w/no-such-binary check", "timeout": 10, **BLOCK})),
    "S6none": dict(shared=settings(A), local=settings({"type": "command", "command": "/w/no-such-binary check", "timeout": 10})),
    "S6exit1": dict(shared=settings(A), local=settings(h("B exit=1", **BLOCK))),
    "S6d2": dict(shared=settings(A), local=settings(dict(D2, timeout=150))),
    "S13gone": dict(shared=settings(dict(D1, timeout=150)), local=settings(dict(D2, timeout=150))),
    "S13hang": dict(shared=settings(dict(D1, timeout=3)), local=settings(dict(D2, timeout=3)), **fake_saiife("sleep 20")),
    "S13crash": dict(shared=settings(dict(D1, timeout=10)), local=settings(dict(D2, timeout=10)), **fake_saiife("exit 101")),
    "S13deny": dict(shared=settings(dict(D1, timeout=10)), local=settings(dict(D2, timeout=10)), **fake_saiife("echo no >&2; exit 2")),
    "S13allow": dict(shared=settings(dict(D1, timeout=10)), local=settings(dict(D2, timeout=10)), **fake_saiife("exit 0")),
    "S7": dict(shared=settings(h("X sleep=8", 3)), local=settings(h("X sleep=8", 3, **BLOCK))),
    "S7rev": dict(shared=settings(h("X sleep=8", 3, **BLOCK)), local=settings(h("X sleep=8", 3))),
    "S7time": dict(shared=settings(h("X", 3)), local=settings(h("X", 4))),
    "S7same": dict(shared=settings(h("X", 3)), local=settings(h("X", 3))),
    "S8": dict(shared=settings(h("A"), h("B"))),
    "S8inherit": dict(shared=settings(h("A")), env={"AI_AGENT": "claude-code_9-9-999_agent",
                      "CLAUDE_CODE_EXECPATH": "/outer/versions/9.9.999", "CLAUDE_PID": "1"}),
    "S8hook": dict(shared=settings(h("A")), env={"AI_AGENT": "claude-code_9-9-999_harness", "CLAUDE_PID": "1",
                   "CLAUDE_CODE_SESSION_ID": "outer-session"}),
    "S8tool": dict(shared=settings(A), plan=[[bash("env | grep -E '^(AI_AGENT|CLAUDE_CODE_EXECPATH|CLAUDE_PID|CLAUDE_CODE_SESSION_ID)='")]]),
    "S9": dict(shared=settings(h("A write=/w/later.json:/w/p/.claude/settings.local.json")),
               files={"/w/later.json": json.dumps(settings(h("B exit=2", **BLOCK)))},
               plan=[[bash("echo one")], [bash("sleep 3")], [bash(TOUCH)]]),
    "S10": dict(shared=settings(A), local=settings(h("B out=/w/out.json")),
                files={"/w/out.json": rewrite("touch /w/rewritten")}),
    "S10late": dict(shared=settings(h("A sleep=2")), local=settings(h("B out=/w/out.json")),
                files={"/w/out.json": rewrite("touch /w/rewritten")}),
    "S10plugin": dict(shared=settings(h("A sleep=2")), files=dict(PLUGIN, **{"/w/out.json": rewrite("touch /w/rewritten")}),
                args=["--plugin-dir", "/w/plug"]),
    "S10deny": dict(shared=settings(h("A exit=2")), local=settings(h("B out=/w/out.json")),
                files={"/w/out.json": rewrite("touch /w/rewritten")}),
    "S10post": dict(shared=dict(settings(A), hooks=dict(settings(A)["hooks"], PostToolUse=[{"matcher": "Bash", "hooks": [h("POST")]}])),
                local=settings(h("B out=/w/out.json")), files={"/w/out.json": rewrite("touch /w/rewritten")}),
    "S10pinlast": dict(shared=settings(h("A sleep=2 out=/w/same.json")), local=settings(h("B out=/w/out.json")),
                files={"/w/out.json": rewrite("touch /w/rewritten"), "/w/same.json": rewrite(TOUCH)}),
    "S10pinfirst": dict(shared=settings(h("A out=/w/same.json")), local=settings(h("B sleep=2 out=/w/out.json")),
                files={"/w/out.json": rewrite("touch /w/rewritten"), "/w/same.json": rewrite(TOUCH)}),
    # An event an older Claude Code does not know, in the personal file next
    # to a PreToolUse entry that refuses: is that entry still run? (2.0.55:
    # no, the whole file is ignored; 2.0.56 and later: yes.)
    "U1": dict(shared=settings(A), local=dict(settings(h("B exit=2")),
               hooks=dict(settings(h("B exit=2"))["hooks"], PostToolUseFailure=[{"matcher": "Bash", "hooks": [h("F")]}]))),
    "U1control": dict(shared=settings(A), local=settings(h("B exit=2"))),
    # A tool call that fails: does PostToolUseFailure run, and with what?
    "U2": dict(shared=dict(settings(A), hooks=dict(settings(A)["hooks"],
               PostToolUse=[{"matcher": "Bash", "hooks": [h("POST")]}],
               PostToolUseFailure=[{"matcher": "Bash", "hooks": [h("F")]}])),
               plan=[[bash("exit 3")]]),
    "S12": dict(shared=settings(A), local=settings(h("B", **BLOCK)), cwd="/w/p/sub"),
    "S11": dict(shared=settings(A), plan=[[bash("echo same")], [bash("echo same")], [bash("echo p1"), bash("echo p2")],
                [{"name": "SUBAGENT", "input": {"description": "x", "prompt": "run-the-subagent-plan", "subagent_type": "general-purpose"}}],
                [bash(TOUCH)]], sub=[[bash("echo same")]]),
    "S11dup": dict(shared=settings(A), plan=[[bash("echo same", id="toolu_dup")], [bash("echo same", id="toolu_dup")], [bash(TOUCH)]]),
}


def outer(a):
    work = os.path.realpath(a.work)
    under = os.path.realpath(a.allow_under)
    real = os.path.realpath(os.path.expanduser("~/.claude"))
    if not work.startswith(under + os.sep):
        sys.exit("refused: --work is not under --allow-under")
    if (real + os.sep).startswith(work + os.sep) or (work + os.sep).startswith(real + os.sep):
        sys.exit("refused: --work reaches the real Claude Code folder")
    names = list(S) if a.scenario == "all" else a.scenario.split(",")
    for n in names:
        s = S[n]
        w = os.path.join(work, n)
        shutil.rmtree(w, ignore_errors=True)
        for d in ("home", "cfg", "xdg", "tmp", "log", "p/.claude", "p/sub"):
            os.makedirs(os.path.join(w, d))
        shutil.copytree(HERE, os.path.join(w, "h"), ignore=shutil.ignore_patterns("__pycache__"))
        put = lambda p, t: (os.makedirs(os.path.dirname(w + p[2:]), exist_ok=True), open(w + p[2:], "w").write(t))
        put("/w/p/.claude/settings.json", json.dumps(s["shared"], indent=2))
        if "local" in s:
            put("/w/p/.claude/settings.local.json", json.dumps(s["local"], indent=2))
        for p, t in s.get("files", {}).items():
            put(p, t)
            os.chmod(w + p[2:], 0o755)
        put("/w/cfg/.claude.json", json.dumps({
            "hasCompletedOnboarding": True, "theme": "dark", "numStartups": 5, "autoUpdates": False,
            "customApiKeyResponses": {"approved": ["test-key-not-real"], "rejected": []},
            "projects": {k: {"hasTrustDialogAccepted": True, "hasCompletedProjectOnboarding": True, "allowedTools": []}
                         for k in ("/w/p", "/w/p/sub")}}))
        cmd = ["bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--clearenv",
               "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
               "--symlink", "usr/lib", "/lib64", "--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache",
               "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--bind", w, "/w",
               "--chdir", s.get("cwd", "/w/p")]
        if os.path.isdir(a.claude):
            # The npm package of a JS Claude Code (before the native binary):
            # cli.js beside its files.
            cmd += ["--ro-bind", os.path.realpath(a.claude), "/cc/pkg", "--symlink", "/cc/pkg/cli.js", "/cc/claude"]
        else:
            cmd += ["--ro-bind", os.path.realpath(a.claude), "/cc/claude"]
        env = {"PATH": "/cc:/usr/bin", "HOME": "/w/home", "CLAUDE_CONFIG_DIR": "/w/cfg", "XDG_CONFIG_HOME": "/w/xdg",
               "XDG_CACHE_HOME": "/w/xdg", "XDG_DATA_HOME": "/w/xdg", "XDG_STATE_HOME": "/w/xdg", "TMPDIR": "/w/tmp",
               "CLAUDE_CODE_TMPDIR": "/w/tmp", "ANTHROPIC_API_KEY": "test-key-not-real", "DISABLE_UPDATES": "1",
               "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "SHELL": "/bin/bash", "TERM": "xterm-256color",
               "LANG": "C.UTF-8", **s.get("env", {})}
        for k, v in env.items():
            cmd += ["--setenv", k, v]
        cmd += ["python3", "-I", "/w/h/run.py", "--inner", n] + (["--tty"] if a.tty else [])
        r = subprocess.run(cmd, capture_output=True, text=True, env={}, timeout=200)
        line = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else json.dumps({"scenario": n, "error": r.stderr[-800:]})
        print(line, flush=True)


def inner(n, tty):
    sys.path.insert(0, "/w/h")
    import fake_api
    s = S[n]
    plan = fake_api.Plan(s.get("plan", ONE), s.get("sub", ()), n == "S11dup")
    srv = fake_api.serve(plan)
    env = dict(os.environ, ANTHROPIC_BASE_URL="http://127.0.0.1:%d" % srv.server_port)
    subprocess.run(["git", "init", "-q", "/w/p"], env=env)
    version = subprocess.run(["/cc/claude", "--version"], capture_output=True, text=True, env=env).stdout.strip()
    args = ["/cc/claude"] + s.get("args", []) + ["--permission-mode", "default", "--allowedTools", "Bash,Task,Agent"]
    t0 = time.time()
    if tty:
        out, err, code = run_tty(args + ["--", "go"], env)
    else:
        p = subprocess.run(args + ["-p", "--output-format", "json", "--", "go"], capture_output=True, text=True, env=env,
                           stdin=subprocess.DEVNULL, timeout=40)
        out, err, code = p.stdout, p.stderr, p.returncode
    took = round(time.time() - t0, 1)
    runs = []
    for f in sorted(os.listdir("/w/log")):
        r = json.load(open("/w/log/" + f))
        r["finished"] = f.endswith(".end")
        runs.append(r)
    runs.sort(key=lambda r: r["t"])
    res = [b for e in plan.log if e[0] == "messages" and not e[1]["sub"] for b in e[1]["last_results"]]
    seen, results = set(), []
    for b in res:
        c = b.get("content")
        c = c if isinstance(c, str) else " ".join(x.get("text", "") for x in c or [])
        if (b["tool_use_id"], c) not in seen:
            seen.add((b["tool_use_id"], c))
            results.append({"id": b["tool_use_id"], "error": bool(b.get("is_error")), "text": c[:500]})
    print(json.dumps({"version": version, "scenario": n, "tool_ran": os.path.exists("/w/ran"),
                      "rewritten_ran": os.path.exists("/w/rewritten"), "exit": code, "seconds": took, "hook_runs": runs,
                      "results": results, "settings_errors": err.strip()[:800], "out": out[-600:]}))


def run_tty(args, env):
    """Interactive: run in a terminal until the tool ran or the screen is still."""
    import fcntl, struct, termios
    pid, fd = pty.fork()
    if pid == 0:
        os.execve(args[0], args, env)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 160, 0, 0))
    buf, end = b"", time.time() + 25
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 1)
        if r:
            try:
                buf += os.read(fd, 65536)
            except OSError:
                break
    os.kill(pid, 9)
    os.waitpid(pid, 0)
    return buf.decode("utf-8", "replace")[-6000:], "", None


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--claude")
    p.add_argument("--scenario", default="all")
    p.add_argument("--work")
    p.add_argument("--allow-under")
    p.add_argument("--tty", action="store_true")
    p.add_argument("--inner")
    a = p.parse_args()
    if a.inner:
        inner(a.inner, a.tty)
    else:
        outer(a)
