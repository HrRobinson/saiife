"""A hook for the tests: logs its stdin and Claude Code's variables, then acts.
usage: hook.py NAME [exit=N] [sleep=S] [out=TEXT] [write=SRC:DST]"""
import json, os, shutil, sys, time
name, opts = sys.argv[1], dict(a.split("=", 1) for a in sys.argv[2:])
data = json.loads(sys.stdin.read() or "{}")
env = {k: v for k, v in os.environ.items() if k.startswith(("CLAUDE", "AI_AGENT"))}
rec = {"hook": name, "event": data.get("hook_event_name"), "error": str(data.get("error"))[:200] if "error" in data else None, "t": round(time.time(), 2), "tool": data.get("tool_name"), "input": data.get("tool_input"),
       "id": data.get("tool_use_id"), "session": data.get("session_id"), "agent": data.get("agent_id"), "env": env}
log = "/w/log/%s.%d" % (name, time.time_ns())
open(log + ".start", "w").write(json.dumps(rec))
time.sleep(float(opts.get("sleep", 0)))
if "write" in opts:
    src, dst = opts["write"].split(":")
    if not os.path.exists(dst):
        shutil.copy(src, dst)
if "out" in opts:
    print(open(opts["out"]).read())
os.rename(log + ".start", log + ".end")
code = int(opts.get("exit", 0))
if code:
    print("hook %s says no" % name, file=sys.stderr)
sys.exit(code)
