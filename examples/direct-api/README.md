# Your own program, an AI API and saiife

These recipes are for a program that calls an AI API itself, with no Claude
Code, Codex or Gemini CLI in between. The program decides which tools the model
gets. Here each tool asks saiife first.

**saiife checks the actions your program asks about. It does not contain the program.**
A tool that does not ask is not checked, and a program that wants to
get around saiife can. For a real boundary, give the program its own OS account
and use [locked mode](../../docs/install.md) (what it covers:
[threat coverage](../../docs/threats.md)).

| File | What it shows |
|---|---|
| [`connector.py`](connector.py) | let saiife make an API call, so your code needs no key (command line and HTTP) |
| [`mcp_tools.py`](mcp_tools.py) | the same through saiife's MCP server |
| [`shell_check.py`](shell_check.py) | ask about a shell command before you run it |
| [`agent.py`](agent.py) | a small Claude API program that uses the first |
| [`policy.example.toml`](policy.example.toml) | the rules for a made-up shop API |

You need Python 3.10 or later and `saiife` on Linux or macOS. The recipes were
tested on Linux only. Copy the files into your project and change them.

## 1. API calls: `connector.py`

```python
import connector

answer = connector.call("shop", "refunds.create", body={"order": "1001", "amount": "20.00"})
if answer.state == "done":
    print(answer.data)
elif answer.state == "waiting":
    save(answer.request)          # later: connector.result(number)
elif answer.may_have_happened:
    look_in_the_shop_first()      # the refund may have been made
else:
    print("no:", answer.reason)   # denied or limited: nothing was sent
```

- **Waiting** means that the request needs an approval. Nothing was sent yet. When it is
  approved, saiife sends the stored request itself. So keep the number and ask
  with `connector.result(number)`. Do not make the call again: after the first
  one was sent, that asks for a second refund. An approval is for that one stored
  request. By default a request ends after 30 minutes ([approvals](../../docs/approvals.md)).
- **Failed or unknown** does not mean that nothing happened. Check before you
  try a write again.
- **Long answers.** `answer.truncated` means that the data was cut off.
  `answer.next` holds the parameters for the next page.
- `http_call` and `http_result` do the same over the HTTP gateway. The rules in
  a project's `.saiife/config.toml` do not apply there.

**Where the key is.** Your code does not need it. In personal mode
(`saiife daemon --user`) a program running as you can still reach the key. That
mode helps against mistakes; it is not a wall. See
[personal broker](../../docs/personal-broker.md). In locked mode the key belongs
to another OS account.

**Who approves.** In personal mode everything that runs as you can also approve,
so a model with a shell could approve its own refund. There an approval is a
pause for an honest program, not a control. If a person must decide, use locked
mode with an approver who has another OS account
([approvals](../../docs/approvals.md)).

## 2. MCP tools: `mcp_tools.py`

`saiife mcp` lists only the operations that your policy allows or that a person
can approve. In locked mode on Linux, the [MCP gateway](../../docs/mcp.md) also
puts other MCP servers behind saiife, with allow, ask and deny for each tool.
This is the way to put a tool of your own behind a rule: make it a small MCP
server and let saiife run it.

Two things to know:

- The Python MCP library passes only a few environment variables to a server.
  `saiife_tools()` passes on the `XDG_*` ones, or saiife may not find its broker.
- "Waiting for approval" is not an error in MCP. Look for it, as `call()` does,
  or your program will read it as success.

## 3. Shell commands: `shell_check.py`

```python
import shell_check

verdict, done = shell_check.run("ls -l", cwd="/srv/work", session="run-42")
if verdict.request:
    print("waits for approval, number", verdict.request)
elif not verdict.allowed:
    print("not run:", verdict.reason)
else:
    print(done.stdout)
```

**Only exit code 0 with no output is a yes.** A missing saiife, a crash, a
timeout or any text is a no. Do not look at the exit code alone: a deny can come
with exit code 0 and JSON.

**The limit: a silent yes.** In developer mode saiife fails open. If it catches
an error in itself, cannot judge a command, or takes too long, the answer can be
the same silent yes, and your program cannot see the difference. The log has it
as `error_allowed` (`saiife audit`). See the
[limits of the guard](../../docs/threats.md#limits-of-the-guard-as-a-whole). Do not use this check as the only protection
for a program that runs with nobody watching.

More rules that the recipe follows:

- **Name.** Use your own name for the program, never `claude`, `codex` or
  `gemini`. Those names belong to saiife's own hooks. The name is only a claim
  and gives no rights.
- **Shell commands only.** The recipe asks about shell commands. saiife's check
  has no rules for your own tools, such as `delete_customer`. Use a connector or
  the MCP gateway for those.
- **Run what was judged:** the same text, in the same folder, with bash and a
  small environment.
- **Approval.** When a rule asks for approval, the answer is a no with a number.
  Ask again after the approval, by default within 15 minutes. One approval is for
  one run of exactly that text, in the same folder, with the same `session` and
  the same program name. Anything else makes a new request, so save the session
  id if your program may restart while it waits. Asking again after a rejection
  makes a new request too. This needs the personal broker: in locked mode this
  check answers with a no without a number.
- **Timeout.** A command that runs too long is stopped and `run()` raises
  `subprocess.TimeoutExpired`. Part of it was done.

## The small program: `agent.py`

```sh
pip install -r requirements.txt
ant auth login        # or set ANTHROPIC_API_KEY
python agent.py "Refund order 1001, the customer sent it back."
```

It needs a connected `shop` service: see `policy.example.toml` and
`saiife secret add shop-key --kind header --service shop`. If the broker already
runs, load the new policy with `saiife policy reload`. Every call that is not
done goes back to the model as an error. The program has no shell tool, because
of "Who approves" above. Tools that run at the model
company, such as web search, never pass through your program, so saiife does not
see them.

## Tests

The tests use a fake Claude API and a fake shop. They need no account and no key,
and they leave your own saiife alone.

```sh
pip install -r tests/requirements.txt
python -m pytest tests                                      # with stand-ins only
SAIIFE_BIN=../../target/debug/saiife python -m pytest tests # with a real saiife
```

`SAIIFE_BIN` must be a debug build: only that one can keep its key in a test
folder instead of your keychain. The tests with a real saiife use the personal
broker, and are skipped on a machine with `/etc/saiife`. The tools of the MCP gateway are tested with a stand-in only. `openssl`
must be installed.
