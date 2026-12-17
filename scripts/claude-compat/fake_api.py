"""A local stand-in for the Messages API. Python 3 standard library only.

It answers every streamed request of the main conversation with the next step
of a plan: a list of turns, each a list of tool calls {"name", "input", "id"?}.
After the last turn it answers with plain text. A conversation whose first user
message holds SUBAGENT_MARK gets the subagent plan instead.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SUBAGENT_MARK = "run-the-subagent-plan"


class Plan:
    def __init__(self, main, sub=(), by_request=False):
        # by_request: step by requests, not by the turns in the history (for repeated ids).
        self.by_request, self.seen = by_request, 0
        self.main, self.sub = list(main), list(sub)
        self.lock = threading.Lock()
        self.count = 0
        self.log = []

    def next_id(self):
        with self.lock:
            self.count += 1
            return "toolu_01fake%016d" % self.count


def text_of(message):
    c = message.get("content")
    if isinstance(c, str):
        return c
    return "\n".join(b.get("text", "") for b in c or [] if b.get("type") == "text")


def serve(plan, port=0):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def send(self, code, ctype, body):
            self.send_response(code)
            self.send_header("content-type", ctype)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_HEAD(self):
            self.send_response(200)
            self.send_header("content-length", "0")
            self.end_headers()

        def do_GET(self):
            plan.log.append(["GET", self.path])
            self.send(404, "application/json", b'{"type":"error","error":{"type":"not_found_error","message":"fake"}}')

        def do_POST(self):
            n = int(self.headers.get("content-length") or 0)
            raw = self.rfile.read(n)
            if "count_tokens" in self.path:
                return self.send(200, "application/json", b'{"input_tokens":10}')
            if "/v1/messages" not in self.path:
                plan.log.append(["POST", self.path])
                return self.send(404, "application/json", b"{}")
            req = json.loads(raw)
            tools = [t.get("name") for t in req.get("tools") or []]
            msgs = req.get("messages") or []
            done = sum(
                1 for m in msgs
                if m["role"] == "assistant" and isinstance(m["content"], list)
                and any(b.get("type") == "tool_use" for b in m["content"])
            )
            first = text_of(msgs[0]) if msgs else ""
            sub = SUBAGENT_MARK in first
            turns = plan.sub if sub else plan.main
            if plan.by_request and "Bash" in tools:
                done, plan.seen = plan.seen, plan.seen + 1
            calls = turns[done] if "Bash" in tools and done < len(turns) else []
            results = [
                b for m in msgs if m["role"] == "user" and isinstance(m["content"], list)
                for b in m["content"] if b.get("type") == "tool_result"
            ]
            plan.log.append(["messages", {"sub": sub, "done": done, "tools": len(tools),
                                          "calls": len(calls), "last_results": results[-3:]}])
            blocks = []
            for c in calls:
                name = c["name"]
                if name == "SUBAGENT":
                    name = "Agent" if "Agent" in tools else "Task"
                blocks.append({"type": "tool_use", "id": c.get("id") or plan.next_id(),
                               "name": name, "input": c["input"]})
            if not blocks:
                blocks = [{"type": "text", "text": "done"}]
            stop = "tool_use" if calls else "end_turn"
            usage = {"input_tokens": 10, "output_tokens": 5,
                     "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}
            msg = {"id": plan.next_id().replace("toolu", "msg"), "type": "message", "role": "assistant",
                   "model": req.get("model", "fake"), "content": blocks,
                   "stop_reason": stop, "stop_sequence": None, "usage": usage}
            if not req.get("stream"):
                return self.send(200, "application/json", json.dumps(msg).encode())
            ev = [("message_start", {"message": dict(msg, content=[], stop_reason=None)})]
            for i, b in enumerate(blocks):
                if b["type"] == "text":
                    start, delta = {"type": "text", "text": ""}, {"type": "text_delta", "text": b["text"]}
                else:
                    start = dict(b, input={})
                    delta = {"type": "input_json_delta", "partial_json": json.dumps(b["input"])}
                ev += [("content_block_start", {"index": i, "content_block": start}),
                       ("content_block_delta", {"index": i, "delta": delta}),
                       ("content_block_stop", {"index": i})]
            ev += [("message_delta", {"delta": {"stop_reason": stop, "stop_sequence": None},
                                      "usage": {"output_tokens": 5}}),
                   ("message_stop", {})]
            body = "".join("event: %s\ndata: %s\n\n" % (k, json.dumps(dict(v, type=k))) for k, v in ev)
            self.send(200, "text/event-stream", body.encode())

    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv
