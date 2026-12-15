"""A small program that calls the Claude API itself and lets saiife make the
calls to the shop.

saiife checks the actions your program asks about. It does not contain the
program. A tool you add that does not ask saiife is not checked.

There is no shell tool here, on purpose. In personal mode everything that runs
as you can approve requests, so a model with a shell could approve its own
refund. Do not give one program both, unless another OS account approves
(locked mode).

Run:  python agent.py "Refund order 1001, the customer sent it back."
"""

import sys

import anthropic

import connector

MODEL = "claude-opus-5-5"
MAX_TURNS = 20

TOOLS = [
    {
        "name": "get_order",
        "description": "Read an order from the shop.",
        "input_schema": {
            "type": "object",
            "properties": {"order": {"type": "string"}},
            "required": ["order"],
            "additionalProperties": False,
        },
        "strict": True,
    },
    {
        "name": "refund",
        "description": "Refund an order in the shop.",
        "input_schema": {
            "type": "object",
            "properties": {"order": {"type": "string"}, "amount": {"type": "string"}},
            "required": ["order", "amount"],
            "additionalProperties": False,
        },
        "strict": True,
    },
]


def get_order(given):
    answer = connector.call("shop", "orders.get", {"order": given["order"]})
    if answer.state == "done":
        return f"{answer.data}{' (cut off)' if answer.truncated else ''}", False
    return f"No order: {answer.reason}", True


def refund(given):
    body = {"order": given["order"], "amount": given["amount"]}
    answer = connector.call("shop", "refunds.create", body=body)
    if answer.state == "done":
        return f"Refunded: {answer.data}", False
    if answer.state == "waiting":
        # For the person who runs this. Later: connector.result(number).
        print(f"Waiting for approval: request #{answer.request}", file=sys.stderr)
        return "Not refunded yet. It waits for approval. Do not repeat this call.", True
    if answer.may_have_happened:
        return f"It is not known if the refund was made. Do not repeat it. {answer.reason}", True
    return f"Not refunded: {answer.reason}", True


HANDLERS = {"get_order": get_order, "refund": refund}


def use_tool(block):
    """One tool call. Whatever goes wrong, the model gets an error result."""
    try:
        text, is_error = HANDLERS[block.name](block.input)
    except Exception as e:
        text, is_error = f"The tool failed ({type(e).__name__}). It may have run in part.", True
    return {"type": "tool_result", "tool_use_id": block.id, "content": text, "is_error": is_error}


def ask(prompt, client=None):
    client = client or anthropic.Anthropic()
    messages = [{"role": "user", "content": prompt}]
    for _ in range(MAX_TURNS):
        reply = client.messages.create(
            model=MODEL, max_tokens=16000, tools=TOOLS, messages=messages
        )
        if reply.stop_reason != "tool_use":  # finished, refused, or cut off
            return reply
        messages.append({"role": "assistant", "content": reply.content})
        results = [use_tool(b) for b in reply.content if b.type == "tool_use"]
        messages.append({"role": "user", "content": results})
    raise RuntimeError(f"stopped after {MAX_TURNS} turns")


if __name__ == "__main__":
    last = ask(sys.argv[1])
    print("".join(b.text for b in last.content if b.type == "text"))
    if last.stop_reason != "end_turn":
        sys.exit(f"stopped early: {last.stop_reason}")
