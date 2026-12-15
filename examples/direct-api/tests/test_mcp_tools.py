import asyncio
import sys

import pytest

pytest.importorskip("mcp")
import mcp_tools  # noqa: E402

REFUND = {"body": {"order": "1001", "amount": "20.00"}}

# A stand-in for `saiife mcp` that answers as the MCP gateway's tools do.
STAND_IN = """
import json, os, sys
for line in sys.stdin:
    m = json.loads(line)
    if "id" not in m:
        continue
    if m["method"] == "initialize":
        r = {"protocolVersion": m["params"]["protocolVersion"],
             "capabilities": {"tools": {}}, "serverInfo": {"name": "saiife", "version": "0"}}
    elif m["method"] == "tools/list":
        r = {"tools": [{"name": "crm__" + n, "inputSchema": {"type": "object"}}
                       for n in ("read", "write", "drop", "paid", "crash")]}
    else:
        name = m["params"]["name"]
        if name == "crm__crash":
            sys.exit(1)
        r = {"crm__read": {"content": [{"type": "text", "text": "ok"}]},
             "crm__write": {"content": [{"type": "text", "text": "waiting for approval #7. Later."}],
                            "structuredContent": {"pending": 7}},
             "crm__paid": {"content": [{"type": "text", "text": "created"}],
                           "structuredContent": {"pending": 3}},
             "crm__drop": {"content": [{"type": "text", "text": "denied (default_deny)"}],
                           "isError": True}}[name]
    print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}), flush=True)
"""


def test_three_outcomes_and_a_crash(fake_saiife, tmp_path):
    (tmp_path / "stand_in.py").write_text(STAND_IN)
    saiife = fake_saiife(f'[ "$*" = mcp ] && exec "{sys.executable}" "{tmp_path}/stand_in.py"')

    async def go():
        async with mcp_tools.saiife_tools(saiife, env={}) as session:
            assert await mcp_tools.call(session, "crm__read", {}) == ("done", "ok", None)
            state, _, request = await mcp_tools.call(session, "crm__write", {})
            assert (state, request) == ("waiting", 7)
            assert (await mcp_tools.call(session, "crm__drop", {}))[0] == "refused"
            # A tool's own field called "pending" is not saiife's.
            assert await mcp_tools.call(session, "crm__paid", {}) == ("done", "created", None)
            with pytest.raises(Exception):
                await mcp_tools.call(session, "crm__crash", {}, timeout=10)

    asyncio.run(go())


def test_real_tools(world):
    async def go():
        async with mcp_tools.saiife_tools(world.saiife, env=world.env) as session:
            names = [tool.name for tool in (await session.list_tools()).tools]
            # customers.delete is denied by the policy, so it is not offered.
            assert names == ["shop_orders_get", "shop_refunds_create", "saiife_result"]

            state, text, _ = await mcp_tools.call(session, "shop_orders_get", {"order": "1001"})
            assert state == "done" and '"20.00"' in text
            assert (await mcp_tools.call(session, "shop_orders_get", {"order": "9"}))[0] == "refused"
            with pytest.raises(Exception, match="unknown tool"):
                await mcp_tools.call(session, "shop_customers_delete", {"customer": "1"})

            state, _, request = await mcp_tools.call(session, "shop_refunds_create", REFUND)
            assert state == "waiting" and world.refunds() == []
            world.approve(request)
            for _ in range(300):
                state, text, _ = await mcp_tools.fetch(session, request)
                if state != "waiting":
                    break
                await asyncio.sleep(0.1)
            assert state == "done" and "r-1" in text and world.refunds() == [REFUND["body"]]

            world.stop()
            assert (await mcp_tools.call(session, "shop_orders_get", {"order": "1001"}))[0] == "refused"

    asyncio.run(go())
