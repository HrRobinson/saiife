"""Use saiife's MCP server from Python.

`saiife mcp` offers the connector operations your policy allows as MCP tools,
named `<service>_<operation>`. In locked mode on Linux it also offers the tools
of the MCP gateway, named `<server>__<tool>`: third-party or your own MCP
servers that saiife runs and checks. The code below is the same for both.

A call has three outcomes, and only one of them is success:

- `is_error` is true: denied, limited, failed, or saiife is not available;
- saiife says it waits for approval: nothing was sent yet;
- otherwise the call was done.

Needs the `mcp` package (see requirements.txt).
"""

import os
from contextlib import asynccontextmanager

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

# The MCP library hands only a few variables to a server. saiife finds its
# broker and its files through these, so they must be passed on.
PASS_ON = ("XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME")


@asynccontextmanager
async def saiife_tools(saiife="saiife", env=None):
    """A connected MCP session with saiife."""
    if env is None:
        env = {name: os.environ[name] for name in PASS_ON if name in os.environ}
    server = StdioServerParameters(command=saiife, args=["mcp"], env=env)
    async with stdio_client(server) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            yield session


async def call(session, tool, arguments, timeout=90):
    """Returns (state, text, request number or None).

    state is "done", "waiting" or "refused". "refused" covers every other
    outcome, so for a write look at the service before you try again. An
    unknown tool, wrong arguments and a lost connection raise an exception.
    """
    result = await session.call_tool(tool, arguments, read_timeout_seconds=timeout)
    text = "\n".join(part.text for part in result.content if part.type == "text")
    if result.is_error:
        return "refused", text, None
    extra = result.structured_content
    if isinstance(extra, dict) and list(extra) == ["pending"]:
        # A gateway tool may have its own field with this name, so the text
        # must be saiife's too. Otherwise a finished write looks like a waiting one.
        if text.startswith(f"waiting for approval #{extra['pending']}."):
            return "waiting", text, extra["pending"]
    return "done", text, None


async def fetch(session, request):
    """What became of a call that had to wait."""
    return await call(session, "saiife_result", {"request": request})
