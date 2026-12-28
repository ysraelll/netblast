import asyncio
import json
import os
import sys
from pathlib import Path

import pytest

pytest.importorskip("mcp")
SAMPLE = Path(__file__).parent.parent / "samples" / "acme-corp"


def test_server_over_stdio():
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    params = StdioServerParameters(
        command=sys.executable, args=["-m", "netblast", "mcp", str(SAMPLE)], env=dict(os.environ))

    async def run():
        async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
            await session.initialize()
            names = {t.name for t in (await session.list_tools()).tools}
            assert names == {"network_summary", "blast_radius", "explain_path", "suggest_fix", "what_if"}

            async def call(name, **arguments):
                reply = await session.call_tool(name, arguments)
                return reply, "".join(getattr(c, "text", "") for c in reply.content)

            _, summary = await call("network_summary")
            assert json.loads(summary)["secrets_removed"] == 5 and "Fake" not in summary
            _, blast = await call("blast_radius", source="HR-LAPTOP")
            assert len(json.loads(blast)["could_be_taken_over"]) == 7
            _, path = await call("explain_path", source="HR-LAPTOP", destination="DB01", service="mssql")
            assert json.loads(path)["verdict"] == "blocked"
            _, fix = await call("suggest_fix", source="HR-LAPTOP")
            _, tested = await call("what_if", source="HR-LAPTOP", changes=json.loads(fix)["changes"])
            assert json.loads(tested)["after"]["could_be_taken_over"] == []
            _, error = await call("blast_radius", source="NOPE")
            assert "Known assets" in error

    asyncio.run(asyncio.wait_for(run(), 45))
