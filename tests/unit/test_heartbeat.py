"""The heartbeat survives failed writes and records the outage (#16)."""

import anyio

from mcp_lab.gateway.audit import AuditWriteError
from mcp_lab.gateway.audit.heartbeat import run_heartbeat


class FlakyChain:
    """Appends fail while ``down`` is set, like a log made read-only for a while."""

    def __init__(self):
        self.down = False
        self.entries: list[tuple[str, dict]] = []

    def append(self, type_, payload, session=None):
        if self.down:
            raise AuditWriteError("read-only")
        self.entries.append((type_, payload))


async def test_heartbeat_keeps_running_and_records_the_outage():
    chain = FlakyChain()
    async with anyio.create_task_group() as tg:
        tg.start_soon(run_heartbeat, chain, 0.01)
        await anyio.sleep(0.05)
        chain.down = True
        await anyio.sleep(0.05)
        chain.down = False
        await anyio.sleep(0.05)
        tg.cancel_scope.cancel()
    types = [t for t, _ in chain.entries]
    assert "log_write_outage" in types
    outage = dict(chain.entries)["log_write_outage"]
    assert outage["failed_heartbeats"] >= 2 and outage["first_failure_ms"] <= outage["recovered_ms"]
    assert types[-1] == "heartbeat"  # still beating after the outage
