"""Code an agent runs reads its own session through ``bb.agents`` (both clients), the three reads the engine serves it.

The engine answers an agent ``agents.instances``, ``agents.instance`` and ``agents.instance_actions``, each only about
its own session and the sub-agents it started, but neither client gave an agent client ``bb.agents``: an agent had no
typed way to read its own session. Decided: a small agent-side namespace for exactly those routes.

Contracts, for the Python and the TypeScript client alike, against the test engine:
* an agent client has ``bb.agents`` with ``instances()``, ``instance(id)`` and ``actions(id)``, and they answer;
* it has none of the owner's agent calls (``list``, ``coverage``, ``protect`` …): those stay the person's programs';
* the person's own client keeps every agent call.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from _node_check import node

SDK = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "sdk"
if str(SDK / "python") not in sys.path:
    sys.path.insert(0, str(SDK / "python"))

from blackbox.testing import FakeEngine

AGENT_SIDE = ("list", "get", "actions")   # on bb.agents.sessions
OWNER_ONLY = ("list", "coverage", "protect", "profiles", "map", "set_hooks", "forget", "rescan", "process")
TS_TESTING = (SDK / "typescript" / "dist" / "testing.js").as_uri()


def test_the_python_agent_client_reads_its_own_session_through_bb_agents():
    with FakeEngine() as engine:
        bb = engine.connect(as_agent=True)
        page = bb.agents.sessions.list()
        assert page.items, "the test engine's agent has a session: with none, instance() and actions() are never called"
        for item in page.items:
            assert bb.agents.sessions.get(item.id).id == item.id
            assert isinstance(bb.agents.sessions.actions(item.id).items, (list, tuple))
        assert not [name for name in OWNER_ONLY if hasattr(bb.agents, name)]
        owner = engine.connect()
        assert all(hasattr(owner.agents.sessions, name) for name in AGENT_SIDE)
        assert all(hasattr(owner.agents, name) for name in OWNER_ONLY)


def test_the_typescript_agent_client_reads_its_own_session_through_bb_agents():
    script = f"""
      const {{ FakeEngine }} = await import({json.dumps(TS_TESTING)});
      const engine = await FakeEngine.start();
      try {{
        const bb = await engine.connect({{ asAgent: true }});
        const out = {{ has: bb.agents !== undefined }};
        if (out.has) {{
          const page = await bb.agents.sessions.list();
          out.items = page.items.length;   // must not be 0: else instance() and actions() are never called
          for (const item of page.items) {{
            out.instance = (await bb.agents.sessions.get(item.id)).id === item.id;
            out.actions = Array.isArray((await bb.agents.sessions.actions(item.id)).items);
          }}
          out.ownerOnly = {json.dumps(["list", "coverage", "protect", "profiles", "map", "setHooks", "forget", "rescan", "process"])}
            .filter((name) => typeof bb.agents[name] === "function");
        }}
        const owner = await engine.connect();
        out.ownerHas = ["list", "get", "actions"].every((name) => typeof owner.agents.sessions[name] === "function")
          && ["list", "coverage"].every((name) => typeof owner.agents[name] === "function");
        console.log(JSON.stringify(out));
      }} finally {{ await engine.close(); }}
    """
    done = subprocess.run([node(), "--input-type=module", "-e", script], capture_output=True, text=True, timeout=90,
                          check=False)
    assert done.returncode == 0, done.stderr
    seen = json.loads(done.stdout.strip().splitlines()[-1])
    assert seen["has"] is True and seen["ownerOnly"] == [] and seen["ownerHas"] is True, seen
    assert seen["items"] > 0 and seen["instance"] is True and seen["actions"] is True, seen
