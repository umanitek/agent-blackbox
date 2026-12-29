"""A TypeScript event subscription never takes its host process down.

Contract (``Subscription`` in ``sdk/typescript/src/events.ts``, the same as the Python client's thread, which logs and
ends): a stream error that is not "the engine is away" — the key refused (``NotAuthorized``), an engine too old, an
event the client cannot decode — ends the subscription only. Its ``done`` resolves, the error is kept in
``sub.error`` and warned about once, and Node does not exit on an unhandled rejection (Node 15+ exits on one, so a
single ``bb.events.on(...)`` could stop the app that called it). Review finding: TypeScript MUST 4.

Each case runs in its own node process: what is proven is that the process lives on and exits 0 by itself.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from _node_check import node

DIST = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "sdk" / "typescript" / "dist"
EVENTS = (DIST / "events.js").as_uri()
ERRORS = (DIST / "errors.js").as_uri()

# What the fake connection's request does: refuse the key, or answer with an event the decoder refuses.
REFUSED = 'async () => { throw new NotAuthorized("the key was refused"); }'
BROKEN_EVENT = 'async () => ({ status: 200, body: { items: [{ kind: 42 }], next_cursor: null }, requestId: "r" })'


def _run(request: str) -> subprocess.CompletedProcess[str]:
    script = f"""
      const {{ Events }} = await import({json.dumps(EVENTS)});
      const {{ NotAuthorized, BlackboxError }} = await import({json.dumps(ERRORS)});
      const warnings = [];
      console.warn = (...parts) => warnings.push(parts.map(String).join(" "));
      const connection = {{ options: {{ timeoutMs: 1000 }}, request: {request} }};
      const sub = new Events(connection).on("finding", () => {{}});
      // Resolve-or-reject is what is under test: give the rejection a turn to go unhandled before anyone looks.
      await new Promise((settle) => setTimeout(settle, 50));
      const outcome = await Promise.race([sub.done.then(() => "resolved"),
                                          new Promise((settle) => setTimeout(() => settle("pending"), 2000))]);
      console.log(JSON.stringify({{ outcome, error: sub.error?.constructor?.name ?? null,
                                    typed: sub.error instanceof BlackboxError, warnings: warnings.length }}));
    """
    return subprocess.run([node(), "--input-type=module", "-e", script], capture_output=True, text=True, timeout=60,
                          check=False)   # the exit code is what is judged


@pytest.mark.parametrize(("request_js", "error_class"), [(REFUSED, "NotAuthorized"), (BROKEN_EVENT, None)],
                         ids=["key-refused", "broken-event"])
def test_a_subscription_whose_stream_fails_ends_quietly_and_keeps_the_error(request_js, error_class):
    ran = _run(request_js)
    assert ran.returncode == 0, f"node exited {ran.returncode}: {ran.stderr[-800:]}"
    seen = json.loads(ran.stdout.strip().splitlines()[-1])
    assert seen["outcome"] == "resolved"
    assert seen["typed"] is True                      # the stream's own error, kept for the caller to read
    if error_class:
        assert seen["error"] == error_class
    assert seen["warnings"] == 1                      # said once, never silent and never repeated
