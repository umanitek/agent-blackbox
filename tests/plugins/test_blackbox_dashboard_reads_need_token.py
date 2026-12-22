"""The dashboard's activity reads answer only a caller that holds the session token.

Security finding (LOOP-002 cycle 67, map N2 depth 2: the dashboard control API). The dashboard's
browser boundary (``kernel/browser_boundary``) checks the Host, checks an Origin only when one is
sent, and asks for the session token only on methods outside GET/HEAD/OPTIONS. So every READ is open
to any local process that speaks HTTP to 127.0.0.1:9700 with no Origin (curl, a script): another
local account, and a sandboxed agent, whose sandbox deliberately keeps the dashboard port open on
both macOS and Linux. ``/api/audit`` and ``/api/findings`` return every recorded command, path and
finding (and, per the c56 finding, some secrets given as separate arguments); the helper-facing plan
reads return what is blocked, which ports and addresses are kept open and the freeze state. Fixing
the token hand-out (M-A7) alone would not close this: reads ask for no token at all.

Contract: a plain loopback GET of the audit and findings reads, with no token and no Origin, is
refused; the same read with the session token is answered (control). Red on fcc7e81d31. Fake values.
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox   # module level: the paired-browser fixture finds it here

from plugins.blackbox import audit

FAKE = "echo FAKE_MARKER_67"


@pytest.fixture
def client(tmp_path, monkeypatch):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bbhome"))
    audit.record(event="pre_tool_call", detail={"tool": "terminal", "command": FAKE})
    server = load_blackbox("dashboard.server")
    with TestClient(server.create_app(), base_url="http://127.0.0.1:9700") as test_client:
        yield test_client


def test_the_activity_trail_is_answered_with_the_session_token(client):
    token = client.get("/api/session").json()["token"]
    answer = client.get("/api/audit", headers={"x-blackbox-token": token})
    assert answer.status_code == 200


@pytest.mark.parametrize("path", ["/api/audit", "/api/findings", "/api/local-activity"])
def test_a_local_caller_without_the_token_can_not_read_the_activity(client, path):
    answer = client.get(path)
    assert answer.status_code in (401, 403), \
        f"{path} answered a loopback caller with no token and no Origin: {answer.status_code}"


#: What a sandboxed agent's own HTTP call looks like: a command-line client, no Origin, no browser fetch metadata
#: (Sara's W1, live on 1.9.1: such a caller read 50 findings with evidence, 100 audit entries and the sessions).
AGENT_LIKE = {"user-agent": "curl/8.7.1", "accept": "*/*"}


@pytest.mark.browser_pairing   # the real paired-browser check: an agent's program is no paired browser
@pytest.mark.parametrize("path", ["/api/audit", "/api/findings", "/api/local-activity"])
def test_a_sandboxed_agent_like_caller_reads_nothing_and_gets_no_token(client, path):
    assert client.get(path, headers=AGENT_LIKE).status_code in (401, 403)
    assert client.get("/api/session", headers=AGENT_LIKE).json().get("token") == ""


def test_the_installers_and_the_helpers_reads_stay_open_and_every_other_api_read_is_closed(client):
    from plugins.blackbox.dashboard import session_gate
    for path in ("/api/session", "/api/health"):
        assert client.get(path).status_code == 200, path
    assert all(not session_gate.read_needs_token(path) for path in session_gate.OPEN_READS)
    assert session_gate.read_needs_token("/api/notifications/feed") and not session_gate.read_needs_token("/")


#: Runs the real page script under node with a fake fetch: /api/session answers a paired browser's token, and every
#: other request is recorded with the token header it carried.
_PAGE_HARNESS = r"""
const fs = require("fs"), vm = require("vm");
const sent = [];
const window = { fetch: async (input, init) => {
  const url = String(input instanceof Request ? input.url : input);
  const headers = new Headers((init && init.headers) || {});
  if (url.endsWith("/api/session")) return new Response(JSON.stringify({ token: "TOKEN-1" }));
  sent.push({ url, method: (init && init.method) || "GET", token: headers.get("X-Blackbox-Token") });
  return new Response("{}");
} };
const context = { window, location: new URL("http://127.0.0.1:9700/"), document: { body: null },
                  addEventListener: () => {}, Headers, Request, Response, URL, console };
vm.runInNewContext(fs.readFileSync(process.argv[2], "utf8"), context);
(async () => {
  await window.fetch("/api/audit?limit=5");
  await window.fetch("/api/settings", { method: "POST", headers: { "X-Blackbox-Token": "OWN" }, body: "{}" });
  await window.fetch("https://example.invalid/api/x");
  console.log(JSON.stringify(sent));
})();
"""


def test_every_page_sends_the_token_on_its_own_reads(tmp_path):
    """The script every page loads first (session_gate's browser_pair.js) adds the token to the page's own /api
    reads, keeps a token the page set itself, and sends none to another site."""
    import json
    import shutil
    import subprocess
    from pathlib import Path
    from plugins.blackbox.dashboard import session_gate
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    harness = tmp_path / "harness.js"
    harness.write_text(_PAGE_HARNESS, encoding="utf-8")
    script = Path(session_gate.__file__).parent / "browser_pair.js"
    out = subprocess.run([node, str(harness), str(script)], capture_output=True, text=True, timeout=30, check=True)
    sent = {item["url"]: item for item in json.loads(out.stdout)}
    assert sent["/api/audit?limit=5"]["token"] == "TOKEN-1"
    assert sent["/api/settings"]["token"] == "OWN"
    assert sent["https://example.invalid/api/x"]["token"] is None
