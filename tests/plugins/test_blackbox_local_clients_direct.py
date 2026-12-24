"""Every client Blackbox talks to itself with — on this machine — goes straight to the address, never through a proxy.

A proxy named in the environment (``HTTP_PROXY``, ``ALL_PROXY``, or Node's own when ``NODE_USE_ENV_PROXY`` is set) would
be handed the session token, the node's bearer token and every tool call, and could answer in Blackbox's place. The rule
is ``kernel.local_http.open_direct``; the files that run without the plugin (the hook runner, the sandbox's package
client, the installer's helper, the OpenClaw bridge) keep the same rule themselves.

Contracts: each client reaches a local service with every proxy variable pointing at a recording proxy, and the proxy
sees nothing; and every way the plugin can open a URL either is that rule or is on the short list of OUTSIDE services
(where the person's proxy is right).
"""

from __future__ import annotations

import http.server
import importlib.util
import json
import re
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PLUGIN = ROOT / "plugins" / "blackbox"
#: Modules that talk to services OUTSIDE this machine, through the person's own proxy when they have one.
OUTSIDE = {"detection/osv.py", "detection/reviewer.py", "curate/watch/delivery.py", "shields/network/protect/blocklists.py",
           "curate/sources/client.py"}


class _Recorder(http.server.BaseHTTPRequestHandler):
    def _answer(self):
        type(self).seen.append(self.path)
        raw = json.dumps(type(self).body).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(raw)

    do_GET = do_POST = _answer

    def log_message(self, *args):
        pass


@pytest.fixture
def servers(monkeypatch):
    """A local service and a proxy, each recording what it was asked; every proxy variable names the proxy."""
    service = type("Service", (_Recorder,), {"seen": [], "body": {"commit": "abcdef1", "token": "t", "ok": True}})
    proxy = type("Proxy", (_Recorder,), {"seen": [], "body": {}})
    running = [http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler) for handler in (service, proxy)]
    for server in running:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    at = f"http://127.0.0.1:{running[1].server_port}"
    for name in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.setenv(name, at)
    for name in ("no_proxy", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
    yield f"http://127.0.0.1:{running[0].server_port}", service, proxy
    for server in running:
        server.shutdown()


def _standalone(relative: str):
    spec = importlib.util.spec_from_file_location("blackbox_standalone_" + Path(relative).stem.replace("-", "_"), PLUGIN / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _sdk_transport(url: str):
    """The bundled engine SDK client's transport to *url*'s port (``kernel.bundled_sdk``)."""
    import importlib
    from urllib.parse import urlsplit

    from plugins.blackbox.kernel import bundled_sdk
    transport = importlib.import_module(bundled_sdk.client().__name__ + ".transport")
    return transport.Transport("127.0.0.1", urlsplit(url).port)


def _clients(url: str) -> dict:
    from plugins.blackbox.agent_hooks.protect import judge_here
    from plugins.blackbox.kernel import dkg_client, local_http
    import urllib.request
    return {
        "kernel.local_http": lambda: local_http.open_direct(urllib.request.Request(url + "/status"), timeout=5).read(),
        "the DKG node client": lambda: dkg_client.DkgClient(url=url, token="t").status(timeout=5),
        # blackbox approve speaks through the bundled engine SDK client (I4): its transport, as the command uses it
        "blackbox approve (the engine SDK client)": lambda: _sdk_transport(url).send("GET", "/api/v1/health"),
        "the hook runner": lambda: judge_here._direct().open(urllib.request.Request(url + "/api/agent-hooks/event"), timeout=5).read(),
        "the sandbox package client": lambda: _standalone("shields/files/sandbox/packages/client.py")._call(url, "/api/x", "t"),
        "the installer's node check": lambda: _standalone("setup/blackbox-dkg-runtime-fingerprint.py").wait_for_runtime(url, "abcdef1", 5),
        "the label guard's directory read": lambda: _directory_read(url),
    }


def _directory_read(url: str) -> None:
    """The pre-push label guard asks the local Foreman for the team directory (the stand-in answers no labels)."""
    guard = _standalone("devtools/message_labels.py")
    with pytest.raises(guard.LabelsUnavailable, match="listed no labels"):
        guard.labels_from_foreman(url, Path("/repo"))


@pytest.mark.parametrize("client", list(_clients("http://127.0.0.1:9")))
def test_each_local_client_goes_straight_to_the_service(servers, client):
    url, service, proxy = servers
    _clients(url)[client]()
    assert service.seen and proxy.seen == []


#: Calls that open a URL with the environment's proxy unless they are told otherwise.
_OPENS = re.compile(r"\burllib\.request\.urlopen\(|\bbuild_opener\(|\bhttp\.client\.HTTPS?Connection\(")


def test_every_way_the_plugin_opens_a_url_keeps_the_rule_or_is_an_outside_service():
    """A new client cannot reach the machine's own services through a proxy unnoticed: it uses the rule, or names
    itself here as a client of an outside service."""
    found = []
    for path in sorted(PLUGIN.rglob("*.py")):
        relative = path.relative_to(PLUGIN).as_posix()
        if "/tests/" in f"/{relative}" or relative in OUTSIDE:
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if _OPENS.search(line) and "ProxyHandler({})" not in line and "http.client.HTTP" not in line:
                found.append(f"{relative}:{number}")
    assert found == []


def test_the_openclaw_bridge_reaches_blackbox_only_through_its_loopback_request():
    source = ROOT / "integrations" / "openclaw" / "src"
    fetching = [path.name for path in sorted(source.glob("*.ts")) if re.search(r"(?<![.\w])fetch\(", path.read_text(encoding="utf-8"))]
    assert fetching == ["osv.ts"]   # the one client of an outside service
