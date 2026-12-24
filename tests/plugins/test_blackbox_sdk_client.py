"""The Python client's connection rule: how ``blackbox.connect()`` finds the engine, proves it and
shows a credential (engine SDK design §3, DEC-271; BB-106 / BBD-019 are the class of bug it closes).

Contracts:
- the client talks to 127.0.0.1 only, never through a proxy, and follows no redirect;
- connect() never raises because the engine is down (DEC-PENDING-6c963e): a missing record or a closed port gives a
  client that is not running, whose calls raise ``EngineNotRunning``; a late answer is ``EngineTimeout``
  (reached, but not in time — check() blocks on it, and allows only for an engine that is not there);
- an owner credential goes only on a connection whose listener signed a fresh challenge for the recorded
  port and instance, and it is the bearer derived from the key, never the key;
- a key file other users can read is never used, and an agent client never reads the key at all;
- a 401, or a connection that can not prove itself under the key held, re-reads the record and key once
  and retries once, then raises (never a loop, never a silent empty token);
- the token never appears in ``repr``, ``str`` or an error message;
- every error answer becomes one typed error with its code, ``doc_url`` and ``request_id``;
- a held change (428) is returned, never raised;
- an engine older than the client's minimum is ``EngineTooOld``, said in plain words.
"""

from __future__ import annotations

import asyncio
import json
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from _blackbox_loader import load_blackbox

SDK = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "sdk" / "python"
if str(SDK) not in sys.path:
    sys.path.insert(0, str(SDK))

import blackbox
from blackbox import errors, proof

TOKEN = "owner-token-" + "x" * 20
INSTANCE = "inst-1"


def _proof(key: str, nonce: str, port: int, instance: str) -> str:
    return proof.sign(key, nonce, port, instance)


class FakeListener:
    """A tiny loopback HTTP server standing in for the engine (the real FakeEngine is part P3)."""

    def __init__(self, home: Path, *, key: str = TOKEN, version: str = "1.10.0", api: str = "v1"):
        self.home, self.key, self.version, self.api = home, key, version, api
        self.seen: list[tuple[str, str, str]] = []   # (method, path, token header)
        self.answers: dict[str, list[tuple[int, dict]]] = {}
        self.sign_port: int | None = None
        listener = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args):   # quiet
                pass

            def _answer(self, method: str) -> None:
                url = urlsplit(self.path)
                listener.seen.append((method, url.path, self.headers.get("X-Blackbox-Token", "")))
                queued = listener.answers.get(url.path)
                if queued:
                    status, body = queued.pop(0) if len(queued) > 1 else queued[0]
                elif url.path == "/api/v1/health":
                    status, body = 200, listener.health(parse_qs(url.query).get("nonce", [""])[0])
                else:
                    status, body = 404, {"error": {"code": "not_found", "message": "no such route",
                                                    "doc_url": "", "request_id": "r-404", "retryable": False}}
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                self._answer("GET")

            def do_POST(self):
                length = int(self.headers.get("content-length") or 0)
                self.rfile.read(length)
                self._answer("POST")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def health(self, nonce: str) -> dict:
        body = {"api": self.api, "engine_version": self.version, "state": "on", "home": str(self.home),
                "instance_id": INSTANCE}
        if nonce:
            body["proof"] = _proof(self.key, nonce, self.sign_port or self.port, INSTANCE)
        return body

    def write_record(self, *, port: int | None = None) -> None:
        record = {"api": self.api, "engine_version": self.version, "port": port or self.port, "pid": 1,
                  "started_at": 1, "instance_id": INSTANCE}
        (self.home / "engine.json").write_text(json.dumps(record), encoding="utf-8")

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_exc):
        self.server.shutdown()
        self.server.server_close()


def _owner_key(home: Path, token: str = TOKEN, mode: int = 0o600) -> None:
    key = home / "dashboard-change.key"
    key.write_text(token + "\n", encoding="utf-8")
    key.chmod(mode)


@pytest.fixture()
def home(tmp_path, monkeypatch):
    folder = tmp_path / "bb-home"
    folder.mkdir(mode=0o700)
    for name in ("BLACKBOX_HOME", "BLACKBOX_PORT", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
    return folder


def _tokens_sent(listener: FakeListener) -> list[str]:
    return [token for _method, _path, token in listener.seen if token]


def test_connect_as_owner_proves_the_listener_then_sends_the_key(home):
    _owner_key(home)
    with FakeListener(home) as engine:
        engine.write_record()
        bb = blackbox.connect(home=home)
        assert bb.scope == "owner"
        assert bb.health().state == "on"
        # proof calls carry none; the two health reads (connect's and this one) carried the BEARER derived from
        # the key, each on a connection proven first — never the key itself
        assert _tokens_sent(engine) == [proof.bearer(TOKEN)] * 2


def test_a_listener_that_can_not_sign_never_sees_the_key(home):
    _owner_key(home)
    with FakeListener(home, key="another-key") as engine:
        engine.write_record()
        with pytest.raises(errors.EngineIdentityUnproven):
            blackbox.connect(home=home)
        assert _tokens_sent(engine) == []


def test_a_proof_signed_for_another_port_is_refused(home):
    """A program on the port relaying the challenge to the real engine elsewhere gets a proof for the
    other port: the client refuses it."""
    _owner_key(home)
    with FakeListener(home) as engine:
        engine.write_record()
        engine.sign_port = engine.port + 1
        with pytest.raises(errors.EngineIdentityUnproven):
            blackbox.connect(home=home)
        assert _tokens_sent(engine) == []


def test_no_record_is_a_client_that_is_not_running(home):
    """DEC-PENDING-6c963e: connect() never raises because the engine is down; the next call says so."""
    bb = blackbox.connect(home=home)
    assert bb.running is False and bb.health().state == "off"
    with pytest.raises(errors.EngineNotRunning):
        bb.request("GET", "/api/v1/findings")


def test_a_closed_port_is_a_client_that_is_not_running(home):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    (home / "engine.json").write_text(json.dumps({"api": "v1", "engine_version": "1.10.0", "port": port,
                                                  "pid": 1, "started_at": 1, "instance_id": INSTANCE}),
                                      encoding="utf-8")
    bb = blackbox.connect(home=home, as_agent=True, read_retries=0)
    assert bb.running is False
    assert bb.check("bash", {"command": "ls"}).reason == "engine_not_running"
    with pytest.raises(errors.EngineNotRunning):
        bb.request("GET", "/api/v1/findings")


def test_the_async_client_reports_an_engine_that_is_not_there_as_the_sync_client_does(home):
    """The industry benchmark's bug: through ``connect_async`` the client's plain values (``running``, ``options``,
    ``owner_unavailable``) came back wrapped as if they were namespaces, so ``running`` was always true. A value
    stays a value; a namespace's calls stay awaitable."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    (home / "engine.json").write_text(json.dumps({"api": "v1", "engine_version": "1.10.0", "port": port,
                                                  "pid": 1, "started_at": 1, "instance_id": INSTANCE}),
                                      encoding="utf-8")

    async def scenario():
        bb = await blackbox.connect_async(home=home, as_agent=True, read_retries=0)
        assert bb.running is False
        assert isinstance(bb.options, blackbox.ClientOptions) and bb.options.read_retries == 0
        assert isinstance(bb.owner_unavailable, str)
        assert (await bb.check("bash", {"command": "ls"})).reason == "engine_not_running"
        with pytest.raises(errors.EngineNotRunning):
            await bb.findings.recent(limit=1)

    asyncio.run(scenario())


def test_an_error_the_client_raises_itself_links_its_help_page(home):
    """The benchmark's gap: an error no engine answered (not running, a timeout, a lost connection) or the client's
    own refusal had an empty ``doc_url``. Each links its help page: on the engine the client asked, else the default
    engine; every code a client error carries has a page on the engine."""
    from blackbox import discovery
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    (home / "engine.json").write_text(json.dumps({"api": "v1", "engine_version": "1.10.0", "port": port,
                                                  "pid": 1, "started_at": 1, "instance_id": INSTANCE}),
                                      encoding="utf-8")
    bb = blackbox.connect(home=home, as_agent=True, read_retries=0)
    with pytest.raises(errors.EngineNotRunning) as refused:
        bb.request("GET", "/api/v1/findings")
    assert refused.value.doc_url == f"http://127.0.0.1:{port}/docs/errors/engine_not_running"
    assert errors.Blocked("no").doc_url == f"http://127.0.0.1:{discovery.DEFAULT_PORT}/docs/errors/blocked"
    help_codes = load_blackbox("engine").errors.HELP_CODES
    raised = {cls.default_code for cls in vars(errors).values()
              if isinstance(cls, type) and issubclass(cls, errors.BlackboxError)}
    assert raised <= set(help_codes), raised - set(help_codes)


class SilentListener:
    """Accepts every connection and never answers: an engine that hangs."""

    def __init__(self):
        self.socket = socket.socket()
        self.socket.bind(("127.0.0.1", 0))
        self.socket.listen(8)
        self.port = self.socket.getsockname()[1]
        self.held: list[socket.socket] = []
        self._thread = threading.Thread(target=self._accept, daemon=True)

    def _accept(self):
        while True:
            try:
                self.held.append(self.socket.accept()[0])
            except OSError:
                return

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *_exc):
        self.socket.close()
        for held in self.held:
            held.close()


def test_a_late_answer_is_engine_timeout_not_engine_not_running(home):
    with SilentListener() as silent:
        (home / "engine.json").write_text(json.dumps({"api": "v1", "engine_version": "1.10.0", "port": silent.port,
                                                      "pid": 1, "started_at": 1, "instance_id": INSTANCE}),
                                          encoding="utf-8")
        bb = blackbox.connect(home=home, as_agent=True, timeout=0.2, read_retries=0)
        assert bb.running is False
        # A listener that took the connection and went quiet was reached: a block, never on_unavailable's allow (a hung
        # engine, or one an agent's request flood holds, must not turn every unconnected client's check into allow).
        verdict = bb.check("bash")
        assert (verdict.decision, verdict.checked, verdict.reason) == ("block", False, "engine_timeout")
        with pytest.raises(errors.EngineTimeout) as raised:
            bb.request("GET", "/api/v1/findings")
        assert isinstance(raised.value, errors.EngineUnavailable)
        assert not isinstance(raised.value, errors.EngineNotRunning)


class CuttingListener(SilentListener):
    """Accepts every connection and closes it at once, answering nothing: an engine that dies mid-request."""

    def _accept(self):
        while True:
            try:
                self.socket.accept()[0].close()
            except OSError:
                return


def test_a_connection_cut_at_the_connect_is_a_block_not_on_unavailable(home):
    """The engine was reached and the connection ended without an answer: as a late answer, a block (the code
    review of the start-window fix); only nothing listening, or an engine still starting, follows on_unavailable."""
    with CuttingListener() as cutting:
        (home / "engine.json").write_text(json.dumps({"api": "v1", "engine_version": "1.10.0", "port": cutting.port,
                                                      "pid": 1, "started_at": 1, "instance_id": INSTANCE}),
                                          encoding="utf-8")
        bb = blackbox.connect(home=home, as_agent=True, timeout=0.5, read_retries=0)
        assert bb.running is False and bb.why_not_running == "connection lost"
        verdict = bb.check("bash")
        assert (verdict.decision, verdict.checked, verdict.reason) == ("block", False, "engine_connection_lost")


def test_a_key_file_others_can_read_is_never_used(home):
    _owner_key(home, mode=0o644)
    with FakeListener(home) as engine:
        engine.write_record()
        bb = blackbox.connect(home=home)
        assert bb.scope == "agent"
        bb.health()
        assert _tokens_sent(engine) == []


def test_an_agent_client_never_reads_the_key(home):
    _owner_key(home)
    with FakeListener(home) as engine:
        engine.write_record()
        bb = blackbox.connect(home=home, as_agent=True)
        bb.health()
        assert bb.scope == "agent"
        assert _tokens_sent(engine) == []
        assert all("nonce" not in path for _m, path, _t in engine.seen)


def test_a_401_rereads_the_key_once_then_raises(home):
    _owner_key(home)
    refused = (401, {"error": {"code": "not_authorized", "message": "the token is not valid",
                               "doc_url": "", "request_id": "r-1", "retryable": False}})
    with FakeListener(home) as engine:
        engine.write_record()
        bb = blackbox.connect(home=home)
        engine.answers["/api/v1/findings"] = [refused]
        with pytest.raises(errors.NotAuthorized):
            bb.request("GET", "/api/v1/findings")
        assert [path for _m, path, _t in engine.seen].count("/api/v1/findings") == 2


def test_an_engine_restarted_with_a_new_key_is_proven_again_and_used(home):
    """The next connection's proof fails under the old key: the client re-reads the key once, proves the
    connection again with the new one, and sends the new bearer — never the old one to an unproven listener."""
    _owner_key(home)
    with FakeListener(home) as engine:
        engine.write_record()
        bb = blackbox.connect(home=home)
        engine.answers["/api/v1/findings"] = [(200, {"items": []})]
        _owner_key(home, token="fresh-token-after-restart")
        engine.key = "fresh-token-after-restart"
        assert bb.request("GET", "/api/v1/findings").body == {"items": []}
        assert _tokens_sent(engine)[-1] == proof.bearer("fresh-token-after-restart")
        assert proof.bearer(TOKEN) not in _tokens_sent(engine)[1:]


def test_the_token_never_shows(home):
    _owner_key(home)
    with FakeListener(home) as engine:
        engine.write_record()
        bb = blackbox.connect(home=home)
        engine.answers["/api/v1/findings"] = [(500, {"error": {"code": "internal", "message": "boom",
                                                               "doc_url": "", "request_id": "r-5",
                                                               "retryable": True}})]
        with pytest.raises(errors.EngineError) as raised:
            bb.request("GET", "/api/v1/findings")
        for text in (repr(bb), str(bb), str(raised.value), repr(raised.value)):
            assert TOKEN not in text


def test_an_error_answer_is_one_typed_error(home):
    with FakeListener(home) as engine:
        engine.write_record()
        bb = blackbox.connect(home=home, as_agent=True)
        engine.answers["/api/v1/settings"] = [(403, {"error": {
            "code": "agent_cannot_change", "message": "an agent can not change settings",
            "doc_url": "http://127.0.0.1/docs/errors/agent_cannot_change", "request_id": "r-9",
            "retryable": False, "details": {"route": "/api/v1/settings"}}})]
        with pytest.raises(errors.ScopeRefused) as raised:
            bb.request("POST", "/api/v1/settings", body={"mode": "audit"})
        error = raised.value
        assert (error.code, error.request_id, error.status) == ("agent_cannot_change", "r-9", 403)
        assert error.doc_url.endswith("/docs/errors/agent_cannot_change")
        assert error.details == {"route": "/api/v1/settings"}


def test_an_answer_without_the_envelope_still_gets_a_code_and_doc_url(home):
    with FakeListener(home) as engine:
        engine.write_record()
        bb = blackbox.connect(home=home, as_agent=True)
        engine.answers["/api/v1/findings"] = [(429, {"detail": "slow down"})]
        with pytest.raises(errors.RateLimited) as raised:
            bb.request("GET", "/api/v1/findings")
        assert raised.value.code == "rate_limited"
        assert raised.value.doc_url.endswith("/docs/errors/rate_limited")


def test_a_held_change_is_returned_not_raised(home):
    _owner_key(home)
    with FakeListener(home) as engine:
        engine.write_record()
        bb = blackbox.connect(home=home)
        engine.answers["/api/v1/settings"] = [(428, {"approval": {"id": "a-1"}})]
        answer = bb.request("POST", "/api/v1/settings", body={"mode": "audit"})
        assert answer.status == 428 and answer.body["approval"]["id"] == "a-1"


def test_an_old_engine_is_said_in_plain_words(home):
    with FakeListener(home, version="1.0.0") as engine:   # below any minimum (DEC-301: the minimum is the tree's)
        engine.write_record()
        with pytest.raises(errors.EngineTooOld) as raised:
            blackbox.connect(home=home, as_agent=True)
        assert blackbox.MIN_ENGINE_VERSION in str(raised.value) and "1.0.0" in str(raised.value)


def test_the_home_is_found_by_asking_the_port_and_checked_against_its_record(tmp_path, monkeypatch):
    """Asked by port, an owner client believes only the EXPECTED home: <HERMES_HOME>/blackbox (J14)."""
    for name in ("BLACKBOX_HOME", "BLACKBOX_PORT"):
        monkeypatch.delenv(name, raising=False)
    hermes = tmp_path / "hermes"
    home = hermes / "blackbox"
    home.mkdir(parents=True, mode=0o700)
    _owner_key(home)
    with FakeListener(home) as engine:
        engine.write_record()
        bb = blackbox.connect(port=engine.port, environ={"HERMES_HOME": str(hermes)})
        assert bb.home == home and bb.scope == "owner"


def test_under_a_hermes_profile_the_owner_believes_the_main_homes_engine(tmp_path, monkeypatch):
    """Hermes runs a named profile with HERMES_HOME=<root>/profiles/<name>, and the one engine for every profile lives
    in <root>/blackbox (the plugin's ``constants.blackbox_home``). Asked by port, the owner client believes that home,
    as it does without a profile (J14 still holds: any other home is refused)."""
    for name in ("BLACKBOX_HOME", "BLACKBOX_PORT"):
        monkeypatch.delenv(name, raising=False)
    hermes = tmp_path / "hermes"
    home = hermes / "blackbox"
    home.mkdir(parents=True, mode=0o700)
    _owner_key(home)
    with FakeListener(home) as engine:
        engine.write_record()
        bb = blackbox.connect(port=engine.port, environ={"HERMES_HOME": str(hermes / "profiles" / "work")})
        assert bb.home == home and bb.scope == "owner"


def test_under_a_hermes_profile_a_listener_naming_the_profiles_own_home_is_refused(tmp_path, monkeypatch):
    """The other side of the profile rule: under ``<root>/profiles/<name>`` the owner believes only ``<root>/blackbox``.
    A listener on the port that names a home inside the profile folder (where an agent of that profile may write a
    home and a key of its own) is refused before any key is sent (J14), as any other home is."""
    for name in ("BLACKBOX_HOME", "BLACKBOX_PORT"):
        monkeypatch.delenv(name, raising=False)
    hermes = tmp_path / "hermes"
    profile_home = hermes / "profiles" / "work" / "blackbox"
    profile_home.mkdir(parents=True, mode=0o700)
    _owner_key(profile_home)
    with FakeListener(profile_home) as engine:
        engine.write_record()
        with pytest.raises(errors.EngineIdentityUnproven, match="not the expected"):
            blackbox.connect(port=engine.port, environ={"HERMES_HOME": str(hermes / "profiles" / "work")})
        assert not [token for _method, _path, token in engine.seen if token]   # no key was ever sent


def test_a_listener_naming_another_home_never_makes_an_owner(tmp_path, monkeypatch):
    """J14: an impostor on the port names ITS home with ITS key; asked by port, the client refuses to be its
    owner (the home is not the expected one) and sends it nothing secret."""
    for name in ("BLACKBOX_HOME", "BLACKBOX_PORT"):
        monkeypatch.delenv(name, raising=False)
    impostor_home = tmp_path / "elsewhere"
    impostor_home.mkdir(mode=0o700)
    _owner_key(impostor_home, token="the-impostors-own-key-" + "y" * 10)
    with FakeListener(impostor_home, key="the-impostors-own-key-" + "y" * 10) as impostor:
        impostor.write_record()
        with pytest.raises(errors.EngineIdentityUnproven):
            blackbox.connect(port=impostor.port, environ={"HERMES_HOME": str(tmp_path / "hermes")})
        assert _tokens_sent(impostor) == []
        agent = blackbox.connect(port=impostor.port, as_agent=True, environ={"HERMES_HOME": str(tmp_path / "hermes")})
        assert agent.scope == "agent"   # no secret involved: an agent client may still talk to it


def test_a_key_file_that_is_a_link_is_never_followed(home):
    """The key is read through the descriptor its checks were made on, and a link is never followed."""
    real = home / "real.key"
    real.write_text(TOKEN + "\n", encoding="utf-8")
    real.chmod(0o600)
    (home / "dashboard-change.key").symlink_to(real)
    with FakeListener(home) as engine:
        engine.write_record()
        assert blackbox.connect(home=home).scope == "agent"
        assert _tokens_sent(engine) == []


def test_owner_access_says_it_is_not_supported_where_key_permissions_can_not_be_checked(home, monkeypatch, caplog):
    """Windows: a key file's owner-only mode can not be checked, so owner access is not supported — said in
    ``owner_unavailable`` and a warning, never a silent agent client."""
    from blackbox import discovery
    _owner_key(home)
    monkeypatch.setattr(discovery, "KEY_PERMISSIONS_CHECKABLE", False)
    with FakeListener(home) as engine:
        engine.write_record()
        with caplog.at_level("WARNING"):
            bb = blackbox.connect(home=home)
        assert bb.scope == "agent" and "not supported" in bb.owner_unavailable
        assert "not supported" in caplog.text and _tokens_sent(engine) == []


def test_a_home_whose_record_names_another_port_is_refused(home):
    with FakeListener(home) as engine:
        engine.write_record(port=engine.port + 1)
        with pytest.raises(errors.EngineIdentityUnproven):
            blackbox.connect(port=engine.port, as_agent=True)


def test_the_environment_names_the_home(home, monkeypatch):
    with FakeListener(home) as engine:
        engine.write_record()
        monkeypatch.setenv("BLACKBOX_HOME", str(home))
        assert blackbox.connect(as_agent=True).home == home


def test_only_127_0_0_1_is_ever_asked():
    """The security review (Low): ``localhost`` can resolve elsewhere and ``::1`` is not what the engine binds."""
    from blackbox import transport
    for host in ("10.0.0.5", "example.com", "0.0.0.0", "192.168.1.2", "localhost", "::1"):
        with pytest.raises(ValueError):
            transport.Transport(host, 9700)
    transport.Transport("127.0.0.1", 9700)


def test_a_proxy_in_the_environment_is_never_used(home, monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    with FakeListener(home) as engine:
        engine.write_record()
        assert blackbox.connect(home=home, as_agent=True).health().state == "on"


def test_a_redirect_is_never_followed(home):
    with FakeListener(home) as engine:
        engine.write_record()
        bb = blackbox.connect(home=home, as_agent=True)
        engine.answers["/api/v1/findings"] = [(307, {})]
        with pytest.raises(errors.EngineError):
            bb.request("GET", "/api/v1/findings")


def test_auto_paging_stops_at_the_last_page_and_refuses_a_cursor_given_twice():
    """Auto-paging (the industry benchmark's gap): ``iter_all`` asks each next page until one has no cursor, and an
    engine that hands back a cursor it already gave raises instead of looping forever; ``aiter_all`` is the same from
    the async client."""
    from blackbox.pages import Page
    asked = []

    def pages(cursor):
        asked.append(cursor)
        return {"1": Page(("b",), "2", _fetch=pages), "2": Page(("c",), None, _fetch=pages)}[cursor]

    first = Page(("a",), "1", _fetch=pages)
    assert list(first.iter_all()) == ["a", "b", "c"] and asked == ["1", "2"]

    async def every():
        return [item async for item in first.aiter_all()]

    assert asyncio.run(every()) == ["a", "b", "c"]
    looping = Page(("x",), "1", _fetch=lambda cursor: Page(("y",), "1", _fetch=None))
    with pytest.raises(errors.EngineError):
        list(looping.iter_all())
    assert Page(("only",)).next_page() is None


def test_a_page_with_a_cursor_it_can_not_follow_says_so_in_both_clients():
    """The reviewer's finding on auto-paging: a page that holds a cursor but has nothing to follow it with (a change's
    answer, an events page) ended ``iter_all`` after its first page, as if that were all. It raises
    ``PageNotFollowable`` instead, in both clients; ``anext_page`` is the async client's own. (Events pages:
    the conformance scenario events_now_and_on.)"""
    import json as _json
    import shutil
    import subprocess
    from blackbox.pages import Page

    held = Page(("a",), "c-1")   # as a change's answer comes back: no fetch
    with pytest.raises(blackbox.PageNotFollowable):
        list(held.iter_all())
    with pytest.raises(blackbox.PageNotFollowable):
        asyncio.run(held.anext_page())
    assert Page(("only",)).next_page() is None and asyncio.run(Page(("only",)).anext_page()) is None
    node = shutil.which("node")
    if node is None:
        pytest.skip("node not installed")
    built = (SDK.parent / "typescript" / "dist" / "namespaces.js").as_uri()
    script = (f"import {{ makePage, PageNotFollowable }} from {_json.dumps(built)};"
              "const page = makePage(['a'], 'c-1', null);"
              "page.nextPage().then(() => console.log('followed'), (e) => console.log(e instanceof PageNotFollowable));")
    told = subprocess.run([node, "--input-type=module", "-e", script], capture_output=True, text=True, timeout=60,
                          check=True).stdout.strip()
    assert told == "true"


def test_an_engine_too_old_links_the_help_page_of_the_engine_that_answered():
    """The reviewer's Low: an error raised on what a reached engine said links that engine's help page, not the
    default port's. (Identity errors keep the default: they never point at a program that did not prove itself.)"""
    from blackbox.testing import FakeEngine
    with FakeEngine(engine_version="1.0.0") as fake:
        with pytest.raises(errors.EngineTooOld) as raised:
            blackbox.connect(home=fake.home).request("GET", "/api/v1/findings")
        assert raised.value.doc_url == f"http://127.0.0.1:{fake.port}/docs/errors/engine_too_old"


def test_a_late_answer_is_a_timeout_on_python_3_9_too(monkeypatch):
    """On 3.9 ``socket.timeout`` is a plain OSError, not TimeoutError; read as one it came back as a lost connection
    (the code-quality review). A stand-in 3.9 ``socket.timeout`` is raised by the connection."""
    from blackbox import transport

    class Python39Timeout(OSError):
        pass

    class LateConnection:
        sock = None

        def __init__(self, *args, **kwargs):
            pass

        def request(self, *args, **kwargs):
            raise Python39Timeout("timed out")

        def close(self):
            pass

    monkeypatch.setattr(transport.socket, "timeout", Python39Timeout)
    monkeypatch.setattr(transport.http.client, "HTTPConnection", LateConnection)
    with pytest.raises(errors.EngineTimeout):
        transport.Transport("127.0.0.1", 9).send("GET", "/api/v1/health")


def test_connect_is_typed_as_the_owner_client_and_as_agent_as_the_agent_client():
    """The documented ``bb = blackbox.connect(); bb.settings.update(...)`` must type-check (the code-quality review,
    M3): the plain call is typed as :class:`Client`, ``as_agent=True`` as :class:`AgentClient`, and a plain ``bool``
    (``as_agent=flag``) as either."""
    import typing

    from blackbox import client
    typed = {str(typing.get_type_hints(each)["as_agent"]): typing.get_type_hints(each)["return"]
             for each in typing.get_overloads(client.connect)}
    assert typed == {"typing.Literal[True]": client.AgentClient, "typing.Literal[False]": client.Client,
                     "<class 'bool'>": client.Client | client.AgentClient}   # a plain bool: either


#: The functions the client types with ``@overload``: each overload must take exactly what the implementation takes.
def _overloaded():
    from blackbox import client, testing
    return [client.connect, testing.FakeEngine.connect]


@pytest.mark.parametrize("implementation", _overloaded(), ids=lambda function: function.__qualname__)
def test_every_typed_overload_takes_exactly_the_implementations_parameters(implementation):
    """The code-quality review: connect()'s typed overloads left out ``retry_budget``, so a type checker refused the
    documented ``blackbox.connect(retry_budget=5)`` that runs. A type checker reads only the overloads, so each one
    names every parameter the implementation takes, of the same kind, and no other."""
    import inspect
    import typing

    def shape(function):
        return {(parameter.name, parameter.kind) for parameter in inspect.signature(function).parameters.values()}
    overloads = typing.get_overloads(implementation)
    assert overloads, f"{implementation.__qualname__} has no typed overloads"
    for overload in overloads:
        assert shape(overload) == shape(implementation), (sorted(shape(implementation) - shape(overload)),
                                                          sorted(shape(overload) - shape(implementation)))
