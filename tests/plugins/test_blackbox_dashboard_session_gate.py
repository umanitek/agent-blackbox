"""The dashboard's change token goes only to a browser the person paired, and to Blackbox's own programs.

Private security finding (2026-12-03) (scorecard M-A7 / X1): ``GET
/api/session`` gave the change token to any local program sending ``Host: 127.0.0.1``, and the dashboard
port is open to sandboxed agents (DEC-193): any agent could take it and switch Blackbox off. Contract:
no caller without a paired browser's cookie gets the token, whatever headers it sends; pairing needs the
person's password (the system prompt, or ``blackbox approve``) and gives an HttpOnly, SameSite=Strict
cookie; Blackbox's own programs read the token from a key file; a hook event and a helper report pass
without it (their handlers prove the sender).
"""

from __future__ import annotations

import os
import stat
import sys

import pytest

pytestmark = pytest.mark.browser_pairing


CHROME = "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper"


def _asker(pid, program, agent="", read=True, signer=None):
    """An asker as ``who_asks`` builds it; *signer* defaults to Google Chrome for the Chrome path."""
    from _blackbox_loader import load_blackbox
    signer = ("Google Chrome" if program == CHROME else "") if signer is None else signer
    return load_blackbox("agent_hooks").Asker(pid, program, signer, agent, read)


def _prompt(answer):
    """No real password dialog ever (LES-120): the prompt on the copy the app loaded answers *answer*."""
    def fake(reasons, *args, **kwargs):
        return answer
    return fake


@pytest.fixture
def bare_client(tmp_path, monkeypatch):
    """The real app, asked by THIS test process: a local program, not a browser."""
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from _blackbox_loader import load_blackbox

    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bbhome"))
    prompt = load_blackbox("approvals.system_prompt")
    monkeypatch.setattr(prompt, "ask", _prompt(prompt.NOT_SHOWN))   # a test that forgets still shows nothing
    server = load_blackbox("dashboard.server")
    # Not ``with TestClient``: that runs the start-up loops (a graph sync, the runtime) on this machine.
    return TestClient(server.create_app(), base_url="http://127.0.0.1:9700")


@pytest.fixture
def client(bare_client, monkeypatch):
    """The real app, asked by a real web browser no agent started (``asker_of`` faked: a test has no browser)."""
    _as(monkeypatch, _browser())
    return bare_client


def test_a_local_program_that_is_not_a_browser_can_not_start_a_pairing(bare_client):
    """The red one, with nothing faked: this test process is a local program, as an agent's script is."""
    answer = bare_client.post("/api/browser-pair")
    assert answer.status_code == 403 and "id" not in answer.json()


SPOOFED = {"Origin": "http://127.0.0.1:9700", "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors"}


@pytest.mark.parametrize("headers", [{}, SPOOFED], ids=["curl", "a program sending a browser's headers"])
def test_a_local_program_gets_no_change_token(client, headers):
    answer = client.get("/api/session", headers=headers)
    assert answer.status_code == 200 and answer.json() == {"token": "", "pair": "needed"}


def test_a_change_without_the_token_is_refused(client):
    assert client.post("/api/settings", json={"mode": "audit"}).status_code == 403


def _pair(client, monkeypatch, outcome: str):
    from _blackbox_loader import load_blackbox
    monkeypatch.setattr(load_blackbox("approvals.system_prompt"), "ask", _prompt(outcome))
    held = client.post("/api/browser-pair").json()
    return held, client.post("/api/browser-pair/confirm", json={"id": held["id"]})


def test_a_browser_the_person_confirms_gets_a_strict_cookie_and_then_the_token(client, monkeypatch):
    from _blackbox_loader import load_blackbox
    session_token = load_blackbox("kernel.session_token")
    _held, answer = _pair(client, monkeypatch, load_blackbox("approvals.system_prompt").CONFIRMED)
    cookie = answer.headers.get("set-cookie", "")
    assert answer.status_code == 200 and "HttpOnly" in cookie and "samesite=strict" in cookie.lower()
    load_blackbox("dashboard.v1_routes").publish(client.app, 9700)   # the port is bound: the key file is written (G2)
    assert client.get("/api/session").json()["token"] == session_token.read() != ""


def test_a_paired_browser_still_reads_when_another_remembered_entry_is_not_ascii(client, monkeypatch):
    """The paired-browser check compares the cookie's hash with every remembered one: an entry that is not ASCII (a
    damaged file) made the comparison raise, a 500 for every paired browser; it now matches nothing (the sweep)."""
    import json
    from _blackbox_loader import load_blackbox
    constants, gate = load_blackbox("kernel.constants"), load_blackbox("dashboard.session_gate")
    _held, answer = _pair(client, monkeypatch, load_blackbox("approvals.system_prompt").CONFIRMED)
    assert answer.status_code == 200
    remembered = constants.blackbox_home() / gate.BROWSERS_FILE
    browsers = json.loads(remembered.read_text(encoding="utf-8"))["browsers"]
    remembered.write_text(json.dumps({"browsers": ["é" * 64, *browsers]}), encoding="utf-8")
    load_blackbox("dashboard.v1_routes").publish(client.app, 9700)
    assert client.get("/api/session").status_code == 200


def test_a_refused_password_pairs_nothing(client, monkeypatch):
    from _blackbox_loader import load_blackbox
    _held, answer = _pair(client, monkeypatch, load_blackbox("approvals.system_prompt").REFUSED)
    assert answer.status_code == 403 and "set-cookie" not in answer.headers
    assert client.get("/api/session").json()["token"] == ""


def test_a_pairing_confirmed_in_a_terminal_is_claimed_once(client):
    from _blackbox_loader import load_blackbox
    approvals = load_blackbox("approvals")
    held = client.post("/api/browser-pair").json()
    assert client.post("/api/browser-pair/claim", json={"id": held["id"]}).status_code == 403   # not confirmed yet
    approvals.STORE.approve_confirmed(held["id"])                                               # blackbox approve (sudo)
    assert client.post("/api/browser-pair/claim", json={"id": held["id"]}).status_code == 200
    assert client.post("/api/browser-pair/claim", json={"id": held["id"]}).status_code == 403   # once


def test_blackboxs_own_programs_read_the_token_from_an_owner_only_key_file(client):
    """G2: the key file is written only once the port is bound (``v1_routes.publish``), never by create_app — a
    second dashboard that fails to bind must not overwrite the running one's key."""
    from _blackbox_loader import load_blackbox
    session_token = load_blackbox("kernel.session_token")
    assert session_token.path().name.endswith(".key")              # both layers refuse *.key to agents
    assert not session_token.path().exists()                       # create_app alone writes no key
    load_blackbox("dashboard.v1_routes").publish(client.app, 9700)
    assert stat.S_IMODE(os.stat(session_token.path()).st_mode) == 0o600 and session_token.read() == client.app.state.change_token


@pytest.mark.parametrize("path", ["/api/agent-hooks/event", "/api/shields/network-shield/api/enforcer-report"])
def test_a_hook_event_and_a_helper_report_pass_the_boundary_without_the_token(client, path):
    """Their handlers prove the sender (DEC-144; the helper's signature): never the boundary's 403."""
    answer = client.post(path, json={})
    assert not (answer.status_code == 403 and "session token" in str(answer.json().get("error", "")))


def test_an_agent_reading_the_token_file_is_refused(tmp_path, monkeypatch):
    """The key file sits where both layers refuse an agent (the hooks here)."""
    from plugins.blackbox import guard, ruleset
    from plugins.blackbox.guard import background, hooks
    from plugins.blackbox.kernel import config, session_token
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    (tmp_path / ".hermes" / "blackbox").mkdir(parents=True)
    session_token.write("x" * 43)
    monkeypatch.setattr(ruleset, "get", lambda cfg=None: ruleset.Ruleset())
    monkeypatch.setattr(background, "_spawn_llm_review", lambda *a, **k: None)
    monkeypatch.setattr(hooks, "_config", lambda: config.BlackboxConfig(mode="audit", report=False))
    assert guard.tool_call_verdict("terminal", {"command": f"cat {session_token.path()}"})["decision"] == "block"


def test_no_test_can_show_the_person_a_real_password_dialog():
    """LES-120 on every module copy: the real prompter run inside a test never reaches the person."""
    from _blackbox_loader import load_blackbox
    for prompt in (load_blackbox("approvals.system_prompt"), __import__("plugins.blackbox.approvals.system_prompt", fromlist=["x"])):
        with pytest.raises(OSError, match="LES-120"):
            prompt.PROMPTERS["Darwin"]("test")   # ask() reads the OSError as "refused"
        if prompt.admin_prompt.system_pkexec():   # Linux's runs only the system's own pkexec, which is refused here too
            with pytest.raises(OSError, match="LES-120"):
                prompt.PROMPTERS["Linux"]("test")
        else:   # none on this machine: nothing runs, and the dialog says it could not be shown
            assert prompt.PROMPTERS["Linux"]("test") == prompt.NOT_SHOWN
    import subprocess
    with pytest.raises(OSError, match="LES-120"):
        subprocess.Popen(["/usr/bin/osascript", "-e", "beep"])   # a direct Popen is refused too



# -- review of 313eec5957 (HIGH): an agent paired ITSELF ---------------------------------------------
# POST /api/browser-pair was open to any local program, and the prompt said only "Pair a web browser",
# not who asked: a person who typed their password gave the agent the cookie, then the token. A pairing
# is now tied to the process holding the connection (agent_hooks.who_asks), only a browser no agent
# started may pair, the prompt and `blackbox approve` name it, and one pairing waits at a time.

def _browser():
    return _asker(812, CHROME)


def _as(monkeypatch, asker):
    from _blackbox_loader import load_blackbox
    monkeypatch.setattr(load_blackbox("dashboard.session_gate"), "asker_of", lambda _request: asker, raising=False)


@pytest.mark.parametrize("spec", [
    (4410, "/usr/bin/python3", "claude-code", True),
    (812, CHROME, "codex", True),
    (4410, "/usr/bin/curl", "", True),
    (0, "", "", True),
    (812, CHROME, "", False),
], ids=["an agent's own program", "a browser an agent started", "a program that is not a browser", "an unknown asker",
        "a browser whose parents can not be read"])
def test_only_a_browser_no_agent_started_may_start_a_pairing(client, monkeypatch, spec):
    from plugins.blackbox import approvals
    _as(monkeypatch, _asker(*spec))
    answer = client.post("/api/browser-pair")
    assert answer.status_code == 403 and answer.json()["paired"] is False
    assert not [held for held in approvals.STORE.waiting() if held.route == "/api/browser-pair"]


def test_the_prompt_and_blackbox_approve_name_the_browser_that_asks(client, monkeypatch):
    from _blackbox_loader import load_blackbox
    shown = []
    prompt = load_blackbox("approvals.system_prompt")
    monkeypatch.setattr(prompt, "ask", lambda reasons, *a, **k: shown.extend(reasons) or prompt.REFUSED)
    held = client.post("/api/browser-pair").json()
    waiting = [reason for item in load_blackbox("approvals").STORE.waiting() if item.id == held["id"] for reason in item.reasons]
    client.post("/api/browser-pair/confirm", json={"id": held["id"]})
    assert "Google Chrome (pid 812)" in held["asker"]
    assert any("Google Chrome (pid 812)" in reason for reason in waiting)     # what `blackbox approve` lists
    assert any("Google Chrome (pid 812)" in reason for reason in shown)       # what the password prompt says


def test_one_pairing_waits_at_a_time_and_a_refusal_cools_down(client, monkeypatch):
    from _blackbox_loader import load_blackbox
    gate = load_blackbox("dashboard.session_gate")
    clock = [1000.0]
    monkeypatch.setattr(gate, "_now", lambda: clock[0])
    first = client.post("/api/browser-pair")
    assert first.status_code == 200 and client.post("/api/browser-pair").status_code == 429
    client.post("/api/browser-pair/confirm", json={"id": first.json()["id"]})   # NOT_SHOWN: closed unconfirmed
    gate_pairings_expire(monkeypatch)
    assert client.post("/api/browser-pair").status_code == 429                  # cooling down
    clock[0] += gate.COOL_DOWN_SECONDS + 1
    assert client.post("/api/browser-pair").status_code == 200


def gate_pairings_expire(monkeypatch):
    """Every held pairing reads as gone (expired), as after the approvals store's window."""
    from _blackbox_loader import load_blackbox
    approvals = load_blackbox("approvals")
    monkeypatch.setattr(approvals.STORE, "state", lambda _held_id: approvals.GONE)


def test_only_the_process_that_asked_can_confirm_or_claim(client, monkeypatch):
    from _blackbox_loader import load_blackbox
    held = client.post("/api/browser-pair").json()
    load_blackbox("approvals").STORE.approve_confirmed(held["id"])           # the person confirmed in a terminal
    _as(monkeypatch, _asker(4410, "/usr/bin/python3"))                          # another program tries to take it
    assert client.post("/api/browser-pair/claim", json={"id": held["id"]}).status_code == 403
    assert client.post("/api/browser-pair/confirm", json={"id": held["id"]}).status_code == 404
    _as(monkeypatch, _browser())
    assert client.post("/api/browser-pair/claim", json={"id": held["id"]}).status_code == 200


# -- review of 7388e6377b (HIGH): a FAKE browser paired ------------------------------------------
# A binary an agent built and NAMED firefox (…/Firefox.app/Contents/MacOS/firefox, or just …/firefox),
# started detached, was a "browser": the name and path were the whole check. And WebKit's network
# process serves every app's web view, an agent's own included. A browser is now judged by what an
# agent can not make: the running code's signature (macOS) or a root-only system install (Linux), and
# WebKit only for the app the system holds responsible for it.


#: WHY a gate: on macOS, a copied program started from an incomplete, unsigned bundle makes the system
#: assess that bundle, and the person at the Mac is shown "'Firefox' is damaged and can't be opened. Move
#: to Trash?" on every run. That case runs on the test Macs only (BLACKBOX_LIVE_PROBES=1, like the other
#: probes a person would see); the bare firefox proves the same refusal everywhere, and Linux keeps both.
BUNDLE_ON_A_PERSONS_MAC = pytest.mark.skipif(sys.platform == "darwin" and os.environ.get("BLACKBOX_LIVE_PROBES") != "1",
                                             reason="starts a program inside an unsigned .app: macOS shows the person a dialog; "
                                                    "test Macs only (BLACKBOX_LIVE_PROBES=1)")


@pytest.mark.skipif(not (sys.platform == "darwin" or sys.platform.startswith("linux")), reason="macOS's and Linux's own checks")
@pytest.mark.parametrize("where", [pytest.param("Firefox.app/Contents/MacOS/firefox", marks=BUNDLE_ON_A_PERSONS_MAC), "bin/firefox"],
                         ids=["in a browser-named bundle", "a bare firefox"])
def test_a_detached_program_named_like_a_browser_is_not_one(tmp_path, where):
    """No fake: a real process, started detached, running a copy of a system program renamed firefox."""
    import shutil
    import subprocess
    from plugins.blackbox.agent_hooks.observe import asker
    fake = tmp_path / where
    fake.parent.mkdir(parents=True)
    shutil.copy("/bin/sleep", fake)
    process = subprocess.Popen([str(fake), "30"], start_new_session=True)
    try:
        assert asker.signer_of(process.pid) == ""
    finally:
        process.kill()
        process.wait(timeout=10)


@pytest.mark.parametrize("responsible,expected", [("", ""), ("WebKit", ""), ("Safari", "Safari")],
                         ids=["an agent's own web view", "a web view answering for itself", "Safari's web view"])
def test_webkits_network_process_counts_only_for_the_browser_it_serves(monkeypatch, responsible, expected):
    from plugins.blackbox.agent_hooks.observe import asker
    signers = {700: "WebKit", 701: responsible}
    monkeypatch.setattr(asker.platform, "browser_signer", lambda pid: signers.get(pid, ""))
    monkeypatch.setattr(asker.platform, "responsible_pid", lambda pid: 701)
    assert asker.signer_of(700) == expected


def test_the_prompt_names_the_signer_not_the_file_name():
    asker = _asker(812, "/tmp/x/firefox", signer="Firefox")
    assert asker.label == "Firefox (pid 812)" and not _asker(813, "/tmp/x/firefox").may_pair


@pytest.mark.skipif(not (sys.platform == "darwin" or sys.platform.startswith("linux")), reason="the connection-owner lookup is macOS's and Linux's")
def test_a_real_connection_names_the_process_that_holds_it(tmp_path, monkeypatch):
    """No fake: the kernel says a real child process holds a real loopback connection, and it may not pair. On
    Linux the lookup reads only that process's real /proc entry (CI, PR #75: on GitHub's runner a related
    process of the same user can not be read, so the whole host rightly answers could-not-tell; the rule for
    those is proven in test_blackbox_linux_sender_fast_path). WHY a child holds the client end, not this process:
    the Linux lookup never names the process it runs in, which is the dashboard's (A1)."""
    import functools
    import os
    import socket
    import subprocess
    from plugins.blackbox.agent_hooks import who_asks
    from plugins.blackbox.agent_hooks.observe import asker as asker_module
    server = socket.create_server(("127.0.0.1", 0))
    client = socket.create_connection(server.getsockname())
    accepted, _address = server.accept()
    ports = (client.getsockname()[1], server.getsockname()[1])
    holder = subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"], stdin=subprocess.PIPE, pass_fds=[client.fileno()])
    client.close()   # only the child holds the client end now
    try:
        if sys.platform.startswith("linux"):
            from plugins.blackbox.agent_hooks.observe.platform.linux import connections
            from tests.plugins.test_blackbox_linux_sender_fast_path import own_view
            view = own_view(tmp_path / "proc", holder.pid)
            monkeypatch.setattr(asker_module.platform, "connection_owner",
                                functools.partial(connections.connection_owner, proc_root=view))
        asker = who_asks(*ports)
        assert asker.pid == holder.pid and not asker.browser and not asker.may_pair
        assert f"(pid {holder.pid})" in asker.label
    finally:
        holder.communicate(b"", timeout=30)
        accepted.close()
        server.close()


# -- review of 313eec5957 (HIGH regression): the sandbox broker lost its token -------------------
# The sandbox's broker client (shields/files/sandbox/packages/client.py) took its token from /api/session,
# now gets "", and every POST to …/brew, /install and the brokered actions was the boundary's 403: brew,
# npm, pip, cargo, gem, uv, open and osascript inside the sandbox all failed. Their handlers decide the
# permission per asking agent (permissions.broker_decision: allowed, held for the person, or refused), so
# they pass the boundary without the token; a web page is still refused by Origin.

BROKER_WRITES = ["brew", "install", "open-link", "open-app", "applescript"]


@pytest.mark.parametrize("endpoint", BROKER_WRITES)
def test_the_sandbox_broker_reaches_its_handlers_without_the_token(bare_client, endpoint):
    answer = bare_client.post(f"/api/shields/file-shield/api/{endpoint}", json={"argv": ["--version"], "pid": 1},
                              headers={"X-Blackbox-Token": ""})   # what the client sends now
    assert answer.json().get("error") != "missing or invalid session token", answer.text[:300]


@pytest.mark.parametrize("endpoint", BROKER_WRITES)
def test_a_web_page_still_can_not_reach_the_broker(bare_client, endpoint):
    answer = bare_client.post(f"/api/shields/file-shield/api/{endpoint}", json={"argv": ["--version"]},
                              headers={"Origin": "https://attacker.example"})
    assert answer.status_code == 403 and answer.json().get("error") == "forbidden origin"


# -- review of 7388e6377b (MEDIUM): an asker the broker can not name took the GLOBAL mode ----------
# permissions.broker_decision decided an unnamed asker (agent "") by the everywhere rule, so a detached
# helper escaped a stricter per-agent rule. An unnamed asker now gets the most protective mode any agent
# gets (LES-159), and a named one its own.


def _settings(*rules):
    from plugins.blackbox.shields.files.sandbox.permissions import model
    return model.Settings(rules=tuple(model.Rule(permission, model.Mode(mode), model.Scope(agent=agent)) for permission, mode, agent in rules))


@pytest.mark.parametrize("rules,unnamed", [
    ((("homebrew", "allow", ""), ("homebrew", "block", "claude-code")), "block"),
    ((("homebrew", "allow", ""), ("homebrew", "ask", "codex")), "ask"),
    ((("homebrew", "allow", ""),), "allow"),
], ids=["a stricter agent rule blocks", "a stricter agent rule asks", "all allowed stays allowed"])
def test_an_unnamed_asker_gets_the_strictest_mode_any_agent_gets(rules, unnamed):
    from plugins.blackbox.shields.files.sandbox.permissions import catalogue
    settings = _settings(*rules)
    assert settings.strictest_mode(catalogue.BY_ID["homebrew"]).value == unnamed
    assert settings.mode(catalogue.BY_ID["homebrew"], "gemini-cli").value == "allow"   # a named agent: its own rule


def test_the_broker_refuses_an_unnamed_asker_a_stricter_agent_rule_blocks(monkeypatch):
    from plugins.blackbox.shields.files.sandbox import permissions
    monkeypatch.setattr(permissions, "current", lambda: _settings(("homebrew", "allow", ""), ("homebrew", "block", "claude-code")))
    assert permissions.broker_decision("homebrew", "", "", "", "brew install tree") == permissions.REFUSED
    assert permissions.broker_decision("homebrew", "codex", "", "", "brew install tree") == permissions.ALLOWED


def test_a_restarted_dashboard_refuses_the_change_token_of_the_one_before(bare_client, tmp_path, monkeypatch):
    """A page that kept the old token is refused (then fetches the new one, as the browser test proves):
    each start mints its own token, and the old one is never accepted again."""
    from fastapi.testclient import TestClient
    from _blackbox_loader import load_blackbox
    gate = load_blackbox("dashboard.session_gate")
    monkeypatch.setattr(gate, "paired_browser", lambda _request: True)
    _as(monkeypatch, _browser())   # held by a browser no agent started (X2)
    old = bare_client.get("/api/session").json()["token"]
    restarted = TestClient(load_blackbox("dashboard.server").create_app(), base_url="http://127.0.0.1:9700")
    new = restarted.get("/api/session").json()["token"]
    assert old and new and old != new
    assert restarted.post("/api/settings", json={"mode": "audit"}, headers={"X-Blackbox-Token": old}).status_code == 403


# -- G2.3 (review of 1c31786fa3): a REAL signed browser in automation mode paired ---------------------
# `open -na 'Google Chrome' --args --remote-debugging-port=9222 --headless=new http://127.0.0.1:9700/`: a real,
# signed browser that an agent drives over DevTools (or Marionette, Playwright's pipe) can click the card.
# A browser whose process tree runs with an automation flag or an injection variable may not pair.


def _scenario(monkeypatch, argv_of, variables_of, scope=""):
    """The asker module's platform answering for a Chrome helper (pid 812) under the Chrome main process (pid 800);
    *scope* the agent sandbox scope pid 812 runs in ("" none, None unreadable)."""
    from plugins.blackbox.agent_hooks.observe import asker
    from plugins.blackbox.agent_hooks import observe
    monkeypatch.setattr(asker.platform, "agent_scope", lambda pid: scope, raising=False)
    monkeypatch.setattr(asker.platform, "connection_owner", lambda client, server: 812)
    monkeypatch.setattr(asker.platform, "process_path", lambda pid: CHROME)
    monkeypatch.setattr(asker.platform, "browser_signer", lambda pid: "Google Chrome")
    monkeypatch.setattr(asker.platform, "responsible_pid", lambda pid: 800)
    monkeypatch.setattr(asker.platform, "process_argv", lambda pid: argv_of.get(pid, []))
    monkeypatch.setattr(asker.platform, "process_variable", lambda pid, name: variables_of.get((pid, name), ""))
    monkeypatch.setattr(observe, "ancestry", lambda pid: {812: observe.Proc(812, 800, 0.0, " ".join(argv_of.get(812, []))),
                                                           800: observe.Proc(800, 1, 0.0, " ".join(argv_of.get(800, [])))})
    return asker.who_asks(50000, 9700)


MAIN = ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"]


@pytest.mark.parametrize("flag", ["--remote-debugging-port=9222", "--headless=new", "--enable-automation", "--remote-debugging-pipe",
                                  "--marionette", "-juggler-pipe"])
def test_a_browser_in_automation_mode_may_not_pair(monkeypatch, flag):
    asker = _scenario(monkeypatch, {800: [*MAIN, flag, "http://127.0.0.1:9700/"], 812: [CHROME, "--type=utility"]}, {})
    assert not asker.may_pair and "automation" in asker.why_not


@pytest.mark.parametrize("name", ["MOZ_MARIONETTE", "LD_PRELOAD", "LD_AUDIT", "DYLD_INSERT_LIBRARIES"])
def test_a_browser_run_with_an_automation_or_injection_variable_may_not_pair(monkeypatch, name):
    asker = _scenario(monkeypatch, {800: MAIN, 812: [CHROME, "--type=utility"]}, {(800, name): "1"})
    assert not asker.may_pair and name in asker.why_not


def test_the_persons_own_browser_may_pair(monkeypatch):   # control
    asker = _scenario(monkeypatch, {800: [*MAIN, "--restore-last-session"], 812: [CHROME, "--type=utility"]}, {})
    assert asker.may_pair, asker.why_not


# -- review of af9d1e6339: extensions, a prepared profile, and the person's own preload --------------


@pytest.mark.parametrize("flag", ["--load-extension=/tmp/agent-ext", "--disable-extensions-except=/tmp/agent-ext"])
def test_a_browser_launched_with_an_agents_extension_may_not_pair(monkeypatch, flag):
    asker = _scenario(monkeypatch, {800: [*MAIN, flag], 812: [CHROME, "--type=utility"]}, {})
    assert not asker.may_pair and "automation" in asker.why_not


@pytest.mark.parametrize("profile", [["--user-data-dir=/tmp/agent-profile"], ["--user-data-dir", "/tmp/agent-profile"],
                                     ["-profile", "/tmp/agent-profile"]], ids=["=", "separate word", "firefox -profile"])
def test_a_browser_on_a_profile_the_agent_prepared_may_not_pair(monkeypatch, profile):
    asker = _scenario(monkeypatch, {800: [*MAIN, *profile], 812: [CHROME, "--type=utility"]}, {})
    assert not asker.may_pair and "profile" in asker.why_not


def test_a_browser_on_its_own_profile_folder_may_pair(monkeypatch):   # control: the root, a profile picked by name
    import os
    own = os.path.expanduser("~/Library/Application Support/Google/Chrome")
    asker = _scenario(monkeypatch, {800: [*MAIN, f"--user-data-dir={own}", "--profile-directory=Profile 2"],
                                    812: [CHROME, "--type=utility"]}, {})
    assert asker.may_pair, asker.why_not


def test_a_preload_the_persons_login_session_set_does_not_refuse(monkeypatch):
    """gtk3-nocsd, mangohud: an LD_PRELOAD every program of the person's session carries."""
    from plugins.blackbox.agent_hooks.observe import asker as asker_module
    monkeypatch.setattr(asker_module.os, "getsid", lambda pid: 1)
    asker = _scenario(monkeypatch, {800: MAIN, 812: [CHROME, "--type=utility"]},
                      {(800, "LD_PRELOAD"): "libgtk3-nocsd.so.0", (1, "LD_PRELOAD"): "libgtk3-nocsd.so.0"})
    assert asker.may_pair, asker.why_not


def test_a_preload_added_below_the_login_session_refuses(monkeypatch):
    from plugins.blackbox.agent_hooks.observe import asker as asker_module
    monkeypatch.setattr(asker_module.os, "getsid", lambda pid: 1)
    asker = _scenario(monkeypatch, {800: MAIN, 812: [CHROME, "--type=utility"]},
                      {(800, "LD_PRELOAD"): "/tmp/agent.so", (1, "LD_PRELOAD"): "libgtk3-nocsd.so.0"})
    assert not asker.may_pair and "LD_PRELOAD" in asker.why_not



# -- review of 4910c1aa14, the last flag round: a profile is EXACTLY the browser's own; the scope ------------


def test_a_profile_folder_the_agent_made_inside_the_browsers_folder_may_not_pair(monkeypatch):
    import os
    made = os.path.expanduser("~/Library/Application Support/Google/Chrome/AgentMade")
    asker = _scenario(monkeypatch, {800: [*MAIN, f"--user-data-dir={made}"], 812: [CHROME, "--type=utility"]}, {})
    assert not asker.may_pair and "profile" in asker.why_not


def _firefox(tmp_path_home, ini_lines):
    root = tmp_path_home / ".mozilla" / "firefox"
    (root / "abc.default").mkdir(parents=True)
    (root / "profiles.ini").write_text("\n".join(ini_lines) + "\n", encoding="utf-8")
    return root


@pytest.fixture
def ff_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    return tmp_path


FF = ["/usr/lib/firefox/firefox"]


def test_firefox_on_its_own_profile_may_pair(monkeypatch, ff_home):   # control: -profile and -P of a listed profile
    root = _firefox(ff_home, ["[Profile0]", "Name=default", "IsRelative=1", "Path=abc.default"])
    for argv in ([*FF, "-profile", str(root / "abc.default")], [*FF, "-P", "default"], [*FF, "-P"]):
        asker = _scenario(monkeypatch, {800: argv, 812: [CHROME, "--type=utility"]}, {})
        assert asker.may_pair, (argv, asker.why_not)


@pytest.mark.parametrize("argv", [["-profile", "/tmp/agent-profile"], ["-P", "agentprof"], ["-P", "nosuch"],
                                  ["-profile", "@ROOT@/abc.default/nested"]],
                         ids=["-profile elsewhere", "-P to a folder elsewhere", "-P unknown", "-profile nested"])
def test_firefox_on_a_profile_the_agent_named_may_not_pair(monkeypatch, ff_home, argv):
    root = _firefox(ff_home, ["[Profile0]", "Name=default", "IsRelative=1", "Path=abc.default",
                              "[Profile1]", "Name=agentprof", "IsRelative=0", "Path=/tmp/agent-profile"])
    argv = [word.replace("@ROOT@", str(root)) for word in argv]
    asker = _scenario(monkeypatch, {800: [*FF, *argv], 812: [CHROME, "--type=utility"]}, {})
    assert not asker.may_pair and "profile" in asker.why_not


def test_a_browser_in_an_agents_sandbox_scope_may_not_pair(monkeypatch):
    """agent_scope (1868dbf87c): a browser an agent started detached (setsid, nohup) keeps the agent's scope."""
    asker = _scenario(monkeypatch, {800: MAIN, 812: [CHROME, "--type=utility"]}, {}, scope="blackbox-agent-0a1b2c-7.scope")
    assert not asker.may_pair and "sandbox" in asker.why_not


def test_a_browser_whose_scope_can_not_be_read_may_not_pair(monkeypatch):   # LES-159: unknown is the protective branch
    asker = _scenario(monkeypatch, {800: MAIN, 812: [CHROME, "--type=utility"]}, {}, scope=None)
    assert not asker.may_pair


def test_where_no_scope_exists_the_seam_says_so_and_the_browser_pairs(monkeypatch):   # LES-160
    from plugins.blackbox.agent_hooks.observe import platform
    if platform.__name__ and __import__("sys").platform.startswith("linux"):
        pytest.skip("Linux reads the scope (the Linux test)")
    assert platform.agent_scope(1).startswith("not-supported")
    asker = _scenario(monkeypatch, {800: MAIN, 812: [CHROME, "--type=utility"]}, {}, scope=platform.agent_scope(1))
    assert asker.may_pair, asker.why_not


# X2 (review of the W1 read gate, 2026-12-22): /api/session gave the token to ANY connection carrying a paired
# cookie, without the asker check the pairing route makes, so a process an agent started that got hold of the
# cookie (a copied cookie store, a driven browser profile) read the token and with it every finding.
def _paired_cookie(client):
    from _blackbox_loader import load_blackbox
    gate = load_blackbox("dashboard.session_gate")
    client.cookies.set(gate.BROWSER_COOKIE, gate._pair_new_browser())


@pytest.mark.parametrize("spec", [
    (812, CHROME, "claude-code", True),       # the paired browser's profile, driven by an agent
    (4410, "/usr/bin/curl", "", True),        # a program holding the copied cookie
    (812, CHROME, "", False),                 # a browser whose parents could not be read
], ids=["browser an agent started", "not a browser", "ancestry unreadable"])
def test_a_paired_cookie_gives_no_token_to_an_asker_that_may_not_pair(bare_client, monkeypatch, spec):
    _paired_cookie(bare_client)
    _as(monkeypatch, _asker(*spec))
    assert bare_client.get("/api/session").json() == {"token": "", "pair": "needed"}


def test_a_paired_cookie_in_a_browser_no_agent_started_gets_the_token(bare_client, monkeypatch):
    _paired_cookie(bare_client)
    _as(monkeypatch, _browser())
    assert bare_client.get("/api/session").json()["token"]


def test_the_asker_records_its_processs_start_time_in_the_lookup_that_found_it(monkeypatch):
    """The security review, AO3 (Low): a check that pins the asking process by its start time holds the start time read
    as the connection's owner was found, never one read later, when the pid may hold another process."""
    from plugins.blackbox.agent_hooks.observe import asker
    reads = []
    monkeypatch.setattr(asker, "_create_time", lambda pid: reads.append(pid) or 1_700_000_000.5)
    found = _scenario(monkeypatch, {800: MAIN, 812: [CHROME, "--type=utility"]}, {})
    assert found.started == 1_700_000_000.5 and reads[0] == 812
