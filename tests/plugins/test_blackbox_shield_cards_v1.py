"""The dashboard's shared shield code (static/shields.js) draws the cards, the events window and the Engage button from
the engine's v1 API: drawn in Node (tests/plugins/shield_cards_render.mjs — no browser), every request the page sends
answered LIVE by the real dashboard app's v1 routes on a temp home (``_v1_app.build_v1``). Contracts:

* every shield the v1 list serves gets its banner and card, each card shown only while its shield is on, its links
  the shield's own ``page``; the list is read from ``GET /api/v1/shields``, never ``/api/shields``;
* a shield's recent events and the events window come from ``GET /api/v1/shields/{id}/events``: each event's time
  and each timeline step's time are its v1 ``at``; the community-sandbox mark is gone (DEC-325: v1 never serves
  sandbox test events), so no event is tagged SANDBOX even when a payload carries the old mark;
* a finding elsewhere on the page is matched to its shield's event by its time — v1's ``at``, or the ``ts`` of the
  findings rows the page still hands in;
* Engage switches the shield on through ``POST /api/v1/shields/{id}/settings`` (only the switch), says it is engaged
  and draws its card; a failed switch says so and frees the button; nothing posts ``/api/settings``.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import threading
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1

REPO = Path(__file__).resolve().parents[2]
STATIC = REPO / "plugins" / "blackbox" / "dashboard" / "static"
SCRIPT, INDEX = STATIC / "shields.js", STATIC / "index.html"
RENDER = Path(__file__).with_name("shield_cards_render.mjs")
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="node draws the shield cards")

#: Two claimed events of one rule, minutes apart, each with its own logo: a finding is matched by time, not by rule.
AT_EARLY, AT_LATE = 1_760_000_000.0, 1_760_000_300.0
LOGO_EARLY, LOGO_LATE = "/shields/trader/early.svg", "/shields/trader/late.svg"
RULE = "secret:seed-phrase"   # a finding kind Trader Shield claims (its card's claims)


def _at(seconds: float) -> str:
    """A time as the page writes it into an attribute (JavaScript's String of the number)."""
    return str(int(seconds)) if seconds == int(seconds) else str(seconds)


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _events(monkeypatch):
    """Trader Shield's report: the later event first (newest first), each with one step before it and its own."""
    contract = load_blackbox("shields.contract")
    session = contract.SessionSummary(id="s1", agent="claude-code", model="model-x", start="", end="", status="", steps=2)

    def event(at, title, logo):
        return contract.ShieldEvent(
            ts=at, identifier=RULE, title=title, severity="high", outcome="blocked", tool="terminal", command="",
            asked="", logo=logo, story="<b>claude-code</b> printed a seed phrase", session=session,
            what_to_do=("Move the funds",), facts=(contract.EventFact("Rule", RULE, True), contract.EventFact("Wallet", "w1")),
            timeline=(contract.TimelineStep(type="tool", ts=at - 5, tool="terminal", label="ls ~"),
                      contract.TimelineStep(type="tool", ts=at, tool="terminal", label="cat seed.txt", this=True)))
    report = [event(AT_LATE, "The later seed phrase", LOGO_LATE), event(AT_EARLY, "The earlier seed phrase", LOGO_EARLY)]
    monkeypatch.setattr(load_blackbox("shields"), "events", lambda shield_id: report if shield_id == "trader" else [])


def _switch_on(v1, shield_id):
    as_plain_program(v1)
    done = v1.client.post(f"/api/v1/shields/{shield_id}/settings", headers={"X-Blackbox-Token": v1.bearer},
                          json={"enabled": True})
    assert done.status_code == 200, done.text


def _shields(v1) -> list[dict]:
    as_plain_program(v1)
    return v1.client.get("/api/v1/shields", headers={"X-Blackbox-Token": v1.bearer}).json()["items"]


def _render(v1, tmp_path, steps, *, alter=None, script=SCRIPT):
    """Draw the page through *steps*; each request is answered by the real app (``alter(request, real)`` answers in its
    place: ``real()`` is the app's answer, asked only when called). Returns the harness's output with ``requests``: every [method, path, body] the page sent."""
    steps_file = tmp_path / "steps.json"
    steps_file.write_text(json.dumps(steps), encoding="utf-8")
    proc = subprocess.Popen([NODE, str(RENDER), str(script), str(INDEX), str(steps_file)], cwd=str(REPO), text=True,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8")
    watchdog = threading.Timer(120, proc.kill)   # a hung harness fails the test instead of the file
    watchdog.start()
    requests, out = [], None
    try:
        for line in proc.stdout:
            if line.startswith("REQ "):
                request = json.loads(line[4:])
                requests.append([request["method"], request["path"], request["body"]])
                answer = alter(request, lambda: _answer(v1, request)) if alter else _answer(v1, request)
                proc.stdin.write(json.dumps(answer) + "\n")
                proc.stdin.flush()
            elif line.startswith("OUT "):
                out = json.loads(line[4:])
                break
    finally:
        watchdog.cancel()
        proc.wait(timeout=30)
    assert out is not None, proc.stderr.read()[-3000:]
    assert out["errors"] == [], out["errors"]
    out["requests"] = requests
    return out


def _answer(v1, request) -> dict:
    """The real app's answer; /api/session is the paired browser's (the change token the v1 client derives from)."""
    if request["path"] == "/api/session":
        return {"status": 200, "body": {"token": v1.token}}
    as_plain_program(v1)
    headers = {name: value for name, value in request["headers"].items() if name.lower() in ("x-blackbox-token", "content-type")}
    answer = v1.client.request(request["method"], request["path"], headers=headers,
                               content=None if request["body"] is None else json.dumps(request["body"]))
    return {"status": answer.status_code, "body": answer.json() if answer.content else None}


def _old_routes(out) -> list:
    """Any read of the old shields routes or post of the old settings route, through any path the page has."""
    sent = [path for _method, path, _body in out["requests"]] + [url for url, _body in out["posted"]]
    return [path for path in sent if "/api/shields" in path.replace("/api/v1/shields", "") or path.endswith("/api/settings")]


def test_every_shield_gets_its_card_and_banner_from_the_v1_list_with_its_own_page(v1, tmp_path, monkeypatch):
    _events(monkeypatch)
    _switch_on(v1, "trader")
    shields = _shields(v1)
    out = _render(v1, tmp_path, [])
    assert ["GET", "/api/v1/shields", None] in out["requests"] and _old_routes(out) == []
    for shield in shields:
        card = out["cards"].split(f'data-shield-card="{shield["id"]}"', 1)[1].split("</section>", 1)[0]
        assert f'href="{shield["page"]}"' in card, shield["id"]                                  # Learn more: its page
        assert (' hidden>' in card.split(">", 1)[0] + ">") is not shield["enabled"], shield["id"]  # only while on
        assert f'data-shield-banner="{shield["id"]}"' in out["banners"], shield["id"]
    trader = next(shield for shield in shields if shield["id"] == "trader")
    assert trader["enabled"] and trader["name"] in out["text"]["cards"]
    assert all(section["title"] in out["text"]["cards"] for section in trader["sections"] if section["title"])


def test_the_card_list_and_the_events_window_read_each_events_v1_time(v1, tmp_path, monkeypatch):
    _events(monkeypatch)
    _switch_on(v1, "trader")
    out = _render(v1, tmp_path, [{"click": ["data-event-at", _at(AT_EARLY)]}])   # the earlier event's row
    assert ["GET", "/api/v1/shields/trader/events", None] in out["requests"] and _old_routes(out) == []
    assert f'data-event-at="{_at(AT_LATE)}"' in out["cards"] and "The later seed phrase" in out["text"]["cards"]
    assert "Jan 1" not in out["text"]["cards"] and "Oct" in out["text"]["cards"]   # shortWhen(at): 2025-10-09, never 1970
    detail = out["overlay"].split('data-window-detail', 1)[1]
    assert "The earlier seed phrase" in detail.split("</h3>", 1)[0]                # the row clicked: same rule, nearest at
    when = detail.split('class="wev-when">', 1)[1].split("</div>", 1)[0]
    assert "1970" not in when and "Oct" in when
    offsets = [cell.split("<", 1)[0] for cell in detail.split('class="off">')[1:]]
    assert offsets == ["+0.0s", "+5.0s"]                                          # each step's own at


def test_no_event_is_tagged_sandbox(v1, tmp_path, monkeypatch):
    """DEC-325: v1 serves no community-sandbox test events; an event carrying the old mark is drawn as any other."""
    _events(monkeypatch)
    _switch_on(v1, "trader")

    def marked(request, real):
        answer = real()
        if request["path"].endswith("/events"):
            answer["body"]["items"] = [{**item, "sandbox": True} for item in answer["body"]["items"]]
        return answer
    out = _render(v1, tmp_path, [{"click": ["data-event-at", _at(AT_LATE)]}], alter=marked)
    assert "The later seed phrase" in out["text"]["cards"]
    assert "SANDBOX" not in out["cards"] and "sb-tag" not in out["cards"] and "SANDBOX" not in out["overlay"]


def test_a_finding_is_matched_to_its_shields_event_by_its_at_or_its_old_ts(v1, tmp_path, monkeypatch):
    _events(monkeypatch)
    _switch_on(v1, "trader")
    name = next(shield["name"] for shield in _shields(v1) if shield["id"] == "trader")
    out = _render(v1, tmp_path, [
        {"call": ["findingMark", {"identifier": RULE, "at": AT_EARLY}, "big"]},
        {"call": ["findingMark", {"identifier": RULE, "ts": AT_LATE}]},            # a findings row as index.html has it
        {"call": ["findingMark", {"identifier": RULE, "at": AT_EARLY + 100}]},     # no event then: the shield's glyph
        {"call": ["findingRows", {"identifier": RULE, "at": AT_LATE}, [["Rule", RULE]]]},
        {"call": ["findingMark", {"identifier": "something:else", "at": AT_LATE}]},
    ])
    early, late, between, rows, unclaimed = out["calls"]
    assert f'src="{LOGO_EARLY}"' in early and "wl big" in early
    assert f'src="{LOGO_LATE}"' in late
    assert "<img" not in between and "wl-mark" in between
    assert rows[0] == ["Protected by", name] and ["Wallet", "w1", False] in rows
    assert all(row[0] != "Rule" for row in rows[1:])                                # a row already shown is not repeated
    assert unclaimed == ""


def _network(v1) -> dict:
    return next(shield for shield in _shields(v1) if shield["id"] == "network-shield")


def test_engage_switches_the_shield_on_through_the_v1_settings_route(v1, tmp_path, monkeypatch):
    _events(monkeypatch)
    shield = _network(v1)
    assert shield["enabled"] is False
    out = _render(v1, tmp_path, [{"click": ["data-shield-engage", "network-shield"]}])
    posts = [[path, body] for method, path, body in out["requests"] if method == "POST"]
    assert posts == [["/api/v1/shields/network-shield/settings", {"values": [], "remove_unreadable": [], "enabled": True}]]
    assert _old_routes(out) == [] and out["posted"] == []
    assert out["toasts"] == [[shield["name"] + " is engaged.", "ok"]]
    assert _network(v1)["enabled"] is True                                          # saved by the real route
    card = out["cards"].split('data-shield-card="network-shield"', 1)[1].split(">", 1)[0]
    assert "hidden" not in card                                                     # its card drawn once it is on
    button = out["banners"].split('data-shield-engage="network-shield"', 1)[1].split("</button>", 1)[0]
    assert "disabled" not in button and "Engaged ✓" in button


def test_a_failed_engage_says_so_and_frees_the_button(v1, tmp_path, monkeypatch):
    _events(monkeypatch)
    name = _network(v1)["name"]

    def refused(request, real):   # the switch fails before the engine saves anything
        if request["method"] == "POST":
            return {"status": 500, "body": {"error": {"code": "internal", "message": "no"}}}
        return real()
    out = _render(v1, tmp_path, [{"click": ["data-shield-engage", "network-shield"]}], alter=refused)
    assert out["toasts"] == [[f"Couldn't engage {name}.", "err"]] and out["posted"] == []
    button = out["banners"].split('data-shield-engage="network-shield"', 1)[1].split("</button>", 1)[0]
    assert "disabled" not in button and f"Engage {name}" in button
    assert _network(v1)["enabled"] is False


def test_engage_refused_by_the_read_only_view_says_changes_are_off_here(v1, tmp_path, monkeypatch):
    """Review FOLLOW: Engage lost the read-only view's words; a refusal there said only "Couldn't engage X."."""
    _events(monkeypatch)
    name = _network(v1)["name"]

    def read_only(request, real):   # the read-only view refuses every change
        if request["method"] == "POST":
            return {"status": 403, "body": {"error": {"code": "read_only_view", "message": "this view changes nothing"}}}
        return real()
    out = _render(v1, tmp_path, [{"click": ["data-shield-engage", "network-shield"]}], alter=read_only)
    [(text, kind)] = out["toasts"]
    assert kind == "err" and text.startswith("Changes are switched off in this view") and name not in text
    button = out["banners"].split('data-shield-engage="network-shield"', 1)[1].split("</button>", 1)[0]
    assert "disabled" not in button and f"Engage {name}" in button


def test_a_page_link_that_is_not_a_local_path_is_never_drawn(v1, tmp_path, monkeypatch):
    """Review of ee49544983: the server serves a shield's page only as a plain local path; the page checks it too, as
    it checks a logo, so a page link that points elsewhere never becomes a link."""
    _events(monkeypatch)
    _switch_on(v1, "trader")
    elsewhere = ["https://elsewhere.example/x", "javascript:alert(1)", "//elsewhere.example/x", "/shields/../../x"]

    def off_site(request, real):
        answer = real()
        if request["path"].startswith("/api/v1/shields") and "/events" not in request["path"] and answer["status"] == 200:
            for n, item in enumerate(answer["body"].get("items", [])):
                item["page"] = elsewhere[n % len(elsewhere)]
        return answer

    out = _render(v1, tmp_path, [], alter=off_site)
    drawn = out["cards"] + out["banners"]
    assert "Learn more" not in out["text"]["cards"] and not any(link in drawn for link in elsewhere)
