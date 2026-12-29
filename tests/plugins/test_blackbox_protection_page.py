"""The Protection page over HTTP: the tamper counts, the protection log's check and the watch rules.

Contracts (2026-11-24): ``GET /api/protection`` shows each refused tamper attempt counted, the log's
check and every watch rule with its hits; adding and blocking a rule need the session token and
apply at once; taking a blocking rule off or back to watch through ``/api/settings`` is held for
the person (428) and nothing changes; a finding that names a package or host is turned into a
pre-filled rule; the page and its script are served. A page that was refused the read (a browser not paired yet) says to
sign in and claims nothing: it once called a whole log "Damaged", with 0 entries and every count at 0 (BB-240).
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from _dashboard_token import NO_TOKEN, dashboard_client

from plugins.blackbox import audit, guard
from plugins.blackbox.dashboard import server
from plugins.blackbox.kernel import threat_ids

SELF = {"identifier": threat_ids.fileaccess_identifier("terminal", threat_ids.SELF_PROTECTION),
        "matched": threat_ids.SELF_PROTECTION, "severity": "critical", "title": "Blackbox's own settings"}


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "blackbox"))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes"))
    (tmp_path / "hermes").mkdir()


def _post(client, path, body):
    token = client.get("/api/session").json()["token"]
    return client.post(path, json=body, headers={"X-Blackbox-Token": token})


def _rule(client, value):
    return next(r for r in client.get("/api/protection").json()["rules"] if r["value"] == value)


def test_the_page_shows_tamper_counts_the_log_check_and_the_watch_rules():
    audit.record_for("codex", event="pre_tool_call", findings=[SELF], detail={"blocked": [SELF["identifier"]]})
    with dashboard_client(server.create_app(), base_url="http://127.0.0.1:9700") as client:
        assert client.post("/api/protection/watch", json={"kind": "package", "value": "npm:left-pad"},
                           headers=NO_TOKEN).status_code in (401, 403)
        assert _post(client, "/api/protection/watch", {"kind": "package", "value": "npm:left-pad"}).json()["ok"]
        assert _post(client, "/api/protection/watch", {"kind": "host", "value": "not a host"}).status_code == 400
        guard.tool_call_verdict("terminal", {"command": "npm install left-pad"}, agent="cursor")
        answer = client.get("/api/protection").json()
        assert answer["tamper"]["self-protection"]["count"] == 1 and answer["tamper"]["self-protection"]["last_agent"] == "codex"
        assert (answer["log"]["state"], answer["log"]["seq"]) == ("ok", 1)
        assert [(r["value"], r["state"], r["hits"]) for r in answer["rules"]] == [("npm:left-pad", "watch", 1)]
        assert client.get("/protection").status_code == 200 and client.get("/protection.js").status_code == 200


def test_blocking_applies_at_once_and_stopping_a_block_waits_for_the_person():
    with dashboard_client(server.create_app(), base_url="http://127.0.0.1:9700") as client:
        _post(client, "/api/protection/watch", {"kind": "host", "value": "files.example.top"})
        rule = _rule(client, "files.example.top")
        assert _post(client, "/api/protection/watch/promote", {"rule_id": rule["rule_id"]}).json()["ok"]
        assert _rule(client, "files.example.top")["state"] == "enforce"
        back = {"watch_rules": {"rules": [{"kind": "host", "value": "files.example.top", "state": "watch"}]}}
        assert _post(client, "/api/settings", back).status_code == 428          # held for the person
        assert _post(client, "/api/settings", {"watch_rules": {"rules": []}}).status_code == 428
        assert _rule(client, "files.example.top")["state"] == "enforce"


def test_a_finding_is_turned_into_a_prefilled_rule():
    finding = {"identifier": "dependency:npm:left-pad", "title": "Malicious package left-pad",
               "fields": {"ecosystem": "npm", "package_name": "left-pad"}}
    with dashboard_client(server.create_app(), base_url="http://127.0.0.1:9700") as client:
        assert _post(client, "/api/protection/watch/suggest", {"finding": finding}).json()["suggestion"]["value"] == "npm:left-pad"
        assert _post(client, "/api/protection/watch/suggest", {"finding": {"matched": "hello"}}).json() == {"suggestion": None}


def _drawn(tmp_path, status: int, answer: object) -> dict[str, str]:
    """What the page's own script writes in each card when ``GET /api/protection`` answers *status* and *answer*."""
    here = Path(__file__).resolve()
    script = here.parents[2] / "plugins" / "blackbox" / "dashboard" / "static" / "protection.js"
    cards = ["pr-tamper", "pr-log", "pr-rules"]
    fixture = tmp_path / "protection.json"
    fixture.write_text(json.dumps({"scripts": [str(script)], "answers": [], "sequence": {"/api/protection": [[status, answer]]},
                                   "elements": [["form", "pr-add"], *(["div", card] for card in cards)], "show": cards}), encoding="utf-8")
    done = subprocess.run(["node", str(here.with_name("agent_views_render.mjs")), str(fixture)], capture_output=True, text=True,
                          timeout=60, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    drawn = json.loads(done.stdout)
    assert drawn["errors"] == [], drawn["errors"]
    return {card: drawn["shown"][card]["text"] for card in cards}


@pytest.mark.skipif(shutil.which("node") is None, reason="node runs the page's own code")
def test_an_unpaired_browser_is_told_to_sign_in_and_nothing_about_the_log(tmp_path):
    audit.record_for("codex", event="pre_tool_call", findings=[SELF], detail={"blocked": [SELF["identifier"]]})
    with dashboard_client(server.create_app(), base_url="http://127.0.0.1:9700") as client:
        refused, whole = client.get("/api/protection", headers=NO_TOKEN), client.get("/api/protection")
    assert refused.status_code in (401, 403)
    shown = _drawn(tmp_path, refused.status_code, refused.json())
    assert "Sign in to see the log" in shown["pr-log"]
    assert all("Sign in" in text for text in shown.values()), shown
    for claim in ("Damaged", "0", "No watch rules", "Nothing refused"):
        assert not any(claim in text for text in shown.values()), (claim, shown)
    paired = _drawn(tmp_path, whole.status_code, whole.json())
    assert "Whole" in paired["pr-log"] and "1 entry" in paired["pr-log"]


@pytest.mark.skipif(shutil.which("node") is None, reason="node runs the page's own code")
def test_only_a_log_the_engine_found_damaged_is_called_damaged(tmp_path):
    broken = {"tamper": {}, "log": {"state": "broken", "seq": 3, "hash": "", "first_bad": 2}, "rules": []}
    assert "Damaged" in _drawn(tmp_path, 200, broken)["pr-log"]
    failed = _drawn(tmp_path, 500, {"detail": "Internal Server Error"})
    assert "Damaged" not in failed["pr-log"] and "could not read the log" in failed["pr-log"]
