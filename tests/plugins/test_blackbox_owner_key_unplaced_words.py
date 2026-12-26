"""What a person is told when Blackbox refuses the owner key because it could not read which program started the caller
(BB-233).

A program of the person's own, started directly over SSH (``ssh host 'exec python3 program.py'``), is refused, and a
HIGH finding is written: an agent holding the key could cause the same "could not tell" on purpose. Both stay. The words
did not say it: the error read "this route needs a credential" to a program that had sent the right one, and the
finding and its notification named neither the reason nor what to do. Contracts: the error, in both clients, and the
finding, as stored and read back, give the reason and the way round; a caller with no key is told what it was before.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from _v1_app import build_v1

from plugins.blackbox import audit
from plugins.blackbox.dashboard.v1_routes import scope
from plugins.blackbox.notify import wording

SDK = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "sdk"
if str(SDK / "python") not in sys.path:
    sys.path.insert(0, str(SDK / "python"))
from blackbox import errors

TS_ERRORS = SDK / "typescript" / "dist" / "errors.js"
READ, CHANGE = "/api/v1/findings", "/api/v1/agents/rescan"
REASON = "Blackbox could not read which program started"
WAY_ROUND = "ssh host 'python3 program.py; exit $?'"

pytestmark = pytest.mark.browser_pairing


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    built = build_v1(tmp_path, monkeypatch)
    built.caller["asker"] = built.asker(pid=4245, program="/usr/bin/python3", signer="", agent="", read=False)
    return built


@pytest.fixture()
def refused(v1):
    return v1.client.get(READ, headers={"X-Blackbox-Token": v1.bearer})


def test_the_refusal_stays_and_says_why_and_what_to_do(v1, refused):
    change = v1.client.post(CHANGE, json={}, headers={"X-Blackbox-Token": v1.bearer})
    for answer in (refused, change):
        error = answer.json()["error"]
        assert (answer.status_code, error["code"]) == (401, "not_authorized")
        assert REASON in error["message"] and WAY_ROUND in error["message"], error["message"]
        assert v1.bearer not in answer.text


def test_a_caller_with_no_key_is_told_it_needs_one(v1):
    error = v1.client.get(READ).json()["error"]
    assert error["code"] == "not_authorized" and "needs a credential" in error["message"] and REASON not in error["message"]


def test_the_python_client_raises_the_engines_own_words(refused):
    raised = errors.from_answer(refused.status_code, refused.json(), base_url="http://127.0.0.1:9700")
    assert isinstance(raised, errors.NotAuthorized)
    assert REASON in str(raised) and WAY_ROUND in str(raised)


@pytest.mark.skipif(shutil.which("node") is None, reason="needs node")
def test_the_typescript_client_throws_the_engines_own_words(refused):
    script = (f"import {{ fromAnswer, NotAuthorized }} from {json.dumps(TS_ERRORS.as_uri())};"
              f"const e = fromAnswer({refused.status_code}, {json.dumps(refused.json())}, 'http://127.0.0.1:9700');"
              "console.log(JSON.stringify([e instanceof NotAuthorized, e.message]));")
    done = subprocess.run(["node", "--input-type=module", "-e", script], capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode == 0, done.stderr
    known, message = json.loads(done.stdout)
    assert known and REASON in message and WAY_ROUND in message


def test_the_help_page_the_error_links_gives_the_way_round(v1):
    page = v1.client.get("/docs/errors/not_authorized").text
    assert "could not read which program started" in page and "stays open" in page


def test_the_stored_finding_is_still_high_and_says_the_same(monkeypatch):
    monkeypatch.setattr(scope, "_last_written", {}, raising=False)
    scope.record_unplaced(pid=4245)
    row = next(each for each in audit.read_findings(limit=20)
               if each.get("identifier") == "blackbox-owner-key-from-unplaced-process")
    assert row["severity"] == "high"
    assert REASON in row["title"] and WAY_ROUND in row["evidence"], row
    notice = wording.finding(row)
    assert "could not read which program started it" in notice.body and "not accept" in notice.body
    assert "dangerous command" not in notice.body and "not stopped" not in notice.body
    assert WAY_ROUND in notice.detail
