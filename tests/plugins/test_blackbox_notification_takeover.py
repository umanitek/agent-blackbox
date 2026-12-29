"""Showing Blackbox's notices in its place, and marking them shown, wait for the person (security sweep item 6).

A program that held the delivery lease kept the plugin's own notifier silent, and one that moved the delivered cursor
to the top made every notice "already shown": any program with the owner's token could hide every security notice, and
nobody was asked. Contracts, on the real app and the real ``notify`` and ``approvals`` packages, for v1 and the old
``/api/notifications/*`` routes alike (one engine function, one judge, one store):

* a lease claim from a program the person did not confirm is held (428): the holder is unchanged and the plugin's own
  notifier still shows what comes;
* once confirmed, THAT process (pid, start time and program) claims and renews without asking again; another process is
  held whatever holder name it gives, and so is a later process with the same pid;
* the companion app the person paired (its certificate holds the pin) is not asked twice, and its signature is not read
  again at every renewal;
* giving the lease up applies at once for anybody: Blackbox then tells more, not less;
* the cursor passes notices nobody has shown only for a process that may show them; with nothing unshown it applies;
* a program that can not be told apart from others is refused both (403 ``caller_unverified``), never held.
"""

from __future__ import annotations

import time

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import build_v1

V1, OLD = "/api/v1/notifications/", "/api/notifications/"
APP, OTHER = (5001, 1000.0, "/opt/companion/companion"), (6002, 2000.0, "/usr/bin/python3")


@pytest.fixture()
def app(tmp_path, monkeypatch):
    built = build_v1(tmp_path, monkeypatch)
    monkeypatch.setattr(load_blackbox("dashboard.session_gate"), "asker_of", lambda _request: built.caller["asker"])
    notify = load_blackbox("notify")
    built.notify, built.shown = notify, []
    monkeypatch.setattr(notify.platform, "send", lambda *args: built.shown.append(args) or notify.Delivery("delivered", ""))
    built.store = load_blackbox("approvals").Approvals()          # nothing held or confirmed by another test
    monkeypatch.setattr(load_blackbox("approvals"), "STORE", built.store)
    monkeypatch.setattr(load_blackbox("notify.deliver"), "_allowed", [])
    notify.feed.reset()
    notify.claim("", 0)
    notify.feed.set_delivers_here(True)
    yield built
    notify.feed.reset()
    notify.claim("", 0)


def _post(app, base, path, body, process=APP):
    pid, started, program = process
    app.caller["asker"] = app.asker(pid=pid, program=program, signer="", agent="", read=True, started=started)
    return app.client.post(base + path, json=body, headers={"X-Blackbox-Token": app.bearer if base == V1 else app.token})


def _lease(app, base=V1, process=APP, holder="companion", seconds=30):
    return _post(app, base, "lease", {"holder": holder, "seconds": seconds}, process)


def _delivered(app, seq, base=V1, process=APP):
    return _post(app, base, "delivered", {"seq": seq}, process)


def _publish(app, name="x"):
    return app.notify.feed.publish(app.notify.Notice(id=f"finding:{name}", ts=time.time(), category="security", kind="stopped",
                                                     level="critical", title="Blackbox stopped Codex", body="b"))


def _confirm(app, answer):
    assert answer.status_code == 428, answer.text
    assert app.store.approve_confirmed(answer.json()["approval"]["id"])


def _pump(app):
    return app.notify.PUMP.deliver(time.time(), app.notify.read_policy())


@pytest.mark.parametrize("base", [V1, OLD])
def test_taking_the_notices_over_is_held_and_the_plugins_notifier_goes_on(app, base):
    held = _lease(app, base)
    assert held.status_code == 428 and "notif" in " ".join(held.json()["approval"]["reasons"]), held.text
    assert app.notify.holder() == ""
    _publish(app)
    assert _pump(app) == 1 and len(app.shown) == 1


@pytest.mark.parametrize("base", [V1, OLD])
def test_the_confirmed_process_claims_and_renews_and_no_other_does(app, base):
    _confirm(app, _lease(app, base))
    assert _lease(app, base).status_code == 200 and app.notify.holder() == "companion"
    assert _lease(app, base, seconds=60).status_code == 200                      # a renewal, other seconds
    assert _lease(app, V1 if base == OLD else OLD).status_code == 200              # the other door, the same decision
    for process in (OTHER, (APP[0], 9999.0, APP[2]), (APP[0], APP[1], OTHER[2])):   # another, a reused pid, another program
        assert _lease(app, base, process).status_code == 428, process                  # under the confirmed holder's name


def test_an_approval_for_one_process_is_not_anothers(app):
    _confirm(app, _lease(app))
    assert _lease(app, process=OTHER).status_code == 428
    assert app.notify.holder() == ""


def test_giving_the_lease_up_applies_at_once_for_anybody(app):
    _confirm(app, _lease(app))
    assert _lease(app).status_code == 200
    given_up = _lease(app, process=OTHER, seconds=0)
    assert given_up.status_code == 200 and app.notify.holder() == ""


def test_the_paired_companion_app_is_not_asked_and_is_checked_once(app, monkeypatch):
    approvals, checked = load_blackbox("approvals"), []

    def pinned(program, pid=0, started=None, _started_of=None):
        checked.append(pid)
        return approvals.Caller(program or "", True, None, pid == APP[0])
    monkeypatch.setattr(app.store.companion, "caller", pinned)
    assert [_lease(app).status_code for _ in range(3)] == [200, 200, 200] and checked == [APP[0]]
    assert _lease(app, process=OTHER).status_code == 428


@pytest.mark.parametrize("base", [V1, OLD])
def test_marking_unshown_notices_as_shown_is_held(app, base):
    _publish(app)
    assert _delivered(app, 99, base).status_code == 428
    assert app.notify.delivered() == 0
    assert _pump(app) == 1 and len(app.shown) == 1        # the plugin still shows it
    assert _delivered(app, 1, base).status_code == 200    # now nothing is unshown


def test_a_confirmed_skip_covers_the_notices_the_person_was_asked_about(app):
    _publish(app)
    _confirm(app, _delivered(app, 99))
    _publish(app, "later")
    assert _delivered(app, 99).status_code == 428 and app.notify.delivered() == 0
    assert _delivered(app, 1).json() == {"delivered": 1}


def test_a_notice_kept_off_the_screen_does_not_hold_the_cursor(app):
    app.notify.feed.publish(app.notify.Notice(id="quiet", ts=time.time(), category="security", kind="stopped", level="info",
                                              title="t", body="b", deliver=False))
    assert _delivered(app, 1).json() == {"delivered": 1}


def test_the_process_that_shows_the_notices_moves_the_cursor(app):
    _confirm(app, _lease(app))
    assert _lease(app).status_code == 200
    _publish(app)
    assert _delivered(app, 1, process=OTHER).status_code == 428
    assert _delivered(app, 1).json() == {"delivered": 1}


#: How v1 refuses each: a process nobody could place makes the owner bearer UNIDENTIFIED on every route (401, the
#: stricter rule that replaced "such an owner reads"); a placed one with no start time is an owner v1 can not verify.
REFUSED_AS = {"no-process": (401, "not_authorized"), "no-start-time": (403, "caller_unverified")}


@pytest.mark.parametrize("process, case", [((0, None, ""), "no-process"), ((APP[0], None, APP[2]), "no-start-time")],
                         ids=["no-process", "no-start-time"])
def test_a_program_that_can_not_be_told_apart_is_refused(app, process, case):
    _publish(app)
    status, code = REFUSED_AS[case]
    for answer in (_lease(app, V1, process), _delivered(app, 1, V1, process)):
        assert answer.status_code == status, answer.text
    for answer in (_lease(app, OLD, process), _delivered(app, 1, OLD, process)):
        assert answer.status_code == 403, answer.text
    assert _lease(app, V1, process).json()["error"]["code"] == code
    assert app.notify.holder() == "" and app.notify.delivered() == 0 and app.store.waiting() == []
