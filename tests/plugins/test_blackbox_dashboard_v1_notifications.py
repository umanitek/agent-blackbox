"""Notifications on v1 (engine SDK: a companion app's move onto v1, contract item 6; DEC-298), on the real dashboard
app and the real ``notify`` package (its feed, lease, cursor and policy on a temp home). Contracts:

* every notifications route is the OWNER's: an agent is refused each one, and nothing it sent changed the lease, the
  cursor or the notifier;
* the feed answers what ``notify`` holds — ``top``, ``delivered``, ``holder`` and each notice with every field the old
  feed had (its time as ``at``, v1's time naming), after the delivered cursor by default, after ``since`` when given,
  at most ``limit``; a ``since`` or ``limit`` that is not a number is refused;
* the delivery lease is one deliverer at a time and runs out by itself: while a companion app holds it the plugin's
  own notifier shows nothing; a later claim takes it over (as the old lease), 0 seconds gives it up, a claim is capped
  at the old 120 s, and a holder is required (the asking program is one the person let show the notices; how one gets
  there is ``test_blackbox_notification_takeover.py``);
* the delivered cursor never moves back and never past the feed's top;
* a test notification goes only through the notifier's seam (``notify.platform.send``, faked here: nothing is shown),
  and only on an installed Blackbox; ``allow`` asks through ``notify.platform.request`` (faked);
* the notifier's state is ``notify.notifier_status()`` field for field;
* the notification policy is read whole through v1 settings, and a change names only what changes: a stricter or
  neutral one applies at once, one the approvals judge calls weakening (muting an agent, security off) is held (428)
  and applies once the person approved it; a malformed one is refused before it is judged;
* the Python client's ``bb.notifications`` sends exactly these operations.
"""

from __future__ import annotations

import dataclasses
import time
import types

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1

BASE = "/api/v1/notifications/"
ROUTES = (("GET", "feed", None), ("GET", "notifier", None), ("POST", "lease", {"holder": "companion", "seconds": 30}),
          ("POST", "delivered", {"seq": 1}), ("POST", "test", {}), ("POST", "allow", {}))
NOTICE_FIELDS = {"id", "seq", "at", "category", "kind", "level", "title", "body", "detail", "agent", "agent_name",
                 "instance", "project", "deliver", "held", "delivery"}


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    built = build_v1(tmp_path, monkeypatch)
    notify = load_blackbox("notify")
    notify.feed.reset()
    notify.claim("", 0)
    built.notify, built.shown, built.asked = notify, [], []
    monkeypatch.setattr(load_blackbox("notify.deliver"), "_allowed", [])
    # The notifier's seam, on the copy the app loads: nothing reaches the screen, every call is kept.
    monkeypatch.setattr(notify.platform, "send", lambda *args: built.shown.append(args) or notify.Delivery(
        "delivered", "Delivered to Notification Center."))
    status = notify.NotifierStatus("app", True, "not-determined", "Blackbox may ask you.", "x-apple.systempreferences:x",
                                   "Open Notification Settings", can_ask=True)
    monkeypatch.setattr(notify.platform, "status", lambda: status)
    monkeypatch.setattr(notify.platform, "request", lambda: built.asked.append(True) or status)
    yield built
    notify.feed.reset()
    notify.claim("", 0)


def _owner(v1):
    """The person's own program, one they let show the notices (``notify.allow_deliverer``)."""
    as_plain_program(v1)
    asker = v1.caller["asker"] = dataclasses.replace(v1.caller["asker"], started=1000.0)
    v1.notify.allow_deliverer(v1.notify.Deliverer(asker.pid, asker.started, asker.program))
    return {"X-Blackbox-Token": v1.bearer}


def _get(v1, path, **query):
    return v1.client.get(BASE + path, headers=_owner(v1), params=query)


def _post(v1, path, body=None):
    return v1.client.post(BASE + path, headers=_owner(v1), json={} if body is None else body)


def _publish(v1, count, **fields):
    notice = v1.notify.Notice
    for n in range(1, count + 1):
        v1.notify.feed.publish(notice(id=f"finding:{n}", ts=time.time(), category="security", kind="stopped",
                                      level="critical", title=f"Blackbox stopped Codex {n}", body="b", **fields))


def test_an_agent_is_refused_every_notifications_route_and_changes_nothing(v1):
    _publish(v1, 2)
    for method, path, body in ROUTES:
        as_agent(v1)
        answer = v1.client.get(BASE + path) if method == "GET" else v1.client.post(BASE + path, json=body)
        assert answer.status_code == 403, (path, answer.status_code, answer.text)
    assert v1.notify.holder() == "" and v1.notify.delivered() == 0
    assert v1.shown == [] and v1.asked == []


def test_the_feed_answers_what_notify_holds_every_field_with_its_time_as_at(v1):
    _publish(v1, 3, detail="the finding's title", agent="codex", agent_name="Codex", instance="codex:1", project="app")
    feed = _get(v1, "feed")
    assert feed.status_code == 200, feed.text
    body = feed.json()
    assert (body["top"], body["delivered"], body["holder"]) == (3, 0, "")
    assert [notice["seq"] for notice in body["notices"]] == [1, 2, 3]
    first, held = body["notices"][0], v1.notify.rows(0)[0]
    assert set(first) == NOTICE_FIELDS
    assert first["at"] == held["ts"] and {key: first[key] for key in NOTICE_FIELDS - {"at"}} == {
        key: held[key] for key in NOTICE_FIELDS - {"at"}}
    assert [n["seq"] for n in _get(v1, "feed", since="1", limit="1").json()["notices"]] == [2]
    v1.notify.mark_delivered(2)
    assert [n["seq"] for n in _get(v1, "feed").json()["notices"]] == [3]   # after the delivered cursor by default
    for bad in ({"since": "x"}, {"limit": "many"}, {"wait": "soon"}):
        answer = _get(v1, "feed", **bad)
        assert answer.status_code == 400 and answer.json()["error"]["param"] == next(iter(bad)), answer.text


def test_the_lease_is_one_deliverer_at_a_time_and_the_plugins_notifier_is_silent_meanwhile(v1):
    v1.notify.feed.set_delivers_here(True)
    _publish(v1, 1)
    taken = _post(v1, "lease", {"holder": "companion", "seconds": 30})
    assert taken.status_code == 200, taken.text
    lease = taken.json()
    assert (lease["holder"], lease["seconds"], lease["delivered"]) == ("companion", 30.0, 0)
    assert time.time() + 25 < lease["until"] <= time.time() + 31
    assert _get(v1, "feed").json()["holder"] == "companion"
    assert v1.notify.PUMP.deliver(time.time(), v1.notify.read_policy()) == 0 and v1.shown == []
    other = _post(v1, "lease", {"holder": "another-app", "seconds": 500}).json()   # a later claim takes it over, capped
    assert (other["holder"], other["seconds"]) == ("another-app", 120.0)
    given_up = _post(v1, "lease", {"holder": "another-app", "seconds": 0}).json()
    assert (given_up["holder"], given_up["seconds"], given_up["until"]) == ("", 0.0, None)
    assert v1.notify.PUMP.deliver(time.time(), v1.notify.read_policy()) == 1 and len(v1.shown) == 1


def test_the_lease_runs_out_by_itself(v1, monkeypatch):
    _post(v1, "lease", {"holder": "companion", "seconds": 5})
    deliver = load_blackbox("notify.deliver")
    later = time.monotonic() + 6
    monkeypatch.setattr(deliver, "time", types.SimpleNamespace(monotonic=lambda: later, time=time.time))
    assert _get(v1, "feed").json()["holder"] == ""


@pytest.mark.parametrize("body", [{"seconds": 30}, {"holder": "", "seconds": 30}, {"holder": 7, "seconds": 30},
                                  {"holder": "companion", "seconds": "long"}])
def test_a_lease_needs_a_holder_and_a_number_of_seconds(v1, body):
    answer = _post(v1, "lease", body)
    assert answer.status_code == 400 and answer.json()["error"]["code"] == "invalid_request", answer.text
    assert v1.notify.holder() == ""


def test_a_lease_for_seconds_that_are_not_finite_is_refused(v1):
    answer = v1.client.post(BASE + "lease", headers={**_owner(v1), "content-type": "application/json"},
                            content=b'{"holder": "companion", "seconds": 1e400}')
    assert answer.status_code == 400 and answer.json()["error"]["param"] == "seconds", answer.text
    assert v1.notify.holder() == ""


def test_the_delivered_cursor_never_moves_back_nor_past_the_top(v1):
    _publish(v1, 3)
    assert _post(v1, "delivered", {"seq": 2}).json() == {"delivered": 2}
    assert _post(v1, "delivered", {"seq": 1}).json() == {"delivered": 2}
    assert _post(v1, "delivered", {"seq": 99}).json() == {"delivered": 3}
    assert v1.notify.delivered() == 3
    assert _post(v1, "delivered", {"seq": "two"}).status_code == 400
    assert _post(v1, "delivered", {}).status_code == 400


def test_a_test_notification_goes_through_the_notifiers_seam_only_on_an_installed_blackbox(v1):
    not_installed = _post(v1, "test").json()
    assert not_installed["sent"] is False and not_installed["delivery"]["outcome"] == "not-shown"
    assert v1.shown == []
    v1.notify.feed.set_delivers_here(True)
    sent = _post(v1, "test")
    assert sent.status_code == 200, sent.text
    assert sent.json()["sent"] is True and sent.json()["delivery"] == {"outcome": "delivered",
                                                                       "detail": "Delivered to Notification Center."}
    assert [args[0] for args in v1.shown] == ["Blackbox notifications are on"]
    assert sent.json()["notifier"]["kind"] == "app"


def test_the_notifier_state_is_notifys_and_allow_asks_through_its_seam(v1):
    expected = {"kind": "app", "available": False, "permission": "not-determined",
                "settings": "x-apple.systempreferences:x", "settings_label": "Open Notification Settings",
                "can_ask": True, "screen_hidden": False}
    state = _get(v1, "notifier").json()
    assert {key: state[key] for key in expected} == expected   # not an installed Blackbox: nothing reaches the screen
    assert state["detail"] == v1.notify.notifier_status().detail and "not an installed Blackbox" in state["detail"]
    allowed = _post(v1, "allow")
    assert allowed.status_code == 200 and v1.asked == [True]
    assert allowed.json()["permission"] == "not-determined" and allowed.json()["can_ask"] is True


def _settings(v1):
    return v1.client.get("/api/v1/settings", headers=_owner(v1)).json()["notifications"]


def _change(v1, notifications):
    return v1.client.post("/api/v1/settings", headers=_owner(v1), json={"notifications": notifications})


def test_the_policy_is_read_whole_through_settings(v1):
    assert _settings(v1) == {"enabled": True, "security": True, "lifecycle": False, "digest": False, "watched": True,
                             "details": False, "quiet_hours": "", "per_minute": 6, "muted_agents": [],
                             "digest_minutes": 0}


def test_a_change_that_does_not_weaken_applies_at_once_and_keeps_what_it_does_not_name(v1):
    answer = _change(v1, {"lifecycle": True, "quiet_hours": "22:00-07:00", "details": True, "per_minute": 10,
                          "digest_minutes": 30, "watched": False})
    assert answer.status_code == 200, answer.text
    policy = v1.notify.read_policy()
    assert (policy.lifecycle, policy.quiet_hours, policy.details, policy.per_minute, policy.digest_minutes,
            policy.watched) == (True, "22:00-07:00", True, 10, 30, False)
    assert _change(v1, {"digest": True}).status_code == 200
    assert v1.notify.read_policy().quiet_hours == "22:00-07:00" and v1.notify.read_policy().digest is True


@pytest.mark.parametrize(("change", "words"), [({"muted_agents": ["codex"]}, "Codex"), ({"security": False}, "security")])
def test_a_weakening_change_is_held_then_applies_once_approved(v1, change, words):
    approvals = load_blackbox("approvals")
    held = _change(v1, change)
    assert held.status_code == 428, held.text
    assert words in held.json()["approval"]["summary"]
    assert v1.notify.read_policy() == v1.notify.Policy()   # nothing applied yet
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    done = _change(v1, change)
    assert done.status_code == 200, done.text
    read = _settings(v1)
    assert all(read[key] == value for key, value in change.items()), read


@pytest.mark.parametrize("change", [{"muted_agents": ["no-such-agent"]}, {"quiet_hours": "late"}, {"per_minute": 0}])
def test_a_malformed_policy_change_is_refused_and_never_held(v1, change):
    answer = _change(v1, change)
    assert answer.status_code == 400 and answer.json()["error"]["code"] == "invalid_request", answer.text
    assert load_blackbox("approvals").STORE.waiting() == []
    assert v1.notify.read_policy() == v1.notify.Policy()


class _Bridge:
    """The Python client's connection, answered by the real v1 app with the owner's bearer."""

    def __init__(self, v1):
        self.v1, self.sent = v1, []

    def request(self, method, path, query=None, body=None, **_options):
        self.sent.append((method, path, query or {}, body))
        headers = _owner(self.v1)
        answer = (self.v1.client.get(path, headers=headers, params=query or {}) if method == "GET"
                  else self.v1.client.post(path, headers=headers, json=body))
        return types.SimpleNamespace(status=answer.status_code, body=answer.json(), replayed=False)


def test_the_python_clients_notifications_namespace_sends_these_operations(v1):
    from blackbox import models, namespaces
    _publish(v1, 2)
    bridge = _Bridge(v1)
    bb = namespaces.Notifications(bridge)
    feed = bb.feed(since=0, limit=10)
    assert isinstance(feed, models.NotificationFeed) and [notice.seq for notice in feed.notices] == [1, 2]
    lease = bb.lease("companion", 30)
    assert lease.applied and isinstance(lease.value, models.NotificationLease) and lease.value.holder == "companion"
    assert bb.mark_delivered(2).value.delivered == 2
    assert bb.notifier().kind == "app" and bb.allow().can_ask is True
    assert bb.test().sent is False
    assert bb.lease("companion", 0).value.holder == ""
    assert [(method, path) for method, path, _query, _body in bridge.sent] == [
        ("GET", BASE + "feed"), ("POST", BASE + "lease"), ("POST", BASE + "delivered"), ("GET", BASE + "notifier"),
        ("POST", BASE + "allow"), ("POST", BASE + "test"), ("POST", BASE + "lease")]
    assert bridge.sent[1][3] == {"holder": "companion", "seconds": 30} and bridge.sent[2][3] == {"seq": 2}
