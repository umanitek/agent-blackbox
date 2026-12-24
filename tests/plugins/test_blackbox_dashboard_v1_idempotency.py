"""Idempotency keys on v1 changes (the industry benchmark's item; ``dashboard/v1_routes/idempotency.py``), on the real
dashboard app and the real settings store (a temp home). Contracts:

* the same key with the same change answers the FIRST outcome again, marked ``Idempotent-Replayed: true``, and the
  change is applied ONCE; a request without a key, or a read, is untouched;
* the same key with another body, or for another operation, is refused (409 ``idempotency_key_reused``), nothing
  applied; a key in another form is 400 ``invalid_request`` naming ``Idempotency-Key``;
* a key belongs to its caller: an agent sending the owner's key gets its own answer, never the owner's;
* a held change (428) is not kept: sent again with its key after the person's yes, it applies, and only then is kept;
* the same key while its first request is still applying waits for it and answers its outcome — applied once;
* the book holds neither a body nor a plain digest of one (a short secret in a change stays unguessable, LES-330);
  a key is forgotten after ``KEEP_SECONDS``, and the book keeps at most ``MAX_KEPT`` (the oldest go first).
"""

from __future__ import annotations

import hashlib
import threading

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1

SETTINGS = "/api/v1/settings"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    app = build_v1(tmp_path, monkeypatch)
    saved = load_blackbox("kernel.settings")
    assert saved.write_settings({"mode": "block"})["ok"]
    writes, real = [], saved.write_settings

    def counted(payload, **options):
        writes.append(dict(payload))
        return real(payload, **options)
    monkeypatch.setattr(saved, "write_settings", counted)
    idempotency = load_blackbox("dashboard.v1_routes.idempotency")
    monkeypatch.setattr(idempotency, "BOOK", idempotency.Book())
    app.writes, app.idempotency = writes, idempotency
    return app


def _post(v1, body, key=None, path=SETTINGS):
    as_plain_program(v1)
    headers = {"X-Blackbox-Token": v1.bearer, **({"Idempotency-Key": key} if key else {})}
    return v1.client.post(path, headers=headers, json=body)


def test_the_same_change_with_its_key_answers_its_first_outcome_and_applies_once(v1):
    first = _post(v1, {"mode": "block"}, "k-0000000001")
    again = _post(v1, {"mode": "block"}, "k-0000000001")
    assert first.status_code == again.status_code == 200 and again.json() == first.json()
    assert "Idempotent-Replayed" not in first.headers and again.headers["Idempotent-Replayed"] == "true"
    assert again.headers["X-Request-Id"] != first.headers["X-Request-Id"]
    assert len(v1.writes) == 1
    assert _post(v1, {"mode": "block"}).status_code == 200 and len(v1.writes) == 2   # no key: applied as ever


def test_the_same_key_with_another_change_or_operation_is_refused_and_applies_nothing(v1):
    assert _post(v1, {"mode": "block"}, "k-0000000002").status_code == 200
    other_body = _post(v1, {"block_severity": "high"}, "k-0000000002")
    other_operation = _post(v1, {"stopped": False}, "k-0000000002", path="/api/v1/protection")
    for refused in (other_body, other_operation):
        assert refused.status_code == 409 and refused.json()["error"]["code"] == "idempotency_key_reused"
    assert len(v1.writes) == 1


@pytest.mark.parametrize("key", ["short", "x" * 129, "a key with spaces", "k/0000000001", "k-000000001;x"])
def test_a_key_in_another_form_is_refused_by_name(v1, key):
    refused = _post(v1, {"mode": "block"}, key)
    assert refused.status_code == 400 and refused.json()["error"]["param"] == "Idempotency-Key"
    assert v1.writes == []


def test_a_key_belongs_to_its_caller(v1):
    assert _post(v1, {"mode": "block"}, "k-0000000003").status_code == 200
    as_agent(v1)
    agent = v1.client.post(SETTINGS, json={"mode": "block"}, headers={"Idempotency-Key": "k-0000000003"})
    assert agent.status_code == 403 and "Idempotent-Replayed" not in agent.headers


def test_a_held_change_is_not_kept_so_its_key_applies_it_after_the_persons_yes(v1):
    approvals = load_blackbox("approvals")
    held = _post(v1, {"mode": "audit"}, "k-0000000004")
    assert held.status_code == 428 and v1.writes == []
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    applied = _post(v1, {"mode": "audit"}, "k-0000000004")
    assert applied.status_code == 200 and "Idempotent-Replayed" not in applied.headers and len(v1.writes) == 1
    replayed = _post(v1, {"mode": "audit"}, "k-0000000004")
    assert replayed.headers["Idempotent-Replayed"] == "true" and len(v1.writes) == 1


def test_the_same_key_while_its_first_request_applies_waits_and_applies_once(v1, monkeypatch):
    saved = load_blackbox("kernel.settings")
    entered, release, counted = threading.Event(), threading.Event(), saved.write_settings

    def slow(payload, **options):
        entered.set()
        release.wait(10)
        return counted(payload, **options)
    monkeypatch.setattr(saved, "write_settings", slow)
    answers = []
    first = threading.Thread(target=lambda: answers.append(_post(v1, {"mode": "block"}, "k-0000000005")))
    first.start()
    assert entered.wait(10)
    second = threading.Thread(target=lambda: answers.append(_post(v1, {"mode": "block"}, "k-0000000005")))
    second.start()
    second.join(0.3)   # the second waits for the first (it has not answered)
    assert len(answers) == 0
    release.set()
    first.join(10)
    second.join(10)
    assert [answer.status_code for answer in answers] == [200, 200] and len(v1.writes) == 1
    assert sorted(answer.headers.get("Idempotent-Replayed", "") for answer in answers) == ["", "true"]


def test_the_book_keeps_no_body_and_no_plain_digest_of_one(v1):
    body = b'{"mode": "block"}'
    as_plain_program(v1)
    v1.client.post(SETTINGS, content=body, headers={"X-Blackbox-Token": v1.bearer, "Idempotency-Key": "k-0000000006",
                                                    "Content-Type": "application/json"})
    entries = list(v1.idempotency.BOOK._entries.values())
    assert len(entries) == 1 and entries[0].bound != hashlib.sha256(body).digest()
    assert body not in repr(entries[0]).encode() and b"block" not in entries[0].bound


def test_a_key_is_forgotten_after_its_time_and_the_book_keeps_the_newest(monkeypatch):
    idempotency = load_blackbox("dashboard.v1_routes.idempotency")
    now = [1000.0]
    book = idempotency.Book(clock=lambda: now[0])

    def settle(key: str) -> None:
        claim = book.claim("owner:", key, "settings.update", b"{}")
        assert claim.entry is not None
        book.settle(claim, 200, b"{}")
    settle("k-0000000007")
    assert book.claim("owner:", "k-0000000007", "settings.update", b"{}").replay is not None
    now[0] += idempotency.KEEP_SECONDS + 1
    assert book.claim("owner:", "k-0000000007", "settings.update", b"{}").entry is not None   # forgotten: goes again
    monkeypatch.setattr(idempotency, "MAX_KEPT", 3)
    for number in range(8, 13):
        settle(f"k-000000{number:04d}")
    assert len(book._entries) <= 3 + 1
    assert book.claim("owner:", "k-0000000012", "settings.update", b"{}").replay is not None   # the newest is kept


def test_one_key_on_a_second_target_is_refused_never_answered_with_the_first_targets_outcome(v1):
    """The security review's AL1: the same key and body for another id is another change."""
    first = _post(v1, {"on": True}, "k-0000000020", path="/api/v1/agents/first-agent/protection")
    second = _post(v1, {"on": True}, "k-0000000020", path="/api/v1/agents/second-agent/protection")
    assert first.status_code == 404   # no such agent: a final answer, kept for this target only
    assert second.status_code == 409 and second.json()["error"]["code"] == "idempotency_key_reused"
    assert "Idempotent-Replayed" not in second.headers


def test_one_caller_never_pushes_out_another_callers_answers(monkeypatch):
    """The security review's AL2: an agent sending many keys keeps at most its own share."""
    idempotency = load_blackbox("dashboard.v1_routes.idempotency")
    book = idempotency.Book()

    def settle(who: str, key: str) -> None:
        claim = book.claim(who, key, "settings.update", b"{}")
        book.settle(claim, 200, b"{}")
    settle("owner:", "k-owner-00001")
    for number in range(idempotency.MAX_KEPT + 50):
        settle("agent:codex", f"k-agent-{number:05d}")
    assert book.claim("owner:", "k-owner-00001", "settings.update", b"{}").replay is not None
    assert sum(1 for who, _key in book._entries if who == "agent:codex") <= idempotency.MAX_PER_CALLER


def test_at_most_a_few_requests_wait_on_one_key(monkeypatch):
    idempotency = load_blackbox("dashboard.v1_routes.idempotency")
    monkeypatch.setattr(idempotency, "WAIT_SECONDS", 5.0)
    book = idempotency.Book()
    first = book.claim("owner:", "k-0000000030", "settings.update", b"{}")
    claims, started = [], threading.Barrier(idempotency.MAX_WAITERS + 1)

    def wait():
        started.wait(5)
        claims.append(book.claim("owner:", "k-0000000030", "settings.update", b"{}"))
    threads = [threading.Thread(target=wait) for _ in range(idempotency.MAX_WAITERS)]
    for thread in threads:
        thread.start()
    started.wait(5)
    pause = threading.Event()
    for _ in range(200):   # until every waiter is counted
        if first.entry.waiters == idempotency.MAX_WAITERS:
            break
        pause.wait(0.01)
    assert book.claim("owner:", "k-0000000030", "settings.update", b"{}").busy   # one too many: busy at once
    book.settle(first, 200, b"{}")
    for thread in threads:
        thread.join(5)
    assert len(claims) == idempotency.MAX_WAITERS and all(claim.replay is not None for claim in claims)
