"""Every Network Shield alert row carries its headline as ``title`` (the field the v1 contract's NetworkAlert has).

The contract's NetworkAlert has a ``title``, and the engine copies the row's own. But the shield's alert rows never
had one, so the field was always empty, a broken promise. The headline is the one the person's notification already
shows for that alert (``alert_words.headline``): lock-screen safe, never the address, user or file.

Contracts: ``shields.network.api.alerts()`` gives each row the headline of its kind (a program on the PATH by its own
words), the same words the notifier uses, and an unknown kind the generic headline, never "".
"""

from __future__ import annotations

from plugins.blackbox.shields.network import alert_words, api, notices

ROWS = [{"kind": "ssh-session-new", "ts": 3.0, "severity": "medium", "text": "alice signed in from 203.0.113.7"},
        {"kind": "persistence-new", "item_kind": "path-program", "ts": 2.0, "severity": "low", "text": "/usr/local/bin/x"},
        {"kind": "never-heard-of", "ts": 1.0, "severity": "info", "text": "something"}]


def _no_alerts(limit: int) -> list:
    return []


def _served(monkeypatch):
    monkeypatch.setattr(api.watch, "alerts", lambda limit: [dict(row) for row in ROWS])
    monkeypatch.setattr(api.remote_access, "alerts", _no_alerts)
    monkeypatch.setattr(api.system_alerts, "alerts", _no_alerts)
    return api.alerts()


def test_each_alert_row_carries_its_headline_as_title(monkeypatch):
    titles = [row.get("title") for row in _served(monkeypatch)]
    assert titles == ["Someone signed in remotely", alert_words.PATH_WORDS["persistence-new"][0], "Network Shield alert"]


def test_the_title_is_the_notifications_own_headline(monkeypatch):
    rows = _served(monkeypatch)
    monkeypatch.setattr(notices, "_standing", list)
    monkeypatch.setattr(notices.api, "alerts", lambda: rows)
    told = {alert.kind: alert.title for alert in notices.shield_alerts()}
    for row in rows:
        assert told[row["kind"]] == f"{alert_words.TITLE} · {row['title']}"
