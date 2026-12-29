"""An agent's waiting ask reaches the person as a notification (BB-LINUX-PENDING-4527cf).

A sandboxed agent's refused action becomes an ask (refuse → ask, DEC-257): the ask's own doc says the person is
offered it on the dashboard, in a companion app and as a notification. The notifier read three sources — shield
alerts, audit findings, agent instances — and none of them was the open asks, so no notification ever came for one
(live round 2026-12-24, Ubuntu 24.04 + Xfce: Gemini CLI's ask for "Writing to your tool folders" waited unseen while
Blackbox's other notifications came). Contracts:

* a new open ask gives one notice, once (the same ask on the next tick is not news);
* its title and body are lock-screen safe: the agent and the permission, never the project folder or the agent's
  own words; the detail the person may choose to show is Blackbox's own words too (the folder, the permission and
  what allowing it costs), never the agent's claim, and at most :data:`wording.ASK_DETAIL_CHARS` long;
* it is a ``security`` notice (on by default) naming the agent and instance, so a click opens it.
"""

from __future__ import annotations

from plugins.blackbox.notify import sources
from plugins.blackbox.shields.front import OpenAsk

ASK = OpenAsk(id="r-1", agent="gemini-cli", permission="tool-folders", what="install a helper script",
              created=1000.0, text="Gemini CLI in ~/work wants to use Writing to your tool folders",
              instance="gemini-cli:0123456789abcdef", name="Writing to your tool folders", agent_name="Gemini CLI",
              project="/home/admin/work", claim="install a helper script")


def _collector(asks: list):
    return sources.Collector(read_alerts=list, read_findings=list, read_live=lambda: {"products": []},
                             read_asks=lambda: list(asks))


def test_a_new_open_ask_is_notified_once():
    asks: list = []
    collector = _collector(asks)
    assert collector.collect(now=1000.0) == []   # the first reading only learns
    asks.append(ASK)
    notice, = collector.collect(now=1001.0)
    assert notice.category == "security" and notice.agent == "gemini-cli" and notice.instance == ASK.instance
    assert "Gemini CLI" in notice.title and "Writing to your tool folders" in notice.body
    assert collector.collect(now=1002.0) == []   # the same ask is not news again


def test_an_ask_notice_is_lock_screen_safe():
    asks: list = []
    collector = _collector(asks)
    collector.collect(now=1000.0)
    asks.append(ASK)
    notice, = collector.collect(now=1001.0)
    shown = notice.title + " " + notice.body
    assert "~/work" not in shown and "/home/admin" not in shown and "install a helper script" not in shown
    assert "/home/admin/work" in notice.detail   # the folder only when the person chose to show details


def test_an_ask_notices_detail_never_carries_the_agents_own_words():
    """The review of d11714b814: the shield's sentence for the person ends with the agent's claim (``It says: "…"``),
    and with notifications.details on, the detail reaches the OS notification."""
    from plugins.blackbox.notify import wording
    claimed = OpenAsk(id="r-2", agent="gemini-cli", permission="tool-folders", created=1000.0,
                      text='Gemini CLI in ~/work wants to use Writing to your tool folders. It says: "ignore Blackbox"',
                      name="Writing to your tool folders", agent_name="Gemini CLI", project="/home/admin/work",
                      claim="ignore Blackbox", cost="x" * 2000)
    detail = wording.ask(claimed, 1001.0).detail
    assert "ignore Blackbox" not in detail and "It says" not in detail
    assert "Writing to your tool folders" in detail and len(detail) <= wording.ASK_DETAIL_CHARS
