"""``blackbox stop`` and ``blackbox start`` — the person's Stop from a terminal (FIX-0617, BB-006).

``stop`` asks the dashboard (``POST /api/protection/stop {"stopped": true}``). That turns every
check and the agent sandbox off, so the approval gate holds it; the command then asks the person
on their own terminal and proves the yes with their sudo password (``blackbox approve``'s flow,
:func:`.approve_command.approve`), and sends the Stop again, which now applies. A script or an
agent can not answer: the question is on ``/dev/tty`` and the proof needs the password.

``start`` turns protection back on. It only strengthens, so it applies at once — through the
dashboard when it runs, else by removing the mark directly (``kernel.protection_stop.start``).

Usage::

    blackbox stop
    blackbox start
"""

from __future__ import annotations

import argparse
import json
import urllib.error
import urllib.request
from typing import Any, Callable, TextIO

from ..kernel import protection_stop
from ..kernel.config import load_blackbox_config
from .approve_command import TIMEOUT_SECONDS, add_approve_parser, approve, open_terminal

#: The dashboard's answer for a held change (``dashboard/approval_routes``).
HELD_STATUS = 428
ROUTE = "/api/protection/stop"
Approve = Callable[[str, TextIO], int]


def _token(url: str) -> str:
    with urllib.request.urlopen(url + "/api/session", timeout=TIMEOUT_SECONDS) as response:
        return str(json.loads(response.read(65536)).get("token", ""))


def _send(url: str, token: str, stopped: bool) -> tuple[int, dict[str, Any]]:
    request = urllib.request.Request(url + ROUTE, method="POST", data=json.dumps({"stopped": stopped}).encode("utf-8"),
                                     headers={"content-type": "application/json", "X-Blackbox-Token": token})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            status, raw = response.status, response.read(65536)
    except urllib.error.HTTPError as refused:
        status, raw = refused.code, refused.read(65536)
    answer = json.loads(raw or b"{}")
    return status, answer if isinstance(answer, dict) else {}


def stop(url: str, tty: TextIO, confirm: Approve = approve) -> int:
    """Stop protection through the dashboard at *url*, asking the person on *tty* (*confirm*: tests
    pass a fake). 0 when stopped, 1 when not confirmed or refused, 2 when the dashboard is down."""
    try:
        token = _token(url)
        status, answer = _send(url, token, True)
        if status == HELD_STATUS:
            print("Stopping Blackbox needs your confirmation.", file=tty)
            if confirm(url, tty) != 0:
                print("Not stopped: protection stays on.", file=tty)
                return 1
            status, answer = _send(url, token, True)
    except (OSError, ValueError):
        print("Not stopped: the Blackbox dashboard is not running, and a Stop is confirmed through it. "
              "Start it with `blackbox dashboard`, then run `blackbox stop` again.", file=tty)
        return 2
    if status == 200 and answer.get("stopped") is True:
        print("Blackbox is stopped: agents are not checked or sandboxed. Agents already running in the sandbox "
              "stay in it until you restart them. `blackbox start` turns protection back on.", file=tty)
        return 0
    print(f"Not stopped: {'; '.join(str(item) for item in answer.get('errors') or []) or 'the dashboard refused'}.", file=tty)
    return 1


def start(url: str) -> int:
    """Turn protection back on (through the dashboard at *url* when it answers, else directly)."""
    try:
        status, answer = _send(url, _token(url), False)
        started = status == 200 and answer.get("stopped") is False
    except (OSError, ValueError):
        started = False
    if not started:
        protection_stop.start()   # strengthening needs no one's approval
    print("Blackbox is protecting your agents again. Agents started while it was stopped run outside the sandbox until you restart them.")
    return 0


def _url() -> str:
    return f"http://127.0.0.1:{load_blackbox_config().dashboard_port}"


def cmd_stop(_args: argparse.Namespace) -> int:
    try:
        tty = open_terminal()
    except OSError:
        print("blackbox stop needs your own terminal (it asks you there, and sudo asks for your password).")
        return 2
    with tty:
        return stop(_url(), tty)


def cmd_start(_args: argparse.Namespace) -> int:
    return start(_url())


def add_terminal_parsers(sub: Any) -> None:
    """``blackbox approve``, ``stop`` and ``start``: the commands the person answers on their own terminal."""
    add_approve_parser(sub)
    sub.add_parser("stop", help="Stop all protection until `blackbox start` (asks for your password)").set_defaults(func=cmd_stop)
    sub.add_parser("start", help="Turn protection back on after `blackbox stop`").set_defaults(func=cmd_start)
