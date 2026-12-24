"""Every closed record place (``kernel.protected_defaults.CLOSED_RECORDS``: every agent's timelines and kept prompts,
the event log, the findings, activity, file-access and package logs and their pending rows) and every closed record
pattern (``CLOSED_RECORD_PATTERNS``: each agent's own findings and activity logs) reaches the Linux agent sandbox's
profile as a hidden place, through the generic policy's protected places, from the ONE kernel definition (LES-137;
review, 1.10 whole-branch: security 10, E1, then DEC-385). Missing when the policy is built (a first run), each is
hidden all the same. No Linux-only step; the effect on a real kernel is ``test_blackbox_linux_agent_records_live.py``.
"""

from __future__ import annotations

import os

import pytest

from plugins.blackbox.kernel import config, protected_defaults
from plugins.blackbox.shields.contract import ShieldMode
from plugins.blackbox.shields.files import sandbox
from plugins.blackbox.shields.files.sandbox.platform.linux import probe, profile

PLACES = [pytest.param(place, id="/".join(place)) for place in protected_defaults.CLOSED_RECORDS]
PATTERNS = [pytest.param(pattern, id="/".join(pattern)) for pattern in protected_defaults.CLOSED_RECORD_PATTERNS]


def _lines(tmp_path, monkeypatch, make: tuple[str, ...] = ()) -> tuple[list[str], os.PathLike]:
    home = tmp_path / "home"
    records = home / ".hermes" / "blackbox"
    records.mkdir(parents=True)
    if make:
        records.joinpath(*make).mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(records))
    monkeypatch.setattr(probe, "probe", lambda *_args: {"placeholders": True})
    lines = profile.render(sandbox.policy(ShieldMode(enabled=True)), home=str(home), runtime="/run/user/1000").splitlines()
    return lines, records


def _hides(lines: list[str], path: str) -> bool:
    return any(line in lines for line in (f"hide-dir {path}", f"hide-file {path}"))


def test_the_closed_records_name_the_timelines_the_event_log_and_the_logs():
    for place in (protected_defaults.AGENT_TIMELINES, protected_defaults.AGENT_EVENTS, protected_defaults.AGENT_FINDINGS,
                  protected_defaults.AGENT_AUDIT, protected_defaults.AGENT_FILE_ACCESS,
                  protected_defaults.AGENT_DEPENDENCIES, protected_defaults.PENDING_RECORDS):
        assert place in protected_defaults.CLOSED_RECORDS


@pytest.mark.parametrize("place", PLACES)
def test_the_linux_profile_hides_each_closed_record_place(tmp_path, monkeypatch, place):
    lines, records = _lines(tmp_path, monkeypatch)
    records.joinpath(*place).parent.mkdir(parents=True, exist_ok=True)
    assert _hides(lines, os.path.realpath(records.joinpath(*place)))


@pytest.mark.parametrize("pattern", PATTERNS)
def test_the_linux_profile_hides_each_closed_record_pattern(tmp_path, monkeypatch, pattern):
    lines, records = _lines(tmp_path, monkeypatch)
    assert f"hide-glob {os.path.realpath(records)}/{'/'.join(pattern)}" in lines


def test_the_linux_profile_hides_every_node_home_whole_even_before_it_exists(tmp_path, monkeypatch):
    """Re-check R2: every node home (``config.node_homes()``: the recorded one and the fallback) is closed whole, here
    one outside Blackbox's home that does not exist yet when the policy is built."""
    monkeypatch.setenv("BLACKBOX_DKG_HOME", str(tmp_path / "home" / "node-store"))
    lines, _ = _lines(tmp_path, monkeypatch)
    homes = config.node_homes()
    assert str(tmp_path / "home" / "node-store") in homes
    for home in homes:
        assert _hides(lines, os.path.realpath(home)), home
