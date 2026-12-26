"""What the permission texts say an agent reaches is what the sandbox gives it (BB-339, BB-340, BB-341)."""

from __future__ import annotations

import sys

import pytest

from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.permissions.catalogue import BY_ID, Mode


def test_listing_a_port_is_said_to_open_what_runs_there():
    assert "Listing a port lets agents reach whatever runs there" in BY_ID["local-ports"].when_blocked


@pytest.mark.skipif(sys.platform != "darwin", reason="the Mac's internet limit closes local ports; the Linux one does not")
def test_the_macs_text_says_only_listed_ports_and_the_limit_does_that():
    from plugins.blackbox.shields.files.sandbox.platform.macos import egress_profile, profile
    assert BY_ID["internet"].default is Mode.BLOCK and "only the ports you list" in BY_ID["local-ports"].cost
    assert any('(remote ip "*:*")' in line for line in egress_profile.egress_lines(47800))
    opened = "\n".join(profile.port_lines(Allowances(ports=(8000,), egress_port=47800)))
    assert "8000" in opened and "9999" not in opened


def test_the_vulnerability_databases_reach_is_said():
    assert "only for Hermes and OpenClaw, and only flags" in " ".join(BY_ID["vulnerable-packages"].when_blocked.split())
