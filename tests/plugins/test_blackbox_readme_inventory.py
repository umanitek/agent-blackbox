"""The README inventory keeps the team's bookkeeping out of the public file.

A module docstring may name the record, loop, review or person behind a line (useful in the
code); the inventory the README shows drops those notes and keeps every other word.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("readme_inventory", ROOT / "scripts" / "blackbox-readme-inventory.py")
inventory = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(inventory)


@pytest.mark.parametrize("line, public", [
    ("The forms around the firewall rule (Someone, LOOP-002 cycle 21), refused like the plain ones",
     "The forms around the firewall rule, refused like the plain ones"),
    ("A file hidden from backups by an agent (the manager, 2026-12-14; the family of N11.2)",
     "A file hidden from backups by an agent"),
    ("Credential stores closed to reads and writes (BB-075, Someone's live", "Credential stores closed to reads and writes"),
    ("Firewall taken down (LOOP-002/16, review of f3671b43e2)", "Firewall taken down"),
    ("The moved config folders (audit #1, XDG Base Directory spec): systemd's user",
     "The moved config folders: systemd's user"),
    ("Correction rows, the quads a quorum-signed correction (P5) is written as",
     "Correction rows, the quads a quorum-signed correction is written as"),
])
def test_internal_notes_are_left_out(line, public):
    assert inventory._public(line) == public


@pytest.mark.parametrize("line", [
    "Programs that make another app run work outside Blackbox (entry)",
    "What a glob can name: one short name (:func:`names`), or a place on disk",
    "Pure functions, no I/O on the hot path",
])
def test_every_other_word_stays(line):
    assert inventory._public(line) == line


def test_the_readme_inventory_is_current():
    import subprocess
    import sys

    run = subprocess.run([sys.executable, str(ROOT / "scripts" / "blackbox-readme-inventory.py"), "--check"],
                         cwd=ROOT, capture_output=True, text=True, timeout=120, check=False)
    assert run.returncode == 0, run.stdout + run.stderr
