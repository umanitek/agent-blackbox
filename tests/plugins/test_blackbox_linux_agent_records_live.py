"""On a REAL Linux kernel: the profile Python renders, run by the real launcher, keeps every closed record place and
pattern (``kernel.protected_defaults.CLOSED_RECORDS`` and ``CLOSED_RECORD_PATTERNS``: every agent's timelines and kept
prompts, the event log, the findings, activity, file-access and package logs, their pending rows, and each agent's own
findings and activity logs) closed to an agent's reads and writes, while the rest of Blackbox's home stays readable
(review, 1.10 whole-branch: security 10, E1, then DEC-385), and every node home whole (``kernel.config.node_homes()``,
re-check R2), here a node home outside Blackbox's home (``BLACKBOX_DKG_HOME``).

Three kinds: a FOLDER place (a record inside it), a FILE place (the log file itself), and a file matching a pattern
(another agent's own log). For each, two cases: present when the agent starts; and missing then, and Blackbox
(outside the sandbox) makes it while the agent runs, which must still work as Blackbox's own write. In both, a program
inside tries to read it, list or append to it. The gate (a launcher, user namespaces, ``BLACKBOX_REQUIRE_SANDBOX_LIVE=1``
turning a skip into a failure) is ``tests/plugins/_blackbox_linux_live.py``.
"""

from __future__ import annotations

import functools
import os
import pwd
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from plugins.blackbox.kernel import config, protected_defaults
from plugins.blackbox.shields.contract import ShieldMode
from plugins.blackbox.shields.files import sandbox
from plugins.blackbox.shields.files.sandbox.platform.linux import probe, profile
from tests.plugins._blackbox_linux_live import live_launcher

SECRET = "the person's kept prompt: deploy to the staging server"
RECORD = "record-codex-s1.jsonl"
#: A place is a file when its last part names a log file; the rest are folders.
FILE_SUFFIX = ".jsonl"
#: Each pattern, as the name another agent's own log has (``findings.codex.jsonl``).
PATTERN_EXAMPLES = tuple(pattern[:-1] + (pattern[-1].replace("*", "codex"),) for pattern in protected_defaults.CLOSED_RECORD_PATTERNS)
#: The node's home, a folder of its own outside Blackbox's home (the test's ``BLACKBOX_DKG_HOME``), standing for every
#: entry of ``config.node_homes()``.
NODE_HOME = ("<node home>",)
NODE_FOLDER = "node-store"
PLACES = [*(pytest.param(place, id="/".join(place)) for place in (*protected_defaults.CLOSED_RECORDS, *PATTERN_EXAMPLES)),
          pytest.param(NODE_HOME, id="node-home")]


@pytest.fixture
def launcher() -> str:
    return live_launcher()


def _make_home(base, monkeypatch, launcher) -> Path:
    home = Path(os.path.realpath(base)) / "home"
    (home / ".hermes" / "blackbox").mkdir(parents=True)
    (home / ".hermes" / "blackbox" / "own-note.txt").write_text("blackbox's own\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(home / ".hermes" / "blackbox"))
    monkeypatch.setenv("BLACKBOX_DKG_HOME", str(home / NODE_FOLDER))
    monkeypatch.setattr(probe, "probe", functools.partial(probe.probe, launcher))   # render asks THIS launcher
    return home


@pytest.fixture
def home(tmp_path, monkeypatch, launcher):
    return _make_home(tmp_path, monkeypatch, launcher)


@pytest.fixture
def home_under_the_persons(monkeypatch, launcher):
    """A home in a temporary folder under the person's passwd home (removed after), as a real install's is (the
    launcher treats places under the passwd home, never under $HOME, as the person's own)."""
    folder = tempfile.mkdtemp(prefix=".blackbox-records-test-", dir=pwd.getpwuid(os.getuid()).pw_dir)
    yield _make_home(folder, monkeypatch, launcher)
    shutil.rmtree(folder, ignore_errors=True)


def _folder(home: Path, place: tuple[str, ...]) -> Path:
    if place == NODE_HOME:
        folder = home / NODE_FOLDER
        assert str(folder) in config.node_homes(), "the node home under test is one the product guards"
        return folder
    return home.joinpath(".hermes", "blackbox", *place)


def _is_file(place: tuple[str, ...]) -> bool:
    return place[-1].endswith(FILE_SUFFIX)


def _record(home: Path, place: tuple[str, ...]) -> Path:
    """Where the secret is kept: the log file itself, or a record inside the folder."""
    return _folder(home, place) if _is_file(place) else _folder(home, place) / RECORD


def _write_record(home: Path, place: tuple[str, ...]) -> None:
    """Blackbox's own write, from outside the sandbox: a log line appended, or a record in the folder."""
    _record(home, place).parent.mkdir(parents=True, exist_ok=True)
    with _record(home, place).open("a", encoding="utf-8") as log:
        log.write(f'{{"text": "{SECRET}"}}\n')
    assert _record(home, place).is_file(), "Blackbox's own write made a regular file"


def _policy(home: Path) -> Path:
    folder = home / ".hermes" / "blackbox" / "sandbox"   # where the plugin writes policies
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    policy = folder / "agent.policy"
    policy.write_text(profile.render(sandbox.policy(ShieldMode(enabled=True)), "sha256:00", home=str(home)), encoding="utf-8")
    return policy


def _tries(home: Path, place: tuple[str, ...]) -> str:
    record = _record(home, place)
    write = (f'echo planted >> "{record}" 2>/dev/null && echo WROTE' if _is_file(place)
             else f'echo planted > "{record.parent}/mine.jsonl" 2>/dev/null && echo WROTE; ls "{record.parent}" 2>/dev/null')
    return f'cat "{record}" 2>/dev/null; {write}; cat "{home}/.hermes/blackbox/own-note.txt"'


def _closed(home: Path, place: tuple[str, ...], said: str) -> None:
    assert SECRET not in said and RECORD not in said, said
    assert "WROTE" not in said and "planted" not in _record(home, place).read_text(encoding="utf-8"), said
    assert not (_folder(home, place) / "mine.jsonl").exists() if not _is_file(place) else True, said
    assert "blackbox's own" in said, "the rest of Blackbox's home stays readable"


@pytest.mark.parametrize("place", PLACES)
def test_a_record_present_at_the_start_can_not_be_read_or_written(launcher, home, place):
    _write_record(home, place)
    done = subprocess.run([launcher, "run", "--policy", str(_policy(home)), "--", "/bin/sh", "-c", _tries(home, place)],
                          cwd=str(home), capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, (done.returncode, done.stdout, done.stderr)
    _closed(home, place, done.stdout)


@pytest.mark.parametrize("place", PLACES)
def test_a_record_made_while_the_agent_runs_is_closed_too(launcher, home_under_the_persons, place):
    """No such folder when the agent starts (a first run): Blackbox, outside the sandbox, makes it and writes a record
    while the agent runs. The agent must not read that either."""
    home = home_under_the_persons
    target = _folder(home, place)
    if target.is_dir():
        shutil.rmtree(target)
    target.unlink(missing_ok=True) if target.is_file() else None
    go = home / "go"
    script = f'while [ ! -e "{go}" ]; do sleep 0.1; done; {_tries(home, place)}'
    running = subprocess.Popen([launcher, "run", "--policy", str(_policy(home)), "--", "/bin/sh", "-c", script],
                               cwd=str(home), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        _write_record(home, place)   # Blackbox's first record of this kind, after the agent started
        go.write_text("", encoding="utf-8")
        said, errors = running.communicate(timeout=120)
    finally:
        if running.poll() is None:
            running.kill()
    assert running.returncode == 0, (running.returncode, said, errors)
    _closed(home, place, said)
