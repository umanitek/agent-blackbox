"""The guide "Protect your own agent" (``docs/sdk/protect-your-agent.md``) works for a new developer on the REAL engine,
as the page says it (BB-298: its sample was refused on every fresh install, because no page said a name is registered
first). ``-m integration``: it serves Blackbox's own app, so the test VM only. The FakeEngine trusts every name, so the
docs' own test (``test_blackbox_sdk_docs``) can not see this.

Contracts, for the page's guard sample and the guarded-bot example app it links to, in both languages, each run as its
own program on a fresh Blackbox home:
- before ``--register`` the guarded call is refused, and nothing is registered;
- ``--register`` prints "registered"; from then on the same file's guarded call is judged and runs;
- the same code in another file is refused, so the page's "your bot's own file" is a real condition;
- an existing file as an argument is part of the program: registered without it, the sample is refused with it (and runs
  with ``--config=<file>``); once the name is freed and registered with it, the sample runs with it.

Every caller is placed by the engine's own process lookup: who is asking is never faked (the
``browser_pairing`` mark: without it the test folder's conftest stands a paired browser in for every caller).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Callable

import pytest

REPO = Path(__file__).resolve().parents[2]
SDK = REPO / "plugins" / "blackbox" / "sdk"
SAMPLES = REPO / "plugins" / "blackbox" / "docs" / "sdk" / "samples"
#: Each bot: where its file is for a language, the words that make it act, and what it prints when it may.
BOTS = {"sample": (lambda language: SAMPLES / language / "guides" / "agent_guard", [], "ran: rm -rf build"),
        "example-app": (lambda language: SDK / "example_apps" / language / "guarded_bot", ["ls -la"], "ran: ls -la")}
#: The first Node that runs a .ts file with no flag, as the quickstart says.
NODE_RUNS_TYPESCRIPT = (22, 18)
RUN_SECONDS = 60

pytestmark = [pytest.mark.integration, pytest.mark.browser_pairing]


def _node_runs_typescript() -> bool:
    node = shutil.which("node")
    if node is None:
        return False
    version = subprocess.run([node, "--version"], capture_output=True, text=True, check=True).stdout
    return tuple(int(part) for part in version.strip().lstrip("v").split(".")[:2]) >= NODE_RUNS_TYPESCRIPT


@pytest.fixture()
def engine_home(tmp_path, monkeypatch, request) -> Path:
    from _real_engine import ServedApp
    from plugins.blackbox.dashboard import server, v1_routes
    home = tmp_path / "blackbox"
    home.mkdir()
    monkeypatch.setenv("BLACKBOX_HOME", str(home))
    with ServedApp(server.create_app(), v1_routes.publish, request):
        yield home


LANGUAGES = ["python", pytest.param("typescript", marks=pytest.mark.skipif(not _node_runs_typescript(),
                                                                           reason="node 22.18+ not installed"))]


def _runner(language: str, source: Path, engine_home: Path, tmp_path: Path) -> Callable[..., str]:
    """``run(name, *words)``: what *source*, copied as the programs ``bot`` and ``another`` of a developer's project,
    prints when that program is started with *words*. The project also holds a ``config.json``."""
    project = tmp_path / "project"
    (project / "node_modules" / "@umanitek").mkdir(parents=True)
    (project / "node_modules" / "@umanitek" / "blackbox").symlink_to(SDK / "typescript")
    (project / "config.json").write_text("{}\n", encoding="utf-8")
    (project / "package.json").write_text('{"type": "module"}\n', encoding="utf-8")
    suffix, program = (".py", sys.executable) if language == "python" else (".ts", "node")
    for name in ("bot", "another"):
        shutil.copy(source.with_suffix(suffix), project / f"{name}{suffix}")
    env = {name: os.environ[name] for name in ("PATH", "HOME", "TMPDIR", "LANG") if name in os.environ}
    env |= {"PYTHONPATH": str(SDK / "python"), "BLACKBOX_HOME": str(engine_home)}

    def run(name: str, *words: str) -> str:
        done = subprocess.run([program, f"{name}{suffix}", *words], cwd=project, env=env, capture_output=True, text=True,
                              timeout=RUN_SECONDS, check=False)
        assert done.returncode == 0, done.stdout + done.stderr
        return done.stdout.strip()

    return run


@pytest.mark.parametrize("bot", BOTS)
@pytest.mark.parametrize("language", LANGUAGES)
def test_the_guides_bot_is_refused_until_its_own_file_registers_the_name(language, bot, engine_home, tmp_path):
    source, act, ran = BOTS[bot]
    run = _runner(language, source(language), engine_home, tmp_path)
    assert run("bot", *act).lower().startswith("refused:")
    assert not (engine_home / "custom-agents.json").exists()
    assert run("bot", "--register") == "registered"
    assert run("bot", *act) == ran
    assert run("another", *act).lower().startswith("refused:")
    assert run("another", "--register") == "not registered: agent_not_trusted"


@pytest.mark.parametrize("language", LANGUAGES)
def test_a_file_argument_is_part_of_the_program_a_name_is_registered_for(language, engine_home, tmp_path):
    from plugins.blackbox.engine import custom_agents
    source, _, ran = BOTS["sample"]
    run = _runner(language, source(language), engine_home, tmp_path)
    assert run("bot", "--register") == "registered"
    assert run("bot", "config.json").startswith("Refused:")
    assert run("bot", "--config=config.json") == ran
    assert run("bot", "--config", "config.json").startswith("Refused:")
    assert run("bot", "config.json", "--register") == "not registered: agent_not_trusted"   # the name is freed first
    assert custom_agents.forget("my-bot")
    assert run("bot", "config.json", "--register") == "registered"
    assert run("bot", "config.json") == ran
