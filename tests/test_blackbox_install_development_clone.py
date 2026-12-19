"""A clone of this repository that the installer did not make is the person's, and is never touched.

The one-line installer runs wherever the person is: inside a clone they develop in, or in the folder that holds
one. A folder is Blackbox's own only with proof of an earlier install: a mark or the install manifest, a
hermes command or a service that leads into it, or a move the installer itself had begun. Without proof the
folder stays exactly as it is, and the run says what it found and where Blackbox goes instead.

The installer's real first lines, main(), record and rollback run in a temporary HOME; the clone is a real git
repository with uncommitted work.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from tests.test_blackbox_install_all_or_nothing import _sandbox
from tests.test_blackbox_install_other_launcher import _hermes_at, _install, _launcher

MOVED = 'move_onto_existing_hermes() { echo "MOVED $2"; exit 0; }'


@pytest.fixture()
def machine(tmp_path: Path) -> dict[str, Path]:
    paths = _sandbox(tmp_path)
    paths["commands"] = paths["home"] / ".local" / "bin"
    return paths


def _clone(folder: Path) -> Path:
    """A development clone: a commit of its own, a change not committed, a file git does not know, a node."""
    _hermes_at(folder, blackbox=True)
    (folder / "pyproject.toml").write_text("[project]\n", encoding="utf-8")
    env = {"PATH": "/usr/bin:/bin", "HOME": str(folder.parent), "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
    for words in (["init", "-q", "-b", "my-work"], ["add", "-A"], ["commit", "-q", "-m", "mine"]):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-C", str(folder), *words], check=True,
                       capture_output=True, env=env)
    (folder / "pyproject.toml").write_text("[project]\n# not committed\n", encoding="utf-8")
    (folder / "notes.txt").write_text("mine\n", encoding="utf-8")
    (folder / ".dkg").mkdir()
    (folder / ".dkg" / "wallets.key").write_text("my node's key", encoding="utf-8")
    return folder


def _state(folder: Path) -> dict[str, bytes]:
    return {str(path.relative_to(folder)): path.read_bytes() for path in sorted(folder.rglob("*")) if path.is_file()}


def _stock_hermes(machine: dict[str, Path]) -> None:
    (machine["bin"] / "hermes").symlink_to(_hermes_at(machine["home"] / "stock-hermes"))


WHERE = {"inside-the-clone": ("work/blackbox", "work/blackbox"), "beside-it": ("work/agent-blackbox", "work"),
         "in-the-home-folder": ("agent-blackbox", ".")}


@pytest.mark.parametrize("where", WHERE)
@pytest.mark.parametrize("hermes", [True, False], ids=["an-ordinary-hermes-answers", "no-hermes"])
def test_a_development_clone_is_never_touched(machine, where, hermes):
    place, cwd = WHERE[where]
    clone = _clone(machine["home"] / place)
    if hermes:
        _stock_hermes(machine)
    before = _state(clone)

    result = _install(machine, env=MOVED, cwd=machine["home"] / cwd)

    said = result.stdout + result.stderr
    assert result.returncode == 0 and "MOVED" not in said, said
    assert _state(clone) == before, "every file, the git state and the node as they were"
    assert str(clone) in said and "did not put it there" in said and "left as it is" in said, said
    if hermes:
        assert "RAN blackbox setup" in said and "CLONED" not in said, "Blackbox goes into that Hermes"
    else:
        assert "INSTALLED" in said and "Blackbox goes to " in said, said


def _proof_mark(machine, ours):
    (ours / ".git" / "blackbox-installed").write_text("", encoding="utf-8")


def _proof_manifest(machine, ours):
    folder = machine["hermes"] / "blackbox" / "install-manifest"
    folder.mkdir(parents=True)
    (folder / "manifest.tsv").write_text(f"host\t{ours}\n", encoding="utf-8")


def _proof_service(machine, ours):
    agents = machine["home"] / "Library" / "LaunchAgents"
    agents.mkdir(parents=True)
    (agents / "ai.umanitek.blackbox-dkg.plist").write_text(f"<string>{ours}/.dkg</string>", encoding="utf-8")


def _proof_unit(machine, ours):
    units = machine["home"] / ".config" / "systemd" / "user"
    units.mkdir(parents=True)
    (units / "blackbox-dkg.service").write_text(f"Environment=DKG_HOME={ours}/.dkg\n", encoding="utf-8")


def _proof_command(machine, ours):
    _launcher(machine, "hermes-acp", ours / ".hermes" / "bin" / "hermes-acp")


@pytest.mark.parametrize("proof", [_proof_mark, _proof_manifest, _proof_service, _proof_unit],
                         ids=lambda case: case.__name__.removeprefix("_proof_"))
def test_with_proof_of_an_earlier_install_it_is_blackboxs_own(machine, proof):
    """The move that stopped half-way: the hermes command already runs the other Hermes."""
    ours = _clone(machine["home"] / "agent-blackbox").resolve()
    proof(machine, ours)
    _stock_hermes(machine)
    result = _install(machine, env=MOVED)
    assert f"MOVED {ours}" in result.stdout, result.stdout + result.stderr


def test_a_hermes_command_alone_is_no_proof(machine):
    ours = _clone(machine["home"] / "agent-blackbox").resolve()
    _proof_command(machine, ours)
    _stock_hermes(machine)
    before = _state(ours)
    result = _install(machine, env=MOVED)
    assert "MOVED" not in result.stdout and _state(ours) == before, result.stdout + result.stderr


def test_a_move_the_installer_had_begun_is_finished_from_anywhere(machine):
    ours = _clone(machine["home"] / "somewhere" / "agent-blackbox").resolve()
    (machine["hermes"] / "blackbox").mkdir(parents=True)
    (machine["hermes"] / "blackbox" / "moving-from").write_text(f"{ours}\n", encoding="utf-8")
    _stock_hermes(machine)
    result = _install(machine, env=MOVED)
    assert f"MOVED {ours}" in result.stdout, result.stdout + result.stderr


def test_a_folder_the_person_names_still_needs_proof_before_it_is_moved(machine):
    clone = _clone(machine["home"] / "named")
    _stock_hermes(machine)
    before = _state(clone)
    result = _install(machine, env=f'{MOVED}\nBLACKBOX_INSTALL_DIR="{clone}"')
    assert "MOVED" not in result.stdout and "RAN blackbox setup" in result.stdout and _state(clone) == before, result.stdout + result.stderr


def test_an_install_leaves_the_mark_in_its_own_checkout_only(machine):
    cloned = 'verify_install() { mkdir "$BLACKBOX_INSTALL_ROOT/.git"; }\nBLACKBOX_CHECKOUT_MANAGED=true'
    assert _install(machine, env=cloned).returncode == 0
    assert (machine["root"] / ".git" / "blackbox-installed").is_file()


def test_a_run_from_the_persons_own_clone_marks_nothing(machine):
    (machine["root"] / ".git").mkdir(parents=True)
    _install(machine, local_checkout=True, env="BLACKBOX_CHECKOUT_MANAGED=false")
    assert not (machine["root"] / ".git" / "blackbox-installed").exists()


def test_the_version_question_never_ends_the_install(machine):
    """A Hermes that still writes when its first line was read got a broken pipe, and the run ended with no word."""
    program = _hermes_at(machine["home"] / "stock-hermes")
    program.write_text(program.read_text(encoding="utf-8").replace("exit 0; }", 'i=0; while [ $i -lt 20000 ]; do echo "more and more text $i" || exit 1; '
                                                                   "i=$((i+1)); done; exit 0; }"), encoding="utf-8")
    (machine["bin"] / "hermes").symlink_to(program)
    result = _install(machine)
    assert result.returncode == 0 and "RAN blackbox setup" in result.stdout, (result.returncode, result.stdout[-300:], result.stderr[-300:])
    assert os.access(program, os.X_OK)


# ── A developer's own Hermes command proves nothing by itself ────────────────────────────────────

def _setup_hermes_ran_in(clone: Path, machine: dict[str, Path]) -> None:
    """What ./setup-hermes.sh in a clone leaves: ~/.local/bin/hermes and hermes-acp running that clone."""
    for name in ("hermes", "hermes-acp"):
        _launcher(machine, name, clone.resolve() / ".hermes" / "bin" / name)


@pytest.mark.parametrize("where", ["inside-the-clone", "beside-it"])
def test_a_clone_whose_own_setup_made_the_hermes_command_is_not_installed_into(machine, where):
    place, cwd = WHERE[where]
    clone = _clone(machine["home"] / place)
    _setup_hermes_ran_in(clone, machine)
    before = _state(clone)

    result = _install(machine, cwd=machine["home"] / cwd)

    assert _state(clone) == before and "CLONED" not in result.stdout.split("left as it is")[0], result.stdout + result.stderr
    assert not (clone / ".git" / "blackbox-installed").exists()


def test_a_hermes_command_with_the_mark_still_finds_the_install(machine):
    ours = _clone(machine["home"] / "projects" / "agent-blackbox")
    (ours / ".git" / "blackbox-installed").touch()
    _setup_hermes_ran_in(ours, machine)
    result = _install(machine)
    assert result.returncode == 0 and "INSTALLED" in result.stdout, result.stdout + result.stderr
    assert not (machine["home"] / "agent-blackbox").exists(), "no second checkout"


def test_a_clone_with_its_own_hermes_beside_hermes_desktops_is_not_moved(machine):
    """./setup-hermes.sh in a clone, and Hermes Desktop's Hermes in ~/.hermes/hermes-agent."""
    clone = _clone(machine["home"] / "projects" / "agent-blackbox")
    _setup_hermes_ran_in(clone, machine)
    _hermes_at(machine["hermes"] / "hermes-agent")
    before = _state(clone)
    result = _install(machine, env=MOVED)
    assert "MOVED" not in result.stdout and _state(clone) == before, result.stdout + result.stderr
