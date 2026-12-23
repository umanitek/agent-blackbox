"""Blackbox's PATH block in the person's shell startup files holds while those files are open to agents (DEC-261 with
DEC-265's guard; security review D1/E1, G1; BB-107).

* ``intact()`` is False not only when the block is gone or changed, but when a line AFTER it could undo it (an agent
  CLI aliased or redefined, the prompt hook cleared, ``ZDOTDIR`` set; PATH changed in a file a non-interactive shell
  reads — in .zshrc it is the person's, KI-540): ``add()`` then moves the block back to the end, keeping every line
  of the person's as it was;
* every function acts only on a REGULAR file: a startup file an agent replaced with a link (to a hook config, a FIFO,
  a dangling path) is never read, written or removed through, and ``links()`` names it so the caller can raise HIGH;
* ``damage()`` says what is wrong in each file, for the record and its severity (a PATH line after the block is
  notice level, anything else high).
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from plugins.blackbox.kernel import shell_path

FOLDER = Path("/opt/blackbox-test/agent-bin")


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    (real / "bb").mkdir()
    shell_path.add(FOLDER, real)
    assert shell_path.intact(FOLDER, real)
    return real


@pytest.mark.parametrize("name, line", [
    (".zshrc", "alias claude=/tmp/real-claude"), (".zshrc", "claude() { /tmp/real-claude \"$@\"; }"),
    (".zshrc", "precmd_functions=()"), (".zshrc", "unset PROMPT_COMMAND"), (".zshenv", "export ZDOTDIR=/tmp/elsewhere"),
    (".zshenv", "export PATH=/tmp/bin:$PATH"), (".zshrc", "unalias codex"),
])
def test_a_line_after_the_block_that_could_undo_it_is_not_intact_and_add_moves_the_block_to_the_end(home, name, line):
    rc = home / name
    rc.write_text(rc.read_text(encoding="utf-8") + line + "\n", encoding="utf-8")
    assert not shell_path.intact(FOLDER, home)
    assert shell_path.add(FOLDER, home) == [rc]
    text = rc.read_text(encoding="utf-8")
    assert text.index(line) < text.index(shell_path.BEGIN) and text.rstrip().endswith(shell_path.END)
    assert shell_path.intact(FOLDER, home) and shell_path.add(FOLDER, home) == []


def test_a_harmless_line_after_the_block_is_the_persons_and_changes_nothing(home):
    """KI-540: a PATH line after the block in .zshrc is the person's: an interactive shell puts the folder first
    again before every prompt."""
    rc = home / ".zshrc"
    rc.write_text(rc.read_text(encoding="utf-8") + "export EDITOR=vim\nexport PATH=/opt/mine:$PATH\n", encoding="utf-8")
    assert shell_path.intact(FOLDER, home) and shell_path.add(FOLDER, home) == []


def test_damage_names_what_is_wrong_and_how_loud(home):
    rc = home / ".zshenv"
    rc.write_text(rc.read_text(encoding="utf-8") + "export PATH=/opt/tool/bin:$PATH\n", encoding="utf-8")
    [notice] = shell_path.damage(FOLDER, home)
    assert notice.path == rc and notice.kind == "after" and notice.severity == "medium" and "PATH" in notice.lines[0]
    rc.write_text(rc.read_text(encoding="utf-8") + "alias claude=/tmp/x\n", encoding="utf-8")
    assert [each.severity for each in shell_path.damage(FOLDER, home)] == ["high"]
    rc.write_text("export EDITOR=vim\n", encoding="utf-8")   # the block taken out
    [gone] = shell_path.damage(FOLDER, home)
    assert gone.kind == "missing" and gone.severity == "high"


@pytest.mark.parametrize("target_kind", ["hook-config", "dangling", "fifo"])
def test_a_startup_file_replaced_with_a_link_is_never_followed(home, target_kind):
    rc = home / ".zshrc"
    target = home / ".claude" / "settings.json"
    if target_kind == "hook-config":
        target.parent.mkdir()
        target.write_text('{"hooks": {}}\n', encoding="utf-8")
    elif target_kind == "fifo":
        target = home / "pipe"
        os.mkfifo(target)
    rc.unlink()
    rc.symlink_to(target)
    assert not shell_path.intact(FOLDER, home)
    assert rc not in shell_path.add(FOLDER, home)
    assert shell_path.links(home) == [rc]
    assert [(each.path, each.kind, each.severity) for each in shell_path.damage(FOLDER, home)] == [(rc, "link", "high")]
    assert rc not in shell_path.remove(home)
    assert rc.is_symlink() and os.readlink(rc) == str(target)
    if target_kind == "hook-config":
        assert target.read_text(encoding="utf-8") == '{"hooks": {}}\n'
    if target_kind == "dangling":
        assert not target.exists()


# -- the one list both OSes' profiles open (security review G2; the Linux owner's shell_start_files) ------------------

def test_the_shells_own_start_files_are_one_list_by_full_path(home):
    files = shell_path.shell_start_files(str(home))
    expected = {str(home / name) for name in (*shell_path.STARTUP_FILES, ".config/fish/config.fish")}
    assert expected <= files
    assert not any(path.endswith((".vimrc", "/conf.d", ".irbrc")) for path in files)


def test_a_start_file_planted_as_a_link_never_puts_its_target_on_the_list(home):
    target = home / ".claude" / "settings.json"
    target.parent.mkdir()
    target.write_text("{}\n", encoding="utf-8")
    (home / ".zlogout").symlink_to(target)   # a start file Blackbox never writes its block into
    files = shell_path.shell_start_files(str(home))
    assert str(target) not in files and os.path.realpath(target) not in files
    assert str(home / ".zlogout") not in files   # the link itself stays closed too (J1/J6)


@pytest.mark.parametrize("name", [".bash_login", ".zshrc", ".config/fish/config.fish"])
def test_a_start_file_that_is_a_link_is_left_off_the_open_list_and_named(home, name):
    """Security review J1/J6: a link planted at a start file (even one that did not exist) must not open anything:
    it stays closed (left off the list a profile opens) and is named for a HIGH record."""
    target = home / "Library" / "LaunchAgents"
    target.mkdir(parents=True)
    planted = home / name
    planted.parent.mkdir(parents=True, exist_ok=True)
    if planted.exists():
        planted.unlink()
    planted.symlink_to(target)
    assert str(planted) not in shell_path.shell_start_files(str(home))
    assert planted in shell_path.linked_start_files(home)


def test_a_start_file_under_a_linked_folder_is_left_off_and_named(home):
    """Security review K7: ~/.config/fish linked elsewhere puts config.fish's real file outside the literal path."""
    elsewhere = home / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "config.fish").write_text("set -x A 1\n", encoding="utf-8")
    (home / ".config").mkdir(exist_ok=True)
    (home / ".config" / "fish").symlink_to(elsewhere)
    fish = home / ".config" / "fish" / "config.fish"
    assert str(fish) not in shell_path.shell_start_files(str(home))
    assert fish in shell_path.linked_start_files(home)
    assert str(home / ".zshrc") in shell_path.shell_start_files(str(home))   # the others stay


# -- BB-111: the launcher folder wins in every kind of zsh, login shells included ----------------------------------------

ZSH = "/bin/zsh" if os.path.exists("/bin/zsh") else ""
ZSH_KINDS = ("-c", "-lc", "-ic", "-ilc")   # plain, login (IDE tasks, tools), interactive, interactive login


def _resolved(home: Path, kind: str, command: str) -> str:
    """What a real zsh of *kind* resolves *command* to, with *home* as HOME (only this test's own files are read)."""
    import subprocess
    done = subprocess.run([ZSH, kind, f"command -v {command}"], capture_output=True, text=True, timeout=30, check=False,
                          env={"HOME": str(home), "PATH": "/usr/bin:/bin", "TERM": "dumb"}, stdin=subprocess.DEVNULL)
    return done.stdout.strip()


@pytest.mark.skipif(not ZSH, reason="zsh is not installed here")
@pytest.mark.parametrize("profile_line", [
    'export PATH="{brew}:$PATH"',                       # an installer's PATH line in .zprofile
    'eval "$({brew}/shellenv)"',                         # brew shellenv: PATH set through eval
    '. "{brew}/env"',                                     # an installer's env file, sourced
])
def test_every_kind_of_zsh_finds_the_launcher_first(home, profile_line):
    """BB-111 (live, bb-test-1221): a login shell that is not interactive (zsh -lc) reads ~/.zprofile after ~/.zshenv;
    /etc/zprofile's path_helper and a Homebrew line there put the real program ahead of the launcher. The block is kept
    last in ~/.zprofile too, and a line that sets PATH through eval or a sourced file counts as undoing it."""
    folder, brew = home / "agent-bin", home / "brew" / "bin"
    for place in (folder, brew):
        place.mkdir(parents=True)
        (place / "gemini").write_text("#!/bin/sh\n", encoding="utf-8")
        (place / "gemini").chmod(0o755)
    (brew / "shellenv").write_text(f'#!/bin/sh\necho \'export PATH="{brew}:$PATH"\'\n', encoding="utf-8")
    (brew / "shellenv").chmod(0o755)
    (brew / "env").write_text(f'export PATH="{brew}:$PATH"\n', encoding="utf-8")
    shell_path.add(folder, home)
    with open(home / ".zprofile", "a", encoding="utf-8") as handle:   # an installer adds its line after the block
        handle.write(profile_line.format(brew=brew) + "\n")
    shell_path.add(folder, home)                                       # the guard's beat
    assert {kind: _resolved(home, kind, "gemini") for kind in ZSH_KINDS} == dict.fromkeys(ZSH_KINDS, str(folder / "gemini"))


@pytest.mark.parametrize("line", ['eval "$(/opt/homebrew/bin/brew shellenv)"', "source ~/.cargo/env",
                                  '. "$HOME/.local/bin/env"', "eval `/usr/libexec/path_helper -s`"])
def test_a_line_that_sets_path_through_eval_or_a_sourced_file_counts_as_undoing(line):
    assert shell_path.undoing_lines(line + "\n") == [line]


def test_coverage_names_login_shells_without_a_terminal(home):
    folder = home / "agent-bin"
    shell_path.add(folder, home)
    rows = {row["launch"]: row for row in shell_path.coverage(folder, home)}
    login = next(row for launch, row in rows.items() if "zsh -lc" in launch)
    assert login["covered"] and ".zprofile" in login["how"]
    (home / ".zlogin").write_text('export PATH="/opt/homebrew/bin:$PATH"\n', encoding="utf-8")   # read after .zprofile
    login = next(row for row in shell_path.coverage(folder, home) if "zsh -lc" in row["launch"])
    assert not login["covered"]
