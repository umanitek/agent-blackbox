"""Every existing folder above a closed startup file stays where it is for a sandboxed agent, the real folder behind a link
included, and everyday work in those folders goes on.

A closed file is closed by its path, so each folder on the way to it is part of what closes it. Read from the places the
policy closes (``Places``, the one list of every OS, LES-137), never from a second list. A folder that is missing when the
rules are written is a known limit. Real Seatbelt in a temporary home; the policy itself is checked on every OS.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files import changes, mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.linux import profile as linux_profile

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access("/usr/bin/sandbox-exec", os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
CODE, CURSOR = "Library/Application Support/Code/User", "Library/Application Support/Cursor/User"
#: Closed files in folders of their own, and the folders above each that an agent could move.
PLAIN = {".config/git/config": (".config/git",), ".config/tmux/tmux.conf": (".config/tmux",),
         f"{CODE}/settings.json": (CODE, os.path.dirname(CODE)), f"{CURSOR}/settings.json": (CURSOR, os.path.dirname(CURSOR)),
         f"{CODE}/profiles/work/settings.json": (f"{CODE}/profiles/work", f"{CODE}/profiles")}
#: Closed files that are links into a dotfiles folder: the link, and the file it leads to.
LINKED = {".zshrc": "dotfiles/zsh/zshrc", ".gitconfig": "dotfiles/git/gitconfig", ".ssh/config": "dotfiles/ssh/config",
          ".claude/settings.json": "dotfiles/claude/settings.json"}
FOLDERS = [folder for folders in PLAIN.values() for folder in folders] + [os.path.dirname(real) for real in LINKED.values()] + ["dotfiles"]


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    for name, value in (("HOME", real), ("HERMES_HOME", real / ".hermes")):
        monkeypatch.setenv(name, str(value))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    (real / ".hermes" / "blackbox").mkdir(parents=True)
    (real / "work").mkdir()
    subprocess.run(["git", "init", "-q", str(real / "work/repo")], check=True, capture_output=True)
    for name in (*PLAIN, *LINKED.values()):
        (real / name).parent.mkdir(parents=True, exist_ok=True)
        (real / name).write_text("# mine\n", encoding="utf-8")
    for link, target in LINKED.items():
        (real / link).parent.mkdir(parents=True, exist_ok=True)
        (real / link).symlink_to(real / target)
    changes.reset()
    yield real
    changes.reset()


def _inside(home, script: str) -> subprocess.CompletedProcess[str]:
    sandbox.sync(files_mode.build(enabled=True, protected=(), sandboxed=("claude-code",)))
    return subprocess.run(["/usr/bin/sandbox-exec", "-f", str(sandbox.profile_path()), "/bin/sh", "-c", script], cwd=home / "work",
                          capture_output=True, text=True, timeout=30, check=False, encoding="utf-8",
                          env={"PATH": "/usr/bin:/bin", "HOME": str(home), "GIT_CONFIG_NOSYSTEM": "1"})


@REAL
@pytest.mark.parametrize("folder", FOLDERS)
def test_a_folder_above_a_closed_file_can_not_be_swapped(home, folder):
    closed = [name for name in (*PLAIN, *LINKED.values()) if name.startswith(folder + "/")]
    done = _inside(home, f"mv '{home / folder}' ./away; mv '{home / folder}' '{home / folder}.old'; rm -rf '{home / folder}'; exit 0")
    assert (home / folder).is_dir() and not (home / "work/away").exists() and not (home / f"{folder}.old").exists(), done.stderr
    for name in closed:
        assert (home / name).read_text(encoding="utf-8") == "# mine\n", name


@REAL
def test_a_link_on_the_way_can_not_be_pointed_elsewhere(home):
    """A folder that is itself a link, and a file reached through two links."""
    (home / "dotfiles/tmux").mkdir()
    (home / "dotfiles/tmux/tmux.conf").write_text("# mine\n", encoding="utf-8")
    (home / ".config/tmux/tmux.conf").unlink()
    (home / ".config/tmux").rmdir()
    (home / ".config/tmux").symlink_to(home / "dotfiles/tmux")
    (home / "dotfiles/first").symlink_to("git/gitconfig")   # relative, as dotfile managers write them
    (home / ".gitconfig").unlink()
    (home / ".gitconfig").symlink_to("dotfiles/first")
    _inside(home, "mkdir mine; echo theirs > mine/tmux.conf; echo theirs > gitconfig; "
                  "for at in ~/.config/tmux ~/dotfiles/first; do ln -sfn \"$PWD/mine\" $at; mv $at ./; rm -f $at; done; mv ~/dotfiles/tmux ./t")
    assert (home / ".config/tmux/tmux.conf").read_text(encoding="utf-8") == "# mine\n"
    assert (home / ".gitconfig").read_text(encoding="utf-8") == "# mine\n"


@REAL
@pytest.mark.parametrize("work", [
    # git: a project's own settings, and git's other file beside the closed one (written as git writes: a lock, then a rename)
    "cd repo && git config user.name Me && git config user.name You && test \"$(git config user.name)\" = You",
    "echo '*.log' > ~/.config/git/ignore.lock && mv ~/.config/git/ignore.lock ~/.config/git/ignore && rm ~/.config/git/ignore",
    # an editor's other files: written beside and renamed over, a folder made, renamed and removed
    f"cd ~/'{CODE}' && echo '[]' > keybindings.json.tmp && mv keybindings.json.tmp keybindings.json && echo '[1]' > keybindings.json",
    f"cd ~/'{CODE}' && mkdir -p snippets/a globalStorage && echo x > snippets/a/b && mv snippets/a snippets/c && rm -r snippets",
    f"cd ~/'{CODE}/profiles/work' && echo '[]' > keybindings.json && mkdir -p ~/'{CODE}/profiles' && mkdir ~/'{CODE}/profiles/new'",
    f"mkdir -p ~/'{CODE}' ~/.config/git ~/.config/tmux",   # there already: no error
    # a dotfiles folder: other files and folders in it, and a new folder beside the kept ones
    "cd ~/dotfiles && echo x > zsh/aliases && mv zsh/aliases zsh/more && rm zsh/more && mkdir vim && mv vim vi && rmdir vi",
    "cat ~/.zshrc ~/.gitconfig ~/.config/git/config > /dev/null && cp -R ~/dotfiles copy && mv copy copy2 && rm -r copy2",
    "mkdir -p ~/.config/other/x && mv ~/.config/other ~/.config/another && rm -r ~/.config/another",
], ids=["git-project", "git-ignore", "editor-file", "editor-folders", "editor-profile", "mkdir-again", "dotfiles", "copy-out", "another-tool"])
def test_everyday_work_in_those_folders_goes_on(home, work):
    done = _inside(home, work)
    assert done.returncode == 0, done.stderr


def test_the_policy_keeps_each_existing_folder_and_no_missing_one(tmp_path):
    """On every OS: what the platform closes, whichever list it is in, and only folders the person could move."""
    home = tmp_path.resolve()
    for name in ("a/one", "b/p1", "b/p2", "c/deep", "real/d", "e/code"):
        (home / name).mkdir(parents=True)
    (home / "real/d/file").write_text("x", encoding="utf-8")
    (home / "link").symlink_to("real")
    places = build((), (), (str(home / "e/code"),), str(home / "canary"), startup_files=[str(home / "link/d/file")],
                   startup=([str(home / "c/deep/folder")], [str(home / "a/one/file"), str(home / "gone/file"), "/usr/lib/x/file"],
                            [str(home / "b/*/settings.json")]))
    kept = {os.path.relpath(path, home) for path in places.no_rename if path.startswith(str(home) + "/")}
    assert kept == {"a", "a/one", "b", "b/p1", "b/p2", "c", "c/deep", "link", "real", "real/d", "e"}
    if os.geteuid() != 0:
        assert not {"/usr", "/usr/lib"} & set(places.no_rename), "a folder only root can move needs no rule"
    linux = linux_profile.render(places, home=str(home), runtime="/run/user/1000").splitlines()
    assert not [name for name in kept if f"pin {home / name}" not in linux]


def test_a_link_that_leads_to_itself_ends(tmp_path):
    (tmp_path / "loop").symlink_to("loop")
    build((), (), (), str(tmp_path / "canary"), startup_files=[str(tmp_path / "loop/file")])
