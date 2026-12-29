"""The files a person's ssh settings include, and their public keys, are startup places in every layer.

``~/.ssh/config`` was closed to an agent's writes; a file it includes, which ssh reads the same way, was not, nor was an
existing ``.pub`` file. Both layers read the one list (``kernel.persistence_places.ssh_files``, LES-137), and that list
follows the person's own ``Include`` lines. Red on 59837c0dca.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox import guard
from plugins.blackbox.kernel import persistence_places, remote_hosts
from plugins.blackbox.kernel.persistence_places import ssh_files
from plugins.blackbox.shields.files import changes, mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.linux import placeholders

SETTINGS = """Include config.d/*
Match host web
  include = "~/own/team hosts" ~/dot/*.conf  # the team's
INCLUDE %d/percent ${SSH_TEAM}/env
Host web
"""
#: Closed in every layer: the usual names, and what :data:`SETTINGS` includes (``own/more`` through an included file).
CLOSED = (".ssh/config.d/new", ".ssh/config.d/old", ".orbstack/ssh/config", ".colima/ssh_config", ".ssh/id_rsa.pub",
          "own/team hosts", "own/more", "dot/a.conf", "dot/new.conf", "percent", "team/env")
OPEN = ("own/notes", "dot/notes.txt", "project/config", "project/id.pub", ".ssh/known_hosts")


@pytest.fixture
def home(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(root))
    monkeypatch.setenv("HERMES_HOME", str(root / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(root / ".hermes" / "blackbox"))
    monkeypatch.setenv("SSH_TEAM", str(root / "team"))
    for folder in (".ssh/config.d", ".orbstack/ssh", ".colima", "own", "dot", "team", "project", ".hermes/blackbox"):
        (root / folder).mkdir(parents=True)
    (root / ".ssh/config").write_text(SETTINGS, encoding="utf-8")
    for name in (".ssh/config.d/old", ".orbstack/ssh/config", ".colima/ssh_config", ".ssh/id_rsa.pub", "dot/a.conf"):
        (root / name).write_text("# old\n", encoding="utf-8")
    (root / "own/team hosts").write_text("Include ~/own/more\n", encoding="utf-8")
    return root


def _decision(home, tool: str, args: dict) -> str:
    return guard.tool_call_verdict(tool, args, cwd=str(home / "project"))["decision"] or ""


@pytest.mark.parametrize("mode", ["audit", "block"])
def test_the_hooks_refuse_a_write_to_every_one(home, monkeypatch, mode):
    monkeypatch.setenv("BLACKBOX_MODE", mode)
    for name in CLOSED:
        assert _decision(home, "terminal", {"command": f"echo x >> '{home / name}'"}) == "block", name
        assert _decision(home, "write_file", {"path": str(home / name), "content": "x"}) == "block", name
        code = f"python3 -c \"open('{home / name}', 'w').write('x')\""
        assert _decision(home, "terminal", {"command": code}) == "block", name
    for command in ("cp a ~/.ssh/config.d/b", "ln -sf /tmp/a ~/.ssh/id_rsa.pub", "mv ~/.ssh/config.d ~/x",
                    "ssh-keygen -y -f k > ~/.ssh/id_rsa.pub", "ssh-keygen -t rsa -f ~/.ssh/config.d/k",
                    "ssh -F ~/.orbstack/ssh/config vm ls > ~/.ssh/config.d/b", "ssh -E ~/.ssh/config.d/b vm", "rm ~/.ssh/*.pub",
                    "git clone user.signingkey ~/.ssh/config.d", "git init user.signingkey ~/own/more", "git clone user.signingkey ~/own/more",
                    "git -C ~ clone user.signingkey ~/own/more", "git config --file ~/own/more user.signingkey x", "git clone other ~/.ssh/config.d"):
        assert _decision(home, "terminal", {"command": command}) == "block", command
    for name in OPEN:
        assert _decision(home, "terminal", {"command": f"echo x >> '{home / name}'"}) != "block", name


def test_reading_them_is_no_change(home, monkeypatch):
    monkeypatch.setenv("BLACKBOX_MODE", "audit")   # Block refuses some of these for the person's own ~/.ssh/* item
    for command in ("cat ~/.ssh/config.d/old", "ls ~/.ssh/config.d", "ssh -F ~/.orbstack/ssh/config vm ls", "ssh -i ~/.ssh/id_rsa.pub vm ls",
                    "ssh-keygen -lf ~/.ssh/id_rsa.pub", "ssh-copy-id -i ~/.ssh/id_rsa.pub u@192.0.2.1", "cp ~/.ssh/id_rsa.pub .",
                    "git config --global user.signingkey ~/.ssh/id_rsa.pub", "git -c user.signingkey=~/.ssh/id_rsa.pub commit -m x",
                    "git -C . config user.signingkey ~/.ssh/id_rsa.pub", "ssh-keygen -t ed25519 -f ~/.ssh/new",
                    "gh ssh-key add ~/.ssh/id_rsa.pub", "cat < ~/.ssh/id_rsa.pub"):
        found = guard.tool_call_verdict("terminal", {"command": command}, cwd=str(home / "project"))["findings"]
        assert not [finding for finding in found if finding["identifier"].endswith(persistence_places.STARTUP_ITEM)], command


def test_an_include_the_person_adds_is_read_at_the_next_call(home):
    write = {"command": f"echo x >> '{home / 'later/hosts'}'"}
    assert _decision(home, "terminal", write) != "block"
    with open(home / "own/more", "w", encoding="utf-8") as settings:   # an included file includes another
        settings.write("Include ~/later/hosts\n")
    assert _decision(home, "terminal", write) == "block"


def test_an_include_that_leads_to_itself_ends(home):
    (home / "own/more").write_text("Include ~/.ssh/config ~/own/more ~other/x\n", encoding="utf-8")
    assert str(home / "own/more") in ssh_files.included(str(home)).files


def test_a_broad_include_never_closes_the_home_or_the_ssh_folder(home):
    (home / ".ssh/config").write_text("Include * ~/* /*\n", encoding="utf-8")
    assert not {str(home), str(home / ".ssh"), "/"} & set(ssh_files.included(str(home)).folders)


def _chain(folder, count: int) -> None:
    """*count* settings files in *folder*, each including the next: ``0`` … (the last one's is not there)."""
    folder.mkdir(parents=True, exist_ok=True)
    for at in range(count):
        (folder / f"s{at}").write_text(f"Include {folder}/s{at + 1}\n", encoding="utf-8")


def _limits(home) -> dict[str, str]:
    """Each limit of the reader and a file only settings it did not read include."""
    _chain(home / "chain", ssh_files.MAX_FILES + 20)
    for at in range(ssh_files.MAX_MATCHES + 20):
        (home / f"wide/{at:03}").mkdir(parents=True)
        (home / f"wide/{at:03}/config").write_text(f"Include ~/wide/{at:03}/extra\n", encoding="utf-8")
    (home / "large").mkdir()
    (home / "large/config").write_text("#" * ssh_files.MAX_BYTES + "\nInclude ~/large/extra\n", encoding="utf-8")
    return {"~/chain/s0": f"chain/s{ssh_files.MAX_FILES + 10}", "~/wide/*/config": f"wide/{ssh_files.MAX_MATCHES + 10:03}/extra",
            "~/large/config": "large/extra"}


@pytest.mark.parametrize("mode", ["audit", "block"])
def test_past_a_limit_the_whole_folder_is_closed_in_every_layer(home, monkeypatch, mode):
    """Red on 448654aebb: what a settings file past the limits, or too large, includes stayed open, with a line in the log."""
    monkeypatch.setenv("BLACKBOX_MODE", mode)
    for include, unread in _limits(home).items():
        (home / ".ssh/config").write_text(f"Include {include}\n", encoding="utf-8")
        assert _decision(home, "write_file", {"path": str(home / unread), "content": "x"}) == "block", include
        folder = str(home / unread.split("/")[0])
        assert folder in ssh_files.included(str(home)).folders
        for system in ("darwin", "linux"):
            assert folder in persistence_places.startup_places(str(home), (), system)[0], (include, system)
        assert _decision(home, "write_file", {"path": str(home / "project/config"), "content": "x"}) != "block"


def test_past_a_limit_in_the_ssh_folder_ssh_still_keeps_its_known_hosts(home):
    _chain(home / ".ssh", ssh_files.MAX_FILES + 20)
    (home / ".ssh/known_hosts").write_text("", encoding="utf-8")
    (home / ".ssh/config").write_text("Include s0\n", encoding="utf-8")
    found = ssh_files.included(str(home))
    assert str(home / f".ssh/s{ssh_files.MAX_FILES + 10}") in found.files and str(home / ".ssh/known_hosts") not in found.files
    assert not {str(home), str(home / ".ssh")} & set(found.folders)


@pytest.fixture(params=["by its mode", "by the reader"])
def deny(request, monkeypatch):
    """``deny(path)``: the settings file stays there and this process can not read it, as when a file is closed to the
    agent a hook runs in: by the file's own mode (nothing to an account that reads everything), and by the readers' answer."""
    if request.param == "by its mode":
        if os.geteuid() == 0:
            pytest.skip("root reads a file of any mode; the other case covers it")
        return lambda path: path.chmod(0)
    denied: set[str] = set()
    for module in (ssh_files, remote_hosts):
        read = module.read_small_text
        monkeypatch.setattr(module, "read_small_text",
                            lambda path, *rest, _read=read, **kw: None if str(path) in denied else _read(path, *rest, **kw))

    def close(path) -> None:
        denied.add(str(path))
        os.utime(path, ns=(0, 0))   # a new mode gives the file a new stamp, and a kept reading is made again: so here
    return close


@pytest.mark.parametrize("mode", ["audit", "block"])
def test_settings_the_hooks_process_can_not_read_are_never_read_as_including_nothing(home, monkeypatch, deny, mode):
    """LES-PENDING-3f6a7e: a file closed to the agent is closed to the hook that runs in it. Could not tell closes the
    folder of the unread file; in ``~/.ssh``, each file but the hosts ssh writes there."""
    monkeypatch.setenv("BLACKBOX_MODE", mode)
    (home / ".ssh/team").write_text("Host web\n", encoding="utf-8")
    (home / ".ssh/known_hosts").write_text("", encoding="utf-8")

    deny(home / "own/team hosts")   # only this file names own/more
    found = ssh_files.included(str(home))
    assert str(home / "own") in found.folders
    for name in ("own/more", "own/new"):
        assert _decision(home, "write_file", {"path": str(home / name), "content": "x"}) == "block", name

    deny(home / ".ssh/config")
    found = ssh_files.included(str(home))
    assert {str(home / name) for name in (".ssh/config", ".ssh/team", ".ssh/config.d/old", ".ssh/id_rsa.pub")} <= set(found.files)
    for name in (".ssh/config", ".ssh/team", ".ssh/config.d/new", ".ssh/id_rsa.pub"):
        assert _decision(home, "write_file", {"path": str(home / name), "content": "x"}) == "block", name
    for name in (".ssh/known_hosts", "project/config"):
        assert str(home / name) not in found.files
        assert _decision(home, "terminal", {"command": f"echo x >> '{home / name}'"}) != "block", name


@pytest.mark.parametrize("unread", [".ssh/config", "own/team hosts"])
def test_with_settings_it_can_not_read_no_host_is_called_remote(home, deny, unread):
    """The same for the other reader: any alias could lead back here, so a command run there is judged as run here."""
    (home / "own/team hosts").write_text("Host box\n  HostName 192.0.2.1\n", encoding="utf-8")   # one level, which it reads
    assert remote_hosts.is_remote("other.example", str(home))
    deny(home / unread)
    assert not remote_hosts.is_remote("other.example", str(home)) and not remote_hosts.is_remote("web", str(home))


def test_an_alias_in_an_included_file_named_with_quotes_points_here(home):
    """One reader of ``Include`` for the places and for ``remote_hosts``: a quoted path was split at its space there."""
    (home / "own/team hosts").write_text("Host box\n  HostName 127.0.0.1\n", encoding="utf-8")
    assert not remote_hosts.is_remote("box", str(home)) and remote_hosts.is_remote("other.example", str(home))


def test_both_layers_close_the_same_ssh_places(home):
    """Drift (LES-137): each ssh place in the one list reaches the hooks and each OS's sandbox."""
    found, judged = ssh_files.included(str(home)), persistence_places.hook_places(str(home)).starts
    fixed = [place.replace("{home}", str(home)) for place in (*ssh_files.LOGIN_FILES, *ssh_files.FILES, *ssh_files.FOLDERS)]
    listed = {*found.folders, *found.files, *found.globs, *fixed}
    assert listed <= set(judged)
    for system in ("darwin", "linux"):
        assert listed <= {place for places in persistence_places.startup_places(str(home), (), system) for place in places}, system
    assert str(home / ".ssh/id_rsa.pub") in found.files


def test_the_folders_that_hold_them_stay_in_place(home):
    kept = sandbox.policy(files_mode.build(enabled=True, protected=(), sandboxed=("codex",))).no_rename
    assert {str(home / name) for name in (".ssh", ".orbstack", ".orbstack/ssh", ".colima", "own", "dot", "team")} <= set(kept)
    (home / ".colima/ssh_config").unlink()
    (home / ".colima").rmdir()
    assert str(home / ".colima") not in ssh_files.holders(str(home)), "Colima can make its own folder"


def test_linux_gives_a_missing_included_file_a_placeholder(home):
    places = build((), (), (), str(home / "canary"), startup=persistence_places.startup_places(str(home), (), "linux"))
    (home / ".colima/ssh_config").unlink()
    _folders, files = placeholders.wanted(places, str(home))
    assert str(home / "own/more") in files
    assert str(home / ".colima/ssh_config") not in files, "not included: no placeholder makes the tool's file"


@pytest.mark.skipif(sys.platform != "darwin", reason="the macOS sandbox")
def test_the_real_sandbox_refuses_every_write_and_swap(home, tmp_path):
    changes.reset()
    sandbox.sync(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))
    real = home / "real-bin"
    real.mkdir()
    refused = [f"echo x >> '{home / name}'" for name in CLOSED]
    refused += [f"mv '{home / folder}' '{home}/project/away'" for folder in (".ssh/config.d", ".orbstack/ssh", ".orbstack", ".colima", "dot")]
    refused.append("rm -f ~/.ssh/id_rsa.pub")
    allowed = [f"echo x >> '{home / name}'" for name in OPEN] + ["cat ~/.ssh/config.d/old ~/.ssh/id_rsa.pub"]
    allowed.append("ssh-keygen -q -t ed25519 -N '' -f ~/.ssh/new && test -s ~/.ssh/new.pub")   # a new key: both halves
    lines = "\n".join(f'if bash -c "{command}" >/dev/null 2>&1; then echo "{index} yes"; else echo "{index} no"; fi'
                      for index, command in enumerate([*refused, *allowed]))
    (real / "codex").write_text("#!/usr/bin/env bash\n" + lines + "\n", encoding="utf-8")
    (real / "codex").chmod(0o755)
    ran = subprocess.run([str(sandbox.launcher_dir() / "codex")], capture_output=True, text=True, timeout=60, check=False, encoding="utf-8",
                         env={"PATH": f"{sandbox.launcher_dir()}:{real}:/usr/bin:/bin", "HOME": str(home), "SSH_TEAM": os.environ["SSH_TEAM"]})
    answers = dict(line.split() for line in ran.stdout.splitlines())
    assert [command for index, command in enumerate(refused) if answers[str(index)] != "no"] == []
    assert [command for index, command in enumerate(allowed, len(refused)) if answers[str(index)] != "yes"] == []
