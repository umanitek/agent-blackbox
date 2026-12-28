"""An install, an update or a failed one never loses the node's keys, the plugin copy or the node's settings.

BB-INSTALL-005: from the oldest layout (the node in ``~/.hermes/blackbox/dkg``) the node's folder is moved into the
new checkout; a later failure removed that checkout, keys and all. BB-INSTALL-004: a running hook that writes its
Python cache between the two renames of the plugin swap left the plugin folder nearly empty. BB-INSTALL-007: a
damaged node ``config.json`` read as empty and was written back as defaults. The same rule holds for the person's
Hermes ``config.yaml``: one that stays empty, or can not be read, stops the install.

The installer's own functions run in a sandbox HOME (the harness of ``test_blackbox_install_all_or_nothing``).
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from tests.plugins._blackbox_installer_shell import functions_with_callees
from tests.test_blackbox_install_all_or_nothing import TEXT, _function, _run, _sandbox

KEYS = {"config.json": '{"name": "mine", "relayPeers": ["/ip4/1"]}', "agent-keystore.json": "the only copy",
        "auth.token": "token", "store/data.bin": "graph"}
#: The installer's move of the node's folder, with what it calls.
_MOVE = "".join(_function(name) for name in ("node_settings_are_readable", "disk_of", "node_copy_is_whole", "move_node_folder",
                                             "migrate_legacy_blackbox_dkg_home") if f"\n{name}() {{\n" in TEXT)
as_person = pytest.mark.skipif(os.geteuid() == 0, reason="root writes into a read-only folder anyway")


def _files(root: Path) -> dict[str, str]:
    return {str(path.relative_to(root)): path.read_text(encoding="utf-8") for path in root.rglob("*") if path.is_file()}


# ── the node's keys (BB-INSTALL-005) ────────────────────────────────────────────────────────


def _failed_install_from_the_oldest_layout(tmp_path: Path, *, before: str = "", after: str = "") -> tuple[dict, Path, str]:
    paths = _sandbox(tmp_path)
    legacy = paths["hermes"] / "blackbox" / "dkg"
    for name, text in KEYS.items():
        (legacy / name).parent.mkdir(parents=True, exist_ok=True)
        (legacy / name).write_text(text, encoding="utf-8")
    (tmp_path / "venv" / "bin").mkdir(parents=True)
    (tmp_path / "venv" / "bin" / "python").symlink_to(sys.executable)
    done = _run(paths, f"""
VENV_DIR={shlex.quote(str(tmp_path / "venv"))}
{_MOVE}
{before}
install_record_begin
mkdir -p "$BLACKBOX_INSTALL_ROOT/plugins"
migrate_legacy_blackbox_dkg_home
[ -f "$BLACKBOX_DKG_HOME/agent-keystore.json" ] && echo "NODE-IS-IN-THE-CHECKOUT"
echo '{{"rewritten": true}}' >"$BLACKBOX_DKG_HOME/config.json"
: >"$BLACKBOX_DKG_HOME/.blackbox-auto-update-off"
{after}
exit 1
""")
    said = done.stdout + done.stderr
    assert done.returncode == 1 and "NODE-IS-IN-THE-CHECKOUT" in said, said
    return paths, legacy, said


def test_a_failed_install_puts_the_oldest_layouts_node_back_with_its_keys(tmp_path):
    paths, legacy, said = _failed_install_from_the_oldest_layout(tmp_path)
    assert legacy.is_dir(), said
    assert _files(legacy) == KEYS, "its settings too, as they were before this run"
    assert not paths["root"].exists() and "Checked: the Blackbox program and your settings are as they were before this attempt" in said


def test_a_node_copied_from_another_disk_stays_whole_where_it_was(tmp_path):
    paths, legacy, _said = _failed_install_from_the_oldest_layout(tmp_path, before='disk_of() { echo "$1"; }')
    assert _files(legacy) == KEYS and not paths["root"].exists()


def test_a_node_that_can_not_go_back_is_kept_where_it_is_and_named(tmp_path):
    paths, _legacy, said = _failed_install_from_the_oldest_layout(
        tmp_path, after='mkdir -p "$HOME/.hermes/blackbox/dkg/in-the-way"')
    node = paths["root"] / ".dkg"
    assert (node / "agent-keystore.json").read_text(encoding="utf-8") == "the only copy"
    assert sorted(path.name for path in paths["root"].iterdir()) == [".dkg"], "the rest of the attempt still goes"
    assert str(node) in said and "Checked: the Blackbox program and your settings are as they were" not in said


# ── a rollback deletes nothing before the saved copy is in place ────────────────────────────


def _put_back(tmp_path: Path, path: Path, copy: Path, before: str = "") -> subprocess.CompletedProcess[str]:
    script = f"""warn() {{ printf '%s\\n' "$*" >&2; }}
{before}
{functions_with_callees(TEXT, ["rollback_put_back"], provided=["warn"])}
rollback_put_back "$1" "$2"
"""
    return subprocess.run(["/bin/bash", "-c", script, "bash", str(path), str(copy)],
                          capture_output=True, text=True, timeout=60, check=False)


def _plugin(folder: Path, version: str) -> Path:
    folder.mkdir(parents=True)
    (folder / "plugin.yaml").write_text(f"version: {version}\n", encoding="utf-8")
    (folder / f"only_in_{version}.py").write_text("x = 1\n", encoding="utf-8")
    return folder


def test_a_folder_whose_saved_copy_can_not_be_read_stays_as_it_is(tmp_path):
    plugin = _plugin(tmp_path / "home" / "plugins" / "blackbox", "new")
    whole = _files(plugin)
    done = _put_back(tmp_path, plugin, tmp_path / "gone")
    assert plugin.is_dir() and _files(plugin) == whole and "Could not restore" in done.stderr


def test_a_rollback_swap_that_meets_a_running_hook_is_whole(tmp_path):
    plugin = _plugin(tmp_path / "home" / "plugins" / "blackbox", "new")
    saved = _plugin(tmp_path / "saved", "old")
    hook = f"""
mv() {{
    command mv "$@" || return 1
    if [ ! -e {shlex.quote(str(plugin))} ] && [ ! -e {shlex.quote(str(tmp_path / "once"))} ]; then
        : >{shlex.quote(str(tmp_path / "once"))}
        mkdir -p {shlex.quote(str(plugin / "__pycache__"))} && : >{shlex.quote(str(plugin / "__pycache__" / "a.pyc"))}
    fi
}}"""
    _put_back(tmp_path, plugin, saved, before=hook)
    assert (tmp_path / "once").exists(), "the hook ran between the two renames"
    assert _files(plugin) == _files(saved)
    assert [path.name for path in plugin.parent.iterdir()] == ["blackbox"]


def test_the_live_plugin_folder_is_whole_all_the_while_the_saved_one_is_copied(tmp_path):
    """UPG-07: the folder was moved away and the saved one copied in file by file, so for about a second an agent's hook
    found no plugin, or half of one, and 3 of 99 calls went through unchecked."""
    plugin = _plugin(tmp_path / "home" / "plugins" / "blackbox", "new")
    saved = _plugin(tmp_path / "saved", "old")
    seen = tmp_path / "seen"
    look = f"""
cp() {{ ls {shlex.quote(str(plugin))} >>{shlex.quote(str(seen))} 2>&1; command cp "$@"; local code=$?
       ls {shlex.quote(str(plugin))} >>{shlex.quote(str(seen))} 2>&1; return $code; }}"""
    _put_back(tmp_path, plugin, saved, before=look)
    assert seen.read_text(encoding="utf-8").split() == ["only_in_new.py", "plugin.yaml"] * 2, "whole before and after the copy"
    assert _files(plugin) == _files(saved)


@as_person
def test_the_saved_copy_of_a_file_that_could_not_go_back_is_kept(tmp_path):
    paths = _sandbox(tmp_path)
    paths["hermes"].mkdir()
    (paths["hermes"] / ".env").write_text("MINE=1\n", encoding="utf-8")
    try:
        done = _run(paths, 'install_record_begin\necho "OTHER=1" >"$HERMES_HOME/.env"\nchmod 500 "$HERMES_HOME"\nexit 1\n')
    finally:
        paths["hermes"].chmod(0o700)
    said = done.stdout + done.stderr
    kept = re.search(r"\(a copy is in (\S+)\)", said)
    assert kept, said
    assert Path(kept.group(1)).read_text(encoding="utf-8") == "MINE=1\n"


# ── the plugin swap (BB-INSTALL-004) ────────────────────────────────────────────────────────

#: Stands in for a hook running from the plugin folder: right after the folder is renamed away it writes its Python
#: cache there again, the first *TIMES* times.
_HOOK = """
import os as _os
_rename, _left = _os.rename, [{times}]
def _hooked(src, dst):
    _rename(src, dst)
    if str(src) == {dest!r} and _left[0]:
        _left[0] -= 1
        _os.makedirs({dest!r} + "/__pycache__")
        open({dest!r} + "/__pycache__/a.pyc", "wb").close()
_os.rename = _hooked
"""


def _refresh(tmp_path: Path, times: int) -> tuple[subprocess.CompletedProcess[str], Path]:
    repo, home = tmp_path / "repo", tmp_path / "home"
    source, dest = _plugin(repo / "plugins" / "blackbox", "new"), _plugin(home / "plugins" / "blackbox", "old")
    (source / "kernel" / "os_layout").mkdir(parents=True)
    (source / "kernel" / "os_layout" / "__init__.py").write_text("def other_os_entries(folder, names):\n    return []\n", encoding="utf-8")
    block = re.search(r"<<'PYEOF'\n(.*?)\nPYEOF", _function("refresh_blackbox_plugin_copy"), re.DOTALL)
    assert block
    script = tmp_path / "refresh.py"
    script.write_text(_HOOK.format(times=times, dest=str(dest)) + block.group(1), encoding="utf-8")
    return subprocess.run([sys.executable, "-I", str(script), str(repo), str(home)],
                          capture_output=True, text=True, timeout=60, check=False), dest


def test_a_swap_that_meets_a_running_hook_is_tried_again(tmp_path):
    done, dest = _refresh(tmp_path, times=2)
    assert done.returncode == 0, done.stderr
    assert (dest / "only_in_new.py").exists() and not (dest / "only_in_old.py").exists()


def test_a_swap_that_never_gets_through_puts_the_old_copy_back_whole(tmp_path):
    done, dest = _refresh(tmp_path, times=1000)
    assert done.returncode != 0
    assert (dest / "plugin.yaml").read_text(encoding="utf-8") == "version: old\n" and (dest / "only_in_old.py").exists()


# ── the node's settings (BB-INSTALL-007) ────────────────────────────────────────────────────

DAMAGED = [b"", b" \n", b'{"name": "mine", "relayPe', b'["not", "settings"]', b"\xff\xfe\x00"]


def _write_config(tmp_path: Path, held: bytes | None) -> tuple[subprocess.CompletedProcess[str], Path]:
    home = tmp_path / "dkg"
    home.mkdir()
    if held is not None:
        (home / "config.json").write_bytes(held)
    block = re.search(r"<<'PYEOF'\n(.*?)\nPYEOF", _function("ensure_blackbox_dkg_config"), re.DOTALL)
    assert block
    script = tmp_path / "writer.py"
    script.write_text(block.group(1), encoding="utf-8")
    return subprocess.run([sys.executable, "-I", str(script), str(home), "9320", "oxigraph-server", "", "false", "g", "g", "10080"],
                          capture_output=True, text=True, timeout=60, check=False), home


@pytest.mark.parametrize("held", DAMAGED)
def test_damaged_node_settings_are_never_written_over(tmp_path, held):
    done, home = _write_config(tmp_path, held)
    assert done.returncode != 0
    assert (home / "config.json").read_bytes() == held
    assert [path.name for path in home.iterdir()] == ["config.json"], "nothing else was made either"


def test_whole_node_settings_are_kept_and_swapped_in(tmp_path):
    held = b"\xef\xbb\xbf" + json.dumps({"name": "mine", "relayPeers": ["/ip4/1"], "own": 7}).encode()
    (tmp_path / "dkg").mkdir()
    before = tmp_path / "dkg" / "config.json"
    before.write_bytes(held)
    before.chmod(0o600)
    os.link(before, tmp_path / "the-old-file")
    block = re.search(r"<<'PYEOF'\n(.*?)\nPYEOF", _function("ensure_blackbox_dkg_config"), re.DOTALL)
    assert block
    done = subprocess.run([sys.executable, "-I", "-c", block.group(1), str(tmp_path / "dkg"), "9320", "oxigraph-server", "", "false", "g", "g", "10080"],
                          capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode == 0, done.stderr
    now = json.loads(before.read_text(encoding="utf-8"))
    assert now["name"] == "mine" and now["own"] == 7 and "/ip4/1" in now["relayPeers"]
    assert (tmp_path / "the-old-file").read_bytes() == held, "a new file renamed in, never written in place"
    assert before.stat().st_mode & 0o777 == 0o600


def test_a_new_node_still_gets_its_settings(tmp_path):
    done, home = _write_config(tmp_path, None)
    assert done.returncode == 0 and json.loads((home / "config.json").read_text(encoding="utf-8"))["apiPort"] == 9320


def _check(tmp_path: Path, config: Path) -> subprocess.CompletedProcess[str]:
    (tmp_path / "venv" / "bin").mkdir(parents=True)
    (tmp_path / "venv" / "bin" / "python").symlink_to(sys.executable)
    script = f"""VENV_DIR={shlex.quote(str(tmp_path / "venv"))}
err() {{ echo "err: $1"; }}; step() {{ echo "step: $1"; }}
{_function("node_settings_are_readable")}
node_settings_are_readable {shlex.quote(str(config))}"""
    return subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, timeout=60, check=False)


def test_the_check_names_the_damaged_file_and_passes_a_whole_or_missing_one(tmp_path):
    config = tmp_path / "config.json"
    assert _check(tmp_path / "a", config).returncode == 0, "no file: a new node"
    config.write_text("{", encoding="utf-8")
    done = _check(tmp_path / "b", config)
    assert done.returncode != 0 and str(config) in done.stdout and "not changed" in done.stdout
    config.write_text("{}", encoding="utf-8")
    assert _check(tmp_path / "c", config).returncode == 0


def test_the_check_waits_for_a_file_that_is_being_written(tmp_path):
    config = tmp_path / "config.json"
    config.write_text('{"name": ', encoding="utf-8")
    writer = threading.Timer(0.6, lambda: config.write_text('{"name": "mine"}', encoding="utf-8"))
    writer.start()
    try:
        assert _check(tmp_path, config).returncode == 0
    finally:
        writer.join()


def test_damaged_settings_of_the_oldest_layout_stop_the_install_before_the_node_moves(tmp_path):
    paths = _sandbox(tmp_path)
    legacy = paths["hermes"] / "blackbox" / "dkg"
    legacy.mkdir(parents=True)
    (legacy / "config.json").write_text("{", encoding="utf-8")
    (tmp_path / "venv" / "bin").mkdir(parents=True)
    (tmp_path / "venv" / "bin" / "python").symlink_to(sys.executable)
    done = _run(paths, f"""
VENV_DIR={shlex.quote(str(tmp_path / "venv"))}
{_MOVE}
install_record_begin
migrate_legacy_blackbox_dkg_home
echo "went on"
install_record_commit
""")
    assert "went on" not in done.stdout and done.returncode != 0
    assert (legacy / "config.json").read_text(encoding="utf-8") == "{"


# ── the person's Hermes settings ────────────────────────────────────────────────────────────

UNREADABLE = [b"", b"\n \n", b"# only comments so far\n", b"model: [unclosed\n", b"- a list\n", b"\xff\xfe"]


def _writer(function: str, settings: Path, *more: str) -> subprocess.CompletedProcess[str]:
    """The Python part of the installer's *function*, run on *settings*."""
    block = re.search(r"<<'PYEOF'[^\n]*\n(.*?)\nPYEOF", _function(function), re.DOTALL)
    assert block
    return subprocess.run([sys.executable, "-c", block.group(1), str(settings), *more],
                          capture_output=True, text=True, timeout=60, check=False)


@pytest.mark.parametrize("held", UNREADABLE)
@pytest.mark.parametrize("function, more", [("write_blackbox_mode", ["block"]),
                                            ("enable_and_configure", ["mainnet-base", "g", "", "http://127.0.0.1:9320", "/n", "/b"])])
def test_hermes_settings_that_can_not_be_read_are_never_written_over(tmp_path, function, more, held):
    settings = tmp_path / "hermes" / "config.yaml"
    settings.parent.mkdir()
    settings.write_bytes(held)
    done = _writer(function, settings, *more)
    assert done.returncode != 0 and settings.read_bytes() == held
    assert [path.name for path in settings.parent.iterdir()] == ["config.yaml"]


def _hermes_settings_check(tmp_path: Path) -> subprocess.CompletedProcess[str]:
    (tmp_path / "bin").mkdir()
    python = tmp_path / "bin" / "python"   # a wrapper: a link would lose the environment's YAML library
    python.write_text(f'#!/bin/sh\nexec {shlex.quote(sys.executable)} "$@"\n', encoding="utf-8")
    python.chmod(0o755)
    return subprocess.run(["bash", "-c", f"""
err() {{ echo "ERR $1"; }}
step() {{ echo "STEP $1"; }}
VENV_DIR={shlex.quote(str(tmp_path))}
HERMES_HOME={shlex.quote(str(tmp_path))}
{_function("hermes_settings_are_readable")}
hermes_settings_are_readable"""], capture_output=True, text=True, timeout=60, check=False)


@pytest.mark.parametrize("held", UNREADABLE)
def test_the_install_stops_at_hermes_settings_it_can_not_read_and_names_them(tmp_path, held):
    (tmp_path / "config.yaml").write_bytes(held)
    done = _hermes_settings_check(tmp_path)
    assert done.returncode == 1 and str(tmp_path / "config.yaml") in done.stdout and "was not changed" in done.stdout


@pytest.mark.parametrize("held", [None, b"{}\n", b"\xef\xbb\xbfmodel: x\n"])
def test_whole_or_missing_hermes_settings_pass(tmp_path, held):
    if held is not None:
        (tmp_path / "config.yaml").write_bytes(held)
    done = _hermes_settings_check(tmp_path)
    assert done.returncode == 0, done.stdout + done.stderr


@pytest.mark.parametrize("bad_at, ran", [(1, []), (2, ["install_dkg"])])
def test_main_checks_hermes_settings_before_the_node_and_again_before_it_writes_them(bad_at, ran):
    """The node's step takes minutes, so the file is looked at again right before the first write."""
    body = _function("main")
    steps = body[body.index("    hermes_settings_are_readable"):body.index("    attach_all_agents")]
    done = subprocess.run(["bash", "-c", f"""
set -e
looked=0
hermes_settings_are_readable() {{ looked=$((looked + 1)); [ "$looked" -ne {bad_at} ]; }}
note_earlier_settings() {{ :; }}
put_back_lost_settings() {{ :; }}
install_dkg() {{ echo install_dkg; }}
enable_and_configure() {{ echo enable_and_configure; }}
configure_blackbox_mode() {{ echo configure_blackbox_mode; }}
{steps}"""], capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode == 1 and done.stdout.split() == ran, done.stderr


#: Another program that saves the person's change after the installer read the file and before its rename, *times* times.
_ANOTHER_PROGRAM = """
import os
real = os.fsync
def fsync(fd):
    real(fd)
    left = int(open({count!r}).read())
    if left:
        open({count!r}, "w").write(str(left - 1))
        text = open({settings!r}, encoding="utf-8").read().replace("mode: audit", "mode: block")
        with open({settings!r} + ".theirs", "w", encoding="utf-8") as f:
            f.write(text + "theirs_%d: kept\\n" % left)
        os.replace({settings!r} + ".theirs", {settings!r})
os.fsync = fsync
"""
_SETTINGS = "model: mine\nplugins:\n  entries:\n    blackbox:\n      mode: audit\n"
WRITERS = ("enable_and_configure", "configure_blackbox_mode")


def _install_step_beside_another_program(tmp_path: Path, step: str, *, times: int) -> tuple[subprocess.CompletedProcess[str], str]:
    """The installer's real *step* inside its all-or-nothing record, while the other program saves; the settings after it."""
    paths = _sandbox(tmp_path)
    settings, count, site = paths["hermes"] / "config.yaml", tmp_path / "count", tmp_path / "site"
    settings.parent.mkdir(parents=True, exist_ok=True)
    settings.write_text(_SETTINGS, encoding="utf-8")
    count.write_text(str(times), encoding="utf-8")
    site.mkdir()
    (site / "sitecustomize.py").write_text(_ANOTHER_PROGRAM.format(count=str(count), settings=str(settings)), encoding="utf-8")
    python = tmp_path / "venv" / "bin" / "python"
    python.parent.mkdir(parents=True)
    python.write_text(f'#!/bin/sh\nPYTHONPATH={shlex.quote(str(site))} exec {shlex.quote(sys.executable)} "$@"\n', encoding="utf-8")
    python.chmod(0o755)
    functions = "".join(_function(name) for name in ("edit_hermes_settings", "stop_if_settings_keep_changing", "write_blackbox_mode",
                                                     *WRITERS) if f"\n{name}() {{\n" in TEXT)
    done = _run(paths, f"""
VENV_DIR={shlex.quote(str(tmp_path / "venv"))}
HERMES_BIN=true
DKG_NETWORK=mainnet-base BLACKBOX_CONTEXT_GRAPH_ID=g BLACKBOX_GRAPH_PEER_ID= BLACKBOX_DKG_DAEMON_URL=http://127.0.0.1:9320
BLACKBOX_DKG_BIN=/b REPO_DIR=/nowhere
{functions}
ask_block_mode() {{ return 1; }}
put_back_lost_settings() {{ :; }}
install_record_begin
{step}
echo STEP-DONE
install_record_commit
""")
    return done, settings.read_text(encoding="utf-8")


@pytest.mark.parametrize("step", WRITERS)
def test_a_setting_saved_while_the_installer_writes_is_kept(tmp_path, step):
    """The settings were swapped in whole, whatever had been saved since they were read: a Block went back to Audit."""
    done, now = _install_step_beside_another_program(tmp_path, step, times=2)
    assert done.returncode == 0 and "STEP-DONE" in done.stdout, done.stdout + done.stderr
    assert "mode: block" in now and "theirs_2: kept" in now and "theirs_1: kept" in now and "model: mine" in now
    assert "block_severity: critical" in now, "the installer's own part is there too"


@pytest.mark.parametrize("step", WRITERS)
def test_settings_that_keep_changing_stop_the_install_and_are_left_as_the_other_program_wrote_them(tmp_path, step):
    done, now = _install_step_beside_another_program(tmp_path, step, times=999)
    said = done.stdout + done.stderr
    assert done.returncode == 1 and "STEP-DONE" not in said and "keeps changing" in said, said
    assert "mode: block" in now and "theirs_999: kept" in now, "the rollback does not put the older file over it either"
    assert "block_severity" not in now
    assert not list((tmp_path).rglob("*.blackbox-new-*"))
