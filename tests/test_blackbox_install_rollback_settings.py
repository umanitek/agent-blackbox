"""The person's Blackbox settings survive an install that fails, and one that finds them lost.

BB-INSTALL-011: the node's step takes minutes and the dashboard stays usable in it. A Block the person switched on then
was Audit again after the rollback, and nothing said so. The rollback now puts the earlier file back only when the file
is as the run found it or as the installer itself last wrote it.

Review of 2026-12-28: with ``config.yaml`` deleted and no dashboard running, `hermes plugins enable` put
the line that loads Blackbox back, so the settings no longer counted as lost, and the defaults replaced the kept copy too.

The installer's own functions and rollback run in a sandbox HOME (the harness of ``test_blackbox_install_all_or_nothing``).
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

import hermes_yaml as yaml
import pytest

from tests.test_blackbox_install_all_or_nothing import TEXT, _function, _run, _sandbox

SETTINGS = "# mine\nmodel: mine\nplugins:\n  enabled:\n  - blackbox\n  entries:\n    blackbox:\n      mode: audit\n"
#: What the person does in the dashboard, or by hand, at the marked moment.
BLOCK = """
sed 's/mode: audit/mode: block/' "$HERMES_HOME/config.yaml" >"$HERMES_HOME/theirs"
cat "$HERMES_HOME/theirs" >"$HERMES_HOME/config.yaml"; rm "$HERMES_HOME/theirs"
echo 'their_line: kept' >>"$HERMES_HOME/config.yaml"
"""
STEPS = "enable_and_configure\nconfigure_blackbox_mode\nattach_all_agents\nsetup_llm\n"
_FUNCTIONS = "".join(_function(name) for name in (
    "edit_hermes_settings", "stop_if_settings_keep_changing", "write_blackbox_mode", "enable_and_configure",
    "configure_blackbox_mode", "attach_all_agents", "setup_llm", "put_back_lost_settings", "note_earlier_settings") if f"\n{name}() {{\n" in TEXT)
#: A ``hermes`` that writes the settings as the real commands do: it adds to what is there.
_HERMES = """#!/bin/sh
case "$*" in
    "plugins enable"*|*attach*|*setup-llm*)
        [ -s "$HERMES_HOME/config.yaml" ] || printf 'plugins:\n  enabled:\n  - blackbox\n' >"$HERMES_HOME/config.yaml"
        echo "# written by: $*" >>"$HERMES_HOME/config.yaml" ;;
esac
"""


ROOT = Path(__file__).resolve().parents[1]


def _tools(tmp_path: Path) -> None:
    """The environment the installer runs its Python and ``hermes`` from."""
    tools = tmp_path / "venv" / "bin"
    tools.mkdir(parents=True)
    (tools / "python").write_text(f'#!/bin/sh\nPYTHONPATH={shlex.quote(str(ROOT))} exec {shlex.quote(sys.executable)} "$@"\n', encoding="utf-8")
    (tools / "hermes").write_text(_HERMES, encoding="utf-8")
    for tool in tools.iterdir():
        tool.chmod(0o755)


def _failed_install(tmp_path: Path, body: str, *, settings: str | None = SETTINGS, before: str = "") -> tuple[Path, str]:
    """The installer's settings steps in *body*, then a failure and the real rollback: the settings' path, what was said."""
    paths = _sandbox(tmp_path)
    paths["hermes"].mkdir()
    config = paths["hermes"] / "config.yaml"
    if settings is not None:
        config.write_text(settings, encoding="utf-8")
        config.chmod(0o600)
    _tools(tmp_path)
    done = _run(paths, f"""
export HERMES_HOME
VENV_DIR={shlex.quote(str(tmp_path / "venv"))}
HERMES_BIN="$VENV_DIR/bin/hermes"
DKG_NETWORK=mainnet-base BLACKBOX_CONTEXT_GRAPH_ID=g BLACKBOX_GRAPH_PEER_ID=p REPO_DIR=/nowhere
BLACKBOX_LLM_PROVIDER= BLACKBOX_LLM_MODEL= BLACKBOX_LLM_API_KEY= BLACKBOX_LLM_KEY_SOURCE=
{_FUNCTIONS}
blackbox_plugin_enabled() {{ return 0; }}
ask_block_mode() {{ return 1; }}
auto_attach_answer() {{ echo true; }}
{before}
install_record_begin
{body}
echo STEPS-DONE
exit 1
""")
    said = done.stdout + done.stderr
    assert done.returncode == 1 and "STEPS-DONE" in said, said
    return config, said


def _kept_copy(said: str) -> Path:
    found = re.search(r"kept as (\S+?)\.?$", said, re.MULTILINE)
    assert found, said
    return Path(found[1])


@pytest.mark.parametrize("body", [BLOCK, BLOCK + STEPS, "enable_and_configure\n" + BLOCK + "attach_all_agents\nsetup_llm\n",
                                  STEPS + BLOCK], ids=["node-step", "before-our-steps", "between-our-steps", "after-our-steps"])
def test_a_block_saved_while_a_failing_install_ran_stays_and_both_files_are_named(tmp_path, body):
    config, said = _failed_install(tmp_path, body)
    now = config.read_text(encoding="utf-8")
    assert "mode: block" in now and "their_line: kept" in now, now
    assert str(config) in said and "Checked: the Blackbox program and your settings are as they were before this attempt" not in said, said
    assert "Running the installer again uses them." in said   # with a list of what stayed too (BB-INSTALL-022)
    copy = _kept_copy(said)
    assert copy.read_text(encoding="utf-8") == SETTINGS, "the file from before is kept whole"
    assert config.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("body", ["", STEPS, "enable_and_configure\n"], ids=["no-step", "every-step", "one-step"])
def test_with_nobody_saving_the_settings_go_back_byte_for_byte(tmp_path, body):
    config, said = _failed_install(tmp_path, body)
    assert config.read_text(encoding="utf-8") == SETTINGS
    assert "Checked: the Blackbox program and your settings are as they were before this attempt" in said, said


def test_settings_only_the_installer_made_are_taken_away_and_the_persons_first_ones_are_not(tmp_path):
    (tmp_path / "ours").mkdir()
    config, said = _failed_install(tmp_path / "ours", STEPS, settings=None)
    assert not config.exists() and "Checked: the Blackbox program and your settings are as they were before this attempt" in said, said
    (tmp_path / "theirs").mkdir()
    config, said = _failed_install(tmp_path / "theirs", "echo 'model: theirs' >\"$HERMES_HOME/config.yaml\"\n" + STEPS, settings=None)
    assert "model: theirs" in config.read_text(encoding="utf-8") and str(config) in said, said


@pytest.mark.parametrize("ruin", [': >"$HERMES_HOME/config.yaml"', 'rm "$HERMES_HOME/config.yaml"'], ids=["emptied", "deleted"])
def test_a_file_emptied_or_deleted_meanwhile_is_not_a_saved_setting(tmp_path, ruin):
    config, _said = _failed_install(tmp_path, ruin)
    assert config.read_text(encoding="utf-8") == SETTINGS


_PLACES = "      dkg_url: http://127.0.0.1:9320\n      dkg_home: '{home}/old node/dkg'\n      dkg_bin: {home}/old/dkg-cli/bin/dkg\n"


@pytest.mark.parametrize("had_places", [True, False], ids=["named-before", "not-named-before"])
def test_settings_left_as_saved_name_the_node_where_the_rollback_put_it(tmp_path, had_places):
    """The run moves an old node into the new checkout and says so in the settings; the rollback moves it back."""
    places = _PLACES.format(home=tmp_path / "home") if had_places else ""
    config, said = _failed_install(tmp_path, STEPS + BLOCK, settings=SETTINGS + places)
    entry = yaml.safe_load(config.read_text(encoding="utf-8"))["plugins"]["entries"]["blackbox"]
    assert entry["mode"] == "block", said
    if had_places:
        assert entry["dkg_home"] == f"{tmp_path}/home/old node/dkg"
        assert entry["dkg_bin"] == f"{tmp_path}/home/old/dkg-cli/bin/dkg"
    else:
        assert "dkg_home" not in entry and "dkg_bin" not in entry, "the older Blackbox finds its node by its own default"


def test_a_node_place_the_person_chose_meanwhile_is_not_touched(tmp_path):
    config, _said = _failed_install(tmp_path, STEPS + BLOCK + """
sed 's|dkg_home: .*|dkg_home: /their/node|' "$HERMES_HOME/config.yaml" >"$HERMES_HOME/t"; mv "$HERMES_HOME/t" "$HERMES_HOME/config.yaml"
""")
    assert "dkg_home: /their/node" in config.read_text(encoding="utf-8")


def test_a_settings_file_that_is_a_link_stays_one(tmp_path):
    config, said = _failed_install(tmp_path, STEPS + 'echo "their_line: kept" >>"$HERMES_HOME/config.yaml"\n', before="""
mkdir "$HOME/dotfiles"; mv "$HERMES_HOME/config.yaml" "$HOME/dotfiles/hermes.yaml"
ln -s ../dotfiles/hermes.yaml "$HERMES_HOME/config.yaml"
""")
    assert config.is_symlink() and "their_line: kept" in config.read_text(encoding="utf-8"), said
    assert "dkg_home" not in config.read_text(encoding="utf-8")
    assert _kept_copy(said).read_text(encoding="utf-8") == SETTINGS


def test_every_hermes_command_that_writes_the_settings_is_counted_as_ours():
    """A new writer left out would make an ordinary rollback leave the installer's file behind."""
    calls = [line.strip() for line in TEXT.splitlines()
             if re.search(r'"\$HERMES_BIN" (?:plugins enable|blackbox (?:attach|setup-llm))', line) and not line.strip().startswith("#")]
    assert len(calls) == 7 and all("own_settings_write" in line for line in calls), calls


# ── settings lost before the install ────────────────────────────────────────────────────────

MINE = {"mode": "block", "auto_attach": False, "protected_paths": ["~/Private/**"]}
_KEEP = "from plugins.blackbox.kernel.config_values import saved_entry; saved_entry.read()"


def _install_that_finds(tmp_path: Path, now: str | None, body: str) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
    """The installer's settings steps after the engine read ``MINE`` (which it keeps) and another program left *now*."""
    paths = _sandbox(tmp_path)
    home, state = paths["hermes"], paths["hermes"] / "blackbox"
    state.mkdir(parents=True)
    config = home / "config.yaml"
    config.write_text(yaml.safe_dump({"plugins": {"enabled": ["blackbox"], "entries": {"blackbox": MINE}}}), encoding="utf-8")
    env = {"HOME": str(paths["home"]), "HERMES_HOME": str(home), "BLACKBOX_HOME": str(state), "PATH": os.defpath,
           "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"}
    subprocess.run([sys.executable, "-c", _KEEP], env=env, check=True, timeout=60)
    assert json.loads((state / "settings-snapshot.json").read_text(encoding="utf-8"))["entry"] == MINE
    config.unlink()
    if now is not None:
        config.write_text(now, encoding="utf-8")
    _tools(tmp_path)
    done = _run(paths, f"""
export HERMES_HOME
VENV_DIR={shlex.quote(str(tmp_path / "venv"))}
HERMES_BIN="$VENV_DIR/bin/hermes"
DKG_NETWORK=mainnet-base BLACKBOX_CONTEXT_GRAPH_ID=g BLACKBOX_GRAPH_PEER_ID=p REPO_DIR={shlex.quote(str(ROOT))}
BLACKBOX_NEW_INSTALL=true
{_FUNCTIONS}
blackbox_plugin_enabled() {{ return 0; }}
ask_block_mode() {{ return 1; }}
{body}
echo STEPS-DONE
""")
    if done.returncode == 0:
        subprocess.run([sys.executable, "-c", _KEEP], env=env, check=True, timeout=60)
    return done, config, state / "settings-snapshot.json"


@pytest.mark.parametrize("now", [None, "model: theirs\n", "plugins:\n  enabled:\n  - other\n"], ids=["deleted", "made-anew", "other-plugins"])
def test_settings_lost_before_the_install_are_back_before_it_writes_its_own(tmp_path, now):
    done, config, kept = _install_that_finds(tmp_path, now, "enable_and_configure\nconfigure_blackbox_mode")
    assert "STEPS-DONE" in done.stdout, done.stdout + done.stderr
    entry = yaml.safe_load(config.read_text(encoding="utf-8"))["plugins"]["entries"]["blackbox"]
    assert {name: entry.get(name) for name in MINE} == MINE and entry["block_severity"] == "critical", entry
    copy = json.loads(kept.read_text(encoding="utf-8"))["entry"]
    assert {name: copy.get(name) for name in MINE} == MINE, "the kept copy too"
    assert "model: theirs" in config.read_text(encoding="utf-8") or now != "model: theirs\n"


def test_an_upgrade_that_finds_the_settings_lost_is_no_new_install(tmp_path):
    """The installer's own order: the "no" to protecting new agents counts again before anybody is asked."""
    main = _function("main")
    steps = main[main.index("    put_back_lost_settings"):main.index("    install_dkg\n")] if "put_back_lost_settings" in main else "note_earlier_settings"
    done, _config, _kept = _install_that_finds(tmp_path, None, steps + '\necho "NEW=$BLACKBOX_NEW_INSTALL"')
    assert "NEW=false" in done.stdout, done.stdout + done.stderr


def test_a_person_who_took_the_settings_out_alone_is_believed(tmp_path):
    done, config, _kept = _install_that_finds(tmp_path, "plugins:\n  enabled:\n  - blackbox\n", "enable_and_configure")
    assert "STEPS-DONE" in done.stdout, done.stdout + done.stderr
    assert yaml.safe_load(config.read_text(encoding="utf-8"))["plugins"]["entries"]["blackbox"]["mode"] == "audit"


def test_a_kept_copy_that_can_not_be_put_back_ends_the_install_and_is_kept(tmp_path):
    done, config, kept = _install_that_finds(tmp_path, None, """
printf '#!/bin/sh\nexit 1\n' >"$VENV_DIR/bin/python"
enable_and_configure""")
    assert done.returncode == 1 and "STEPS-DONE" not in done.stdout and "could not be put back" in done.stdout, done.stdout + done.stderr
    assert not config.exists() and json.loads(kept.read_text(encoding="utf-8"))["entry"] == MINE


#: The engine's restore fails, every other Python of the installer works.
_RESTORE_FAILS = """
mv "$VENV_DIR/bin/python" "$VENV_DIR/bin/python-real"
printf '#!/bin/sh\\ncase "$*" in *before_start.py*) exit 1 ;; esac\\nexec "%s" "$@"\\n' "$VENV_DIR/bin/python-real" >"$VENV_DIR/bin/python"
chmod 755 "$VENV_DIR/bin/python"
"""


@pytest.mark.parametrize("now", ["# see ~/notes/blackbox.md\nmodel: theirs\n", "plugins:\n  enabled: other-blackbox\n",
                                 "plugins:\n  enabled:\n  - other\n  entries:\n    other:\n      note: blackbox\n"],
                         ids=["a-comment", "part-of-a-name", "another-plugins-value"])
def test_the_word_blackbox_is_no_proof_that_the_settings_are_there(tmp_path, now):
    """After a failed restore any "blackbox" in the file let the defaults replace the settings and the kept copy."""
    done, config, kept = _install_that_finds(tmp_path, now, _RESTORE_FAILS + "enable_and_configure\nconfigure_blackbox_mode")
    said = done.stdout + done.stderr
    assert done.returncode == 1 and "STEPS-DONE" not in said and "could not be put back" in said, said
    assert config.read_text(encoding="utf-8") == now and json.loads(kept.read_text(encoding="utf-8"))["entry"] == MINE


def test_a_failed_restore_does_not_stop_an_install_whose_settings_are_there(tmp_path):
    now = yaml.safe_dump({"plugins": {"enabled": ["blackbox"], "entries": {"blackbox": MINE}}})
    done, config, _kept = _install_that_finds(tmp_path, now, _RESTORE_FAILS + "enable_and_configure\nconfigure_blackbox_mode")
    assert "STEPS-DONE" in done.stdout, done.stdout + done.stderr
    entry = yaml.safe_load(config.read_text(encoding="utf-8"))["plugins"]["entries"]["blackbox"]
    assert {name: entry.get(name) for name in MINE} == MINE
