"""An install where ~/.local/bin already holds a hermes or hermes-acp that is not this checkout's (KI-714).

An install stopped with "launcher publication failed" (2026-12-17). Hermes's setup skips a
command it does not recognise as this checkout's, counts too few published, and exits 1 — twice, with
nothing about the cause. Now the installer looks at both names before anything is cloned or changed:

* a DEAD one (exactly a launcher Hermes or this installer writes, and its program is gone) is set
  aside, and comes back if the install rolls back, also when it is stopped by a signal;
* a launcher that does not answer but leads to a Blackbox checkout that is still there means THAT
  checkout is repaired, whatever other Hermes is on PATH;
* a LIVE one of something else, or one that can not be told, is never touched: the install stops, naming the file, its owner and
  the next step;
* a normal Hermes is still handed over to first, as before.

These run the installer's real main(), install record and rollback in a temporary HOME, with Hermes's
real launcher publisher as the setup step. The network, the node and the services are stand-ins.
"""

from __future__ import annotations

import hashlib
import os
import shlex
import shutil
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from tests.plugins._blackbox_installer_shell import functions_with_callees
from tests.test_blackbox_install_all_or_nothing import (RECORD, REPO, TEXT, _WITH_DEFAULT_SIGINT, _isolated_bin, _sandbox,
                                                        _script)
from tests.waiting import wait_until

#: main's steps that are not under test: they only say their name.
QUIET = ("banner detect_os check_install_user take_install_lock release_install_lock preflight_disk preflight_memory "
         "preflight_network preflight_store_choice check_git check_python ensure_node "
         "drop_stale_hermes_install_record narrow_checkout_after_setup link_hermes refresh_blackbox_plugin_copy "
         "run_hermes_setup use_running_hermes install_dkg hermes_settings_are_readable note_earlier_settings enable_and_configure configure_blackbox_mode "
         "attach_all_agents confirm_plugin_enabled setup_llm sync_ruleset register_boot_service "
         "register_read_front_service start_dashboard register_dashboard_service register_curator_service "
         "register_curate_watch register_lab_tunnel register_key_console preflight_system_protection install_required_helper forget_helper_download linux_hooks_only_notice "
         "install_native_notifier next_steps offer_model_connect move_onto_existing_hermes").split()
#: Stand-ins the sandbox script (or this file) defines itself.
PROVIDED = {*QUIET, "step", "ok", "warn", "err", "heading", "sudo_with_tty", "blackbox_dkg_answers",
            "blackbox_has_dkg_state", "blackbox_dkg_control", "blackbox_dkg", "resolve_repo", "install_python_env",
            "verify_install", "install_uses_local_checkout", "blackbox_dashboard_supervisor", "forget_sudo"}

#: Hermes's own publication step (setup-hermes.sh runs the same function and counts its answer).
PUBLISH = """
import sys
from pathlib import Path
from hermes_cli._launchers import WINDOWS_BIN_LAUNCHERS, _publish_conveniences
done = _publish_conveniences(Path(sys.argv[1]).resolve(), Path(sys.argv[2]), WINDOWS_BIN_LAUNCHERS)
sys.exit(0 if len(done) == len(WINDOWS_BIN_LAUNCHERS) else "launcher publication failed")
"""


@pytest.fixture()
def machine(tmp_path: Path) -> dict[str, Path]:
    paths = _sandbox(tmp_path)
    paths["commands"] = paths["home"] / ".local" / "bin"
    return paths


def _executable(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(0o755)
    return path


def _launcher(machine: dict[str, Path], name: str, program: Path | str) -> Path:
    """~/.local/bin/<name> as Hermes writes it: one line that runs *program*."""
    return _executable(machine["commands"] / name, f'#!/bin/sh\nexec {shlex.quote(str(program))} "$@"\n')


def _installed_by_this_installer(folder: Path) -> None:
    """The mark an install leaves in its own checkout: the proof that it is Blackbox's, not a developer's clone."""
    (folder / ".git").mkdir(parents=True, exist_ok=True)
    (folder / ".git" / "blackbox-installed").touch()


def _hermes_at(folder: Path, *, blackbox: bool = False, says_where: bool = True) -> Path:
    """A working Hermes in *folder*; returns its program."""
    (folder / "plugins" / "blackbox").mkdir(parents=True, exist_ok=True)
    if blackbox:
        (folder / "plugins" / "blackbox" / "plugin.yaml").write_text("name: blackbox\n", encoding="utf-8")
        _executable(folder / "scripts" / "blackbox-install.sh", "#!/bin/sh\n")
    where = f'echo "Install directory: {folder}"' if says_where else ":"
    for name in ("hermes", "hermes-acp"):
        _executable(folder / ".hermes" / "bin" / name,
                    f'#!/bin/sh\n[ "$1" = --version ] && {{ echo "Hermes Agent v0.22.7"; {where}; exit 0; }}\n'
                    f'echo "RAN $*"\n')
    return folder / ".hermes" / "bin" / "hermes"


def _install(machine: dict[str, Path], *, fails_at_the_end: bool = False, local_checkout: bool = False,
             env: str = "", bash: str = "/bin/bash", cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    """main() as `curl … | bash` runs it, or from a clone with *local_checkout*."""
    script = _program(machine, fails_at_the_end=fails_at_the_end, local_checkout=local_checkout, env=env)
    return subprocess.run([bash, str(script)], capture_output=True, text=True, check=False, timeout=90,
                          cwd=cwd or machine["home"])


def _program(machine: dict[str, Path], *, fails_at_the_end: bool = False, local_checkout: bool = False, env: str = "") -> Path:
    """The bash program :func:`_install` runs."""
    _isolated_bin(machine["bin"], machine["service_calls"])
    for tool in ("mv", "readlink", "basename", "rmdir", "env", "uname", "shasum", "sha256sum", "df", "du"):
        real = shutil.which(tool, path="/usr/bin:/bin:/usr/sbin:/sbin")
        if real and not (machine["bin"] / tool).exists():
            (machine["bin"] / tool).symlink_to(real)
    quiet = "\n".join(f"{name}() {{ :; }}" for name in QUIET)
    body = f"""
{functions_with_callees(TEXT, ["main", _top_level_checkout(), *(["choose_install_root"] if "choose_install_root() {" in TEXT else [])], provided=PROVIDED)}
{RECORD}
{quiet}
BLACKBOX_SETUP_ONLY=false
SKIP_DKG=false
BLACKBOX_DKG_STORE_BACKEND=auto
BLACKBOX_REMOVE_SYSTEM_PROTECTION=false
blackbox_dashboard_supervisor() {{ :; }}
forget_sudo() {{ :; }}
install_uses_local_checkout() {{ return {0 if local_checkout else 1}; }}
resolve_repo() {{
    echo CLONED
    REPO_DIR="$BLACKBOX_INSTALL_ROOT"
    mkdir -p "$REPO_DIR/plugins/blackbox" "$REPO_DIR/.hermes/bin"
    echo "name: blackbox" >"$REPO_DIR/plugins/blackbox/plugin.yaml"
}}
install_python_env() {{
    PYTHONPATH={shlex.quote(str(REPO))} {shlex.quote(sys.executable)} -c {shlex.quote(PUBLISH)} "$REPO_DIR" "$HOME/.local/bin"
}}
verify_install() {{ {'echo "the last check failed"; return 1' if fails_at_the_end else 'echo INSTALLED'}; }}
{env}
BLACKBOX_INSTALLED_CHECKOUT="$({_top_level_checkout()} || true)"
{'choose_install_root' if 'choose_install_root() {' in TEXT else '[ -z "$BLACKBOX_INSTALLED_CHECKOUT" ] || BLACKBOX_INSTALL_ROOT="$BLACKBOX_INSTALLED_CHECKOUT"'}
main
"""
    script = machine["home"].parent / "install.sh"
    script.write_text(_script(machine, body), encoding="utf-8")
    return script


def _top_level_checkout() -> str:
    """The function the installer's own first lines ask for the checkout to install into."""
    return next(line for line in TEXT.splitlines()
                if line.strip().startswith('BLACKBOX_INSTALLED_CHECKOUT="$(')).split("$(", 1)[1].split()[0]


def _snapshot(folder: Path) -> dict[str, str]:
    """Every entry of *folder*: a link by its target, a file by its text."""
    if not folder.is_dir():
        return {}
    return {p.name: f"-> {os.readlink(p)}" if p.is_symlink() else p.read_text(encoding="utf-8")
            for p in sorted(folder.iterdir())}


def _assert_installed(machine: dict[str, Path], result: subprocess.CompletedProcess[str]) -> None:
    assert result.returncode == 0 and "INSTALLED" in result.stdout, result.stdout + result.stderr
    for name in ("hermes", "hermes-acp"):
        text = (machine["commands"] / name).read_text(encoding="utf-8")
        assert str(machine["root"].resolve() / ".hermes" / "bin" / name) in text


# ── A dead launcher: set aside, the install goes on ─────────────────────────────────────────────

def _deleted_checkout(machine):
    _launcher(machine, "hermes", machine["home"] / "old" / ".hermes" / "bin" / "hermes")
    _launcher(machine, "hermes-acp", machine["home"] / "old" / ".hermes" / "bin" / "hermes-acp")
    return ["hermes", "hermes-acp"]


def _dead_link(machine):
    machine["commands"].mkdir(parents=True)
    (machine["commands"] / "hermes").symlink_to(machine["home"] / "gone" / "venv" / "bin" / "hermes")
    return ["hermes"]


def _only_an_old_acp(machine):
    _launcher(machine, "hermes-acp", machine["home"] / "old" / "venv" / "bin" / "hermes-acp")
    return ["hermes-acp"]


def _deleted_checkout_behind_a_living_python(machine):
    """Earlier Hermes launchers named the store Python, which outlives the checkout it loads."""
    gone = machine["home"] / "old"
    code = f"import sys; sys.path.insert(0, {str(gone)!r}); import hermes_bootstrap"
    _executable(machine["commands"] / "hermes",
                f'#!/bin/sh\nexec {shlex.join([sys.executable, "-I", "-c", code])} "$@"\n')
    return ["hermes"]


def _acp_of_this_very_checkout_in_an_old_form(machine):
    """This checkout's own, but in a form Hermes's setup does not recognise."""
    old = _executable(machine["root"] / "venv" / "bin" / "hermes-acp", "#!/bin/sh\n")
    _launcher(machine, "hermes-acp", old)
    _installed_by_this_installer(machine["root"])
    return ["hermes-acp"]


def _acp_that_forwards_to_hermes(machine):
    _executable(machine["commands"] / "hermes-acp",
                f'#!/bin/sh\nunset PYTHONPATH\nexec "{machine["commands"]}/hermes" acp "$@"\n')
    return ["hermes-acp"]


def _link_into_this_checkouts_own_environment(machine):
    """KI-400's link, into the environment Hermes keeps for the checkout this install uses."""
    old = _executable(machine["hermes"] / "installs" / _key(machine["root"]) / "environments" / "1" / "venv" / "bin" / "hermes",
                      "#!/bin/sh\nexit 1\n")
    machine["commands"].mkdir(parents=True)
    (machine["commands"] / "hermes").symlink_to(old)
    return ["hermes"]


def _key(checkout: Path) -> str:
    """The name of *checkout*'s environment folder (pm/environments.py install_key)."""
    return hashlib.sha256(str(checkout.resolve()).encode()).hexdigest()[:16]


def _the_launcher_of_2026(machine):
    """What Hermes's own installer wrote until 2026-09: two unset lines, then the exec."""
    gone = machine["home"] / "old"
    _executable(machine["commands"] / "hermes", "#!/usr/bin/env bash\nunset PYTHONPATH\nunset PYTHONHOME\n"
                f'exec "{gone}/venv/bin/python" "{gone}/hermes" "$@"\n')
    return ["hermes"]


def _a_launcher_run_by_bash(machine):
    _executable(machine["commands"] / "hermes", "#!/bin/" f"bash\nexec {machine['home']}/old/.hermes/bin/hermes \"$@\"\n")
    return ["hermes"]


def _pips_console_script_of_a_deleted_environment(machine):
    _executable(machine["commands"] / "hermes", f"#!{machine['home']}/old/venv/bin/python3\n# -*- coding: utf-8 -*-\nimport re\n"
                "import sys\nfrom hermes_cli.main import main\nif __name__ == '__main__':\n"
                "    sys.argv[0] = re.sub(r'(-script\\.pyw|\\.exe)?$', '', sys.argv[0])\n    sys.exit(main())\n")
    return ["hermes"]


def _the_only_checkout_of_a_folder_that_is_empty_now(machine):
    """What is left most often: ~/projects/agent-blackbox deleted, ~/projects still there."""
    (machine["home"] / "projects").mkdir()
    _launcher(machine, "hermes", machine["home"] / "projects" / "agent-blackbox" / ".hermes" / "bin" / "hermes")
    return ["hermes"]


def _deleted_checkout_with_an_apostrophe(machine):
    _launcher(machine, "hermes", machine["home"] / "it's old" / ".hermes" / "bin" / "hermes")
    return ["hermes"]


DEAD = [_deleted_checkout, _dead_link, _only_an_old_acp, _deleted_checkout_behind_a_living_python,
        _acp_of_this_very_checkout_in_an_old_form, _acp_that_forwards_to_hermes,
        _link_into_this_checkouts_own_environment, _the_launcher_of_2026, _a_launcher_run_by_bash,
        _pips_console_script_of_a_deleted_environment,
        _the_only_checkout_of_a_folder_that_is_empty_now, _deleted_checkout_with_an_apostrophe]


@pytest.mark.parametrize("arrange", DEAD, ids=lambda case: case.__name__.strip("_"))
def test_a_dead_launcher_is_set_aside_and_the_install_finishes(machine, arrange):
    names = arrange(machine)
    before = _snapshot(machine["commands"])

    result = _install(machine)

    _assert_installed(machine, result)
    after = _snapshot(machine["commands"])
    for name in names:
        assert after[f"{name}.before-blackbox"] == before[name]
        assert f"Set aside {machine['commands'] / name}" in result.stdout


@pytest.mark.parametrize("arrange", DEAD, ids=lambda case: case.__name__.strip("_"))
def test_a_rollback_puts_the_set_aside_launcher_back(machine, arrange):
    arrange(machine)
    before = _snapshot(machine["commands"])

    result = _install(machine, fails_at_the_end=True)

    assert result.returncode != 0 and "the last check failed" in result.stdout, result.stdout + result.stderr
    assert _snapshot(machine["commands"]) == before
    assert "Checked: the Blackbox program and your settings are as they were before this attempt." in result.stdout


def test_an_earlier_set_aside_file_is_never_overwritten(machine):
    _dead_link(machine)
    earlier = machine["commands"] / "hermes.before-blackbox"
    earlier.write_text("mine\n", encoding="utf-8")

    _assert_installed(machine, _install(machine))

    assert earlier.read_text(encoding="utf-8") == "mine\n"
    assert (machine["commands"] / "hermes.before-blackbox.2").is_symlink()


def test_uninstall_is_told_the_new_command_is_the_installers(machine):
    """The command existed before, but what is there now is this install's: the manifest lists it."""
    _dead_link(machine)
    _assert_installed(machine, _install(machine, env='mkdir -p "$BLACKBOX_HOME"'))

    manifest = (machine["hermes"] / "blackbox" / "install-manifest" / "manifest.tsv").read_text(encoding="utf-8")
    assert f"host\t{machine['commands'] / 'hermes'}\n" in manifest


@pytest.mark.parametrize("remove_host", [True, False], ids=["with-the-host", "host-kept"])
def test_uninstall_gives_the_set_aside_command_back_or_names_it(machine, remove_host):
    """The manifest a real install wrote, read by the real uninstall."""
    from plugins.blackbox.setup import command_files, install_manifest
    _deleted_checkout(machine)
    before = _snapshot(machine["commands"])
    _assert_installed(machine, _install(machine, env='mkdir -p "$BLACKBOX_HOME"'))

    home = machine["home"]
    manifest = install_manifest.read(machine["hermes"] / "blackbox", home=home)
    if remove_host:
        report: list[str] = []
        install_manifest.remove_host(manifest, report, home=home)
        assert _snapshot(machine["commands"]) == before, report
        assert f"put your earlier {machine['commands'] / 'hermes'} back" in report
    else:
        said = "\n".join(command_files.kept_lines(manifest.set_aside))
        assert str(machine["commands"] / "hermes.before-blackbox") in said and "hermes-acp.before-blackbox" in said


def _read_manifest(machine):
    from plugins.blackbox.setup import install_manifest
    return install_manifest, install_manifest.read(machine["hermes"] / "blackbox", home=machine["home"])


@pytest.mark.parametrize("theirs", ["another-hermes", "their-own-script"])
def test_uninstall_leaves_a_command_the_person_put_there_since(machine, theirs):
    """The manifest names the place; what is there now may be the person's."""
    _assert_installed(machine, _install(machine, env='mkdir -p "$BLACKBOX_HOME"'))
    command = machine["commands"] / "hermes"
    if theirs == "another-hermes":
        _launcher(machine, "hermes", _hermes_at(machine["home"] / "other-hermes"))
    else:
        _executable(command, "#!/bin/sh\necho mine\n")
    text = command.read_text(encoding="utf-8")
    install_manifest, manifest = _read_manifest(machine)

    kept = install_manifest.kept_host(manifest, home=machine["home"])
    report: list[str] = []
    install_manifest.remove_host(manifest, report, home=machine["home"])

    assert command.read_text(encoding="utf-8") == text and any(f"left {command}" in line for line in report), report
    assert command not in kept.paths, "the printed commands do not delete it either"
    assert not machine["root"].exists() and not (machine["commands"] / "hermes-acp").exists(), "the rest goes"


def test_a_set_aside_command_is_still_known_after_an_uninstall_that_kept_the_host(machine):
    """That uninstall deletes Blackbox's own folder and its list; the next install finds the file again."""
    _deleted_checkout(machine)
    before = _snapshot(machine["commands"])
    _assert_installed(machine, _install(machine, env='mkdir -p "$BLACKBOX_HOME"'))
    shutil.rmtree(machine["hermes"] / "blackbox")
    for path in (machine["root"], machine["commands"] / "hermes", machine["commands"] / "hermes-acp"):   # the host, by hand
        shutil.rmtree(path) if path.is_dir() else path.unlink()
    _assert_installed(machine, _install(machine, env='mkdir -p "$BLACKBOX_HOME"'))

    install_manifest, manifest = _read_manifest(machine)
    install_manifest.remove_host(manifest, [], home=machine["home"])
    assert _snapshot(machine["commands"]) == before


# ── A live launcher of something else: never touched, the install stops first ───────────────────

def _assert_stopped_before_any_change(machine, result, before):
    assert result.returncode == 1, result.stdout + result.stderr
    assert "CLONED" not in result.stdout and not machine["root"].exists()
    assert _snapshot(machine["commands"]) == before
    assert "launcher publication failed" not in result.stdout + result.stderr


def test_a_link_to_another_hermes_stops_the_install_and_says_what_to_do(machine):
    """Run from a clone, where the existing Hermes is not handed over to."""
    other = machine["home"] / "other-hermes"
    program = _hermes_at(other)
    machine["commands"].mkdir(parents=True)
    link = machine["commands"] / "hermes"
    link.symlink_to(program)
    before = _snapshot(machine["commands"])

    result = _install(machine, local_checkout=True)

    _assert_stopped_before_any_change(machine, result, before)
    assert f"{link} already belongs to the Hermes at {other.resolve()}" in result.stdout
    assert f"{link} plugins install blackbox --yes-deps --enable && {link} blackbox setup" in result.stdout
    assert f"mv {link} {link}.old" in result.stdout


def test_a_live_hermes_acp_alone_stops_the_install(machine):
    other = machine["home"] / "other-hermes"
    _hermes_at(other)
    acp = _launcher(machine, "hermes-acp", other / ".hermes" / "bin" / "hermes-acp")
    before = _snapshot(machine["commands"])

    result = _install(machine)

    _assert_stopped_before_any_change(machine, result, before)
    assert f"{acp} already belongs to the Hermes at {other}" in result.stdout
    assert f"mv {acp} {acp}.old" in result.stdout and "plugins install" not in result.stdout


def test_a_dead_one_beside_a_live_one_is_left_alone_too(machine):
    """Both names are looked at before either is touched."""
    _dead_link(machine)
    _hermes_at(machine["home"] / "other-hermes")
    _launcher(machine, "hermes-acp", machine["home"] / "other-hermes" / ".hermes" / "bin" / "hermes-acp")
    before = _snapshot(machine["commands"])

    _assert_stopped_before_any_change(machine, _install(machine), before)


def _on_a_drive(machine):
    return "/Volumes/blackbox-test-no-such-drive/hermes"


def _on_a_network_folder(machine):
    return "/net/blackbox-test-no-such-host/hermes"


def _through_a_link_to_a_drive(machine):
    (machine["home"] / "drive").symlink_to("/Volumes/blackbox-test-no-such-drive")
    return machine["home"] / "drive" / "hermes"


def _in_a_folder_fstab_names(machine):
    (machine["home"] / "disk2" / "lost+found").mkdir(parents=True)
    (machine["home"].parent / "fstab").write_text(f"# disks\n/dev/sdz1 {machine['home']}/disk2 ext4 noauto 0 2\n", encoding="utf-8")
    return machine["home"] / "disk2" / "hermes"


@pytest.mark.parametrize("arrange", [_on_a_drive, _on_a_network_folder, _through_a_link_to_a_drive, _in_a_folder_fstab_names],
                         ids=lambda case: case.__name__.strip("_"))
def test_a_program_on_a_drive_that_may_not_be_connected_is_not_called_dead(machine, arrange):
    program = Path(arrange(machine)) / ".hermes" / "bin" / "hermes"
    _launcher(machine, "hermes", program)
    before = _snapshot(machine["commands"])

    result = _install(machine, env=f'BLACKBOX_FSTAB="{machine["home"].parent}/fstab"')

    _assert_stopped_before_any_change(machine, result, before)
    assert f"runs {program}, which is not there now" in result.stdout and "not connected" in result.stdout


def test_a_link_whose_hermes_only_fails_to_answer_is_left_alone(machine):
    """Another checkout's environment: an error, or no answer in time, says nothing about whose it is."""
    other = _executable(machine["hermes"] / "installs" / "0123456789abcdef" / "environments" / "1" / "venv" / "bin" / "hermes",
                        "#!/bin/sh\nexec sleep 60\n")
    machine["commands"].mkdir(parents=True)
    (machine["commands"] / "hermes").symlink_to(other)
    before = _snapshot(machine["commands"])

    result = _install(machine, env="BLACKBOX_HERMES_ANSWER_SECONDS=1")

    _assert_stopped_before_any_change(machine, result, before)


@pytest.mark.parametrize("text", [
    "#!/bin/sh\nif [ -x /gone/hermes ]; then\n  exec /gone/hermes \"$@\"\nfi\nexec /bin/echo \"$@\"\n",
    "#!/bin/sh\nexec \"$HOME/my hermes\" \"$@\"\n",
    "#!/usr/bin/env python3\nprint('mine')\n",
    "#!/bin/sh\necho mine\n",
    "#!/bin/sh\n[ -x /gone/hermes ] &&\nexec /gone/hermes \"$@\"\n/bin/echo mine\n",
    "#!/bin/sh\nif [ -x /gone/hermes ]; then exec /gone/hermes \"$@\"; fi\necho mine\n",
    "#!/bin/sh\n/bin/echo mine\nexit 0\nexec /gone/hermes \"$@\"\n",
    "#!/bin/sh\ncat <<'TEXT'\nexec /gone/hermes \"$@\"\nTEXT\necho mine\n",
    "#!/bin/sh\nexec /gone/hermes \"$@\" || echo mine\n",
    "#!/bin/sh\nexec /gone/hermes \"$@\"; echo mine\n",
    "#!/bin/sh\n# mine\nexec /gone/hermes \"$@\"\n",
    "#!/gone/venv/bin/python\nprint('mine')\n",
], ids=["two-programs", "variable", "own-script", "own-shell-script", "guarded-then-fallback", "one-line-if", "call-then-exit",
        "heredoc", "or-fallback", "then-more", "a-comment-of-ones-own", "own-python-script"])
def test_a_launcher_that_can_not_be_read_for_certain_counts_as_live(machine, text):
    mine = _executable(machine["commands"] / "hermes", text)
    before = _snapshot(machine["commands"])

    result = _install(machine)

    _assert_stopped_before_any_change(machine, result, before)
    assert f"{mine} is already there, and Blackbox could not tell what it belongs to" in result.stdout


# ── What worked before still works ──────────────────────────────────────────────────────────────

def test_a_clean_machine_installs(machine):
    result = _install(machine)
    _assert_installed(machine, result)
    assert "Set aside" not in result.stdout


def test_a_healthy_rerun_changes_no_command(machine):
    _hermes_at(machine["root"], blackbox=True)
    _installed_by_this_installer(machine["root"])
    for name in ("hermes", "hermes-acp"):
        _launcher(machine, name, machine["root"].resolve() / ".hermes" / "bin" / name)
    before = _snapshot(machine["commands"])

    result = _install(machine)

    _assert_installed(machine, result)
    assert _snapshot(machine["commands"]) == before and "Set aside" not in result.stdout


def test_a_checkout_deleted_and_installed_again_at_the_same_place(machine):
    for name in ("hermes", "hermes-acp"):
        _launcher(machine, name, machine["root"].resolve() / ".hermes" / "bin" / name)
    result = _install(machine)
    _assert_installed(machine, result)
    assert "Set aside" not in result.stdout


@pytest.mark.parametrize("elsewhere", [False, True], ids=["its-launcher", "behind-a-dead-launcher"])
def test_a_normal_existing_hermes_is_still_handed_over_to_first(machine, elsewhere):
    """Blackbox goes INTO it: nothing is cloned and no command changes. Also when a dead launcher
    hides it: the working Hermes further along PATH is the one the person has."""
    program = _hermes_at(machine["home"] / "stock-hermes")
    if elsewhere:
        _deleted_checkout(machine)
        (machine["bin"] / "hermes").symlink_to(program)
    else:
        _launcher(machine, "hermes", program)
    before = _snapshot(machine["commands"])

    result = _install(machine, env='PATH="$HOME/.local/bin:$PATH"')

    assert result.returncode == 0, result.stdout + result.stderr
    assert "RAN blackbox setup" in result.stdout and "CLONED" not in result.stdout
    assert _snapshot(machine["commands"]) == before


# ── A Blackbox checkout whose launcher does not answer: that checkout is repaired ────────────────

def _broken_blackbox_checkout(machine, folder: Path) -> Path:
    """A Blackbox checkout that can not start, behind ~/.local/bin/hermes; one file of the person's in it."""
    _executable(_hermes_at(folder, blackbox=True), "#!/bin/sh\nexit 127\n")
    _installed_by_this_installer(folder)
    for name in ("hermes", "hermes-acp"):
        _launcher(machine, name, folder / ".hermes" / "bin" / name)
    (folder / "my-change.txt").write_text("mine\n", encoding="utf-8")
    return folder


@pytest.mark.parametrize("name", ["agent-blackbox", "projects/my checkout", "it's mine"])
@pytest.mark.parametrize("stock", [False, True], ids=["alone", "with-a-working-hermes-on-PATH"])
def test_a_broken_blackbox_checkout_is_the_one_that_is_repaired(machine, name, stock):
    ours = _broken_blackbox_checkout(machine, machine["home"] / name)
    if stock:
        (machine["bin"] / "hermes").symlink_to(_hermes_at(machine["home"] / "stock-hermes"))
    before = _snapshot(machine["commands"])

    result = _install(machine, env='PATH="$HOME/.local/bin:$PATH"\n'
                                   'move_onto_existing_hermes() { echo "MOVED $*"; exit 0; }')

    assert result.returncode == 0 and "INSTALLED" in result.stdout, result.stdout + result.stderr
    assert "MOVED" not in result.stdout and "RAN" not in result.stdout, "no hand-over"
    assert (ours / "my-change.txt").read_text(encoding="utf-8") == "mine\n"
    assert _snapshot(machine["commands"]) == before, "its launchers already run this checkout"
    assert ours.resolve() == machine["root"].resolve() or not machine["root"].exists(), "no second checkout"


def _dangling(ours: Path) -> Path:
    """venv/bin/hermes, which is not there."""
    return ours / "venv" / "bin" / "hermes"


def _into_a_removed_environment(ours: Path) -> Path:
    """venv is a link into Hermes's environment store, and the environment was cleaned up."""
    (ours / "venv").symlink_to(ours.parent / "store" / "0123" / "venv")
    return ours / "venv" / "bin" / "hermes"


def _into_an_emptied_environment(ours: Path) -> Path:
    store = ours.parent / "store" / "0123" / "venv"
    (store / "bin").mkdir(parents=True)
    (ours / "venv").symlink_to(store)
    return ours / "venv" / "bin" / "hermes"


def _not_a_program_any_more(ours: Path) -> Path:
    program = ours / "venv" / "bin" / "hermes"
    program.parent.mkdir(parents=True)
    program.write_text("", encoding="utf-8")
    return program


@pytest.mark.parametrize("target", [_dangling, _into_a_removed_environment, _into_an_emptied_environment, _not_a_program_any_more],
                         ids=lambda case: case.__name__.strip("_"))
def test_a_link_into_a_blackbox_checkout_means_that_checkout_whatever_its_state(machine, target):
    ours = machine["home"] / "my-blackbox"
    _hermes_at(ours, blackbox=True)
    _installed_by_this_installer(ours)
    (ours / "my-change.txt").write_text("mine\n", encoding="utf-8")
    machine["commands"].mkdir(parents=True)
    (machine["commands"] / "hermes").symlink_to(target(ours))
    (machine["bin"] / "hermes").symlink_to(_hermes_at(machine["home"] / "stock-hermes"))

    result = _install(machine, env='PATH="$HOME/.local/bin:$PATH"\n'
                                   'move_onto_existing_hermes() { echo "MOVED $*"; exit 0; }')

    assert result.returncode == 0 and "INSTALLED" in result.stdout, result.stdout + result.stderr
    assert "MOVED" not in result.stdout and "RAN" not in result.stdout and not machine["root"].exists()
    assert (ours / "my-change.txt").exists()


def test_a_damaged_blackbox_checkout_without_its_manifest_file_is_still_ours(machine):
    ours = _broken_blackbox_checkout(machine, machine["home"] / "my-blackbox")
    (ours / "plugins" / "blackbox" / "plugin.yaml").unlink()
    (ours / "plugins" / "blackbox" / "kernel").mkdir()
    (machine["bin"] / "hermes").symlink_to(_hermes_at(machine["home"] / "stock-hermes"))
    result = _install(machine, env='PATH="$HOME/.local/bin:$PATH"')
    assert result.returncode == 0 and "INSTALLED" in result.stdout and "RAN" not in result.stdout, result.stdout + result.stderr
    assert (ours / "my-change.txt").exists()


def test_a_healthy_checkout_with_an_apostrophe_in_its_path_is_our_own(machine):
    ours = machine["home"] / "it's mine"
    _hermes_at(ours, blackbox=True)
    _installed_by_this_installer(ours)
    for name in ("hermes", "hermes-acp"):
        _launcher(machine, name, ours.resolve() / ".hermes" / "bin" / name)
    before = _snapshot(machine["commands"])

    result = _install(machine)

    assert result.returncode == 0 and "INSTALLED" in result.stdout, result.stdout + result.stderr
    assert _snapshot(machine["commands"]) == before


# ── Stopped by a signal ─────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("stop, code", [(signal.SIGINT, 130), (signal.SIGTERM, 143)], ids=["ctrl-c", "terminated"])
def test_a_signal_after_the_set_aside_puts_everything_back(machine, stop, code):
    """A real signal to the installer's process group, as a terminal sends Ctrl-C."""
    _deleted_checkout(machine)
    before = _snapshot(machine["commands"])
    ready = machine["home"].parent / "ready"
    script = _program(machine, env=f"install_python_env() {{ touch {shlex.quote(str(ready))}; while :; do sleep 0.1; done; }}")
    process = subprocess.Popen([*_WITH_DEFAULT_SIGINT, str(script)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                               start_new_session=True, cwd=machine["home"])
    try:
        assert wait_until(ready.exists, timeout=180), "the installer never reached Hermes's setup"
        assert not (machine["commands"] / "hermes").exists() and (machine["commands"] / "hermes.before-blackbox").exists()
        os.killpg(process.pid, stop)
        stdout, stderr = process.communicate(timeout=60)
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.communicate()
    assert process.returncode == code, stdout + stderr
    assert _snapshot(machine["commands"]) == before
    assert "Checked: the Blackbox program and your settings are as they were before this attempt." in stdout
