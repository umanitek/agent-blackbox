"""What ``blackbox uninstall`` removes OUTSIDE Blackbox's own folders: the system protection helper
(macOS, through its own uninstall, which puts DNS and the firewall back), Blackbox's place in
each agent (Hermes homes' config entries and plugin folders, through ``attach``), its hooks in
coding agents' configs (through ``agent_hooks``) and the add-on folders beside the plugin; and what is
said of the Hermes host before any of it.

Split out of :mod:`.uninstall` (size guard); :func:`.uninstall.execute` calls these in order.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Sequence

from ..kernel import admin_prompt, system_helper, yaml_files
from . import install_manifest
from .host_removal import parts_removal

if TYPE_CHECKING:   # the plan type, for the annotations only (uninstall imports this module)
    from .uninstall import UninstallPlan

Runner = Callable[[Sequence[str]], int]
#: What a person loses with a Hermes home.
HOME_HOLDS = "with your notes, skills, sessions and settings"
#: The plugin folder this code runs from, and the file an installed copy keeps naming its checkout.
_PLUGIN_DIR = Path(__file__).resolve().parents[1]
_SOURCE_ROOT_MARKER = ".blackbox-source-root"


def bundled_in_hermes() -> bool:
    """True when the Hermes Blackbox runs in carries Blackbox as one of its OWN (bundled) plugins:
    the checkout this plugin came from is a Hermes checkout (``hermes_cli/``) holding
    ``plugins/blackbox`` — what Blackbox's installer sets up on a clean machine. Hermes loads a
    bundled backend plugin unless ``plugins.disabled`` names it (KI-610: after uninstall
    ``hermes plugins list`` still said "blackbox enabled · bundled")."""
    roots = [_PLUGIN_DIR.parents[1]]
    try:
        marked = (_PLUGIN_DIR / _SOURCE_ROOT_MARKER).read_text(encoding="utf-8-sig").strip()
        roots += [Path(marked)] if marked else []
    except OSError:
        pass
    return any((root / "hermes_cli").is_dir() and (root / "plugins" / "blackbox" / "plugin.yaml").is_file() for root in roots)


def _running_hermes_bundles() -> bool:
    """True when the Hermes running this command loads Blackbox from its OWN plugins folder, which Hermes names itself.
    It needs no install list (1.5.0 wrote none: BB-INSTALL-030), and is never true of a person's Hermes without it."""
    try:
        from hermes_cli.plugins import get_bundled_plugins_dir
    except ImportError:
        return False
    return (get_bundled_plugins_dir() / "blackbox" / "plugin.yaml").is_file()


def _disable_bundled(data: dict) -> bool:
    """``blackbox`` added to *data*'s ``plugins.disabled`` (a parsed config.yaml); True when changed."""
    plugins = data.setdefault("plugins", {})
    if not isinstance(plugins, dict):
        return False   # hand-edited into something else: never rewritten
    disabled = plugins.get("disabled") if isinstance(plugins.get("disabled"), list) else []
    if "blackbox" in disabled:
        return False
    plugins["disabled"] = [*disabled, "blackbox"]
    return True


def _run_at_terminal(command: Sequence[str]) -> int:
    """Run *command* with the person's terminal attached (sudo asks for the password there)."""
    try:
        return subprocess.run(list(command), check=False, timeout=300).returncode
    except (OSError, subprocess.TimeoutExpired):
        return 127


def _remove_system_helper(plan: UninstallPlan, run_as_admin: Runner, report: list[str]) -> None:
    """The helper puts DNS and the firewall back from its own saved state, then removes itself
    (its own `uninstall`, as the installer's --remove-system-protection does). Posture hardening
    it applied stays (the helper's rule: removing it never re-opens the Mac)."""
    # WHY no check that the program is there: its folder is root-only, so the person cannot see it
    # (E2E 2026-11-21 read a running helper as "gone" and left DNS and the firewall changed). The
    # plan found it by its LaunchDaemon; sudo can run what the person cannot see.
    if not plan.system_helper:
        _remove_helper_key(report)   # no helper left to pair with: its key is a leftover secret
        return
    sudo = admin_prompt.system_sudo()   # the system's own by its fixed place, never one found on PATH
    removed = bool(sudo) and run_as_admin([sudo, str(plan.system_helper), "uninstall"]) == 0
    # Forget the password sudo just took: Blackbox is going away, and an agent started from this
    # terminal next must not inherit root (the installer does the same after every sudo).
    if sudo:
        run_as_admin([sudo, "-k"])
    if removed:
        report.append("removed the system protection helper; DNS and the firewall are as they were")
        _remove_helper_key(report)
        return
    # Only the helper's own uninstall puts DNS back: stopping it by hand (bootout + rm) would leave
    # the Mac asking a resolver that no longer answers — no internet.
    report.append(f"needs root: sudo '{plan.system_helper}' uninstall   (puts DNS and the firewall back; "
                  f"if that program is missing, reinstall system protection first, then run it)")


def _remove_helper_key(report: list[str]) -> None:
    """Deletes the person's copy of the helper's pairing key, then its folder and the "Blackbox"
    folder above it only when each is left EMPTY (``rmdir`` refuses anything else — a companion
    app's files there are never touched). Only once the helper is gone: a helper that could not
    be removed still needs the key (E2E recheck 2026-11-21: empty folders were left behind)."""
    folder = system_helper.user_key_folder()
    key = folder / system_helper.KEY_FILE_NAME
    if key.is_file() and not key.is_symlink():
        key.unlink()
        report.append("deleted the system protection helper's pairing key")
    for empty in (folder, folder.parent):
        try:
            empty.rmdir()
        except OSError:   # missing, or not empty: left as it is
            return


@yaml_files.edits_config
def _remove_from_agents(plan: UninstallPlan, report: list[str]) -> list[Path]:
    """Detach every agent; returns the Hermes homes where Hermes itself installed the plugin."""
    from ..attach import detach_all, detach_hermes, forget_update_record, is_managed_blackbox_chat_profile   # attach's public entry
    detach_all(hermes=True, openclaw=True, remove_files=False, dry_run=False, remove_command=True)
    hermes_installed: list[Path] = []
    for home in plan.hermes_homes:
        if is_managed_blackbox_chat_profile(home):   # the sweep leaves Blackbox's own chat profile alone
            detach_hermes(home, remove_command=True)
        config = home / "config.yaml"
        readable = True
        try:
            data = yaml_files.load_for_edit(config)
        except yaml_files.UnreadableYaml as exc:   # never written: what it holds is the person's
            readable, data = False, {}
            report.append(f"could not edit Hermes's settings ({exc}); remove Blackbox there by hand")
        plugins = data.get("plugins")
        entries = plugins.get("entries") if isinstance(plugins, dict) else None   # hand-edited: nothing to remove
        changed = isinstance(entries, dict) and "blackbox" in entries
        if changed:
            del entries["blackbox"]
            if not entries:   # Blackbox's entry was the only one: no empty ``entries: {}`` is left behind
                del plugins["entries"]
        changed = forget_update_record(data) or changed   # else a later Hermes update turns Blackbox back on
        # Only a Hermes that carries Blackbox itself: a person's own Hermes is never given a "disabled" entry.
        bundled = _running_hermes_bundles() or (plan.manifest.has_host and bundled_in_hermes())
        if readable and config.is_file() and bundled and _disable_bundled(data):
            changed = True
            report.append(f"switched off the copy of Blackbox bundled with the Hermes in {home}")
        if changed:
            try:
                yaml_files.dump_yaml(config, data)
            except OSError as exc:
                report.append(f"could not edit Hermes's settings ({exc}); remove Blackbox there by hand")
        metadata = home / "plugins" / ".install-metadata.json"
        if metadata.is_file() and '"blackbox"' in metadata.read_text(encoding="utf-8-sig", errors="ignore"):
            hermes_installed.append(home)
        elif (home / "plugins" / "blackbox").is_dir():
            shutil.rmtree(home / "plugins" / "blackbox", ignore_errors=True)
        report.append(f"removed Blackbox from the Hermes in {home}")
    return hermes_installed


def _remove_agent_hooks(plan: UninstallPlan, report: list[str]) -> None:
    """Coding agents' hooks and the add-on folders: left behind, every agent would run a hook whose
    runner is about to be deleted (E2E 2026-11-21), and the add-on would load into a Hermes
    without Blackbox."""
    if plan.agent_hooks:
        from .. import agent_hooks   # agent_hooks' public entry
        for row in agent_hooks.remove_all():
            report.append(f"took Blackbox's hooks out of {row['name']} ({row['target']})" if row["ok"]
                          else f"could not edit {row['target']}: {row['note']} — remove Blackbox's hooks there by hand")
    for folder in plan.addons:
        shutil.rmtree(folder, ignore_errors=True)
        report.append(f"removed the add-on {folder}")
    # File Shield's agent sandbox put its launcher folder first on PATH (kernel.shell_path); the
    # folder goes with Blackbox's home, so the PATH lines go too.
    from ..kernel import shell_path
    for changed in shell_path.remove():
        report.append(f"took Blackbox's agent launchers off PATH in {changed}")
    # The agent sandbox's empty placeholders for missing startup places (Linux, F1): their record
    # lives in Blackbox's home, so they go before it does — only those still empty (KI-677).
    from .. import shields   # shields' public entry
    gone = shields.remove_sandbox_placeholders()
    if gone:
        report.append(f"removed {len(gone)} empty placeholder(s) the agent sandbox had made in your home")


def _homes_that_go(plan: UninstallPlan) -> tuple[Path, ...]:
    """The Hermes homes removed with the host: each is on the install list, or inside a folder that is."""
    homes = dict.fromkeys((*plan.hermes_homes, plan.manifest.hermes_home))
    return tuple(home for home in homes if plan.manifest.takes(home) and home.is_dir())


def _host_lines(plan: UninstallPlan, going: tuple[Path, ...], host_goes: bool) -> list[str]:
    """What is said of the Hermes host before anything changes: all that goes when *host_goes* (``--remove-host``;
    *going*: the Hermes homes among it), else that the person is asked."""
    if host_goes:
        kept = install_manifest.kept_host(plan.manifest)
        parts = parts_removal(plan.manifest.hermes_parts, plan.manifest.hermes_home)
        lines = ["--remove-host also deletes, of what the install added outside Blackbox's own folders:"]
        lines += [f"  - {home}: this Hermes, {HOME_HOLDS}" for home in going]
        lines += [f"  - {path}" for path in (*kept.paths, *parts.remove) if path not in going]
        lines += [f"  - {folder}, when it is empty then" for folder in kept.empty_dirs]
        lines += [f"  - the lines the installer added to {target}" for target, _block in kept.appended]
    else:
        lines = ["Blackbox's installer also set up the Hermes host it runs in: you are asked whether to remove it too."]
    for folder, added in install_manifest.host_removal(plan.manifest).kept:   # KI-654
        names = ", ".join(entry.name for entry in added[:install_manifest.MAX_NAMED])
        lines.append(f"  - {folder} stays either way: you added to it since the install ({names})")
    return lines
