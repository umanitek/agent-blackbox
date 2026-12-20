"""Keep an update alive when an enabled plugin no longer fits the new core, and never for less.

Admission refuses a plugin that does not fit, because the user is choosing and can
choose again. An update has nobody to ask: core moved (a newer Python, a bumped pin, a
newer manifest contract) under a plugin that was admitted against the old core. Such a
plugin is disabled in every home that enables it, the reason reaches the operator and the
receipt, and the update continues with the rest.

A broken plugin never holds the rest back: core, the plugins Hermes marks to be kept
(``pm.workspace.kept_on_update``) and every other plugin that builds are published without it.
What happens to it depends on what was proved:

- It cannot be built (its requirements conflict, the index lists the package but not the
  version it pins, its build fails, its files cannot be read, it excludes this Python or manifest version): disabled.
- Its download failed while the package index works: left out of this environment, config
  untouched, tried again by the next update. A failed download never turns a plugin off.
- The index does not answer: nothing is known about any plugin. The sync fails with nothing
  published, and the previous environment stays selected with every plugin on. An interrupted
  or killed sync ends the same way.

A plugin marked to be kept is never disabled or left out: the sync fails instead. What is
built for it is the list Hermes ships, never a home's copy, which is only reported.

A disabled plugin is recorded in its home's config (``plugins.disabled_by_update``) and
tried again by every update. A resolver's verdict carries a fingerprint of what was tried
(core's dependency inputs, the plugin's and the enabled plugins beside it), and is only
tried again once one of them changed. A
plugin that fits again gets the edit undone; a user who re-enables, disables or removes it
takes the decision back. Retries run on top of the enabled plugins that build, so a
recorded plugin can never cost an enabled one its place, nor fail the update.

requires_hermes is judged against a version identity that can lag (a checkout without its
release tags), so a misfit there only sits out: config is untouched, boot skips it the same
way, and it rejoins when the verdict flips. A secondary profile whose config cannot be read
sits out until its config is fixed.

Updates before this record existed left a plugin they disabled in both lists.
``older_evictions`` recognises those by the receipt that update wrote.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import subprocess
import sys
from pathlib import Path

from pm.environment import BuildFailure, NothingOffered, ResolutionConflict
from pm.environments import install_state_dir, runtime_facts_path
from pm.filesystem import durable_write_bytes, file_digest, native, read_bytes_or_none
from pm.package import InstallError
from pm.plugins_state import RECORD

Entry = tuple[Path, str, Path]  # (home plugins dir, selection key, plugin dir)


def _interpreter_version() -> str:
    """The Python the generation is built for; a plugin's requires-python is judged against it."""
    from pm._uv import _toolchain

    tools = _toolchain(explicit=True)
    if tools is None:
        raise InstallError("venv", "PM's pinned toolchain is unavailable")
    probe = subprocess.run([native(tools[1]), "-I", "-c", "import platform; print(platform.python_version())"],
                           capture_output=True, text=True, check=True, timeout=60)
    return probe.stdout.strip()


def static_verdicts(entries: list[Entry], python_version: str,
                    already_off: frozenset[Entry] = frozenset()) -> tuple[dict[Path, str], dict[Path, str]]:
    """``(disable, sit out)`` reasons found without a resolver, keyed by resolved dir. Raises for a
    plugin that must be kept, unless it is among the *already_off* ones: off, it can block nothing."""
    from hermes_cli.plugins_manifest import requires_hermes_error
    from pm.plugin_declarations import manifest_version_error, read_python_declaration
    from pm.workspace import kept_on_update

    reasons: dict[Path, str] = {}
    waiting: dict[Path, str] = {}

    def verdict(found: dict[Path, str], entry: Entry, reason: str) -> None:
        if entry not in already_off and kept_on_update(entry[1]):
            raise InstallError("venv", f"plugin '{entry[1]}' must be kept, but {reason}")
        found[entry[2].resolve()] = reason

    for entry in entries:
        plugin_dir = entry[2]
        if plugin_dir.resolve() in reasons or plugin_dir.resolve() in waiting:
            continue
        try:
            declaration = read_python_declaration(plugin_dir)
        except (OSError, ValueError, TypeError) as exc:
            verdict(reasons, entry, f"its dependency declaration cannot be read: {exc}")
            continue
        # Mirrors enabled_member_dirs, so the recorded stamp is the one boot expects.
        hermes = requires_hermes_error(declaration.manifest)
        if hermes:
            verdict(waiting, entry, hermes)
            continue
        manifest = manifest_version_error(declaration.manifest, plugin_dir.name)
        reason = (manifest.removeprefix(f"Plugin '{plugin_dir.name}' ") if manifest
                  else declaration.python_error(python_version))
        if reason:
            verdict(reasons, entry, reason)
    return reasons, waiting


def _list(plugins, key: str) -> list:
    if plugins.get(key) is None:
        plugins[key] = []
    return plugins[key]


def _discard(names: list, name: str) -> None:
    """Remove *name* from a round-tripped list in place, so order and comments survive."""
    for index in reversed(range(len(names))):
        if names[index] == name:
            del names[index]


def _disable(plugins, name: str, reason: str, tried: str | None) -> None:
    """Move *name* from plugins.enabled to plugins.disabled and record what to undo."""
    disabled, enabled = _list(plugins, "disabled"), plugins.get("enabled")
    if not isinstance(plugins.get(RECORD), dict):
        plugins[RECORD] = {}
    earlier = plugins[RECORD].get(name)
    if name in disabled and isinstance(earlier, dict):
        was_enabled = bool(earlier.get("enabled"))  # a retry that still fails keeps the first record
    else:
        was_enabled = isinstance(enabled, list) and name in enabled
    if name not in disabled:
        disabled.append(name)
    if isinstance(enabled, list):
        _discard(enabled, name)
    plugins[RECORD][name] = {"enabled": was_enabled, "reason": " ".join(reason.split())[:300]}
    if tried:
        plugins[RECORD][name]["tried"] = tried


def _rejoin(plugins, name: str, record: dict) -> None:
    """Undo an earlier update's edit now that the plugin fits again."""
    _discard(_list(plugins, "disabled"), name)
    if record.get("enabled") and name not in _list(plugins, "enabled"):
        plugins["enabled"].append(name)


def settle_record(plugins, settled=()) -> None:
    """A user's own selection takes the decision back: forget the record of every plugin they just
    enabled, disabled or removed (*settled*), so no later update turns it back on."""
    record = plugins.get(RECORD)
    for name in settled if isinstance(record, dict) else ():
        record.pop(name, None)
    _prune_record(plugins)


def _prune_record(plugins) -> None:
    """Forget records whose plugin left plugins.disabled (the user re-enabled or removed it)."""
    record = plugins.get(RECORD)
    if not isinstance(record, dict):
        plugins.pop(RECORD, None)
        return
    disabled = set(plugins.get("disabled") or ())
    for name in [name for name in record if name not in disabled]:
        del record[name]
    if not record:
        del plugins[RECORD]


def recorded_evictions() -> dict[Entry, dict]:
    """Plugins an earlier update disabled that their home still has disabled, with their record.
    A provider-only record (never in plugins.enabled) is retried only while memory.provider still
    names it, so a rejoin never installs a provider the user has since switched away from."""
    from pm.plugins_state import plugin_spellings

    entries: dict[Entry, dict] = {}
    for home, plugins, provider in _disabling_homes():
        record = plugins.get(RECORD)
        for name in record if isinstance(record, dict) else ():
            plugin_dir = _disabled_tree(home, plugins, name)
            if plugin_dir is None:
                continue
            earlier = record[name] if isinstance(record[name], dict) else {}
            if earlier.get("enabled") or provider in plugin_spellings(plugin_dir, name):
                entries[(home / "plugins", name, plugin_dir)] = earlier
    return entries


def older_evictions() -> tuple[dict[Entry, dict], list[Entry]]:
    """``(disabled by an older update, cannot tell)`` among the plugins in both lists with no record.

    ``hermes plugins disable`` always takes the name out of plugins.enabled, so a plugin in both was
    not turned off that way: an older update did it, or someone edited the file. Only the receipt
    that update wrote tells the two apart. Receipts are rotated, so a missing one proves nothing."""
    evicted: dict[Entry, dict] = {}
    unknown: list[Entry] = []
    warnings = None
    for home, plugins, _provider in _disabling_homes():
        record = plugins.get(RECORD)
        for name in plugins.get("enabled") or ():
            if isinstance(record, dict) and name in record:
                continue
            plugin_dir = _disabled_tree(home, plugins, name)
            if plugin_dir is None:
                continue
            entry = (home / "plugins", name, plugin_dir)
            warnings = _receipt_warnings() if warnings is None else warnings
            said = f"Disabled plugin '{name}' in {home}: "
            reason = next((text.removeprefix(said) for text in warnings if text.startswith(said)), None)
            if reason is None:
                unknown.append(entry)
            else:
                evicted[entry] = {"enabled": True, "reason": reason}
    return evicted, unknown


def _disabling_homes():
    """``(home, plugins section, memory.provider)`` for each readable home that disables a plugin."""
    from pm.plugins_state import dependency_homes, read_home_selection

    for home in dependency_homes():
        try:
            selection = read_home_selection(home) or {}
        except ValueError:
            continue  # sync_evicting already reports an unreadable profile
        plugins = selection.get("plugins") or {}
        if plugins.get("disabled"):
            yield home, plugins, str((selection.get("memory") or {}).get("provider") or "").strip()


def _disabled_tree(home: Path, plugins: dict, name) -> Path | None:
    """The installed tree of *name* when plugins.disabled names it, else None."""
    from pm.workspace import selected_plugin_dir

    if not isinstance(name, str) or name not in plugins["disabled"]:
        return None
    try:
        return selected_plugin_dir(home / "plugins", name)
    except InstallError:
        return None  # a hand-edited key that names no plugin tree


def _receipt_warnings() -> list[str]:
    """Every warning the kept sync and update receipts of any home hold."""
    from pm.plugins_state import dependency_homes

    messages: list[str] = []
    for home in dependency_homes():
        for path in sorted((home / "logs" / "update_receipts").glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue  # a receipt is evidence only when it can be read
            rows = [*(data.get("warnings") or ()), *(data.get("pm_warnings") or ())] if isinstance(data, dict) else []
            messages += [str(row.get("message")) for row in rows if isinstance(row, dict)]
    return messages


class PluginEviction:
    """One update's config edits: disable the plugins in *reasons*, re-enable the *rejoined* ones.

    memory.provider is left alone: plugins.disabled keeps a parked provider out of the environment
    and the loader, and re-enabling the plugin brings the provider back with it. *configs* is the
    snapshot the update decided from: a user edit since then refuses publication. Published like a
    plugin selection."""

    def __init__(self, entries: list[Entry], reasons: dict[Path, str], rejoined: dict[Entry, dict], *,
                 tried: dict[Path, str], configs: dict[Path, bytes | None]):
        from hermes_yaml import roundtrip_yaml

        self.configs = configs
        by_home: dict[Path, list[tuple[str, Path, dict | None]]] = {}
        for plugins_dir, name, plugin_dir in dict.fromkeys(entries):
            if plugin_dir.resolve() in reasons:
                by_home.setdefault(plugins_dir.parent, []).append((name, plugin_dir.resolve(), None))
        for (plugins_dir, name, plugin_dir), record in rejoined.items():
            by_home.setdefault(plugins_dir.parent, []).append((name, plugin_dir.resolve(), record))
        self.edits: list[tuple[Path, bytes | None, bytes]] = []
        for home, changes in by_home.items():
            path = home / "config.yaml"
            previous = read_bytes_or_none(path)
            yaml = roundtrip_yaml()
            config = (yaml.load(previous.decode("utf-8-sig")) if previous else None) or {}
            # read_home_selection already proved plugins is a mapping and the lists are lists.
            plugins = config.get("plugins")
            if plugins is None:
                plugins = config["plugins"] = {}
            for name, tree, record in changes:
                if record is None:
                    _disable(plugins, name, reasons[tree], tried.get(tree))
                else:
                    _rejoin(plugins, name, record)
            _prune_record(plugins)
            output = io.StringIO()
            yaml.dump(config, output)
            self.edits.append((path, previous, output.getvalue().encode("utf-8")))

    def publish(self, project: Path) -> None:
        from pm.publication import selection_snapshot

        if selection_snapshot() != self.configs:
            raise ValueError("plugin configuration changed while preparing publication; retry")
        row = {"configs": [{"config": str(path),
                            "previous": base64.b64encode(previous).decode() if previous is not None else None,
                            "config_after": hashlib.sha256(proposed).hexdigest()}
                           for path, previous, proposed in self.edits],
               "facts_before": file_digest(runtime_facts_path(project))}
        durable_write_bytes(install_state_dir(project) / "publication.json", json.dumps(row).encode())
        for path, _previous, proposed in self.edits:
            durable_write_bytes(path, proposed)


def _refused(failure: InstallError, kept: list[str] = ()) -> InstallError:
    """*failure* as the update's own verdict: what it left alone comes first, the cause after it."""
    names = "', '".join(kept)
    who = f" at plugin '{names}', which must be kept," if kept else ""
    way_out = "".join(f", or go on without it: `hermes plugins disable {name}`, then `hermes update`" for name in kept)
    return InstallError(
        failure.package,
        f"the update stopped{who} and turned no plugin off; the previous environment stays in use. "
        f"Cause: {failure.cause}",
        f"run `hermes update` again once that is solved{way_out}",
    )


def sync_evicting(package, facts, fact: dict, *, extras, shipped, frozen, explicit: bool) -> None:
    """Build the discovered selection, without the plugins that cannot join it (module docstring).

    Static misfits go first (no resolver needed). If the rest does not build, core and the kept plugins
    are built alone, then the others are added in config order and each one that does not build is
    disabled or left out. Plugins an earlier update disabled are tried again and re-enabled when they fit.
    """
    from pm import receipt
    from pm.install import _target_selection
    from pm.plugins_state import dependency_homes, read_home_selection
    from pm.publication import selection_snapshot
    from pm.workspace import enabled_plugin_entries

    configs = selection_snapshot()
    notices: list[str] = []
    for home in dependency_homes()[1:]:
        try:
            read_home_selection(home)
        except ValueError as exc:
            notices.append(f"Skipped the plugins of profile {home}: {exc}; they rejoin once its config.yaml is fixed")
    entries = enabled_plugin_entries(skip_invalid_secondary=True)
    evicted, unknown = older_evictions()
    recorded = {**recorded_evictions(), **evicted}
    try:
        reasons, waiting = static_verdicts([*entries, *recorded], _interpreter_version(), frozenset(recorded))
    except InstallError as failure:
        raise _refused(failure) from failure
    selection = dict(extras=extras, shipped=shipped, frozen=frozen)
    base = _target_selection(package, fact, inputs={"plugin_dirs": []}, repair=False, **selection)[0]
    update = _EvictingUpdate(package, facts, fact, selection, base=base, explicit=explicit, configs=configs,
                             entries=entries, recorded=recorded, reasons=reasons, waiting=waiting)
    update.run()
    notices += _differing_copies([*entries, *recorded])
    notices += _outcome_notices(entries, recorded, unknown, reasons, waiting, update.left_out, update.joined)
    for message in notices:
        print(f"⚠ {message}", file=sys.stderr, flush=True)
        receipt.record_warning(message)


class _EvictingUpdate:
    """One update's build: the plugins that must be kept, the other enabled ones, then the recorded ones."""

    def __init__(self, package, facts, fact: dict, selection: dict, *, base: list[str], explicit: bool, configs,
                 entries: list[Entry], recorded: dict[Entry, dict], reasons: dict[Path, str],
                 waiting: dict[Path, str]):
        from pm.workspace import _is_member_candidate, kept_on_update

        self.package, self.facts, self.fact, self.selection = package, facts, fact, selection
        self.base, self.explicit, self.configs = base, explicit, configs
        self.entries, self.recorded, self.reasons = entries, recorded, reasons
        self.conflicts: list[Path] = []  # disabled on the resolver's verdict: fingerprinted at commit
        self.left_out: dict[Path, str] = {}  # not in this environment, and not disabled for it
        self._index_answers: bool | None = None

        def fits(entry: Entry) -> bool:
            return entry[2].resolve() not in reasons and entry[2].resolve() not in waiting

        def builds(entry: Entry) -> bool:
            return fits(entry) and _is_member_candidate(entry[2])

        # One that must be kept comes back before anything else is placed, whatever turned it off.
        back = [entry for entry in recorded if fits(entry) and kept_on_update(entry[1])]
        self.required = list(dict.fromkeys(
            entry[2] for entry in [*entries, *back] if builds(entry) and kept_on_update(entry[1])))
        self.kept = list(dict.fromkeys([*self.required, *(entry[2] for entry in entries if builds(entry))]))
        # A plugin with nothing to build rejoins on its static verdict; one with dependencies is due
        # unless the resolver refused exactly this combination before.
        self.joined = back + [entry for entry in recorded if entry not in back and fits(entry) and not builds(entry)]
        self.due = [entry for entry, record in recorded.items()
                    if entry not in back and builds(entry)
                    and record.get("tried") != self.fingerprint(entry[2], self.kept)]

    def fingerprint(self, plugin_dir: Path, beside: list[Path]) -> str:
        """What a retry of *plugin_dir* would build: core, the plugin and the enabled plugins."""
        return self.package.expected_stamp(self.base, plugin_dirs=list(dict.fromkeys([*beside, plugin_dir])))

    def build(self, members: list[Path]) -> None:
        self.package.apply(self.base, explicit=self.explicit, plugin_dirs=members, skip_invalid_secondary=True)

    def commit(self, members: list[Path]) -> None:
        from pm import receipt
        from pm.install import _commit_selection, _runtime_state_matches, _target_selection

        members = list(dict.fromkeys(members))
        tried = {member.resolve(): self.fingerprint(member, members) for member in self.conflicts}
        enabled, stamp, inputs = _target_selection(self.package, self.fact, inputs={"plugin_dirs": members},
                                                   repair=False, **self.selection)
        receipt.record_feature_list(enabled)
        edit = None
        if self.reasons or self.joined:
            edit = PluginEviction([*self.entries, *self.recorded], self.reasons,
                                  {entry: self.recorded[entry] for entry in self.joined},
                                  tried=tried, configs=self.configs)
        _commit_selection(self.package, self.facts, edit, enabled=enabled, stamp=stamp, inputs=inputs,
                          current=_runtime_state_matches(self.fact, stamp), repair=False, explicit=self.explicit,
                          skip_invalid_secondary=True)
        enabled_trees = {entry[2].resolve() for entry in self.entries}
        left_out = sorted(str(tree) for tree in self.left_out if tree in enabled_trees)
        if left_out or self.fact.get("left_out"):
            self.facts.note_left_out("venv", left_out)

    def run(self) -> None:
        """Commit everything that builds, or raise with nothing published."""
        if self.commit_with_due():
            return
        try:
            if not self.due:
                self.commit(self.kept)
                return
            self.build(self.kept)  # proves the enabled plugins are not what failed
        except InstallError as failure:
            self.commit_without_broken(failure)
            return
        self.commit_fitting(self.kept, [entry[2] for entry in self.due])

    def commit_with_due(self) -> bool:
        """Try the enabled plugins and the recorded ones together: the usual case once one is mended."""
        if not self.due:
            return False
        settled = self.joined
        self.joined = [*settled, *self.due]
        try:
            self.commit([*self.kept, *(entry[2] for entry in self.due)])
            return True
        except InstallError:
            self.joined = settled
            return False

    def commit_without_broken(self, failure: InstallError) -> None:
        """Core and the kept plugins must build; then every other enabled plugin that builds joins.
        Nothing recorded is retried here: it must never take an enabled plugin's place."""
        if not self.kept:
            raise failure
        if not isinstance(failure, ResolutionConflict) and not self.index_answers():
            raise _refused(failure) from failure
        others = [member for member in self.kept if member not in self.required]
        self.package.use_recorded_lock = False
        try:
            try:
                self.commit(self.required) if not others else self.build(self.required)
            except InstallError as broken:
                raise _refused(broken, self._required_names()) from broken
            if others:
                self.commit_fitting(self.required, others)
        finally:
            self.package.use_recorded_lock = True

    def _required_names(self) -> list[str]:
        return [member.name for member in self.required]

    def commit_fitting(self, fitting: list[Path], candidates: list[Path]) -> None:
        fitting = list(fitting)
        for member in candidates:
            if self.joins(member, fitting):
                fitting.append(member)
                self.joined += [entry for entry in self.due if entry[2] == member]
        try:
            self.commit(fitting)
        except InstallError as failure:
            raise _refused(failure) from failure

    def joins(self, member: Path, fitting: list[Path]) -> bool:
        """Whether *member* builds on top of *fitting*; else say why in ``reasons`` or ``left_out``."""
        for _attempt in range(2):  # anything but a conflict could have been the moment: once more
            try:
                self.build([*fitting, member])
                return True
            except ResolutionConflict as conflict:
                self.conflicts.append(member)
                self.reasons[member.resolve()] = _unbuildable(conflict)
                return False
            except InstallError as exc:
                failure = exc
        if not self.index_answers():
            raise _refused(failure) from failure
        if isinstance(failure, BuildFailure) or (
                isinstance(failure, NothingOffered) and self.ask_index(failure.wanted)):
            self.reasons[member.resolve()] = _unbuildable(failure)
        else:
            self.left_out[member.resolve()] = f"its packages could not be fetched: {' '.join(failure.cause.split())[-300:]}"
        return False

    def index_answers(self) -> bool:
        """Asked once per update, and only when a plugin failed in a way the network could explain."""
        if self._index_answers is None:
            self._index_answers = self.ask_index()
        return self._index_answers

    def ask_index(self, package: str | None = None) -> bool:
        """Whether the index offers *package* in any version (default: one core's own lock names). Only then
        is "there is no such version" the index's word, and not a 403, a 404 or a sign-in page for that one."""
        import tempfile

        from pm.environment import managed_environment

        if package == "":
            return False  # uv did not say which package it meant
        with tempfile.TemporaryDirectory(prefix="pm-index-venv-") as scratch:
            environment = managed_environment(Path(scratch) / "venv", explicit=True)
            return environment.index_answers(self.package.project_root(), package)


def _differing_copies(entries: list[Entry]) -> list[str]:
    """A line for each home's copy of a kept plugin whose package list is not the shipped one."""
    from pm.plugin_declarations import read_python_declaration
    from pm.workspace import kept_on_update

    notices = []
    for plugins_dir, name, shipped in entries:
        copy = plugins_dir / name
        if not kept_on_update(name) or not copy.is_dir() or copy.resolve() == shipped.resolve():
            continue
        try:
            same = (set(read_python_declaration(copy).install_requirements)
                    == set(read_python_declaration(shipped).install_requirements))
            how = "asks for other packages than the one Hermes ships"
        except (OSError, ValueError, TypeError) as exc:
            same, how = False, f"cannot be read ({' '.join(str(exc).split())[:200]})"
        if not same:
            notices.append(f"The copy of plugin '{name}' in {plugins_dir.parent} {how}; the shipped list was used. "
                           "An old copy is replaced when the plugin is set up again; if you did not change it, look at it")
    return notices


def _unbuildable(failure: InstallError) -> str:
    return f"the dependency environment no longer builds with it: {' '.join(failure.cause.split())[-400:]}"


def _outcome_notices(entries: list[Entry], recorded: dict[Entry, dict], unknown: list[Entry], reasons: dict[Path, str],
                     waiting: dict[Path, str], left_out: dict[Path, str], joined: list[Entry]) -> list[str]:
    notices = []
    for plugins_dir, name, plugin_dir in entries:
        home, key = plugins_dir.parent, plugin_dir.resolve()
        if key in reasons:
            notices.append(f"Disabled plugin '{name}' in {home}: {reasons[key]}; it is OFF until a later update turns "
                           f"it back on once it fits, or you run `hermes plugins enable {name}`")
        elif key in waiting:
            notices.append(f"Left plugin '{name}' in {home} out of this update: {waiting[key]}; "
                           "it stays enabled and rejoins once Hermes reports a version it accepts")
        elif key in left_out:
            notices.append(f"Left plugin '{name}' in {home} out of this update: {left_out[key]}; it stays enabled but "
                           "may NOT WORK until its packages are there. The next update tries again, or run `hermes pm install`")
    for entry, record in recorded.items():
        plugins_dir, name, plugin_dir = entry
        if entry in joined:
            notices.append(f"Turned plugin '{name}' in {plugins_dir.parent} back on: an earlier update had turned it off")
            continue
        key = plugin_dir.resolve()
        why = reasons.get(key) or waiting.get(key) or left_out.get(key) or record.get("reason") or "unknown"
        notices.append(f"Plugin '{name}' in {plugins_dir.parent} is still OFF, turned off by an earlier update: {why}; "
                       f"a later update retries it, or run `hermes plugins enable {name}`")
    for plugins_dir, name, _plugin_dir in unknown:
        notices.append(f"Plugin '{name}' in {plugins_dir.parent} is OFF: config.yaml lists it as both enabled and "
                       "disabled, and nothing shows whether an earlier update or you turned it off. Left as it is. "
                       f"Turn it on with `hermes plugins enable {name}`, or keep it off with `hermes plugins disable {name}`")
    return notices
