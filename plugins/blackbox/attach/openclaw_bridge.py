"""Protecting OpenClaw workspaces through the bundled JS bridge plugin.

Wires the bridge into each workspace's plugin load paths (replacing stale
Blackbox entries, keeping everything else), and removes it on detach.
"""

from __future__ import annotations
from . import declined, serial

import logging
import json
import os
import shutil
from pathlib import Path
from typing import Any, Optional
from ..kernel import constants
from ..kernel.bounded_files import read_bytes, replace_as_read
from . import openclaw_discovery, plugin_copy
from .report import AttachReport

logger = logging.getLogger(__name__)

def _openclaw_plugin_source() -> Optional[Path]:
    """Locate the OpenClaw JS plugin wherever this Blackbox copy runs from.

    An installed copy (``~/.hermes/plugins/blackbox``) has no sibling
    ``integrations/``, so the plugin is bundled into ``_openclaw`` at copy time
    and checked first; a repo checkout finds it via ``integrations/openclaw``.
    Returns ``None`` only when neither exists (e.g. a bare package with no repo),
    which the caller reports as an unprotected OpenClaw rather than a crash.
    """
    for candidate in (plugin_copy._bundled_openclaw_dir(), plugin_copy._repo_openclaw_dir()):
        if plugin_copy._is_openclaw_plugin_dir(candidate):
            return candidate
    return None


def _openclaw_load_paths_entry() -> Optional[str]:
    """Absolute path OpenClaw should load the Blackbox plugin from, or ``None``."""
    src = _openclaw_plugin_source()
    return str(src) if src is not None else None


def _same_openclaw_load_path(left: Any, right: Any) -> bool:
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    try:
        return Path(left).expanduser().resolve() == Path(right).expanduser().resolve()
    except Exception:
        return os.path.normcase(os.path.normpath(left)) == os.path.normcase(os.path.normpath(right))


def _is_blackbox_openclaw_load_path(value: Any) -> bool:
    """Recognize current or stale Blackbox OpenClaw plugin paths.

    Existing paths are identified by manifest id.  Known checkout/bundle path
    shapes cover stale directories that no longer exist, while deliberately not
    matching the pre-Blackbox ``plugins/guardian/_openclaw`` integration.
    """
    if not isinstance(value, str) or not value.strip():
        return False
    path = Path(value).expanduser()
    try:
        manifest = path / "openclaw.plugin.json"
        if manifest.is_file():
            data = json.loads(manifest.read_text(encoding="utf-8-sig"))
            if isinstance(data, dict) and data.get("id") == "blackbox":
                return True
    except Exception:
        pass
    normalized = value.replace("\\", "/").rstrip("/").lower()
    if normalized.endswith("/plugins/blackbox/_openclaw"):
        return True
    if normalized.endswith("/integrations/openclaw"):
        return any(
            marker in normalized
            for marker in ("/agent-blackbox/", "/blackbox-", "/blackbox/")
        )
    return False


def _is_missing_pre_blackbox_load_path(value: Any) -> bool:
    """True for a vanished pre-Blackbox OpenClaw bundle path."""
    if not isinstance(value, str) or not value.strip():
        return False
    normalized = value.replace("\\", "/").rstrip("/").lower()
    if not normalized.endswith("/plugins/guardian/_openclaw"):
        return False
    try:
        return not Path(value).expanduser().exists()
    except OSError:
        return True


@serial.serialized
@declined.remembers("openclaw", switched_off=False)
def attach_openclaw(workspace: Path, *, dry_run: bool = False) -> AttachReport:
    """Enable Blackbox in a single OpenClaw *workspace*.

    Backs up ``openclaw.json``, then idempotently merges:

    * ``plugins.allow`` += ``"blackbox"`` when the person keeps one; none is ever created (BB-156)
    * ``plugins.load.paths`` += the absolute path to ``integrations/openclaw``
    * ``plugins.entries.blackbox`` = the Blackbox config + hook grants

    Preserves every other key. Fails open per target.
    """
    workspace = workspace.expanduser()
    config_path = openclaw_discovery._openclaw_config_path(workspace)
    report: AttachReport = {
        "target": str(workspace),
        "config_path": str(config_path),
        "kind": "openclaw",
        "ok": False, "protected": False, "changed": False, "already": False, "backed_up": False,
        "dry_run": dry_run,
    }
    try:
        if not config_path.is_file():
            raise FileNotFoundError(f"OpenClaw config not found: {config_path}")
        seen, data = read_bytes(config_path), openclaw_discovery._load_openclaw_config(config_path)

        detected_version = openclaw_discovery._openclaw_version(data)
        if detected_version is not None:
            report["version"] = ".".join(str(part) for part in detected_version)
            if detected_version < openclaw_discovery._OPENCLAW_MIN_VERSION:
                report["unsupported"] = True
                report["error"] = (
                    f"OpenClaw {report['version']} is unsupported; "
                    f"Blackbox requires OpenClaw {openclaw_discovery._OPENCLAW_MIN_VERSION_TEXT}+"
                )
                return report

        cfg = load_blackbox_config_snapshot()
        load_path = _openclaw_load_paths_entry()
        if load_path is None:
            report["note"] = "this Blackbox install does not include the OpenClaw plugin, so OpenClaw does not load Blackbox"
            logger.info("blackbox.attach: %s", report["note"])

        found_off = not openclaw_discovery.loads_blackbox(data)
        changed = _merge_openclaw(data, cfg, load_path)
        report["changed"] = changed
        report["already"] = not changed
        report["protected"] = load_path is not None and not changed if dry_run else load_path is not None

        if changed and not dry_run:
            _rewrite_config(config_path, data, report, ATTACH_BACKUP_SUFFIX, seen)
            report["enabled"] = found_off
        # Honest status: without a load path the blackbox block is recorded but
        # OpenClaw won't actually load the hook, so this workspace isn't protected.
        report["ok"] = load_path is not None
    except Exception as exc:
        logger.debug("blackbox.attach: attach_openclaw(%s) failed: %s", workspace, exc)
        report["error"] = str(exc)
    return report


#: The copy of an OpenClaw config kept before attach / detach rewrites it (two names: a
#: detach must never overwrite the copy attach kept of the config from before Blackbox).
ATTACH_BACKUP_SUFFIX, DETACH_BACKUP_SUFFIX = ".blackbox.bak", ".before-blackbox-detach.bak"


def _rewrite_config(config_path: Path, data: dict[str, Any], report: AttachReport, backup_suffix: str,
                    seen: Optional[bytes]) -> None:
    """Write *data* to *config_path* as JSON, after keeping a copy of the file as it was; only while it holds what was
    read (*seen*).

    OpenClaw reads JSON5 but Blackbox writes plain JSON, so a config with comments or JSON5
    syntax loses them in the rewrite: the report's note then says so and names the copy,
    where the comments live on."""
    if config_path.exists():
        original = config_path.read_text(encoding="utf-8-sig")
        backup = config_path.with_name(config_path.name + backup_suffix)
        shutil.copy2(config_path, backup)
        report["backed_up"] = True
        try:
            json.loads(original)
        except json.JSONDecodeError:
            lost = f"its comments and JSON5 formatting were not kept; the original is {backup.name}"
            report["note"] = f"{report['note']}; {lost}" if report.get("note") else lost
    replace_as_read(config_path, json.dumps(data, indent=2) + "\n", seen)


def _desired_entry(cfg: dict[str, Any]) -> dict[str, Any]:
    """The ``plugins.entries.blackbox`` block the bridge reads (the ONE shape attach writes)."""
    return {
        "enabled": True,
        "config": {
            "dkgUrl": cfg["dkg_url"],
            "dkgHome": cfg["dkg_home"],
            "contextGraphId": cfg["context_graph_id"],
            "mode": cfg["mode"],
            # Point OpenClaw's local findings log at THIS Hermes blackbox home so
            # the one dashboard surfaces OpenClaw detections too. OpenClaw writes
            # findings.openclaw.jsonl here; the dashboard merges all findings*.jsonl.
            "blackboxHome": cfg.get("blackbox_home") or str(constants.blackbox_home()),
            # KI-182 port: the bridge shares with the SAME community — the shared memory of
            # contextGraphId (one graph since 2026-10-16) — under the same gates: the switch
            # and the cap travel with it (consent is read from blackboxHome, so one consent
            # record covers both runtimes).
            "report": bool(cfg.get("report", False)),   # opt-in (2026-10-16); the consent record still gates sends
            "dailyReportLimit": int(cfg.get("daily_report_limit") or constants.DEFAULT_DAILY_REPORT_LIMIT),
            "reportMinSeverity": cfg.get("report_min_severity", "high"),
            # The operator's own protection settings rule BOTH runtimes (2026-11-20): the bridge
            # used to run on its own defaults, and OpenClaw handed it the manifest's empty
            # protected-path default — so under OpenClaw nothing was protected at all.
            "blockSeverity": cfg.get("block_severity", "critical"),
            # Where the plugin asks Blackbox itself for each tool call's verdict (the dashboard's
            # loopback address): one judgement for Hermes and OpenClaw agents.
            **({"dashboardUrl": cfg["dashboard_url"]} if cfg.get("dashboard_url") else {}),
            **({"protectedPaths": list(cfg["protected_paths"])} if cfg.get("protected_paths") is not None else {}),
        },
        "hooks": {"allowConversationAccess": True},
    }


def _allow_blackbox(plugins: dict[str, Any]) -> bool:
    """Let OpenClaw load Blackbox without narrowing what else it may load; True when *plugins* changed.

    WHY never a new list (BB-156): an absent ``plugins.allow`` lets every plugin load, while a list loads only the
    plugins it names, so the ``["blackbox"]`` attach used to create refused the person's own model provider. A list
    the person keeps gets ``blackbox`` added; the one an earlier attach made (``BLACKBOX_ONLY_ALLOW``) is taken away,
    so each update repairs a config it broke."""
    allow = plugins.get("allow")
    if allow == openclaw_discovery.BLACKBOX_ONLY_ALLOW:
        del plugins["allow"]
        return True
    if isinstance(allow, list) and "blackbox" not in allow:
        allow.append("blackbox")
        return True
    return False


def _disallow_blackbox(plugins: dict[str, Any]) -> bool:
    """Take ``blackbox`` out of the person's ``plugins.allow``; True when *plugins* changed. A list it leaves empty
    goes too: an empty list would refuse every plugin, where no list lets them all load, as before attach (BB-156)."""
    allow = plugins.get("allow")
    if not (isinstance(allow, list) and "blackbox" in allow):
        return False
    left = [name for name in allow if name != "blackbox"]
    if left:
        plugins["allow"] = left
    else:
        del plugins["allow"]
    return True


def _unload_blackbox(plugins: dict[str, Any]) -> bool:
    """Take every Blackbox load path out of ``plugins.load.paths`` (ANY: a detached installed home would otherwise orphan
    one); True when *plugins* changed. A list it empties goes, and an emptied ``load`` too: onboarding writes none (live
    round 2026-12-24)."""
    load = plugins.get("load")
    if not (isinstance(load, dict) and isinstance(load.get("paths"), list)):
        return False
    kept = [path for path in load["paths"] if not _is_blackbox_openclaw_load_path(path)]
    if len(kept) == len(load["paths"]):
        return False   # no Blackbox path in it: the person's list, empty or not, is left as it is
    if kept:
        load["paths"] = kept
    else:
        del load["paths"]
        if not load:
            del plugins["load"]
    return True


def _merge_openclaw(data: dict[str, Any], cfg: dict[str, Any], load_path: Optional[str]) -> bool:
    """Idempotently merge the Blackbox block into an ``openclaw.json`` dict.

    Returns ``True`` when anything changed. Pure (mutates *data* in place); the
    caller decides whether to persist.
    """
    plugins = data.setdefault("plugins", {})
    if not isinstance(plugins, dict):
        plugins = {}
        data["plugins"] = plugins

    changed = _allow_blackbox(plugins)

    if load_path is not None:
        load = plugins.get("load")
        if not isinstance(load, dict):
            load = {}
            plugins["load"] = load
        paths = load.get("paths")
        if not isinstance(paths, list):
            paths = []
            load["paths"] = paths
        # One plugin id must resolve from one source.  Remove older Blackbox
        # checkout/bundle paths so OpenClaw cannot load a stale copy first.
        kept = [
            path
            for path in paths
            if not _is_missing_pre_blackbox_load_path(path)
            and (_same_openclaw_load_path(path, load_path) or not _is_blackbox_openclaw_load_path(path))
        ]
        if kept != paths:
            paths[:] = kept
            changed = True
        if not any(_same_openclaw_load_path(path, load_path) for path in paths):
            paths.append(load_path)
            changed = True

    entries = plugins.get("entries")
    if not isinstance(entries, dict):
        entries = {}
        plugins["entries"] = entries
    desired_entry = openclaw_discovery.kept_entry(entries.get("blackbox"), _desired_entry(cfg), guessed=bool(cfg.get("guessed")))
    if entries.get("blackbox") != desired_entry:
        entries["blackbox"] = desired_entry
        changed = True
    return changed


@serial.serialized
@declined.remembers("openclaw", switched_off=True)
def detach_openclaw(workspace: Path, *, dry_run: bool = False) -> AttachReport:
    """Disable Blackbox in a single OpenClaw *workspace* (idempotent, fail-open)."""
    workspace = workspace.expanduser()
    config_path = openclaw_discovery._openclaw_config_path(workspace)
    report: AttachReport = {
        "target": str(workspace),
        "kind": "openclaw",
        "ok": False,
        "changed": False,
        "already": False,
        "dry_run": dry_run,
    }
    try:
        if not config_path.exists():
            report["already"] = True
            report["ok"] = True
            return report
        seen, data = read_bytes(config_path), openclaw_discovery._load_openclaw_config(config_path)
        plugins = data.get("plugins")
        changed = False
        if isinstance(plugins, dict):
            changed = _disallow_blackbox(plugins)
            changed = _unload_blackbox(plugins) or changed
            entries = plugins.get("entries")
            if isinstance(entries, dict) and "blackbox" in entries:
                del entries["blackbox"]
                changed = True
        report["changed"] = changed
        report["already"] = not changed
        if changed and not dry_run:
            _rewrite_config(config_path, data, report, DETACH_BACKUP_SUFFIX, seen)
        report["ok"] = True
    except Exception as exc:
        logger.debug("blackbox.attach: detach_openclaw(%s) failed: %s", workspace, exc)
        report["error"] = str(exc)
    return report


# ---------------------------------------------------------------------------
# Config snapshot (for the OpenClaw entry) — decoupled from the running config
# ---------------------------------------------------------------------------


def load_blackbox_config_snapshot() -> dict[str, Any]:
    """Resolve the Blackbox config values to write into an OpenClaw workspace.

    Uses :func:`config.load_blackbox_config` when available (honours env +
    config.yaml), else falls back to constants. Kept tiny so ``attach`` stays
    testable without a full hermes config.
    """
    try:
        from ..kernel.config import load_blackbox_config

        cfg = load_blackbox_config()
        return {
            "dkg_url": cfg.dkg_url,
            "dkg_home": cfg.dkg_home,
            "context_graph_id": cfg.context_graph_id,
            "mode": cfg.mode,
            "blackbox_home": str(constants.blackbox_home()),
            "report": cfg.report,
            "daily_report_limit": cfg.daily_report_limit,
            "report_min_severity": cfg.report_min_severity,
            "block_severity": cfg.block_severity,
            "protected_paths": list(cfg.protected_paths),
            "dashboard_url": f"http://127.0.0.1:{int(cfg.dashboard_port)}",
        }
    except Exception:
        return {
            "dkg_url": constants.DEFAULT_DKG_URL,
            "dkg_home": str(constants.blackbox_dkg_home()),
            "context_graph_id": constants.DEFAULT_CONTEXT_GRAPH_ID,
            "mode": "audit",
            "guessed": True,
            "blackbox_home": str(constants.blackbox_home()),
            "report": False,   # the config could not be read: send nothing rather than guess
            "daily_report_limit": constants.DEFAULT_DAILY_REPORT_LIMIT,
            "report_min_severity": "high",
            "block_severity": "critical",
            # protected_paths left out: the bridge then applies its built-in list
        }
