"""Linux: the node's systemd unit (``blackbox-dkg``, system or user scope), found by its
registration and reached through ``systemctl``."""

from __future__ import annotations

import shlex
import subprocess
from pathlib import Path
from typing import Optional

from ...kernel.bounded_files import read_small_text
from ...kernel.config import BlackboxConfig
from .model import SYSTEM_UNIT_DIR, SYSTEMD_UNIT, NodeDefinition, NodeService, absolute_home, same_file as _same_file


def _systemd_unit(cfg: BlackboxConfig, home: Path) -> Optional[NodeService]:
    for scope, unit_dir in (((), SYSTEM_UNIT_DIR), (("--user",), home / ".config" / "systemd" / "user")):
        try:
            text = (unit_dir / f"{SYSTEMD_UNIT}.service").read_text(encoding="utf-8-sig")
        except OSError:
            continue
        exec_start = next((line.split("=", 1)[1].split()[0] for line in text.splitlines()
                           if line.startswith("ExecStart=") and line.split("=", 1)[1].split()), "")
        if not exec_start or not _same_file(exec_start, cfg.dkg_bin):
            continue
        systemctl = ("systemctl", *scope)
        try:
            enabled = subprocess.run([*systemctl, "is-enabled", "--quiet", SYSTEMD_UNIT], stdin=subprocess.DEVNULL,
                                     capture_output=True, timeout=10, check=False).returncode == 0
        except (OSError, subprocess.SubprocessError):
            continue
        if enabled:
            return NodeService(f"{SYSTEMD_UNIT}.service", (*systemctl, "show", "-p", "MainPID", "--value", SYSTEMD_UNIT),
                               (*systemctl, "restart", SYSTEMD_UNIT), (*systemctl, "stop", SYSTEMD_UNIT))
    return None


def definitions(home: Path) -> tuple[NodeDefinition, ...]:
    """What the node's units say, the system one first, then the one of the user whose folder *home* is."""
    found = []
    for folder in (SYSTEM_UNIT_DIR, home / ".config" / "systemd" / "user"):
        path = folder / f"{SYSTEMD_UNIT}.service"
        try:
            said = [line.split("=", 1) for line in path.read_text(encoding="utf-8-sig").splitlines() if "=" in line]
            settings = dict(word.split("=", 1) for key, value in said if key == "Environment"
                            for word in shlex.split(value) if "=" in word)   # a later line wins, as in systemd
            programs = tuple(shlex.split(value)[0] for key, value in said if key == "ExecStart" and value.strip())
        except FileNotFoundError:
            continue
        except (OSError, ValueError):   # not readable, not text, or a quote left open
            found.append(NodeDefinition(path, None))
            continue
        found.append(NodeDefinition(path, absolute_home(settings.get("DKG_HOME")), programs))
    return tuple(found)


def service_for_unit(unit: str) -> NodeService:
    """The systemd unit *unit* (e.g. found from the node process's cgroup) as a NodeService."""
    return NodeService(unit, ("systemctl", "show", "-p", "MainPID", "--value", unit), ("systemctl", "restart", unit),
                       ("systemctl", "stop", unit))


#: The name managed_node knew it by (a unit found from the node process's cgroup).
systemd_unit = service_for_unit


def registered(cfg: BlackboxConfig, home: Path) -> Optional[NodeService]:
    """The enabled systemd unit registered to run this install's node, or None."""
    return _systemd_unit(cfg, home)


#: Where cgroup v2 is mounted, and the most a /proc/<pid>/cgroup or memory.events file is read.
CGROUP_ROOT = Path("/sys/fs/cgroup")
PROC = Path("/proc")
_SMALL_FILE_BYTES = 4096


def cgroup_kills(folder: str) -> Optional[int]:
    """OOM kills the cgroup *folder* counts (``memory.events`` ``oom_kill``: by ANY OOM killer, in
    this cgroup and everything below it, kept when a child cgroup is removed), or None when it can
    not be told: not a folder under the cgroup mount, no memory controller, an unreadable file."""
    path = Path(folder)
    if ".." in path.parts or CGROUP_ROOT not in path.parents:
        return None   # WHY: the parent's folder comes back from a saved mark; read only cgroup files
    events = read_small_text(str(path / "memory.events"), _SMALL_FILE_BYTES) or ""
    for line in events.splitlines():
        key, _, value = line.partition(" ")
        if key == "oom_kill" and value.strip().isdigit():
            return int(value.strip())
    return None


def memory_kills(pid: int) -> Optional[tuple[str, int]]:
    """``(cgroup folder, OOM kills counted there)`` for the process *pid* — the node: its store is
    its child, in the same cgroup — or None when it can not be told (cgroup v1, no such process,
    an unreadable file)."""
    membership = read_small_text(str(PROC / str(int(pid)) / "cgroup"), _SMALL_FILE_BYTES) or ""
    relative = next((line[3:].strip() for line in membership.splitlines() if line.startswith("0::")), "")
    if not relative.startswith("/"):
        return None
    folder = CGROUP_ROOT / relative.lstrip("/")
    count = cgroup_kills(str(folder))
    return (str(folder), count) if count is not None else None


__all__ = ["cgroup_kills", "definitions", "memory_kills", "registered", "service_for_unit", "systemd_unit"]
