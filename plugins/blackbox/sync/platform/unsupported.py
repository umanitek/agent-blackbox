"""Any other system (Windows: the node's sign-in task is the installer's alone): no service this
module can find or restart, so the caller runs the node itself."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from ...kernel.config import BlackboxConfig
from .model import NodeDefinition, NodeService


def registered(_cfg: BlackboxConfig, _home: Path) -> Optional[NodeService]:
    return None


def definitions(_home: Path) -> Optional[tuple[NodeDefinition, ...]]:
    """Not supported here: no service definition this module can read, so the answer is None ("can not tell"),
    never () ("there is none")."""
    return None


def service_for_unit(_unit: str) -> Optional[NodeService]:
    return None


def memory_kills(_pid: int) -> Optional[tuple[str, int]]:
    """Not supported here: this system keeps no per-service count of out-of-memory kills, so the
    answer is None ("can not tell"), never 0 ("no kills")."""
    return None


def cgroup_kills(_folder: str) -> Optional[int]:
    """Not supported here: there is no cgroup to read, so the answer is None ("can not tell")."""
    return None


__all__ = ["cgroup_kills", "definitions", "memory_kills", "registered", "service_for_unit"]
