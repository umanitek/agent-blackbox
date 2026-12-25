"""An operating system without a port yet: no process can be read, so nothing is observed."""

from __future__ import annotations

import sys


def process_table() -> str:
    return ""


def process_users() -> str:
    return ""


def process_environment(pid: int) -> str:
    return ""


def process_variable(pid: int, name: str) -> str:
    return ""


def process_argv(pid: int) -> list[str]:
    return []


def process_ancestry(pid: int, limit: int) -> list[tuple[int, int, float, str]] | None:
    return None   # cannot be asked this way: callers read the whole process list


def process_started(_pid: int) -> int | None:
    """Not answered on this system: None (a record without a start: the hook runner then checks only the pid)."""
    return None


def process_cwd(pid: int) -> str:
    return ""


def process_path(pid: int) -> str:
    return ""


def process_sandboxed(pid: int) -> bool | None:
    return None


def host_pid(_sandbox_id: str, pid: int) -> int:
    """No PID namespaces here: a hook's pid is the host's."""
    return pid


def journal_marks(_tag: str, _cursor_file: str) -> list[dict[str, str]] | None:
    """No system journal of that kind here: None (the caller's spool files are the record)."""
    return None


def holds_connection(_pid: int, _sender_port: int, _dashboard_port: int) -> bool | None:
    """Not answered on this system: None (could not tell), so the hook-sender check asks psutil (LES-160)."""
    return None


def connection_owner(_client_port: int, _server_port: int) -> int | None:
    """Not answered on this system: None (could not tell), so nothing is trusted (LES-160)."""
    return None


def browser_signer(_pid: int) -> str:
    """Not answered on this system: "" (no browser is believed, LES-160)."""
    return ""


def responsible_pid(pid: int) -> int:
    return int(pid)


def agent_scope(pid: int) -> str:
    """Not supported here (LES-160)."""
    return f"not-supported: no agent sandbox scope on {sys.platform}"


def package_preload(_pid: int, _name: str, _value: str) -> bool:
    """Not answered on this system: False, so the preload still refuses pairing (LES-160)."""
    return False
