"""Linux: a dashboard started by hand while its systemd unit is active is started THROUGH systemd.

WHY (review note on BB-LINUX-093): ``blackbox dashboard`` run by hand replaced the unit's own process
on the port (``command._replace_existing_dashboard``), and systemd then restarted the unit onto a held
port, a crash loop. When the dashboard's unit (the person's user unit, else the system one) is active
and this process is not the unit's own start (no ``INVOCATION_ID``, which systemd sets for every
process it starts), the unit is restarted through systemd and the caller exits without touching the
port (:data:`..HANDED`). Everything else runs here, and says why (LES-160): no systemctl, no active
unit, another port (a second dashboard is the person's choice), or a restart systemd refused.
"""

from __future__ import annotations

import os
import shutil
import subprocess

#: The dashboard's systemd unit (the Linux installer writes it), and how long one systemctl call may take.
UNIT, SYSTEMCTL_SECONDS = "blackbox-dashboard", 30.0


def _configured_port() -> int:
    from ... import engine   # late: only a start by hand asks
    return int(engine.Wiring.settings_now().dashboard_port)   # no app yet: a fresh wiring's reading (I2)


def _systemctl(systemctl: str, scope: list[str], *words: str) -> subprocess.CompletedProcess | None:
    try:
        return subprocess.run([systemctl, *scope, "--no-ask-password", *words], capture_output=True, text=True, encoding="utf-8",
                              timeout=SYSTEMCTL_SECONDS, check=False)
    except (OSError, subprocess.SubprocessError):
        return None


def start_through_service(port: int) -> str:
    """:data:`..HANDED` when the dashboard's active unit was restarted through systemd; else
    ``"run-here: <why>"``."""
    from .. import platform as seam   # late: the seam's entry imports this module
    if os.environ.get("INVOCATION_ID"):
        return "run-here: systemd started this process (the unit's own start)"
    if port != _configured_port():
        return f"run-here: port {port} is not the dashboard unit's port"
    # Another program on the port: never a hand-over (review FIX FIRST on cedde3f9b3: the person was told
    # the dashboard started while the stranger served the page). Running here, the command names it.
    from .. import command   # late: the command imports this seam
    strangers = sorted(pid for pid in command._listening_pids(port) if not command._is_blackbox_dashboard(pid))
    if strangers:
        return f"run-here: port {port} is held by pid {', '.join(map(str, strangers))}, which is not a Blackbox dashboard"
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return "run-here: no systemctl on this machine"
    for scope in (["--user"], []):
        active = _systemctl(systemctl, scope, "is-active", "--quiet", UNIT)
        if active is None or active.returncode != 0:
            continue
        restarted = _systemctl(systemctl, scope, "restart", UNIT)
        if restarted is not None and restarted.returncode == 0:
            return seam.HANDED
        why = (restarted.stderr.strip()[:200] if restarted is not None else "systemctl did not answer") or "refused"
        return f"run-here: systemd did not restart the dashboard's unit ({why})"
    return "run-here: the dashboard's systemd unit is not active"


__all__ = ["SYSTEMCTL_SECONDS", "UNIT", "start_through_service"]
