"""The per-OS "is the helper running" probes read real exit codes and output, not a flag (BB-225; measured on real systems in code review).

Measured on real systems in code review: Linux `systemctl is-active` exits 1 when it can not reach the system bus (which
Blackbox's own sandbox closes), so only exit 3 or 4 means stopped — exit 1 must read as could-not-tell, or a
working helper looks stopped to an agent running `blackbox status`. On macOS a shut-down helper is no longer
loaded, so `launchctl print` exits 113 ("Could not find service") — which, since status asks only when the helper
is installed, means "not running", not could-not-tell.

These run the probes' real parsing (:func:`linux._active_from_code`, :func:`macos._running_from_print`) on captured
exit codes and output, on any OS — no live service and no fake of the probe itself.
"""

from __future__ import annotations

from plugins.blackbox.kernel.system_helper.platform import linux, macos


def test_systemctl_is_active_codes_are_read_only_3_and_4_as_stopped():
    assert linux._active_from_code(0) is True                       # active
    assert linux._active_from_code(3) is False                      # inactive / failed
    assert linux._active_from_code(4) is False                      # no such unit (not loaded)
    assert linux._active_from_code(1) is None                       # system bus unreachable (the sandbox) — not "stopped"
    assert linux._active_from_code(2) is None


# A real `launchctl print system/<label>` of a loaded, running daemon (trimmed; tab-indented as launchctl prints).
_PRINT_RUNNING = (
    "system/ai.umanitek.blackbox.netd = {\n"
    "\tactive count = 1\n"
    "\tpath = /Library/LaunchDaemons/ai.umanitek.blackbox.netd.plist\n"
    "\tstate = running\n"
    "\tpid = 1234\n"
    "}\n"
)
# Loaded but its process is not up (launchctl still exits 0 and names the state).
_PRINT_NOT_RUNNING = (
    "system/ai.umanitek.blackbox.netd = {\n"
    "\tactive count = 0\n"
    "\tstate = not running\n"
    "}\n"
)
# A shut-down (not loaded) helper: launchctl exits 113 with this on stderr; stdout is empty.
_PRINT_NOT_LOADED = 'Could not find service "ai.umanitek.blackbox.netd" in domain for system\n'


def test_launchctl_print_outputs_113_is_not_running_when_installed():
    assert macos._running_from_print(0, _PRINT_RUNNING) is True
    assert macos._running_from_print(0, _PRINT_NOT_RUNNING) is False
    assert macos._running_from_print(113, "") is False              # BB-225: not loaded = not running (helper is installed)
    assert macos._running_from_print(113, _PRINT_NOT_LOADED) is False
    assert macos._running_from_print(1, "") is None                 # another error / refused read: can not be told
    assert macos._running_from_print(0, "some unexpected output") is None
