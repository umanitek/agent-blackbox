"""What this machine lets the agent sandbox do, from ``blackbox-sandbox probe`` (its JSON: the
launcher's ``probe.rs``), cached so the many status reads of one page cost one probe.

Usage::

    unavailable()     # None, or why agents can not be sandboxed here
    layers()          # [{"layer": "files", "enforced": "yes", "note": "…"}, …]
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import time
from pathlib import Path
from typing import Optional

from ......kernel import constants
from ......kernel.bounded_files import atomic_write, read_small_text
from .profile import SANDBOX, runtime_dir

TIMEOUT_SECONDS = 5.0
#: How long one probe's answer is used (a kernel or AppArmor change shows within this).
CACHE_SECONDS = 300.0
NOT_INSTALLED = ("Blackbox's sandbox launcher is not installed yet (it comes with the system protection helper), so "
                 "agents can not be sandboxed here. Blackbox's hooks still protect your files.")
#: The launcher's marks, inside ``$XDG_RUNTIME_DIR``, for agent starts whose network rules the
#: helper did not apply in time (``helper/src/platform/linux/sandbox/scope.rs`` ``UNBOUND_FOLDER``).
UNBOUND_FOLDER = os.path.join("blackbox", "sandbox-unbound")
#: How long an answer the launcher could not give now is stood in for before it is asked again.
RETRY_SECONDS = 15.0
#: The last answer that said agents can be sandboxed here, in the sandbox's folder.
LAST_GOOD_FILE = "probe-last-good.json"
MAX_ANSWER_BYTES = 64 * 1024
_cache: dict[str, tuple[float, dict[str, object]]] = {}
logger = logging.getLogger(__name__)


def unbound_starts(runtime: str = "") -> Optional[int]:
    """How many agent starts since the last one with its rules ran WITHOUT the helper's network
    rules: 0 when the launcher left no mark folder, None when the folder is there and can NOT be
    read (could not tell — the status then says "no", never "yes"; security review 2026-12-03: an
    unreadable folder read as 0 and the layer showed enforced). Read fresh on every call, never
    cached: a start without its rules must show on the next page view (private security
    finding (2026-11-24, Critical): the old status said "yes" while no rule
    had ever loaded)."""
    try:
        return len(os.listdir(os.path.join(runtime or runtime_dir(), UNBOUND_FOLDER)))
    except FileNotFoundError:
        return 0
    except OSError:
        return None


def probe(sandbox: str = SANDBOX, now: Optional[float] = None) -> dict[str, object]:
    """The launcher's probe (``{}`` when it is missing, or never answered).

    A launcher that can not answer NOW (it does not start, times out, or says the machine ran ``short`` of
    something) has not said what this machine can do: the last good answer on this kernel stands, kept
    across processes and launcher updates. WHY: read as "agents can not be sandboxed here", it
    took every launcher off PATH."""
    now = time.monotonic() if now is None else now
    try:
        key = f"{sandbox}:{os.stat(sandbox).st_mtime_ns}"
    except OSError:
        return {}
    cached = _cache.get(key)
    if cached and now - cached[0] < CACHE_SECONDS:
        return cached[1]
    try:
        done = subprocess.run([sandbox, "probe"], capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=TIMEOUT_SECONDS, check=False)
        answer = json.loads(done.stdout) if done.returncode == 0 else {}
    except (OSError, subprocess.SubprocessError, ValueError):
        answer = {}
    answer = answer if isinstance(answer, dict) else {}
    if not answer or answer.get("short") is True:
        kept = _last_good()
        if kept:
            logger.warning("blackbox: the sandbox launcher could not say what this machine can do now; its last answer stands")
            now -= CACHE_SECONDS - RETRY_SECONDS
            answer = kept
    elif not _not_started_because(answer):
        _keep(answer)
    _cache.clear()
    _cache[key] = (now, answer)
    return answer


def _last_good_path() -> Path:
    return constants.blackbox_home() / "sandbox" / LAST_GOOD_FILE


def _last_good() -> dict[str, object]:
    """The last good answer on this very kernel, else ``{}``. Not only this launcher's: right after an update
    the new one may not have answered yet, and it reads every line an older one did."""
    try:
        kept = json.loads(read_small_text(str(_last_good_path()), MAX_ANSWER_BYTES) or "{}")
    except ValueError:
        return {}
    if not isinstance(kept, dict) or kept.get("kernel") != os.uname().release or not isinstance(kept.get("answer"), dict):
        return {}
    return kept["answer"]


def _keep(answer: dict[str, object]) -> None:
    if _last_good() == answer:
        return
    try:
        _last_good_path().parent.mkdir(parents=True, exist_ok=True)
        atomic_write(_last_good_path(), json.dumps({"kernel": os.uname().release, "answer": answer}), mode=0o600)
    except OSError as error:
        logger.warning("blackbox: the sandbox launcher's answer could not be kept (%s)", error)


#: Why agents are not sandboxed where the launcher proved no fresh /proc mounts (below kernel 6.12).
NO_FRESH_PROC = ("below Linux 6.12 the sandbox keeps an agent away from your other programs with its own /proc, and this "
                 "machine refuses one (an overmounted /proc, as in an LXD or LXC container), so a sandboxed agent could "
                 "still read every hidden file through them")


#: Why agents are not sandboxed on an old kernel. These systems ship one as of 2026: RHEL 8 and its rebuilds
#: (4.18), Ubuntu 20.04 (5.4; its newer "HWE" kernel, 5.15, works), Debian 10 (4.19), Amazon Linux 2 with its
#: 4.14 kernel. Asked of the kernel itself, never read from its version: a vendor may carry the calls back.
KERNEL_TOO_OLD = ("this computer's Linux kernel is older than 5.8, and the sandbox could not keep a file closed to an agent "
                  "after another program saves it")


def _outside_programs_kept_out(found: dict[str, object]) -> bool:
    """Whether the probe PROVED agents are kept from the programs outside: Landlock's scope (6.12+),
    or a PID namespace whose fresh /proc really mounted here. WHY proven (security finding, fresh
    /proc below 6.12): an older launcher reported "pid-namespace" from the kernel version alone."""
    return found.get("signals") == "landlock-scope" or (found.get("signals") == "pid-namespace" and found.get("fresh_proc") is True)


def _signals_note(found: dict[str, object], signals: str) -> str:
    """What the signals row promises: /proc only where a fresh /proc was PROVEN to mount (security
    finding, Linux /proc cmdline). On 6.12+ without one, Landlock's scope refuses signals and ptrace
    outside, but another program's /proc/<pid>/cmdline — its arguments, which can hold tokens — stays
    readable: the row says so instead of promising /proc."""
    if found.get("fresh_proc") is True:
        return f"no signal, ptrace or /proc access to programs outside ({signals})"
    return (f"no signal or ptrace to programs outside ({signals}); their process entries, arguments included, "
            "stay readable to agents (update the system protection helper)")


def unavailable(sandbox: str = SANDBOX) -> Optional[str]:
    """Why agents can not be sandboxed here, or None. Below 6.12 a launcher that proved no fresh
    /proc mounts (``fresh_proc`` false) refuses to start an agent, so agents are not started through
    it; on 6.12+ (Landlock's scope) they are, and the signals row says what stays readable."""
    if not os.access(sandbox, os.X_OK):
        return NOT_INSTALLED
    found = probe(sandbox)
    why = _not_started_because(found)
    return f"Agents can not be sandboxed here: {why}. Blackbox's hooks still protect your files." if why else None


def _not_started_because(found: dict[str, object]) -> str:
    """Why no agent is started through the launcher here ("" = they are): the namespaces fail (the
    probe's own reason, e.g. AppArmor refusing unprivileged user namespaces) or, with them working,
    no fresh /proc mounts. WHY the namespaces first (review): an older launcher reports fresh_proc
    false whenever the namespaces fail, and the status page then gave LXD's /proc reason on an
    Ubuntu 24.04 machine whose AppArmor default was the cause."""
    if found.get("userns") is not True:
        return str(found.get("why") or "the launcher's probe failed")
    if found.get("keeps_covers") is False:
        return KERNEL_TOO_OLD
    # On 6.12+ Landlock's scope still keeps signals and ptrace in: a /proc that will not mount there
    # costs only the other programs' arguments (said on the signals row), never the whole sandbox.
    if found.get("signals") == "landlock-scope":
        return ""
    return NO_FRESH_PROC if found.get("fresh_proc") is False else ""


def layers(sandbox: str = SANDBOX, runtime: str = "") -> list[dict[str, str]]:
    """Each layer of the sandbox, enforced here or why not (for the status page)."""
    found = probe(sandbox)
    if not found:
        return []
    signals = str(found.get("signals", "none"))
    unbound = unbound_starts(runtime)
    rules_note = "needs the system protection helper and a systemd user session"
    if unbound is None:
        rules_note = ("Blackbox could not read the launcher's marks, so it can not tell whether every agent started with "
                      "its network rules — restart the agents; if this stays, run `blackbox status`")
    elif unbound:
        rules_note = (f"the system protection helper did not apply its rules for {unbound} agent start(s): restart those "
                      "agents (this version starts them with no network; an older one did not refuse ssh back into this "
                      "computer or its local ports)")
    rows = [
        ("files", found.get("userns") is True, "protected items hidden, Blackbox's and the startup places read-only",
         str(found.get("why") or "")),
        ("privileges", found.get("userns") is True, "no new privileges: sudo, su and setuid programs can not raise them", ""),
        ("terminal-and-keyrings", found.get("seccomp") is True, "typing into your terminal, the kernel keyrings, io_uring and uncommon socket families (the kernel's crypto API, a virtual machine's line to its host, Bluetooth, raw frames) refused",
         "this kernel has no seccomp"),
        ("signals", _outside_programs_kept_out(found), _signals_note(found, signals),
         "kernel below 6.12 and the launcher did not prove a fresh /proc mounts here (update the system protection helper)"),
        ("abstract-sockets", found.get("abstract_sockets") == "landlock-scope", "abstract sockets outside refused (X11's among them)",
         "kernel below 6.12: an X11 display stays reachable through its abstract socket"),
        ("devices", found.get("minimal_dev") is True,
         "each agent has its own /dev with only the basic devices (and sound and the camera when allowed): every other "
         "device, and one plugged in after the start, is not there",
         "an older launcher hides a list of device classes: a device plugged in after the agent started stays reachable "
         "(update the system protection helper)"),
        ("network-rules", found.get("helper_rules") is True and found.get("scope") is True and unbound == 0,
         "local ports, ssh to this machine and Docker's TCP port refused per agent", rules_note),
    ]
    why = _not_started_because(found)
    if why:
        # DEC-160: agents are not started through the launcher here (hooks only), so no layer holds —
        # not even the ones this kernel could do (seccomp), each row with the one real reason.
        return [{"layer": layer, "enforced": "no", "note": why} for layer, _on, _yes, _no in rows]
    return [{"layer": layer, "enforced": "yes" if on else "no", "note": yes if on else no} for layer, on, yes, no in rows]


__all__ = ["CACHE_SECONDS", "NOT_INSTALLED", "NO_FRESH_PROC", "UNBOUND_FOLDER", "layers", "probe", "unavailable", "unbound_starts"]
