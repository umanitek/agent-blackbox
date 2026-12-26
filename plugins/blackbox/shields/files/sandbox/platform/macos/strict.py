"""The STRICT agent sandbox on macOS (DEC-198; LOOP-001 cycle 46): deny by default, with an allow-list
measured against real agent workloads, instead of allow by default with a list of refusals.

The agent attack: the allow-default profile names 15 of the ~2,030 Mach services on macOS and no
IOKit, Accessibility or HID rule, so every service it does not name (another app's XPC API, a
device driver, a system daemon's control port) is open to the agent. Under the strict profile
every Mach service but :data:`STRICT_MACH`, every IOKit user client, POSIX shared memory, System V
IPC, preferences daemons and the other unlisted operations are refused. Each refusal is tagged
``blackbox:unlisted-system-services``, so the person sees what an agent was refused.

Measured on macOS 27.2.1 (cycle 44): git (https clone), python (ssl, pypi, pip), npm install, curl
https, ssh, cc/make, cargo and a 127.0.0.1 dev server all work under it. What it still allows, and
why:
- files and the network as the allow-default profile does: the permission and never-list lines that
  follow keep refusing the protected places and ports (last match wins);
- process fork/exec/info, signals and pseudo-terminals: an agent runs and stops its own programs;
- sysctl-read: node, cargo, python and clang abort without it;
- POSIX semaphores: Python's multiprocessing;
- the five Mach services in :data:`STRICT_MACH`;
- Blackbox's own made-up names (:func:`_own_names`), which no service answers. WHY: the launcher marks each launch by
  refusing it ONE of them, and Blackbox knows an agent by the one it is refused. With every name refused, any older
  launch's record answered for the agent, so Block mode refused all it did, and its smart-ports id was wrong (BB-338).

Opt-in for now: the permission ``unlisted-system-services`` is allowed by default (the profile stays
allow-default). Refused, the profile is strict. DEC-198: it becomes the default after the VM round
(a browser, a Docker daemon, GUI open and real agents).

Usage::

    strict_lines(allowances)   # the profile's opening rule(s), in place of "(allow default)"
"""

from __future__ import annotations

from ...permissions import Allowances
from .sbpl import REFUSAL_TAG

PERMISSION = "unlisted-system-services"
#: The ONE list of Mach services a strict agent may look up (LES-137). Each needs a measured reason,
#: and the drift test pins it: a new name is a reviewed change.
STRICT_MACH = (
    "com.apple.system.opendirectoryd.libinfo",   # user and group lookups: ssh says "No user exists for uid" without it
    "com.apple.TrustEvaluationAgent",            # some https chains: curl (60) "unable to get local issuer certificate"
    "com.apple.trustd.agent",                     # macOS's certificate check: Codex reaches no server without it (BB-338)
    # Codex asks it before it trusts any server: without it every connection to its model failed (BB-352). It is the
    # keychain's door too: the "keychain" permission's own refusal comes later in the profile and wins, so it opens the
    # keychain only where that permission does, as in the allow-default profile.
    "com.apple.SecurityServer",
    "com.apple.bsd.dirhelper",                   # the xcrun shims (git, python3, cc, make) find their cache folders
)
#: Looked up by nearly every program and harmless when refused (measured): refused WITHOUT a report,
#: so the person's refusal list shows what matters.
QUIET_MACH = ("com.apple.logd", "com.apple.system.notification_center", "com.apple.system.opendirectoryd.membership")
#: What the strict profile allows beyond Mach (see the module doc).
STRICT_OPERATIONS = ("file*", "process-fork", "process-exec*", "process-info*", "signal", "network*", "sysctl-read",
                     "pseudo-tty", "ipc-posix-sem*")


def _own_names() -> str:
    """The filters for the names Blackbox marks a launch with. The launcher adds its refusals after them: last match wins."""
    from .launch.smart_ports import AGENT_MARK   # lazy, both: they import the profile, which imports this module
    from .launchers import LAUNCH_PROBE_PREFIX
    return " ".join(f'(global-name-prefix "{name}")' for name in (LAUNCH_PROBE_PREFIX, AGENT_MARK))


def strict_lines(allowances: Allowances) -> list[str]:
    """The profile's opening rules: ``(allow default)`` unless :data:`PERMISSION` is refused, then the
    strict base (deny default, the allowed operations, the allowed Mach services, the quiet refusals)."""
    if PERMISSION not in allowances.refused:
        return ["(allow default)"]
    names = " ".join(f'"{name}"' for name in STRICT_MACH)
    quiet = " ".join(f'"{name}"' for name in QUIET_MACH)
    return [f'(deny default (with message "{REFUSAL_TAG}{PERMISSION}"))',
            f"(allow {' '.join(STRICT_OPERATIONS)})",
            f"(allow mach-lookup (global-name {names}))",
            f"(allow mach-lookup {_own_names()})",
            f"(deny mach-lookup (global-name {quiet}) (with no-report))",
            "(deny system-info (with no-report))"]


__all__ = ["PERMISSION", "QUIET_MACH", "STRICT_MACH", "STRICT_OPERATIONS", "strict_lines"]
