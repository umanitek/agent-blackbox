"""The shell launchers that start a program inside the profile: one per command-line agent (first on
the person's PATH), the Hermes agent's sandboxed shells and its ``execute_code`` interpreter launcher.
The scripts are the POSIX ports' shared ones (``platform/posix_scripts.py``); macOS's runner is
``sandbox-exec -f <profile>``.

Usage::

    launcher_script("claude", here, profile, canary)
    shell_shim("bash", here, profile, canary, launchers)
    command_shim(profile, canary, launchers)
"""

from __future__ import annotations

import sys

from ......kernel import engine_link

from .. import posix_scripts
from ...permissions.egress_ports import LIVE_FOLDER
from ..codex_start import SWITCH_ARGUMENTS
from ..posix_scripts import ONCE_MINUTES, PROJECT_INDEX, RUN_INFIX, quote_shell, with_tools
from .profile import EGRESS_BEGIN, EGRESS_END, EGRESS_PORT_MARK, PROFILE_SUFFIX, SANDBOX_EXEC
from .launch import (LISTENING, PRIVATE_SERVER, env_sockets_script, exec_function, grants_script, keychains_script, own_sandbox_script,
                     smart_ports_script, strict_home_script)
from .sbpl import REFUSAL_TAG

#: The folder beside the profiles (``<sandbox>/started``) where the launcher records each start by its
#: nonce: the helper reports a sandbox refusal only when its tag names one (DEC-171). The plugin's
#: plan names the same folder (``sandbox.layout.started_dir``; a drift test holds them together).
STARTED_FOLDER = "started"
#: How long a launch record outlives its agent (BB-059). Each start removes the records older than this
#: whose agent (the recorded pid) is gone, so a dead launch's nonce stops vouching for a refusal: the
#: nonce is written in the log, readable by every program of the person's, which could copy it into
#: its own sandbox. WHY a grace and not at once: a program the agent left running keeps the nonce,
#: and its refusals stay reported for this long. A pid reused since keeps its record (the safe side).
STARTED_GRACE_MINUTES = 60
#: A launch record (``<started>/<nonce>``) holds ``<pid> <profile digest>``: the pid its cleanup reads, and the digest
#: of the profile the launch ran, which ``processes.process_is_sandboxed`` matches against the agent's own.
#: The Mach names each launch's profile answers by (``processes.process_is_sandboxed``): it refuses its own probe name
#: (the prefix and the launch's nonce) and allows the control name. WHY both: only a profile Blackbox's launcher
#: started refuses that one nonce, and a deny-by-default profile of another program (Codex's, Claude Code's own)
#: refuses the control too, so it can not pass for Blackbox's. Neither name is a real service.
LAUNCH_PROBE_PREFIX = "ai.umanitek.blackbox.launch."
LAUNCH_CONTROL = "ai.umanitek.blackbox.launch-control"
#: What the terminal is told when the launch could not be recorded: the agent starts (fail-open), but
#: the helper reports only refusals of a recorded launch, so this one's are not shown live.
STARTED_UNRECORDED = "this launch could not be recorded: its sandbox refusals will not be reported live"
#: An empty folder beside the profiles that agents' git takes as its template (``GIT_TEMPLATE_DIR``,
#: which wins over init.templateDir): the sandbox refuses every write in a repository's hooks folder
#: (profile.git_hooks_lines), and git init / clone would stop copying the template's sample hooks there.
GIT_TEMPLATE_FOLDER = "git-template"
#: cargo's own setting (``cargo-new.vcs``) the launcher sets to ``none`` unless the person set it (BB-076, the live
#: round M5: ``cargo new`` failed 3/3). WHY: cargo initialises a repository through libgit2, which always makes
#: ``.git/hooks`` and ignores the empty template, and the sandbox refuses that folder; allowing it would let a
#: prepared hooks folder be renamed in (measured 2026-12-14). With ``none`` the crate is made and a plain
#: ``git init`` (the empty template, no hooks folder) works; ``cargo new --vcs git`` still fails, stated.
#: Left alone when the environment sets it, or when the person's own cargo config names a cargo-new vcs OTHER than git or
#: none (``$CARGO_HOME/config.toml`` or ``config``, ~/.cargo by default): hg, fossil, pijul are theirs to keep, while git
#: fails inside the sandbox as before and none is what this sets (the reviews of dffe9dc054 and
#: 5cb2c9fa07). Every TOML spelling is read: ``[cargo-new]`` / ``[ cargo-new ]`` / ``["cargo-new"]`` with ``vcs = …``,
#: ``cargo-new.vcs = …`` and ``cargo-new = { vcs = … }``, either quote, a trailing comment. A project's own
#: ``.cargo/config.toml`` is not read (an agent writes those).
CARGO_NEW_VCS = "CARGO_CARGO_NEW_VCS"
#: The awk that exits 0 when a cargo config names a cargo-new vcs other than git or none.
_CARGO_VCS_AWK = r"""function named(v) { sub(/^[^=]*=/, "", v); sub(/[,}].*$/, "", v); gsub(/[[:space:]"\047]/, "", v); v = tolower(v)
  if (v != "" && v != "git" && v != "none") other = 1 }
{ line = $0; sub(/#.*$/, "", line) }
line ~ /^[[:space:]]*\[/ { header = line; gsub(/[[:space:]"\047]/, "", header); next }
header == "[cargo-new]" && line ~ /^[[:space:]]*["\047]?vcs["\047]?[[:space:]]*=/ { named(line) }
line ~ /^[[:space:]]*["\047]?cargo-new["\047]?[[:space:]]*\.[[:space:]]*["\047]?vcs["\047]?[[:space:]]*=/ { named(line) }
line ~ /^[[:space:]]*["\047]?cargo-new["\047]?[[:space:]]*=[[:space:]]*\{/ && line ~ /vcs[[:space:]]*=/ { v = line; sub(/^.*vcs[[:space:]]*=/, "=", v); named(v) }
END { exit !other }"""
#: The launcher's step for :data:`CARGO_NEW_VCS` (POSIX shell; ``$HOME`` is the person's, before the sandbox).
CARGO_NEW_STEP = """bb_cv=""
for bb_cf in "${CARGO_HOME:-$HOME/.cargo}/config.toml" "${CARGO_HOME:-$HOME/.cargo}/config"; do
  [ -f "$bb_cf" ] && /usr/bin/awk 'AWK' "$bb_cf" && bb_cv=set
done
[ -n "${VAR+x}" ] || [ -n "$bb_cv" ] || export VAR=none
""".replace("AWK", _CARGO_VCS_AWK).replace("VAR", CARGO_NEW_VCS)
from .tools import tools_dir

#: Allow once for a profile's permission: ``<profile>.once.sb`` beside the profile the launch picks
#: (``posix_scripts.pick_profile``).
ONCE_SUFFIX = ".once" + PROFILE_SUFFIX
SUFFIXES = posix_scripts.Suffixes(PROFILE_SUFFIX, ONCE_SUFFIX)
#: What the person's terminal is told when an agent with an internet limit starts while its proxy
#: does not answer (the dashboard's words too).
EGRESS_OFF = "Internet limit is off: the proxy is not answering"
#: What the terminal is told when a program of the person's own user holds the agent's proxy port:
#: the agent starts with the internet closed, the port included (the dashboard's words too).
EGRESS_TAKEN = "Internet is closed: another program holds the proxy port"
#: What the terminal is told when the helper could not hold the agent's port (another program had it
#: at the helper's start): the agent starts with the internet closed, the port included.
EGRESS_UNHELD = "Internet is closed: Blackbox could not hold this agent's proxy port"
#: The ports the helper holds and failed to hold, one per line (``held N`` / ``failed N``), root's
#: (helper/src/platform/macos/egress_ports.rs STATUS).
EGRESS_STATUS = "/Library/Application Support/Blackbox/egress-ports"
#: Lists who listens on a port (``-t``: process ids only). Run as the person, it sees the person's own
#: programs and never root's: the helper's proxy is invisible to it, a squatter is not.
LSOF = "/usr/sbin/lsof"
#: How long the launcher waits for the agent's proxy to answer, in seconds.
EGRESS_WAIT_SECONDS = 1
#: Starts a program inside ``$1`` (the profile). A profile with an internet limit names its proxy
#: port (``; egress-port N``): when the proxy answers, the program's tools are pointed at it
#: (``HTTPS_PROXY`` and the like, and git over ssh through ``nc -X connect`` unless the person set
#: ``GIT_SSH_COMMAND``); when it does not, the program starts WITHOUT the limit's fenced lines
#: (fail-open: an agent always starts) and the terminal says so. WHY ``sandbox-exec -p`` and not a
#: second profile file: the text never touches a folder a sandboxed agent can write, so no other
#: agent can swap it between the check and the start. Run as ``/bin/sh -c`` with the profile as ``$1``.
#: WHY the nonce: every start draws one and runs the profile with its tags as ``blackbox:<kind>:<nonce>``
#: (``-p``: the text with the nonce never touches a file), recorded in ``<sandbox>/started/<nonce>``.
#: Every child inherits the profile and so the nonce: a refusal line names the launch it came from,
#: which a program's own sandbox with a copied tag can not (the review of 8e01139343).
#: WHY the owner check: the port is the limit's only way out, and the root helper's proxy is the only
#: program meant to hold it. While the helper is not listening, any program of the person's (another
#: agent with no limit) could take the port and relay the agent everywhere with the limit reading "on".
#: Such a squatter is an attack, not a failure: the agent starts with its own port closed too.
#: WHY the live record: ``exec`` keeps this script's process id, so ``$$`` IS the agent; the port is
#: never given to another agent while it (or its group) runs (``egress_ports.release``, G17.1).
#: The interpreter the launcher starts a disclaimed agent through: the engine's own, through its
#: stable link when it has one (LES-179: never the resolved path, which moves on an upgrade).
ENGINE_PYTHON = engine_link.stable(sys.executable)


#: How many hex digits of a profile's sha256 a digest carries (``profiles.DIGEST_CHARS``; the drift test holds them).
DIGEST_CHARS = 16
#: The one hasher the launcher uses: the system's own, a compiled program (``shasum`` is a Perl script).
OPENSSL = "/usr/bin/openssl"


def digest_script() -> str:
    """POSIX shell: read the profile ``$p`` ONCE into ``$r`` (everything after runs and reads that text, never the
    file again) and set ``$g`` to its digest COMPUTED from that text by render_signed's formula, the one
    ``profiles.verified_digest`` recomputes (DEC-PENDING-de4b5b, security review L2): sha256 of ``agent <a>`` and a new
    line (for an agent's profile) followed by the text with its own `` sha256:<hex>`` marker taken off line 2, the
    first :data:`DIGEST_CHARS` hex. The agent comes from the path below the sandbox folder ``$d`` (set before this
    step) as ``digests_for`` names it: a project profile's folder (``profiles/<a>/…``), an own profile's name before its first dot (``<a>.sb``, ``<a>.once.sb``,
    ``<a>.run.<pid>.sb``), none for the shared policy. WHY computed: a marker line can be copied into a looser
    profile; the text it runs can not pass for Blackbox's.

    WHY ``$r`` ends with one new line: ``$(…)`` drops the file's trailing new lines and the renderer writes exactly one."""
    return f"""r=$(/bin/cat -- "$p" 2>/dev/null)
case ${{p#"${{d:-}}"/}} in profiles/*/*) a=${{p%/*}}; a=${{a##*/}};; profiles/*) a=${{p##*/}}; a=${{a%%.*}};; *) a="";; esac
g=$({{ [ -z "$a" ] || printf 'agent %s\\n' "$a"; printf '%s\\n' "$r" | /usr/bin/sed '2s/ sha256:[0-9a-f]*$//'; }} | {OPENSSL} dgst -sha256 -r | /usr/bin/cut -c1-{DIGEST_CHARS})
"""


def egress_run(lsof: str = LSOF, status: str = EGRESS_STATUS, owner: int = 0, listening: str = LISTENING,
               python: str = "") -> str:
    """The launcher's start script (above), asking *lsof* who holds the port and reading the helper's
    *status* file, trusted only when *owner* (root) owns it (a test passes stand-ins for root's view
    and root's file, which a test can not take). WHY fail closed on a port the helper failed to hold:
    another program had it at the helper's start, and that program is not Blackbox's proxy. *python*:
    the interpreter that starts the agent disclaimed (:mod:`.disclaim`); the engine's own by default."""
    python = python or ENGINE_PYTHON
    return f"""p=$1; shift
n=$(/usr/bin/od -An -N8 -tx1 /dev/urandom | /usr/bin/tr -d ' \\n')
d="${{p%/profiles/*}}"; [ "$d" = "$p" ] && d="${{p%/*}}"
/usr/bin/find "$d/{STARTED_FOLDER}" -type f -mmin +{STARTED_GRACE_MINUTES} 2>/dev/null | while IFS= read -r f; do
  read -r q _ <"$f" 2>/dev/null; kill -0 "$q" 2>/dev/null || /bin/rm -f "$f"; done
{digest_script()}{{ /bin/mkdir -p "$d/{STARTED_FOLDER}" && /bin/chmod 700 "$d/{STARTED_FOLDER}" && echo "$$ $g" >"$d/{STARTED_FOLDER}/$n"; }} 2>/dev/null ||
  echo "blackbox: {STARTED_UNRECORDED}" >&2
/bin/mkdir -p "$d/{GIT_TEMPLATE_FOLDER}" 2>/dev/null; export GIT_TEMPLATE_DIR="$d/{GIT_TEMPLATE_FOLDER}"
{CARGO_NEW_STEP}
t=$(printf '%s\\n' "$r" | /usr/bin/sed 's/(with message "{REFUSAL_TAG}\\([a-z-]*\\)"))/(with message "{REFUSAL_TAG}\\1:'"$n"'"))/')
t="$t
(allow mach-lookup (global-name \\"{LAUNCH_CONTROL}\\"))
(deny mach-lookup (global-name \\"{LAUNCH_PROBE_PREFIX}$n\\") (with no-report))"
{env_sockets_script()}port=$(printf '%s\\n' "$r" | /usr/bin/sed -n 's/^{EGRESS_PORT_MARK}\\([0-9][0-9]*\\)$/\\1/p' | /usr/bin/head -n 1)
{strict_home_script()}{keychains_script()}{smart_ports_script(listening, owner)}{grants_script(python)}{exec_function(python)}{own_sandbox_script(python)}{PRIVATE_SERVER}if [ -z "$port" ]; then bb_codex open "$@"; bb_exec {SANDBOX_EXEC} -p "$t" "$@"; fi
case $p in */profiles/*) l="${{p%/profiles/*}}/{LIVE_FOLDER}"; {{ /bin/mkdir -p "$l" && echo "$$" >>"$l/$port"; }} 2>/dev/null;; esac
closed=""
if {lsof} -nP -a -u "$(/usr/bin/id -u)" -iTCP:"$port" -sTCP:LISTEN -t >/dev/null 2>&1; then closed="{EGRESS_TAKEN}"
elif s={quote_shell(status)}; [ -f "$s" ] && [ "$(/usr/bin/stat -f %u "$s")" = {owner} ] && /usr/bin/grep -qx "failed $port" "$s"; then
  closed="{EGRESS_UNHELD}"
fi
if [ -n "$closed" ]; then
  echo "blackbox: $closed" >&2; bb_codex open "$@"
  bb_exec {SANDBOX_EXEC} -p "$(printf '%s\\n' "$t" | /usr/bin/sed "/^(allow network-outbound (remote ip \\"localhost:$port\\"))$/d")" "$@"
fi
if /usr/bin/nc -z -G {EGRESS_WAIT_SECONDS} 127.0.0.1 "$port" >/dev/null 2>&1; then
  u="http://127.0.0.1:$port"; local_hosts="localhost,127.0.0.1,::1"
  export HTTPS_PROXY="$u" https_proxy="$u" HTTP_PROXY="$u" http_proxy="$u" ALL_PROXY="$u" all_proxy="$u"
  export NO_PROXY="$local_hosts" no_proxy="$local_hosts"
  [ -n "$GIT_SSH_COMMAND" ] || export GIT_SSH_COMMAND="ssh -o \\"ProxyCommand=/usr/bin/nc -X connect -x 127.0.0.1:$port %h %p\\""
  bb_codex limited "$@"
  {SWITCH_ARGUMENTS}  bb_exec {SANDBOX_EXEC} -p "$t" "$@"
fi
echo "blackbox: {EGRESS_OFF}" >&2; bb_codex open "$@"
bb_exec {SANDBOX_EXEC} -p "$(printf '%s\\n' "$t" | /usr/bin/sed '/^{EGRESS_BEGIN}$/,/^{EGRESS_END}$/d')" "$@"
"""


EGRESS_RUN = egress_run()


def runner(lsof: str = LSOF, status: str = EGRESS_STATUS, owner: int = 0, listening: str = LISTENING, python: str = "") -> str:
    """How a launcher starts a program inside the profile (:data:`RUNNER`); see :func:`egress_run`."""
    return "/bin/sh -c " + posix_scripts.quote_shell(egress_run(lsof, status, owner, listening, python)) + ' blackbox-sandbox "$profile"'


#: How a launcher starts a program inside the profile.
RUNNER = runner()


def pick_profile() -> str:
    """The project-profile pick (``posix_scripts.pick_profile``) for Seatbelt profiles."""
    return posix_scripts.pick_profile(SUFFIXES)


def launcher_script(command: str, here: str, profile: str, canary: str) -> str:
    """The launcher first on PATH for *command* (``posix_scripts.launcher_script``), with the
    sandbox's tools (``<here>/sandbox-tools``) first on the sandboxed PATH."""
    return posix_scripts.launcher_script(command, here, profile, RUNNER, tools_dir(here), SUFFIXES, canary)


def shell_shim(shell: str, here: str, profile: str, canary: str, launchers: str = "") -> str:
    """The Hermes agent's sandboxed *shell* (``posix_scripts.shell_shim``); *launchers*: the folder
    whose ``sandbox-tools`` go first on the sandboxed shell's PATH."""
    return posix_scripts.shell_shim(shell, here, profile, RUNNER, tools_dir(launchers) if launchers else "", SUFFIXES, canary)


def command_shim(profile: str, canary: str, launchers: str = "") -> str:
    """The Hermes agent's ``execute_code`` interpreter launcher (``posix_scripts.command_shim``)."""
    return posix_scripts.command_shim(profile, RUNNER, tools_dir(launchers) if launchers else "", SUFFIXES, canary)


__all__ = [
    "CARGO_NEW_STEP",
    "CARGO_NEW_VCS",
    "EGRESS_OFF",
    "EGRESS_RUN",
    "EGRESS_STATUS",
    "EGRESS_TAKEN",
    "EGRESS_UNHELD",
    "EGRESS_WAIT_SECONDS",
    "GIT_TEMPLATE_FOLDER",
    "LAUNCH_CONTROL",
    "LAUNCH_PROBE_PREFIX",
    "LSOF",
    "ONCE_MINUTES",
    "ONCE_SUFFIX",
    "PROJECT_INDEX",
    "RUNNER",
    "RUN_INFIX",
    "STARTED_FOLDER",
    "STARTED_GRACE_MINUTES",
    "STARTED_UNRECORDED",
    "SUFFIXES",
    "command_shim",
    "egress_run",
    "launcher_script",
    "pick_profile",
    "quote_shell",
    "runner",
    "shell_shim",
    "with_tools",
]
