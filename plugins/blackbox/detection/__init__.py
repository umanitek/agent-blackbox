"""Detection — the CHECK hot path: is this tool call / model request a threat?

Pure matchers over the ruleset — public dependency / IOC rules are asked of the
ruleset object (a live lookup against the node's local store, DKG-lookup B4),
the small tiers are scanned from its compiled lists — plus two advisory look-asides.
Callers use this package's surface only:

* ``Finding`` and the ``detect_*`` / ``discover_*`` functions (from
  :mod:`.detectors`) — pure, microsecond-scale, no I/O.
* Action parsing used by the hook's activity log — ``parse_dependency_installs``,
  ``parse_downloads``, ``parse_shell_reads``, ``file_access_arg``,
  ``command_from_args`` / ``SHELL_TOOLS``, and ``shell_file_args`` (what a shell
  command reads or copies whole — Trader Shield's wallet matcher builds on it).
* Dependency files (:mod:`.manifests`, KI-595) — ``check_install_files`` (the manifests and
  lockfiles an install that names no package installs from), ``check_landed`` (what an install
  added to its lockfile, after it ran), ``check_dependency_write`` (packages a write adds to such
  a file); each answers ``DependencyCheck`` (findings + the notes on what was not checked).
* :mod:`.osv` — OSV.dev dependency lookups (3 s timeout, background only).
* :mod:`.reviewer` — the opt-in LLM second opinion (advisory, never blocks);
  :func:`cmd_setup_llm` configures it (``blackbox setup-llm``).

Usage::

    from ..detection import Finding, detect_all
    from ..detection import osv, reviewer
"""

from __future__ import annotations

from dataclasses import dataclass

from . import osv, reviewer, script_files
from .action_parsing import (FETCH_TOOL_PREFIXES, HOST_FILE_AND_SKILL_TOOLS, SENSITIVE_PATH_CATEGORIES, file_access_arg, parse_dependency_installs,
                             parse_downloads, parse_shell_reads, skill_install_arg)
from .content_scanners import SKILL_DANGER_SHAPES
from .osv import DEPENDENCY_ECOSYSTEMS, advisory_kind
from .reviewer_setup import cmd_setup_llm
from .finding import FIELD_WALLET_SECRET_SENT, KIND_FLAG_ONLY, MANAGER_ORDER, PERSON_PROTECTED, one_each, with_others
from .elevation import ELEVATION_ID, detect_elevation
from .hook_switches import detect_hook_switch_off
from .paths.guard_settings import MATCHED as GUARD_TAMPER
from .persistence_writes import (CHANGE as SHELL_CHANGE, MATCHED as STARTUP_ITEM, SHELL_MATCHED as SHELL_STARTUP,
                                 SUSPICIOUS as SHELL_SUSPICIOUS, detect_persistence_write)
from .privileged_writes import MATCHED as ROOT_WRITE, detect_privileged_write
from .paths.protected import PathTouch, mentions as protected_path_mentions, touches as protected_path_touches
from .paths.guard_paths import awk_named_paths
from .command_line.read_only_sweeps import only_reads_sweep
from .command_line.unread import MATCHED as UNREAD_CALL, PARTLY as PARTLY_UNREAD_CALL, PLAIN_COMMAND, PLAIN_LOOKUP, cut_short, refusing_unread, run_call_check, unread_finding

# What is refused in EVERY mode, Audit included: the one list the guard enforces
# (``ALWAYS_BLOCKED_MATCHES``, read by ``guard.hooks``) and the pages show with its words, so the two
# can not drift (LES-137). ``permission`` names the agent permission that may let an agent outside
# the sandbox through ("" = no setting relaxes it).
@dataclass(frozen=True)
class AlwaysBlocked:
    """One rule refused in every mode: the ``matched`` value, its ``name`` and ``why``, and the
    agent ``permission`` that may relax it ("" = no setting relaxes it)."""

    matched: str
    name: str
    why: str
    permission: str = ""


ALWAYS_BLOCKED: tuple[AlwaysBlocked, ...] = (
    AlwaysBlocked(GUARD_TAMPER, "Switching Blackbox off",
                  "changing its settings, files or keys, or switching any agent's hooks off"),
    AlwaysBlocked(PERSON_PROTECTED, "Your protected files and folders",
                  "File Shield's list, by any route an agent takes; change the list itself to allow one"),
    AlwaysBlocked(STARTUP_ITEM, "Places something starts from by itself",
                  "launchd jobs, login items, cron and at, systemd units, SSH login files, git's settings, Homebrew's folders, and "
                  "sudo writes that change how the system starts or logs in", "startup-items"),
    AlwaysBlocked(SHELL_STARTUP, "Your shell startup files",
                  "~/.zshrc, ~/.bashrc and the other files a new terminal runs: open to agents by default (installers need "
                  "them), refused in every mode for an agent you set them to ask or block for", "shell-startup"),
    AlwaysBlocked(UNREAD_CALL, "Actions Blackbox could not read", "a command it could not read in full was not checked"),
    AlwaysBlocked(MANAGER_ORDER, "Orders from whoever manages this machine", "when an add-on carries them"),
)

ALWAYS_BLOCKED_MATCHES: frozenset[str] = frozenset(rule.matched for rule in ALWAYS_BLOCKED)

from .paths.guard_settings import detect_guard_tamper
from .paths.guard_secrets import builtin_patterns as blackbox_key_patterns
from .paths.guard_places import install_root_places
from .detectors import (
    ANSWERED_BY_FALLBACK,
    Finding,
    detect_all,
    detect_custom_fileaccess,
    detect_own_wallet_keys,
    detect_dependency,
    detect_escalation,
    detect_fileaccess,
    detect_injection,
    detect_ioc,
    detect_model_request_secrets,
    detect_secret_exposure,
    detect_skill,
    discover_dependency_candidates,
    discover_injection,
    injection_scan_text,
    run_isolated,
)
from .paths.shell_files import shell_file_args
from .shell_shapes import ESCALATION_SHAPES, SHELL_TOOLS, command_from_args
from .hidden_commands import undecidable as builds_hidden_command

from .content_scanners import ioc_candidates, iter_ioc_candidates
from .manifests import DependencyCheck, check_dependency_write, check_install_files, check_landed

__all__ = [
    'ALWAYS_BLOCKED',
    'ALWAYS_BLOCKED_MATCHES',
    'ANSWERED_BY_FALLBACK',
    'DEPENDENCY_ECOSYSTEMS',
    'ELEVATION_ID',
    'ESCALATION_SHAPES',
    'FETCH_TOOL_PREFIXES',
    'FIELD_WALLET_SECRET_SENT',
    'GUARD_TAMPER',
    'HOST_FILE_AND_SKILL_TOOLS',
    'KIND_FLAG_ONLY',
    'MANAGER_ORDER',
    'PARTLY_UNREAD_CALL',
    'PERSON_PROTECTED',
    'PLAIN_COMMAND',
    'PLAIN_LOOKUP',
    'ROOT_WRITE',
    'SENSITIVE_PATH_CATEGORIES',
    'SHELL_CHANGE',
    'SHELL_STARTUP',
    'SHELL_SUSPICIOUS',
    'SHELL_TOOLS',
    'SKILL_DANGER_SHAPES',
    'STARTUP_ITEM',
    'UNREAD_CALL',
    'AlwaysBlocked',
    'DependencyCheck',
    'Finding',
    'PathTouch',
    'advisory_kind',
    'awk_named_paths',
    'blackbox_key_patterns',
    'builds_hidden_command',
    'check_dependency_write',
    'check_install_files',
    'check_landed',
    'cmd_setup_llm',
    'command_from_args',
    'cut_short',
    'detect_all',
    'detect_custom_fileaccess',
    'detect_dependency',
    'detect_elevation',
    'detect_escalation',
    'detect_fileaccess',
    'detect_guard_tamper',
    'detect_hook_switch_off',
    'detect_injection',
    'detect_ioc',
    'detect_model_request_secrets',
    'detect_own_wallet_keys',
    'detect_persistence_write',
    'detect_privileged_write',
    'detect_secret_exposure',
    'detect_skill',
    'discover_dependency_candidates',
    'discover_injection',
    'file_access_arg',
    'injection_scan_text',
    'install_root_places',
    'ioc_candidates',
    'iter_ioc_candidates',
    'one_each',
    'only_reads_sweep',
    'osv',
    'parse_dependency_installs',
    'parse_downloads',
    'parse_shell_reads',
    'protected_path_mentions',
    'protected_path_touches',
    'refusing_unread',
    'reviewer',
    'run_call_check',
    'run_isolated',
    'script_files',
    'shell_file_args',
    'skill_install_arg',
    'unread_finding',
    'with_others',
]
