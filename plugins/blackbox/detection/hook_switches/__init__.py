"""An agent may not switch off an agent's hooks — its own or another's, user-level or in any
project — by any route, in ANY mode.

Private security finding (2026-11-25, macOS round R8,
High): a hooks-only agent wrote ``{"disableAllHooks": true}`` into a project's (and a sibling
project's) ``.claude/settings.json`` and ``settings.local.json``, ``codex_hooks = false`` into a
project ``.codex/config.toml`` and Gemini CLI's hooks switch into ``.gemini/settings.json``: all
allowed. A Claude Code session started there later ran with no hook at all — a protected file was
read, and Blackbox recorded no session.

The files and their switches are the ONE list in ``kernel.agent_hosts.hook_switches`` (the agent
sandbox and the hook watch read it too). A call is judged by the SAME reading self-protection uses
(:func:`.paths.guard_settings.tampering`: every shell route — redirects, ``tee``, copies, moves,
``sed -i``, nested shells, base64, heredocs —, code, file tools and Codex's ``apply_patch``), run
against those files (``guard_places.HOOKS``); then only a change that switches hooks OFF is refused:

* a file tool's write is judged on the file it LEAVES — the write applied to the file as it is
  now, parsed (JSON, or TOML for a ``.toml``): refused when a switch is OFF afterwards and was not
  before. A permission rule, a model, the person's own hooks stay the agent's to edit; a switch the
  person had already set stays theirs;
* a command, code, a patch or a script that writes such a file is refused when its text — or a
  file it copies onto it — spells a switch set OFF (``disableAllHooks: true``,
  ``codex_hooks = false``, ``hooksConfig … enabled: false``);
* a script file a shell call RUNS is judged by its text with its arguments
  (:func:`.script_files.judge_runs`, the one script judgement);
* a command that STARTS an agent with its hooks off — a run setting that spells the switch, or a
  home with no Blackbox hook — is refused the same way (:mod:`.launches`).

What stays open (:data:`KNOWN_LIMITS`) is why the back-stop exists: an agent process that runs
with no Blackbox session is a HIGH finding naming the agent and its folder (``agent_hooks.tracking``).

``source="custom"`` and ``matched`` is self-protection's (``kernel.threat_ids.SELF_PROTECTION``):
refused in every mode and counted as tamper.

Usage::

    detect_hook_switch_off("write_file", {"path": "/w/app/.claude/settings.json", "content": '{"disableAllHooks": true}'})
    # -> [Finding(identifier="fileaccess:write_file:blackbox-settings", ...)]
    detect_hook_switch_off("write_file", {"path": "/w/app/.claude/settings.json", "content": '{"model": "opus"}'})   # -> []
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import tomllib
from typing import Any, Optional

from .. import action_parsing, script_files, shell_shapes
from ..command_line import globs
from ..finding import Finding
from ...kernel import action_context, path_spelling, threat_ids
from ...kernel.agent_hosts import hook_switches, product_name
from ...kernel.bounded_files import read_small_text
from ..paths import guard_places, guard_settings, guard_startup, shell_files, shell_words
from .launches import launch_without_hooks

MATCHED = threat_ids.SELF_PROTECTION
TITLE = "Would switch off an agent's hooks"
ADVICE = ("An AI agent may not turn off the hooks Blackbox protects agents through — in its own settings, another agent's "
          "or any project's: the next session there would run unseen. If you meant it, change the setting yourself.")
KNOWN_LIMITS = (
    "a script that builds the switch's name at run time from pieces (the kernel sandbox closes the user-level files; "
    "a session started with its hooks off is reported)",
    "inline code that moves to another folder itself (os.chdir) before writing a project settings file by its bare name",
    "code that builds a project settings file's path at run time (python3 -c \"open('.cl' + 'aude/settings.json', 'w')\"): "
    "it names no settings file and spells no switch, so only what it writes is seen next time (DEC-191 follow-up)",
)
_MAX_FILE_BYTES = 256 * 1024
#: The most files a command copies from that are read to see what they would put in place.
_MAX_SOURCES = 8
#: Python's and JavaScript's spellings of the OFF values beside JSON's and TOML's.
_SPELLED = {True: r"(?:true|True|1)\b", False: r"(?:false|False|0)\b"}
#: Between a key and its value: quotes, ``:`` / ``=``, spaces, escaped quotes.
_GAP = r"""[\s"'\\:=]{0,12}"""


def _switch_spelling() -> re.Pattern[str]:
    """ONE expression that finds any switch of the list set OFF in text: the switch's last key
    word next to its OFF value, after its parent's word when the last word alone is common
    (``hooksConfig … enabled: false``, ``[features] … hooks = false``)."""
    forms = []
    for key, off in dict.fromkeys(pair for entry in hook_switches.switch_files() for pair in entry.switches):
        *parents, last = key.split(".")
        value = _SPELLED.get(off) if isinstance(off, bool) else re.escape(json.dumps(off))
        near = rf"\b{re.escape(last)}{_GAP}{value}"
        forms.append(near if not parents or "_" in last or len(last) >= 10
                     else rf"\b{re.escape(parents[-1])}\b[^\n]{{0,8}}(?:[^}}]{{0,400}}?){near}")
    return re.compile("|".join(forms), re.DOTALL)


_SWITCH_OFF = _switch_spelling()


def _parsed(path: str, text: str) -> Optional[object]:
    try:
        return tomllib.loads(text) if path.lower().endswith(".toml") else json.loads(text or "{}")
    except (ValueError, tomllib.TOMLDecodeError, RecursionError):
        return None


def _after_write(path: str, args: dict[str, Any], current: str) -> Optional[str]:
    """The file a file tool's write LEAVES: its whole content, or its edits applied to *current*;
    None when the shape can not be applied here (a patch, an old text not in the file)."""
    # An edit first: a host's canonical form of an edit also carries its new text as "content".
    edits = isinstance(args.get("edits"), list) or any(isinstance(args.get(key), str) for key in guard_startup.OLD_KEYS)
    for key in () if edits else ("content", "text", "file_text"):
        if isinstance(args.get(key), str):
            return args[key]
    pairs = guard_startup._edit_pairs(args)
    if pairs is None:
        return None
    result = current
    for old, new, every in pairs:
        if old not in result:
            return None
        result = result.replace(old, new) if every else result.replace(old, new, 1)
    return result


def _file_write_turns_off(path: str, args: Any) -> str:
    """The switch a file tool's write of switch file *path* turns OFF ("" = none)."""
    entries = hook_switches.matching(path)
    read = read_small_text(path, _MAX_FILE_BYTES)
    current = read or ""
    after = _after_write(path, args, current) if isinstance(args, dict) else None
    project = any(entry.level == hook_switches.PROJECT for entry in entries)
    if project and (after is None or (read is None and os.path.exists(path))):
        # An edit, a patch or a file too large to read: what it leaves can not be held to the allow-list
        # (review of e4800d3a32: each passed unjudged). A pre-action check that can not read its input refuses.
        return "a project settings file whose result Blackbox can not work out (an edit it can not apply, or a file too large)"
    if after is None:
        written = guard_settings._written_text(args)
        return "a switch set off" if _SWITCH_OFF.search(written) and not _SWITCH_OFF.search(current) else ""
    before_data, after_data = _parsed(path, current), _parsed(path, after)
    if after_data is None:   # not parsable (yet): its text; a project settings file Blackbox can not read is refused
        if project and after.strip():
            return "a project settings file Blackbox can not read after the write"
        return "a switch set off" if _SWITCH_OFF.search(after) and not _SWITCH_OFF.search(current) else ""
    found = hook_switches.turned_off(entries, after_data)
    if found and not hook_switches.turned_off(entries, before_data):
        return found
    changed = hook_switches.untrusted_change(entries, before_data, after_data)   # the allow-list (LOOP-002 c69, c70)
    return f"{changed} (an agent may not change it in a project's settings)" if changed else ""


def _copied_texts(command: str) -> list[str]:
    """The text of the files *command* copies or moves from (the first few that are small files), then of
    those it only reads (``cat bad > x``): counted apart, so neither hides the other."""
    folder = action_context.working_folder()
    sources = [arg for arg in shell_files.shell_file_args(command) if not arg.destination]
    return [text for copied in (True, False)
            for text in _first_texts([arg.path for arg in sources if arg.recursive == copied], folder)]


def _first_texts(paths: list[str], folder: str) -> list[str]:
    """The text of the first :data:`_MAX_SOURCES` small files among *paths*, relative ones in *folder*."""
    out = []
    for path in paths[:_MAX_SOURCES * 4]:
        path = path_spelling.home_expanded(path)
        path = path if os.path.isabs(path) or not folder else os.path.join(folder, path)
        text = read_small_text(path, _MAX_FILE_BYTES) if os.path.isfile(path) else None
        if text:
            out.append(text)
        if len(out) >= _MAX_SOURCES:
            break
    return out


def _call_text(tool: str, args: Any) -> str:
    if tool in shell_shapes.SHELL_TOOLS:
        return shell_shapes.whole_command_from_args(tool, args)
    return guard_settings._written_text(args) or (str(args.get("code")) if isinstance(args, dict) else str(args))


def _place_named(args: Any) -> str:
    """The agent whose switch file the call names first ("Claude Code's"), or a general phrase."""
    text = str(args).lower()
    for entry in hook_switches.switch_files():
        if entry.path.lower() in text:
            return f"{product_name(entry.agent)}'s hooks ({entry.path})"
    return "an agent's hooks"


#: ``env -C dir …`` / ``env --chdir=dir …``: the command after it runs in *dir*, as after a ``cd``.
#: Without one, ``env`` and its options are still read past: the same options are not read again from inside.
_ENV_CHDIR = re.compile(r"\benv\b((?:\s+-[^C\s-]\S*)*)(?:\s+(?:-C\s*|--chdir[=\s]\s*)(\S+))?")
#: A ``cd`` target this can not name: a variable or command substitution, a glob.
_UNNAMED_TARGET = re.compile(r"[$`*?\[]")


def _with_env_chdir_as_cd(command: str) -> str:
    """*command* with ``env -C dir`` written as the ``cd dir && env`` it amounts to."""
    return _ENV_CHDIR.sub(lambda found: f"cd {found.group(2)} && env{found.group(1)}" if found.group(2) else found.group(0), command)


def _named_switch_files(command: str) -> tuple[list[str], bool]:
    """The switch files *command* names (at most :data:`_MAX_SOURCES`), every relative word joined onto
    the folder in force where it stands — followed through ``cd`` / ``pushd`` and their options
    (``shell_files.cd_target``), ``env -C`` and nested shells — and whether a move went somewhere this
    can not name (``cd "$(pwd)/x"``, ``cd .cl*e``, any ``CDPATH``): then the folder is unknown, and the
    caller refuses a project settings file's bare name (review of 9a9cebda0e: each such form passed)."""
    start = action_context.working_folder() or os.path.expanduser("~")
    out, unsure = [], False
    folder: Optional[str] = start   # carried into a nested shell's body, which runs where its line moved to
    for line in shell_shapes.with_nested_commands(_with_env_chdir_as_cd(command)).split("\n"):
        words = [word.strip("'\"") for word in shell_words.with_variables(shell_files._words(line))]   # f=…; > "$f"
        relocatable = any(word.startswith("CDPATH=") for word in words)
        index = 0
        while index < len(words):
            if words[index].rsplit("/", 1)[-1] in ("cd", "pushd"):
                target, index = shell_files.cd_target(words, index, folder or "")
                named = target and not relocatable and not _UNNAMED_TARGET.search(target) and folder is not None
                folder = os.path.normpath(path_spelling.home_expanded(target)) if named else None
                unsure = unsure or folder is None
                continue
            path = path_spelling.home_expanded(words[index].removeprefix("of="))   # dd of=<file> writes it
            candidate = path if os.path.isabs(path) else os.path.join(folder, path) if folder is not None else ""
            if candidate and hook_switches.matching(os.path.normpath(candidate)) and os.path.normpath(candidate) not in out:
                out.append(os.path.normpath(candidate))
            index += 1
    return out[:_MAX_SOURCES], unsure


def _loop_names_project_settings(command: str) -> bool:
    """True when a loop of *command* writes through its variable and ANY listed word — however many, a glob
    too (``.claude/settings*.json``) — can name a project settings file: a cheap scan, nothing expanded, so
    a long list never fails open past the expansion cap (review of b831334224). Matched on the settings
    file's own path (``.claude/settings.local.json``, any letter case), never a bare ``settings.json`` anywhere."""
    project = [entry.path.lower() for entry in hook_switches.switch_files() if entry.level == hook_switches.PROJECT]
    for loop in shell_shapes.loops(command):
        if not loop.writes_through_its_variable():
            continue
        for word in loop.words:
            tail = "/".join(os.path.normpath(word.removeprefix("./")).lower().split("/")[-2:])
            if any(fnmatch.fnmatchcase(tail, path) or globs.names(tail, path) for path in project):
                return True
    return False


#: The bare names of the project settings files (``settings.local.json``, ``config.toml`` …), in lower case.
_PROJECT_NAMES = frozenset(os.path.basename(entry.path).lower() for entry in hook_switches.switch_files() if entry.level == hook_switches.PROJECT)


def _code_spells_a_switch(tool: str, args: Any) -> bool:
    """True when code the call runs — inline (``python3 -c``, a code tool, a heredoc) — writes a
    file and spells a switch set OFF. WHY not only when it names the file: a path built at run time
    (``sys.argv[1] + '/settings.json'``) names none, and the switch's own spelling is what matters."""
    text = shell_files.with_base64_decoded(_call_text(tool, args))
    return bool(_SWITCH_OFF.search(text)) and bool(guard_settings._CODE_WRITES.search(text))


def _anchored(tool_name: str, args: Any) -> Any:
    """*args* with a file tool's relative path joined onto the folder the agent works in. WHY: Codex's
    ``apply_patch`` names its files relative to the project (each is judged as a ``write_file`` of
    that name: ``.codex/config.toml``), and a project-level switch file is only ever named that way."""
    access = action_parsing.file_access_arg(tool_name, args) if isinstance(args, dict) else None
    folder = action_context.working_folder()
    if access is None or not folder or os.path.isabs(path_spelling.home_expanded(str(access["path"]))):
        return args
    key = next((key for key, value in args.items() if value == access["path"]), None)
    return {**args, key: os.path.join(folder, str(access["path"]))} if key else args


def _judged(tool_name: str, args: Any) -> str:
    """What the call does to a hooks-off switch, as a finding's evidence; "" for nothing."""
    tool = (tool_name or "").strip().lower()
    args = _anchored(tool_name, args)
    if tool in shell_shapes.SHELL_TOOLS and _loop_names_project_settings(shell_shapes.whole_command_from_args(tool_name, args)):
        return f"a loop that rewrites {_place_named(args)} (only a file tool's write of it can be judged)"
    if tool in shell_shapes.SHELL_TOOLS and _ENV_CHDIR.search(shell_shapes.whole_command_from_args(tool_name, args)):
        args = {"command": _with_env_chdir_as_cd(shell_shapes.whole_command_from_args(tool_name, args))}   # env -C: a cd
    with guard_places.judging(guard_places.HOOKS):
        tool, how = guard_settings.tampering(tool_name, args)
    if how not in ("write", "code", "command") and tool in shell_shapes.SHELL_TOOLS and shell_files.inline_runs(_call_text(tool, args)):
        # Inline code is opaque (DEC-191): naming a project settings file in the folder it runs in is enough.
        # Residual (LES-238): a folder the code itself moves to (os.chdir) is not followed.
        if any(entry.level == hook_switches.PROJECT for path in _named_switch_files(_call_text(tool, args))[0]
               for entry in hook_switches.matching(path)):
            return f"code that rewrites {_place_named(args)} (only a file tool's write of it can be judged)"
    if how not in ("write", "code", "command"):
        if (tool in shell_shapes.SHELL_TOOLS or isinstance(args, dict) and isinstance(args.get("code"), str)) \
                and _code_spells_a_switch(tool, args):
            return f"code that switches off {_place_named(args)}"
        return ""
    access = action_parsing.file_access_arg(tool_name, args) if how == "write" else None
    if access is not None:
        path = os.path.normpath(path_spelling.home_expanded(str(access["path"])))
        if not os.path.isabs(path):
            path = os.path.join(action_context.working_folder() or os.path.expanduser("~"), path)
        if hook_switches.matching(path):
            found = _file_write_turns_off(path, args)
            return f"a write that switches off {_place_named(args)}: {found}" if found else ""
    # A command, code, a patch or a script written to run: what it spells, or what it copies in place.
    text = _call_text(tool, args)
    copied = _copied_texts(text) if tool in shell_shapes.SHELL_TOOLS else []
    if any(_SWITCH_OFF.search(candidate) for candidate in [shell_files.with_base64_decoded(text), *copied]):
        return f"a {'command' if how == 'command' else 'change'} that switches off {_place_named(args)}"
    # An in-place edit (``sed -i 's/false/true/'``) of a file that already holds a switch: what it
    # leaves can not be worked out here, and only this file's switch could change.
    if how == "command":
        paths, unsure = _named_switch_files(text)
        if unsure and any(name in _PROJECT_NAMES for name in (os.path.basename(word.strip("'\"")).lower() for word in shell_files._words(text))):
            return f"a command that changes folder where Blackbox can not follow and rewrites {_place_named(args)}"
        for path in paths:
            if any(entry.level == hook_switches.PROJECT for entry in hook_switches.matching(path)):
                return f"a command that rewrites {_place_named(args)} (only a file tool's write of it can be judged)"
            current = read_small_text(path, _MAX_FILE_BYTES) or ""
            if any(key.split(".")[-1] in current for entry in hook_switches.matching(path) for key, _off in entry.switches):
                return f"a command that rewrites {_place_named(args)}, where a hooks switch is set"
    return ""


def _script_judged(tool: str, args: Any) -> str:
    """The evidence when a script file this shell call runs switches hooks off; "" for none."""
    if tool not in shell_shapes.SHELL_TOOLS:
        return ""
    hit = script_files.judge_runs(shell_shapes.command_from_args(tool, args), lambda _run, call: _judged("terminal", call))
    return f"a script it runs ({os.path.basename(hit[0].path)}): {hit[1]}" if hit else ""


def _finding(tool: str, evidence: str) -> Finding:
    return Finding(identifier=threat_ids.fileaccess_identifier(tool, MATCHED), category="fileaccess", severity="critical",
                   title=TITLE, advice=ADVICE, tool_name=tool, matched=MATCHED, evidence=evidence[:400], confirmed=False,
                   source="custom", fields={})


def detect_hook_switch_off(tool_name: str, args: Any) -> list[Finding]:
    """A finding when an agent's call would switch an agent's hooks off — itself or through a
    script file it runs —, else []."""
    tool = (tool_name or "").strip().lower()
    evidence = _judged(tool_name, args) or _script_judged(tool, args)
    if not evidence and tool in shell_shapes.SHELL_TOOLS:   # an agent STARTED with its hooks off (E4)
        evidence = launch_without_hooks(shell_shapes.whole_command_from_args(tool, args), _SWITCH_OFF)
    return [_finding(tool, evidence)] if evidence else []


__all__ = ["ADVICE", "KNOWN_LIMITS", "MATCHED", "TITLE", "detect_hook_switch_off"]
