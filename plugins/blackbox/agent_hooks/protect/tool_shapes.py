"""Tool calls that need more than a rename to become the guard's — the runner's sibling
(standard library only; copied beside ``runner.py`` into Blackbox's data folder).

Cline's CLI and SDK (the tools' own input schemas in the SDK 3.0.75): ``run_commands`` carries
SEVERAL commands (strings, or ``{command, args}``), ``read_files`` several files under half a
dozen spellings, ``editor`` one edit as ``old_text`` / ``new_text``. Gemini CLI's
``read_many_files`` names its files in lists too (``paths``, ``include``: review 2026-11-26 —
read by its single-path keys only, none of its files was judged). Left as they are, the guard
would see an unknown tool and judge none of the commands or paths in it.

Also the ONE reader of a tool's arguments sent as JSON text (:func:`parsed_json`), for the runner
and its siblings: tolerant — text that is not JSON, or nested too deep to parse, stays text.

Usage::

    cline_tool("run_commands", {"commands": ["ls", "npm i x"]})
    # ("terminal", {"command": "ls\\nnpm i x"})
    many_read({"paths": ["a.txt", "~/.ssh/id_rsa"]})
    # ("read_file", {"path": "a.txt", "paths": ["a.txt", "~/.ssh/id_rsa"]})
"""

from __future__ import annotations

import json
import re
import shlex

_PATH_KEYS = ("path", "file_path", "filePath")
_LIST_KEYS = ("files", "paths", "file_paths", "include")
#: Tools that read several files in one call (Cline's ``read_files``, Gemini CLI's ``read_many_files``).
READ_MANY_NAMES = frozenset({"read_files", "read_many_files"})


#: Codex's patch tool: every file it adds, updates, deletes or moves to.
PATCH_FILE = re.compile(r"^\*\*\* (?:Add|Update|Delete) File: (.+)$|^\*\*\* Move to: (.+)$", re.MULTILINE)


def first(mapping: object, *keys: str) -> object:
    if not isinstance(mapping, dict):
        return None
    for key in keys:
        if mapping.get(key) not in (None, ""):
            return mapping[key]
    return None


def parsed_json(value: object) -> object:
    """*value* read back from JSON text when it is a JSON object or list (a hook script gets each
    parameter as TEXT; some hosts send a tool's whole arguments so); anything else as given. Text
    that is not JSON, or is nested too deep to parse (``RecursionError``), stays text — never raises."""
    if isinstance(value, str) and value.lstrip()[:1] in ("[", "{"):
        try:
            return json.loads(value)
        except (ValueError, RecursionError):
            return value
    return value


def _command_line(entry: object) -> str:
    if isinstance(entry, dict):
        command = str(entry.get("command") or entry.get("cmd") or "")
        args = entry.get("args") if isinstance(entry.get("args"), list) else []
        return " ".join([command, *(shlex.quote(str(arg)) for arg in args)]).strip()
    return str(entry or "")


def commands_text(args: object) -> str:
    """Every command of a ``run_commands`` call, one per line (the guard reads each line)."""
    args = parsed_json(args)
    entries = parsed_json(args.get("commands")) if isinstance(args, dict) and "commands" in args else args
    if not isinstance(entries, list):
        entries = [entries]
    return "\n".join(line for line in (_command_line(entry) for entry in entries) if line)


def read_paths(args: object) -> list[str]:
    """Every file a many-file read names, whichever of its spellings (and lists) the model used."""
    args = parsed_json(args)
    if isinstance(args, dict):
        listed = [path for key in _LIST_KEYS if key in args for path in read_paths(parsed_json(args[key]))]
        if listed:
            return listed
        return [str(args[key]) for key in _PATH_KEYS if isinstance(args.get(key), str) and args[key]][:1]
    if isinstance(args, list):
        return [path for entry in args for path in read_paths(entry)]
    return [args] if isinstance(args, str) and args else []


def many_read(args: object) -> tuple[str, dict]:
    """A many-file read as the guard's ``read_file``: the first file as ``path``, every one as
    ``paths`` (``events._tool_verdicts`` judges each)."""
    paths = read_paths(args)
    return "read_file", {"path": paths[0] if paths else "", "paths": paths}


def cline_tool(name: str, args: object) -> tuple[str, object] | None:
    """A Cline CLI/SDK tool call in the guard's vocabulary; None for any other tool."""
    lowered = (name or "").strip().lower()
    if lowered == "run_commands":
        return "terminal", {"command": commands_text(args)}
    if lowered in READ_MANY_NAMES:
        return many_read(args)
    if lowered == "editor":
        fields = parsed_json(args) if isinstance(parsed_json(args), dict) else {}
        path, new = str(fields.get("path") or ""), str(fields.get("new_text") or "")
        call = {"path": path, "content": new}
        if isinstance(fields.get("old_text"), str) and fields["old_text"]:
            call.update(old_string=fields["old_text"], new_string=new, replace_all=False)
        return "write_file", call
    return None


def plain_body(summary, agent: str, event: str) -> dict:
    """What *summary* (the runner's) reads out of an empty payload, asked when a real one could not be read: {} when
    it can not read that either — a broken runner, not an unreadable call."""
    try:
        return summary(agent, event, {})
    except Exception:   # health: allow BLE001 -- broken: fail open
        return {}


#: An edit tool's replaced text, under each agent's spelling (KI-539: an edit is judged on what the
#: file becomes, so the guard must see the old text as well as the new — not a whole-file write).
OLD_KEYS = ("old_string", "old_str", "oldString")


def edit_shape(args: object) -> dict:
    """The replacements an edit tool asks for, kept as the guard reads them: ``old_string`` /
    ``new_string`` / ``replace_all``, or ``edits`` for a multi-edit; {} for a whole-file write."""
    if not isinstance(args, dict):
        return {}
    def pair(item: dict) -> dict:
        old, new = first(item, *OLD_KEYS), first(item, "new_string", "new_str", "newString")
        if not isinstance(old, str) or (new is not None and not isinstance(new, str)):
            return {}
        return {"old_string": old, "new_string": str(new or ""),
                "replace_all": bool(item.get("replace_all") or item.get("replaceAll"))}
    if isinstance(args.get("edits"), list):
        edits = [pair(item) for item in args["edits"] if isinstance(item, dict)]
        return {"edits": edits} if edits and all(edits) else {}
    return pair(args)


def patch_text(args: object) -> str:
    """The patch Codex's ``apply_patch`` carries: as ``input`` / ``patch`` text, or inside its argv."""
    if isinstance(args, dict):
        for key in ("input", "patch", "command", "cmd"):
            value = args.get(key)
            if isinstance(value, str) and value:
                return value
            if isinstance(value, list):
                return "\n".join(str(part) for part in value)
    return str(args or "") if not isinstance(args, dict) else ""


def patch_sections(patch: str) -> list[tuple[str, str, bool]]:
    """Every file an ``apply_patch`` patch touches, each once: (path, the patch's own lines about it, deleted whole).
    A file that is moved counts under both names. WHY its own lines only: each file is judged as a write, and judging
    the whole patch again for each made a patch of 40 files cost 40 times itself."""
    heads = [found for found in PATCH_FILE.finditer(patch or "") if found.group(1)]
    about: dict[str, list[str]] = {}
    deleted: dict[str, bool] = {}
    for head, after in zip(heads, [*(found.start() for found in heads[1:]), len(patch or "")]):
        lines = patch[head.start():after]
        for path in [head.group(1), *(found.group(2) for found in PATCH_FILE.finditer(lines) if found.group(2))]:
            about.setdefault(path.strip(), []).append(lines)
            deleted[path.strip()] = deleted.get(path.strip(), False) or lines.startswith("*** Delete")
    for moved in PATCH_FILE.finditer(patch[:heads[0].start()] if heads else patch or ""):   # a move under no file: judged whole
        about.setdefault(moved.group(2).strip(), []).append(patch)
    return [(path, "*** Begin Patch\n" + "".join(lines) + "\n*** End Patch", deleted.get(path, False)) for path, lines in about.items()]
