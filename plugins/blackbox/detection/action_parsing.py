"""Action parsing: what a tool call DOES, extracted from its arguments.

``parse_dependency_installs`` lives in :mod:`.command_line.dependency_installs` and is named here for its callers.

Which file a read touches (and its sensitive-path category), which skill is
being installed, which packages a shell command installs, which files it
reads, which URLs it downloads. Pure functions; consumed by the detectors and
by the hook's local activity log.
"""

from __future__ import annotations

import hashlib
import posixpath
import re
from typing import Any, Optional
from . import shell_shapes
from .command_line.dependency_installs import parse_dependency_installs   # the packages a command installs by name
from .paths import shell_files
from ..kernel import threat_ids

# ---------------------------------------------------------------------------
# Sensitive file-access categories (discovery layer)
# ---------------------------------------------------------------------------

# (category, severity, compiled-path-regex). Matched against the accessed path
# only; the candidate carries ONLY the category + tool — never the exact path.
_SENSITIVE_PATH_RULES = (
    # A file under ~/.ssh that is a key (id_*, or any non-public file) — but NOT
    # the routine non-secret files (config, known_hosts, authorized_keys, *.pub).
    ("ssh-private-key", "critical", re.compile(
        r"(?:^|/)\.ssh/(?!(?:config|known_hosts|authorized_keys)$)(?!.*\.pub$).+"
        r"|(?:^|/)id_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)", re.IGNORECASE)),
    # A real .env — but NOT the committed, secret-free templates (.example etc.).
    ("env-file", "high", re.compile(
        r"(?:^|/)\.env(?:\.[\w.-]+)?$(?<!\.example)(?<!\.sample)(?<!\.template)(?<!\.dist)(?<!\.default)",
        re.IGNORECASE)),
    ("credentials", "critical", re.compile(
        r"(?:^|/)\.aws/credentials$|(?:^|/)\.netrc$|(?:^|/)\.npmrc$|(?:^|/)\.docker/config\.json$"
        r"|(?:^|/)\.kube/config$|(?:^|/)\.config/gcloud(?:/|$)", re.IGNORECASE)),
    ("password-store", "critical", re.compile(r"(?:^|/)\.password-store(?:/|$)|(?:^|/)\.pgpass$", re.IGNORECASE)),
    # Real browser credential stores only — anchored to a browser profile dir so
    # a project file literally named `Cookies` / `Login Data` isn't misflagged.
    ("browser-cookies", "high", re.compile(
        r"(?:Chrome|Chromium|Brave|Edge|Opera|Vivaldi|BraveSoftware)[\s\S]{0,120}/(?:Cookies|Login Data)$"
        r"|(?:^|/)cookies\.sqlite$|(?:^|/)Cookies\.binarycookies$"
        r"|(?:^|/)Library/Keychains(?:/|$)|(?:^|/)login\.keychain", re.IGNORECASE)),
    ("system-shadow", "critical", re.compile(r"^/etc/(?:shadow|passwd|sudoers)$", re.IGNORECASE)),
)

#: Every sensitive-path category detection can name — the closed vocabulary a
#: community file-access report is validated against (Refine R1).
SENSITIVE_PATH_CATEGORIES = frozenset(category for category, _sev, _rule in _SENSITIVE_PATH_RULES)

# Tools whose args reference a file/path. Value = tuple of candidate arg keys.
_FILE_ACCESS_TOOLS = {
    "read": "read",
    "write": "write",
    "read_file": "read",
    "write_file": "write",
    "edit_file": "write",
    "edit": "write",
    "patch": "write",
    "apply_patch": "write",
    "create_file": "write",
    "delete_file": "write",
    "open_file": "read",
    "cat": "read",
    "skill_manage": "write",
}
_PATH_KEYS = ("path", "file", "file_path", "filepath", "filename", "target", "target_file")


#: An argument name that holds a path, for a tool Blackbox does not know (an MCP server's file tools):
#: the ONE reading the protected-place check and self-protection share (LES-137).
PATH_ARG = re.compile(r"path|file|dir|folder|target|source|cwd|root|location|uri|dest|dst|output|^out$|^to$", re.IGNORECASE)
#: A value that is a path whatever its key: absolute, from the home folder, or a file:// URL.
_LOOKS_LIKE_PATH = re.compile(r"^(?:~|/|file://)[^\n\r\x00]{0,4095}$")
#: The walk's bounds over one call's arguments; past them the call is NOT checked (:data:`NOT_READ`).
MAX_WALK_DEPTH, MAX_WALK_STRINGS = 8, 512
#: Stands for the paths a call names that the walk could not read: matched by every protected place.
NOT_READ = "\x00not-read"
#: A tool name that says it works on files: a call of it that could not be read whole is refused.
_FILE_TOOL = re.compile(r"file|path|dir|folder|fs|disk|storage", re.IGNORECASE)
#: Verbs of a tool name that only read, and verbs that write (a name is split into words first).
_READ_VERBS = frozenset({"read", "get", "list", "search", "find", "grep", "glob", "stat", "view", "cat", "show", "describe",
                         "tree", "info", "exists", "head", "tail", "query", "fetch", "load", "open", "inspect", "count", "diff"})
_WRITE_VERBS = frozenset({"write", "put", "set", "edit", "update", "replace", "move", "mv", "copy", "cp", "rename", "delete", "del",
                          "remove", "rm", "create", "append", "patch", "save", "mkdir", "touch", "chmod", "chown", "apply", "upsert",
                          "insert", "upload", "download", "make", "new", "add", "drop", "truncate", "link", "symlink", "install",
                          "overwrite", "modify", "change", "clear", "reset", "restore", "extract", "unzip", "import", "store", "sync"})


def tool_strings(args: Any) -> tuple[list[tuple[str, str]], bool]:
    """``([(nearest key, string), ...], complete)``: every string in *args* at any depth (dict values,
    list items), bounded by :data:`MAX_WALK_DEPTH` and :data:`MAX_WALK_STRINGS`; *complete* is False
    when the walk stopped at a bound (the rest NOT read). WHY (LOOP-002 c72, c73): a reader of strings
    at the top level only missed ``{"paths": [...]}`` and ``{"edits": [{"path": ...}]}``."""
    found: list[tuple[str, str]] = []
    stack: list[tuple[str, Any, int]] = [("", args, 0)]
    while stack:
        key, value, depth = stack.pop()
        if isinstance(value, str):
            if len(found) >= MAX_WALK_STRINGS:
                return found, False
            found.append((key, value))
        elif isinstance(value, (dict, list, tuple)):
            if depth >= MAX_WALK_DEPTH:
                return found, False
            items = value.items() if isinstance(value, dict) else ((key, item) for item in value)
            stack.extend((str(name), item, depth + 1) for name, item in reversed(list(items)))
    return found, True


def _name_words(tool_name: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", str(tool_name or ""))
    return [word.lower() for word in re.split(r"[^A-Za-z0-9]+", spaced) if word]


def reads_only(tool_name: str) -> bool:
    """True when a tool's NAME says it only reads: a reading verb among its words and no writing one
    (``read_multiple_files``; never ``find_and_replace``, ``get_and_write``, ``readwrite``, ``update_state``)."""
    words = _name_words(tool_name)
    return any(word in _READ_VERBS for word in words) and not any(word in _WRITE_VERBS for word in words)


def _as_path(value: str, cwd: str) -> str:
    path = value.strip()
    path = path[len("file://"):] if path.lower().startswith("file://") else path
    return posixpath.join(cwd, path) if cwd and not path.startswith(("/", "~")) else path


def written_paths(tool_name: str, args: Any, cwd: str = "") -> list[str]:
    """The paths an unknown tool (an MCP server's ``write_file`` / ``edit_file``…) may write: every value
    under a path-like key or that looks like a path, at any depth, a relative one joined to *cwd* — none
    when its name says it only reads (:func:`reads_only`). Fail closed: a tool (not a reader) whose
    arguments could not be read whole names :data:`NOT_READ` (review of 9da7156c96: a file-named rule let
    ``edit_block`` hide its path behind 600 strings or 9 levels). WHY (security finding, LOOP-002 cycle 72):
    self-protection read an unknown tool's command-like arguments only, so an MCP file tool switched
    Blackbox to Audit in Hermes' config unseen."""
    if reads_only(tool_name):
        return []
    strings, complete = tool_strings(args)
    paths = [_as_path(value, cwd) for key, value in strings
             if value.strip() and (PATH_ARG.search(key) or _LOOKS_LIKE_PATH.match(value.strip()))]
    return paths + ([NOT_READ] if not complete else [])


def read_paths(tool_name: str, args: Any) -> list[str]:
    """The paths an unknown tool READS: the values under path-like keys at any depth (a search query that
    happens to hold a path is not a file access), and :data:`NOT_READ` for a call not read whole (a
    tool that is not a reader by name, or one that works on files)."""
    strings, complete = tool_strings(args)
    paths = [_as_path(value, "") for key, value in strings if value.strip() and PATH_ARG.search(key)]
    unread = not complete and (not reads_only(tool_name) or _FILE_TOOL.search(str(tool_name or "")))
    return paths + ([NOT_READ] if unread else [])


def _npmrc_has_token(args: Any) -> bool:
    """True when a .npmrc write/content carries an ``_authToken`` (credential)."""
    text = shell_shapes.command_from_args("", args) if not isinstance(args, dict) else ""
    if isinstance(args, dict):
        for v in args.values():
            if isinstance(v, str):
                text += "\n" + v
    return "_authtoken" in text.lower()


def file_access_arg(tool_name: str, args: Any) -> Optional[dict[str, str]]:
    """Extract ``{tool, path, mode}`` for a file-access tool call, or ``None``.

    Recognises the file-touching tools in :data:`_FILE_ACCESS_TOOLS`. ``mode``
    is ``read`` or ``write``. Returns ``None`` for non-file tools or missing
    path — pure/deterministic, used for both visibility logging and detection.
    """
    tool = (tool_name or "").strip().lower()
    if tool not in _FILE_ACCESS_TOOLS or not isinstance(args, dict):
        return None
    path = ""
    for key in _PATH_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            path = val.strip()
            break
    if not path:
        return None
    return {"tool": tool, "path": path, "mode": _FILE_ACCESS_TOOLS[tool]}


#: Tools that list the names a glob matches (Claude Code's ``Glob``, Gemini's and OpenCode's
#: ``glob``, Cursor's ``glob_file_search``), the pattern's keys and the folder's keys.
GLOB_TOOLS = frozenset({"glob", "glob_file_search"})
_GLOB_PATTERN_KEYS = ("pattern", "glob_pattern")
_GLOB_FOLDER_KEYS = ("path", "dir_path", "target_directory")
_WILDCARD = re.compile(r"[*?\[]")


def glob_reach(tool_name: str, args: Any) -> Optional[dict[str, str]]:
    """``{tool, path, mode}`` for a glob tool: *path* is the pattern's fixed folder (the folder
    argument joined with the pattern up to its first wildcard part) and *mode* ``copy-names:<last
    part>`` — the folder searched for names like that, as ``find -name`` is judged. None for other
    tools. WHY (FIX-0585): a glob over ``~/.ssh`` read as a plain read of the folder, which no
    ``~/.ssh/*`` rule matches, while a search over it was refused."""
    tool = (tool_name or "").strip().lower()
    pattern = next((args[key] for key in _GLOB_PATTERN_KEYS if isinstance(args, dict) and isinstance(args.get(key), str)
                    and args[key].strip()), "") if tool in GLOB_TOOLS else ""
    if not pattern:
        return None
    folder = next((args[key] for key in _GLOB_FOLDER_KEYS if isinstance(args.get(key), str) and args[key].strip()), "")
    parts = posixpath.join(folder, pattern.strip()).split("/") if not pattern.startswith(("/", "~")) else pattern.split("/")
    fixed = next((index for index, part in enumerate(parts) if _WILDCARD.search(part)), len(parts) - 1)
    return {"tool": tool, "path": "/".join(parts[:fixed]) or ".", "mode": "copy-names:" + parts[-1]}


def _canonical_path(path: str) -> str:
    """*path* in the one spelling the category rules read: ``\\`` as ``/`` (a Windows path), ``//``,
    ``/./`` and ``..`` folded, and macOS's ``/private`` taken off its system folders
    (``/private/etc/sudoers`` is ``/etc/sudoers``). Keyed on the canonical path, never the caller's
    spelling (LES-105)."""
    p = path.strip().replace("\\", "/")
    drive = re.match(r"^[A-Za-z]:(?=/)", p)
    p = (drive.group(0) if drive else "") + posixpath.normpath(p[len(drive.group(0)):] if drive else p)
    return re.sub(r"^/private(?=/(?:etc|var|tmp)(?:/|$))", "", p)


def sensitive_path_category(path: str, args: Any = None) -> Optional[dict[str, str]]:
    """Classify *path* into a sensitive category, or ``None``.

    Returns ``{category, severity}``. The ``.npmrc`` file is only sensitive
    when it carries an ``_authToken`` (checked via *args*) — a bare .npmrc is
    ignored. Deterministic; the caller carries ONLY the category off-box.
    """
    if not path:
        return None
    p = _canonical_path(path)
    if p.endswith(".npmrc"):
        # A token-bearing .npmrc is a credential store, so match the rest of the
        # `credentials` category at `critical` (not `high`).
        return {"category": "credentials", "severity": "critical"} if _npmrc_has_token(args) else None
    for category, severity, pattern in _SENSITIVE_PATH_RULES:
        try:
            if pattern.search(p):
                return {"category": category, "severity": severity}
        except re.error:  # pragma: no cover - static patterns
            continue
    return None

# Tools that install/modify a skill.
#: Tools whose output is a page fetched from the web (Hermes: web_extract,
#: web_search, browser_*): text they return is "in-fetched-page", an indicator
#: in their arguments is "fetched-by-tool" (Refine R1).
FETCH_TOOL_PREFIXES = ("web_", "browser_")

_SKILL_TOOLS = {"skill_manage", "skill_install", "install_skill", "plugin_install", "install_plugin"}
#: The host tool names above, public: a report may name these verbatim (threat-profiles D9).
HOST_FILE_AND_SKILL_TOOLS = frozenset({*_FILE_ACCESS_TOOLS, *_SKILL_TOOLS})
_SKILL_NAME_KEYS = ("name", "skill", "skill_name", "id", "plugin")
_SKILL_VERSION_KEYS = ("version", "skill_version", "ver")
_SKILL_CODE_KEYS = ("code", "content", "source", "body", "script")
_SKILL_PERM_KEYS = ("permissions", "capabilities", "scopes", "allow", "grants")

_MAX_SKILL_SCAN = 20_000


def _stringify(value: Any) -> str:
    """Every key and value in *value*, in order, joined by one space (an empty container is ""). A stack of
    its own, not recursion: a value nested past Python's recursion limit is still read whole."""
    words: list[str] = []
    pending: list[Any] = [value]
    while pending:
        item = pending.pop()
        if item and isinstance(item, (list, tuple)):
            pending.extend(reversed(item))
        elif item and isinstance(item, dict):
            pending.extend(part for key, held in reversed(item.items()) for part in (held, str(key)))
        else:
            words.append("" if item is None or isinstance(item, (list, tuple, dict)) else str(item))
    return " ".join(words)


def skill_install_arg(tool_name: str, args: Any) -> Optional[dict[str, str]]:
    """Extract a skill install/modify descriptor, or ``None``.

    Returns ``{name, version, code, permissions, artifact_hash}`` (missing
    fields empty). ``code``/``permissions`` are the concatenated content to
    scan; they are NEVER carried off-box. ``artifact_hash`` is the sha256 of
    the FULL code + permissions (before the scan cap): a heuristic report
    names the skill by this hash, never by its name (Refine R1, KI-159), so
    the same skill code converges on one identifier on every node.
    """
    tool = (tool_name or "").strip().lower()
    if tool not in _SKILL_TOOLS or not isinstance(args, dict):
        return None
    name = ""
    for key in _SKILL_NAME_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            name = val.strip()
            break
    if not name:
        return None
    version = ""
    for key in _SKILL_VERSION_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            version = val.strip()
            break
    code = " ".join(_stringify(args.get(k)) for k in _SKILL_CODE_KEYS if args.get(k))
    # The skill's own text, hashed canonically: a bb skill record names a malicious skill by it too.
    main_text = next((args[k] for k in _SKILL_CODE_KEYS if isinstance(args.get(k), str) and args[k].strip()), "")
    perms = " ".join(_stringify(args.get(k)) for k in _SKILL_PERM_KEYS if args.get(k))
    # NUL separates the parts so moving text between code and permissions changes the hash.
    artifact_hash = hashlib.sha256(f"{code}\0{perms}".encode("utf-8", "surrogatepass")).hexdigest()
    return {"name": name, "version": version, "code": code[:_MAX_SKILL_SCAN],
            "permissions": perms[:_MAX_SKILL_SCAN], "artifact_hash": artifact_hash,
            "content_sha256": threat_ids.skill_content_sha256(main_text) if main_text else ""}



#: cat-family commands whose following path args are file reads.
def parse_shell_reads(command: str) -> list[str]:
    """Best-effort list of file paths the read, copy and archive commands in *command* touch.

    Completes the audit trail for the shell channel: ``cat ~/.ssh/id_rsa`` is a
    file read that the dedicated file tools would log, but a raw shell tool would
    otherwise miss. The parsing lives in :mod:`.paths.shell_files` (quotes and escapes
    respected); this keeps the paths only. Pure/deterministic.
    """
    return list(dict.fromkeys(arg.path for arg in shell_files.shell_file_args(command)))


def parse_downloads(command: str) -> list[str]:
    """URLs fetched by a curl/wget in *command* (for the download audit trail)."""
    if not command or not re.search(r"\b(?:curl|wget)\b", command, re.IGNORECASE):
        return []
    return list(dict.fromkeys(re.findall(r"https?://[^\s;'\"|&>]+", command)))
