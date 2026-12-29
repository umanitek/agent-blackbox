"""YAML config files (Hermes ``config.yaml`` and friends), read and written safely.

:func:`load_yaml` never raises (unreadable -> ``{}``) and is for READING only.
Code that changes a file and writes it back reads it with :func:`load_for_edit`,
which raises :class:`UnreadableYaml` when the file is there but cannot be read —
writing ``{}`` plus one key over a config with a typo in it destroyed the user's
file (KI-493), and so did writing it over a file another program had just emptied to
write it anew: a file that is there and holds no settings is unreadable too.
:func:`dump_yaml` puts the result back only while the file still holds what was read
(``bounded_files.person_files``: ``ChangedMeanwhile``, nothing written, otherwise), by one
rename, so a concurrent reader never sees a torn file. ``yaml`` is None only if
PyYAML is somehow absent.

Usage::

    data = yaml_files.load_for_edit(path)      # {} for a missing file
    data.setdefault("plugins", {})["enabled"] = ["blackbox"]
    yaml_files.dump_yaml(path, data)

Read, change, write back is three steps; two of them at once in one process can
lose a change. Every function that writes a config back is marked
:func:`edits_config` and so runs under this process's one config-edit lock::

    @yaml_files.edits_config
    def enable(path): ...load_for_edit, change, dump_yaml...

A ``config.yaml`` is the user's own file: Hermes Desktop writes a 2,400-line one,
almost all of it comments that document every setting. Where Hermes ships its
comment-preserving editor (``hermes_yaml.roundtrip_yaml``, Hermes 0.21.7+),
:func:`load_yaml` reads through it and :func:`dump_yaml` writes what it read back
the same way, so a load -> change -> dump keeps every comment and quote and
changes only the keys Blackbox set (2026-11-03: setup dropped all 2,147 comment
lines of Hermes Desktop's config). Data that did not come from :func:`load_yaml`
(a new file) and older Hermes (PyYAML) keep the plain safe_dump.
"""

from __future__ import annotations

import functools
import io
import logging
import threading
from pathlib import Path
from typing import Any, Callable, Optional, TypeVar
from .bounded_files import atomic_write, check_as_read, read_bytes, replace_as_read   # atomic_write: re-exported for yaml callers

logger = logging.getLogger(__name__)

# Hermes 0.21.7 removed PyYAML and reads YAML through its own ruamel-backed ``hermes_yaml``
# (same safe_load / safe_dump calls); older Hermes ships PyYAML. Without either, every config
# read would come back empty and Blackbox would silently run on defaults — so say so loudly.
#: The YAML modules config is read with, in the order the imports below try them.
YAML_MODULES = ("hermes_yaml", "yaml")
#: Why config.yaml can not be read then: nothing is wrong with the file. And what the person does about it.
NO_LIBRARY = "the Python that Blackbox runs with has no YAML library, so config.yaml can not be read"
NO_LIBRARY_ADVICE = "This is not a mistake in config.yaml. Run `blackbox setup` to repair the installation."
try:
    import hermes_yaml as yaml  # type: ignore[import-not-found]
except ImportError:
    try:
        import yaml  # type: ignore[no-redef]
    except ImportError:  # pragma: no cover - no YAML library at all
        yaml = None  # type: ignore[assignment]
        logger.warning("blackbox: %s (hermes_yaml or PyYAML). Blackbox keeps to the settings it read last; with none kept, "
                       "it refuses every action. %s", NO_LIBRARY, NO_LIBRARY_ADVICE)


# ---------------------------------------------------------------------------
# YAML helpers (idempotent, preserve unrelated keys)
# ---------------------------------------------------------------------------


def _roundtrip_editor() -> Any:
    """Hermes's comment-preserving YAML editor, or None (older Hermes, PyYAML)."""
    factory = getattr(yaml, "roundtrip_yaml", None)
    return factory() if callable(factory) else None


def _keeps_comments(data: Any) -> bool:
    """Whether *data* was read by the round-trip editor (ruamel's CommentedMap carries ``.ca``)."""
    return hasattr(data, "ca")


_Edit = TypeVar("_Edit", bound=Callable[..., Any])
#: Held for a whole read-change-write of a config file. Re-entrant: an edit may call another.
#: It serialises this process only (the dashboard saves settings and attaches agents in one
#: process); another program writing the same file — Hermes itself — is not held by it.
_EDIT_LOCK = threading.RLock()


def edits_config(function: _Edit) -> _Edit:
    """Decorator for a function that reads a config file, changes it and writes it back:
    it runs while holding the one config-edit lock, so two edits never interleave."""
    @functools.wraps(function)
    def locked(*args: Any, **kwargs: Any) -> Any:
        with _EDIT_LOCK:
            return function(*args, **kwargs)
    return locked   # type: ignore[return-value]


class _Settings(dict):   # type: ignore[type-arg]
    """A mapping read by PyYAML's plain reader that can carry :data:`_READ` (ruamel's own mapping can already)."""


#: On what :func:`load_for_edit` answers: the bytes it read (None: no file), which the file must still hold when it is written.
_READ = "_blackbox_read"


def _as_read(data: dict[str, Any], seen: Optional[bytes]) -> dict[str, Any]:
    data = data if hasattr(data, "__dict__") else _Settings(data)
    setattr(data, _READ, seen)
    return data


class UnreadableYaml(ValueError):
    """A YAML file that exists but cannot be read as a mapping; it must not be written over."""


class NoYamlLibrary(UnreadableYaml):
    """No file can be read here: this Python has no YAML library (:data:`NO_LIBRARY`)."""


def load_for_edit(path: Path) -> dict[str, Any]:
    """*path*'s mapping, for code that will change it and write it back.

    ``{}`` for a missing file (there is nothing to lose). Raises :class:`UnreadableYaml` when
    the file exists and cannot be read, cannot be parsed, holds nothing yet (empty, comments
    only: another program may be writing it) or something other than a mapping — the caller
    leaves the file alone.
    """
    if not path.exists():
        return _as_read({}, None)
    if yaml is None:
        raise NoYamlLibrary(NO_LIBRARY)
    try:
        seen = path.read_bytes()
        text = io.StringIO(seen.decode("utf-8-sig"), newline=None).read()   # line ends as text mode reads them
        editor = _roundtrip_editor()
        data = editor.load(text) if editor is not None else yaml.safe_load(text)
    except Exception as exc:
        raise UnreadableYaml(f"{path} could not be read ({type(exc).__name__}); it was not changed") from exc
    if data is None:
        raise UnreadableYaml(f"{path} holds no settings (another program may be writing it); it was not changed. "
                             "If it stays empty, delete it and try again")
    if not isinstance(data, dict):
        raise UnreadableYaml(f"{path} is not a settings mapping; it was not changed")
    return _as_read(data, seen)


def load_yaml(path: Path) -> dict[str, Any]:
    """*path*'s mapping for reading: ``{}`` when it is missing or unreadable. Never raises."""
    try:
        return load_for_edit(path)
    except UnreadableYaml as exc:
        logger.debug("blackbox: %s", exc)
        return {}


#: Where Blackbox's own settings sit inside a Hermes ``config.yaml``.
BLACKBOX_ENTRY_PATH = ("plugins", "entries", "blackbox")


def blackbox_entry(config: Any) -> dict[str, Any]:
    """Blackbox's settings inside a Hermes config mapping — ``config["plugins"]["entries"]["blackbox"]``
    — or ``{}`` when any step is missing or is not a mapping. A read: nothing is created.

    THE way to reach the entry for reading; five places walked those three keys by hand.
    Code that must CREATE the entry before writing it decides for itself what a non-mapping
    in the way means (the settings save replaces it, the snapshot set-up refuses), and walks
    :data:`BLACKBOX_ENTRY_PATH`.

    Usage::

        port = blackbox_entry(load_yaml(home / "config.yaml")).get("dashboard_port")
    """
    node = config
    for key in BLACKBOX_ENTRY_PATH:
        node = node.get(key) if isinstance(node, dict) else None
    return node if isinstance(node, dict) else {}


def check_unchanged(path: Path, data: dict[str, Any]) -> None:
    """Raise ``ChangedMeanwhile`` unless *path* still holds what *data* (:func:`load_for_edit`'s answer) was read from.
    For a write another program's own writer makes; :func:`dump_yaml` checks by itself."""
    check_as_read(path, getattr(data, _READ))


def dump_yaml(path: Path, data: dict[str, Any]) -> None:
    """*data* into *path*, the person's file: only while it holds what :func:`load_for_edit` read (``ChangedMeanwhile``
    otherwise). A mapping that was not read from it replaces what is there now."""
    seen = getattr(data, _READ) if hasattr(data, _READ) else read_bytes(path)
    editor = _roundtrip_editor() if _keeps_comments(data) else None
    if editor is not None:
        buffer = io.StringIO()
        editor.dump(data, buffer)
        text = buffer.getvalue()
    else:
        text = yaml.safe_dump(dict(data), default_flow_style=False, sort_keys=False)
    replace_as_read(path, text, seen)
    if hasattr(data, "__dict__"):
        setattr(data, _READ, text.encode("utf-8"))   # written again: this is what it must hold then
