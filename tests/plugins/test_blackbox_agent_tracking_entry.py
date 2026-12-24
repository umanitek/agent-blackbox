"""``agent_hooks.tracking`` names its whole public surface (the engine SDK's whole-branch review, finding 4).

The facade's ``__all__`` lost six names in an edit of the list while the dashboard, the engine and the hook events still
called them. A package is used only through its entry and its ``__all__`` (ARCHITECTURE.md), so a name another module
reads as ``tracking.<name>`` must be in the list.
"""

from __future__ import annotations

import ast
from pathlib import Path

from plugins.blackbox.agent_hooks import tracking

PLUGIN = Path(tracking.__file__).resolve().parents[1]


def _names_read_outside() -> dict[str, str]:
    """Every ``tracking.<name>`` / ``….tracking.<name>`` another module of the plugin reads, and one file that does."""
    found: dict[str, str] = {}
    for path in sorted(PLUGIN.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        if path == Path(tracking.__file__).resolve() or "tracking." not in text:
            continue
        for node in ast.walk(ast.parse(text)):
            if isinstance(node, ast.Attribute) and "tracking" in (getattr(node.value, "id", ""), getattr(node.value, "attr", "")):
                found.setdefault(node.attr, str(path.relative_to(PLUGIN)))
    return found


def test_every_name_another_module_reads_from_tracking_is_public():
    read = _names_read_outside()
    assert {"process_table", "profile", "profile_rows", "prompt_text", "track", "wait"} <= set(read)   # the scan sees them
    assert {name: where for name, where in read.items() if name not in tracking.__all__} == {}


def test_every_public_name_exists():
    assert [name for name in tracking.__all__ if not hasattr(tracking, name)] == []
