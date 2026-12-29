"""This node's outbound share ledger, made safe to serve: every string goes through the one sanitizer for
community- and graph-derived values, ``ruleset.browse_page.safe_text`` / ``safe_identifier`` (LES-001/002).
"""

from __future__ import annotations

from typing import Any

from ..ruleset import browse_page


def sanitized_ledger(limit: int = 50, *, sandbox: bool = False) -> list[dict[str, Any]]:
    """This node's outbound reports ledger, sanitized for serving; *sandbox*: the sandbox lane's
    own ledger (``$BLACKBOX_HOME/sandbox/``), where every share made in sandbox mode is recorded."""
    import contextlib

    from .. import audit as _audit

    rows = []
    try:
        with _audit.sandbox_run() if sandbox else contextlib.nullcontext():
            ledger = _audit.read_share_ledger(limit=limit)
        for row in ledger:
            rows.append({
                "ts": browse_page.safe_text(row.get("ts"), 32),
                "identifier": browse_page.safe_identifier(row.get("identifier")),
                "category": browse_page.safe_text(row.get("category"), 32),
                "severity": browse_page.safe_text(row.get("severity"), 16),
                "ok": bool(row.get("ok")),
                "outcome": browse_page.safe_text(row.get("outcome") or ("accepted" if row.get("ok") else "failed"), 32),
            })
    except Exception:  # pragma: no cover - fail open
        return []
    return rows
