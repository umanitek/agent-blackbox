"""Windows: no service runs the dashboard here yet; the caller starts it (LES-160: said, not silent)."""

from __future__ import annotations


def start_through_service(port: int) -> str:
    return "run-here: no service runs the dashboard on Windows"


__all__ = ["start_through_service"]
