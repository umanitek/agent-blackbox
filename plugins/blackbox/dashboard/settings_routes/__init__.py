"""The person's Blackbox settings: ``GET /api/settings`` (the detection policy with its defaults, the shields'
sections and the sharing state that is in effect) and ``POST /api/settings`` (validated server-side, written under
``plugins.entries.blackbox.*``; turning sharing on is the person opting in, and a weakening waits for their
approval through the approvals gate). Moved out of ``server.create_app`` as is (engine SDK I3). Also ``GET
/conversation-text.js``: the window's conversation-text control (DEC-290), which reads and writes the switch through v1.
The script holds no data and is served to a request with no key, like the page's other scripts (the read-only view's
key is refused it: not among ``v1_routes.VIEWER_OLD_READS``). The boundary is v1's: ``settings.get`` and
``settings.update`` answer 403 to anyone but the owner.

Usage::

    settings_routes.register(app, swr_store)   # swr_store: the node-read cache's store, refreshed after a save
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Callable

logger = logging.getLogger(__name__)
#: The Settings window's conversation-text control (``static/conversation_text.js``).
CONVERSATION_TEXT_SCRIPT = Path(__file__).resolve().parent.parent / "static" / "conversation_text.js"


def register(app: Any, swr_store: Callable[..., Any]) -> None:
    """Add GET and POST ``/api/settings`` to *app* (a FastAPI app)."""
    from fastapi import Body
    from fastapi.responses import JSONResponse

    from ... import audit, community, shields
    from ...kernel import settings
    from .. import community_routes, shields_routes

    @app.get("/conversation-text.js", include_in_schema=False)
    def conversation_text_script() -> Any:
        from fastapi.responses import FileResponse
        return FileResponse(str(CONVERSATION_TEXT_SCRIPT), media_type="application/javascript",
                            headers={"Cache-Control": "no-store"})

    @app.get("/api/settings")
    def get_settings() -> Any:
        """Current user-tunable detection policy (defaults included)."""
        try:
            return shields_routes.with_shields(community_routes.effective_sharing(settings.read_settings()))
        except Exception as exc:  # pragma: no cover - fail open
            logger.debug("blackbox dashboard: read settings failed: %s", exc)
            return JSONResponse({"error": "could not read settings"}, status_code=500)

    @app.post("/api/settings")
    def post_settings(payload: dict[str, Any] = Body(...)) -> Any:
        """Validate + persist detection policy under plugins.entries.blackbox.*.

        Loopback-only; writes are validated server-side in :mod:`settings` so a
        malformed body can't corrupt config.
        """
        try:
            with audit.protection_log.mode_switch("dashboard"), audit.protection_log.noting_new_agents():
                result = community.consent.save_settings(payload, validators=shields.settings_validators())   # turning sharing on = opting in
            if result.get("ok"):
                shields_routes.refresh_after_save(swr_store)
            return JSONResponse(shields_routes.with_shields(community_routes.effective_sharing(result)), status_code=200 if result.get("ok") else 400)
        except Exception as exc:  # health: allow BLE001 -- fail-open boundary moved as is from server.create_app (I3): a 500, never a crash
            logger.debug("blackbox dashboard: write settings failed: %s", exc)
            return JSONResponse({"ok": False, "errors": ["internal error"]}, status_code=500)
