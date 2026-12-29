"""The dashboard's page shell and the files it loads: ``/`` (the SPA, never cached), ``/assets/<name>`` (the brand
SVGs), ``/fonts/<name>`` (the licensed brand faces) and ``/vendor/<name>`` (the force-graph bundle). Each serves an
exact allowlist of names, so no request can reach any other file. Moved out of ``server.create_app`` as is (engine
SDK I3: ``create_app`` only composes).

Usage::

    page_routes.register(app)
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

_STATIC_DIR = Path(__file__).resolve().parents[1] / "static"
_ASSETS_DIR = Path(__file__).resolve().parents[1] / "assets"
_FONTS_DIR = _ASSETS_DIR / "fonts"
# Exact allowlist keeps the font route traversal-safe and limits the dashboard
# to the licensed brand faces shipped by this plugin.
_FONT_FILES = frozenset({
    "archivo-latin.woff2", "archivo-latin-ext.woff2",
    "ibm-plex-mono-400-latin.woff2", "ibm-plex-mono-400-latin-ext.woff2",
    "ibm-plex-mono-500-latin.woff2", "ibm-plex-mono-500-latin-ext.woff2",
    "ibm-plex-mono-600-latin.woff2", "ibm-plex-mono-600-latin-ext.woff2",
})


def register(app: Any) -> None:
    """Add the page shell and its asset routes to *app* (a FastAPI app)."""
    from fastapi.responses import FileResponse, HTMLResponse, JSONResponse

    @app.get("/", response_class=HTMLResponse)
    def index() -> Any:
        html = _STATIC_DIR / "index.html"
        if html.exists():
            # Never cache the SPA shell; always fetch the current dashboard.
            return FileResponse(str(html), headers={"Cache-Control": "no-cache, no-store, must-revalidate"})
        return HTMLResponse("<h1>Blackbox</h1><p>dashboard assets missing</p>", status_code=200)

    @app.get("/assets/{name}")
    def asset(name: str) -> Any:
        # Serve only the known-safe brand SVGs (no path traversal).
        allowed = {"blackbox-logo.svg", "umanitek-icon.svg", "blackbox-mark.svg"}
        if name not in allowed:
            return JSONResponse({"error": "not found"}, status_code=404)
        path = _ASSETS_DIR / name
        if not path.exists():
            return JSONResponse({"error": "not found"}, status_code=404)
        return FileResponse(str(path), media_type="image/svg+xml")

    @app.get("/fonts/{name}")
    def font(name: str) -> Any:
        if name not in _FONT_FILES:
            return JSONResponse({"error": "not found"}, status_code=404)
        path = _FONTS_DIR / name
        if not path.exists():
            return JSONResponse({"error": "not found"}, status_code=404)
        return FileResponse(
            str(path),
            media_type="font/woff2",
            headers={"Cache-Control": "public, max-age=31536000, immutable"},
        )

    @app.get("/vendor/{name}")
    def vendor(name: str) -> Any:
        # Serve only the vendored force-graph bundle (allowlist, no traversal).
        allowed = {"force-graph.min.js"}
        if name not in allowed:
            return JSONResponse({"error": "not found"}, status_code=404)
        path = _STATIC_DIR / "vendor" / name
        if not path.exists():
            return JSONResponse({"error": "not found"}, status_code=404)
        return FileResponse(str(path), media_type="application/javascript")
