"""The files the dashboard page needs to speak v1 itself (engine SDK M2): the TypeScript client's Node-free core
(``sdk/typescript/dist``, committed), served at ``/sdk/core/<file>``, and the page's own module, ``/v1-client.js``
(``dashboard/static/v1_client.js``).

Only :data:`CORE_FILES` are served — the import closure of ``dist/core.js``, nothing that needs Node (a test keeps the
list equal to the closure) — and only by an exact name on that list: no path is ever joined from the request.
GET only; the browser boundary checks Host as for every page file.

Usage (``v1_routes.register``)::

    browser_files.register(app)
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

#: The committed browser build of the TypeScript client, and the page's module.
DIST = Path(__file__).resolve().parents[2] / "sdk" / "typescript" / "dist"
PAGE_MODULE = Path(__file__).resolve().parents[1] / "static" / "v1_client.js"
#: The one classic loader of that module every page and script uses (``/v1-loader.js``: kept, loaded again after a failure).
PAGE_LOADER = PAGE_MODULE.with_name("v1_loader.js")
#: ``dist/core.js`` and every file it imports (``@umanitek/blackbox/core``).
#: A file the contract generator writes sits in ``generated/``, named with that folder: the list is matched whole.
CORE_FILES = ("agent_namespaces.js", "arguments.js", "core.js", "errors.js", "events.js", "generated/decode.js",
              "generated/models.js", "namespaces.js", "shield_namespaces.js", "wire.js")
NO_CACHE = {"Cache-Control": "no-cache"}


def register(app: Any) -> None:
    from fastapi.responses import FileResponse, JSONResponse

    def core_file(name: str) -> Any:
        if name not in CORE_FILES or not (DIST / name).is_file():
            return JSONResponse({"error": "not found"}, status_code=404)
        return FileResponse(str(DIST / name), media_type="application/javascript", headers=NO_CACHE)

    def page_module() -> Any:
        return FileResponse(str(PAGE_MODULE), media_type="application/javascript", headers=NO_CACHE)

    app.add_api_route("/sdk/core/{name:path}", core_file, methods=["GET"], include_in_schema=False)
    app.add_api_route("/v1-client.js", page_module, methods=["GET"], include_in_schema=False)

    def page_loader() -> Any:   # the one classic loader every page and script loads the v1 client through
        return FileResponse(str(PAGE_LOADER), media_type="application/javascript", headers=NO_CACHE)

    app.add_api_route("/v1-loader.js", page_loader, methods=["GET"], include_in_schema=False)


__all__ = ["CORE_FILES", "DIST", "PAGE_LOADER", "PAGE_MODULE", "register"]
