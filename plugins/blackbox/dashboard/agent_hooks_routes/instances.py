"""Every instance of every coding agent, over HTTP (``agent_hooks.tracking``) — what a
companion app's live view and history read. Hashed ids. No GET ever carries a prompt's text: the text a
person chose to keep (``agent_hooks.prompt_text``, off by default) is served only by the POST
routes below, which the browser boundary answers only with the session token — so a program that
merely curls this dashboard cannot read it. And a prompt's text is the person's conversation (DEC-290): those
routes send it only through the old activity reads' gate (``activity_routes.shown``) — to Blackbox's own page, while
the conversation-text switch allows it, after the read's audit row is written; anyone else gets it emptied, the
record otherwise whole (the security review).

* ``GET /agent-instances.js``, ``/agent-pages.js``, ``/agent-profiles.js`` — the core dashboard's
  plain views over these routes (``dashboard/static/agent_*.js``): "Running now" under Connected
  agents, and the instance, history and profile pages. A companion app draws richer ones.
* ``GET /api/agent-instances/live[?cursor=N&wait=S]`` → the live tree ``{cursor, at, products:
  [{id, name, profiles: [{home, instances: [Instance + status + sub_agents]}]}], unprotected:
  [agent processes with no hook], profiles: [Profile + problems], counts}``. With ``cursor`` and
  ``wait`` (≤ :data:`MAX_WAIT_SECONDS`) the answer is held until something changed — a long-poll,
  so a view is current within about a second without polling fast.
* ``GET /api/agent-instances/history[?agent=&kind=session|sub-agent&project=&since=&until=&outcome=&before=&limit=]``
  → ended instances, newest first: ``{instances, more, next_before, facets: {agents: [{id, name}], projects}}``.
  ``project`` is a project folder's name, ``since`` / ``until`` bound when it ended (epoch
  seconds), ``outcome`` is ``refused`` / ``too-late`` / ``stopped`` (either); 400 for an
  unknown agent, kind or outcome.
* ``GET /api/agent-instances/detail?key=<instance key>[&offset=&limit=]`` → one instance, its
  sub-agents and a page of its timeline ``{instance, actions: [{ts, kind, tool, what,
  verdict, reason}], offset}``; 404 for an unknown key. An instance row carries ``status``
  (``live`` / ``waiting`` / ``ended``), ``waiting`` + ``waiting_for``, and ``last_action``.
* ``POST /api/agent-instances/detail`` ``{key, offset?, limit?}`` (session token) → the same,
  and each prompt entry also carries ``text`` WHILE prompt-text recording is on (absent
  otherwise), emptied unless the gate above lets it out.
* ``GET /api/agent-instances/prompt-text`` → ``{recording, days, stored, since, statement}``.
* ``POST /api/agent-instances/prompt-text/delete`` (session token) → removes every stored
  prompt text now: ``{deleted, prompt_text}``.
* ``POST /api/agent-instances/export`` (session token) → the whole history as JSON the person
  can keep: ``{exported_at, prompt_text, instances: [{instance, actions}]}``, each kept text emptied unless the gate
  above lets it out.
* ``GET /api/agent-instances/profiles`` → every config home of every agent and what keeps
  Blackbox's hooks from running there.
* ``GET /api/agent-instances/profile?agent=<id>&home=<a home from the list>[&project=<a folder a
  session ran in>]`` → what that profile operates under, read from the real files (instruction
  files with their redacted text, settings per scope, hooks, MCP servers, definitions, where
  sessions are stored, the program and version, and risk notes derived from those facts);
  404 for a home or agent Blackbox does not know.
* ``GET /api/agent-instances/by-pid?pid=<pid>`` → which live agent instance owns that process
  (itself or an ancestor is the agent's process; ``agent_hooks.owners.of_pid``, bounded and
  cached): ``{pid, found, agent, instance, sub_agent, folder, agent_pid}`` — "" / 0 each and
  ``found: false`` when none does; 400 for a pid that is not a whole number above 1.
* ``GET /api/agent-instances/process?pid=<pid>`` → what that process is
  (``agent_hooks.process_facts``): ``{pid, path, found, signer: {kind, signer, team, verified,
  notarised}, sandboxed, app_sandbox}`` — the signature verified and kept per program version,
  ``sandboxed`` the kernel's answer for the running process; None / "unknown" where it cannot be
  read; 400 for a bad pid.
"""

# No ``from __future__ import annotations`` here: FastAPI must see the handlers' annotations.
from dataclasses import asdict
from pathlib import Path
from typing import Any, Optional

from ...kernel import query_values

NO_CACHE = {"Cache-Control": "no-store"}
MAX_WAIT_SECONDS = 25.0
#: The view scripts, served by name (never a path from the request): route → file in ``static/``.
STATIC = Path(__file__).resolve().parents[1] / "static"
SCRIPTS = {"/agent-instances.js": "agent_instances.js", "/agent-pages.js": "agent_pages.js", "/agent-profiles.js": "agent_profiles.js"}
#: The highest process id a route accepts (macOS's own limit is 99999; Linux's 4194304).
MAX_PID = 4_194_304
#: A project folder name longer than this is cut before it is matched.
MAX_PROJECT_CHARS = 200
#: Where an answer of these routes carries a prompt's kept text (``instances.Action.text``): what the gate empties.
PROMPT_TEXT_KEYS = frozenset({"text"})


def _number(text: Any, default: float = 0.0) -> float:
    """*text* as a finite number (``kernel.query_values.finite_number``, the one reader every route uses), else
    *default*: these routes answer a value that is not one with their default, where v1 refuses it (400)."""
    if text is None or text == "":
        return default
    try:
        return query_values.finite_number(str(text), "value")
    except query_values.BadQueryValue:
        return default


def _cursor(text: str) -> Optional[int]:
    """The live view's cursor (``kernel.query_values.page_offset``), or None when *text* is none: such a reader waits
    for nothing and is answered the view."""
    try:
        return query_values.page_offset(text) if text else None
    except query_values.BadQueryValue:
        return None


def register(app: Any) -> None:
    """Add the agent-instances routes to *app*."""
    from fastapi.responses import JSONResponse

    from ...agent_hooks import tracking

    _register_scripts(app)
    _register_process_routes(app)

    @app.get("/api/agent-instances/live")
    def agent_instances_live(cursor: str = "", wait: str = "") -> Any:   # sync: a long-poll waits in the thread pool
        seconds, view = min(max(_number(wait), 0.0), MAX_WAIT_SECONDS), _cursor(cursor)
        if view is not None and seconds:
            tracking.wait(view, seconds)
        return JSONResponse(tracking.live(), headers=NO_CACHE)

    @app.get("/api/agent-instances/history")
    def agent_instances_history(agent: str = "", kind: str = "session", project: str = "", since: str = "", until: str = "",
                                outcome: str = "", before: str = "", limit: str = "50") -> Any:
        if kind not in ("session", "sub-agent") or (agent and not tracking.known(agent)) or outcome not in tracking.HISTORY_OUTCOMES:
            return JSONResponse({"error": "unknown agent, kind or outcome"}, status_code=400, headers=NO_CACHE)
        return JSONResponse(tracking.history(agent=agent, kind=kind, project=project[:MAX_PROJECT_CHARS], since=_number(since),
                                             until=_number(until), outcome=outcome, before=_number(before),
                                             limit=int(_number(limit, 50))), headers=NO_CACHE)

    @app.get("/api/agent-instances/detail")
    def agent_instances_detail(key: str = "", offset: str = "0", limit: str = "200") -> Any:
        found = tracking.detail(key[:200], offset=max(0, int(_number(offset))), limit=int(_number(limit, 200)))
        if found is None:
            return JSONResponse({"error": "no such instance"}, status_code=404, headers=NO_CACHE)
        return JSONResponse(found, headers=NO_CACHE)

    _register_kept_text(app, tracking)

    @app.get("/api/agent-instances/profile")
    def agent_instances_profile(agent: str = "", home: str = "", project: str = "") -> Any:
        found = tracking.profile(agent[:60], home[:1000], project[:1000])
        if found is None:
            return JSONResponse({"error": "no such profile"}, status_code=404, headers=NO_CACHE)
        return JSONResponse(found, headers=NO_CACHE)

    @app.get("/api/agent-instances/profiles")
    def agent_instances_profiles() -> Any:
        return JSONResponse({"profiles": [asdict(row) for row in tracking.profile_rows()]}, headers=NO_CACHE)


def _register_process_routes(app: Any) -> None:
    """``GET /api/agent-instances/by-pid`` and ``/process`` (see the module doc)."""
    from fastapi.responses import JSONResponse

    from ...agent_hooks import owners, process_facts

    def process_id(pid: str) -> Optional[int]:
        """*pid* as a process id, or None: ASCII digits only (``"²".isdigit()`` is True and ``int("²")`` raises)."""
        try:
            found = query_values.whole_value(pid, "pid")
        except query_values.BadQueryValue:
            return None
        return found if found is not None and 1 < found <= MAX_PID else None

    @app.get("/api/agent-instances/by-pid")
    def agent_instances_by_pid(pid: str = "") -> Any:
        number = process_id(pid)
        if number is None:
            return JSONResponse({"error": "pid must be a process id"}, status_code=400, headers=NO_CACHE)
        owner = owners.of_pid(number)
        return JSONResponse({"pid": number, "found": owner is not None, "agent": owner.agent if owner else "",
                             "instance": owner.instance if owner else "", "sub_agent": owner.sub_agent if owner else "",
                             "folder": owner.folder if owner else "", "agent_pid": owner.pid if owner else 0}, headers=NO_CACHE)

    @app.get("/api/agent-instances/process")
    def agent_instances_process(pid: str = "") -> Any:   # sync: codesign runs in the thread pool
        number = process_id(pid)
        if number is None:
            return JSONResponse({"error": "pid must be a process id"}, status_code=400, headers=NO_CACHE)
        return JSONResponse(asdict(process_facts.facts(number)), headers=NO_CACHE)


def _register_scripts(app: Any) -> None:
    """One GET per view script in :data:`SCRIPTS`."""
    from fastapi.responses import FileResponse

    def serve(name: str) -> Any:
        return lambda: FileResponse(str(STATIC / name), media_type="application/javascript", headers=NO_CACHE)

    for route, name in SCRIPTS.items():
        app.add_api_route(route, serve(name), methods=["GET"], include_in_schema=False)


def _register_kept_text(app: Any, tracking: Any) -> None:
    """The routes that touch a prompt's kept text or the whole history: POSTs, so the browser
    boundary answers them only with the session token, and the text goes out only through the conversation gate
    (see the module doc)."""
    from fastapi import Request
    from fastapi.responses import JSONResponse

    from ..activity_routes import shown

    @app.post("/api/agent-instances/detail")
    def agent_instances_detail_with_text(request: Request, body: dict[str, Any]) -> Any:   # POST: the boundary required the session token
        key = str(body.get("key") or "")[:200]
        found = tracking.detail(key, with_text=True, offset=max(0, int(_number(body.get("offset")))),
                                limit=int(_number(body.get("limit"), 200)))
        if found is None:
            return JSONResponse({"error": "no such instance"}, status_code=404, headers=NO_CACHE)
        return JSONResponse(shown(request, "/api/agent-instances/detail", found, PROMPT_TEXT_KEYS), headers=NO_CACHE)

    @app.get("/api/agent-instances/prompt-text")
    def agent_instances_prompt_text() -> Any:
        return JSONResponse(asdict(tracking.prompt_text.status()), headers=NO_CACHE)

    @app.post("/api/agent-instances/prompt-text/delete")
    def agent_instances_prompt_text_delete() -> Any:
        deleted = tracking.prompt_text.delete_stored(by=tracking.prompt_text.BY_DASHBOARD)
        return JSONResponse({"deleted": deleted, "prompt_text": asdict(tracking.prompt_text.status())}, headers=NO_CACHE)

    @app.post("/api/agent-instances/export")
    def agent_instances_export(request: Request) -> Any:
        return JSONResponse(shown(request, "/api/agent-instances/export", tracking.export(), PROMPT_TEXT_KEYS), headers=NO_CACHE)
