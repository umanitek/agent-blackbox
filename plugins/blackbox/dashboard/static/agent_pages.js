/*
 * The agent pages: one instance, the history, and (agent_profiles.js) the profiles — drawn in a
 * full-screen window over the dashboard, the same window style the shields' events use.
 *
 * Each page is an address, so it can be linked, reloaded and gone back to. The pages read the engine's v1 API
 * through the page's v1 client (`/v1-client.js`, imported on first use by agent_instances.js's
 * BlackboxAgentViews.agents(), so this stays a classic script):
 *
 *   #agents/instance?key=<instance id>
 *       engine().agents.sessions.get(id)                 GET /api/v1/agents/instances/{id}
 *           the instance (AgentInstance: its folder is `project`, its sub-agents and parent are ids), then
 *           each sub-agent the same way, all read before the page is drawn
 *       engine().agents.sessions.actions(id, {limit, cursor}) GET /api/v1/agents/instances/{id}/actions
 *           its timeline, oldest first (AgentAction: `at` is its time), paged by the page's next cursor
 *   #agents/history?agent=&project=&kind=&from=YYYY-MM-DD&to=YYYY-MM-DD&outcome=
 *       engine().agents.sessions.list({state: "ended", agent, project, kind, outcome, since, until, limit, cursor})
 *                                                    GET /api/v1/agents/instances?state=ended
 *           the ended instances, newest first, paged by the page's next cursor
 *       engine().agents.sessions.facets({kind})        GET /api/v1/agents/history/facets
 *           the agents and project folders the filters offer (read with the first page)
 *   #agents/profiles, #agents/profile?agent=&home=&project=   (agent_profiles.js)
 *
 * A sub-agent's id holds a `/`: the client's calls encode it, no URL is built here. An error the v1 client
 * throws is shown as a failed read (failed()), as a failed fetch was.
 *
 * Pattern: a small Router (hash → page function). A page is registered as
 * ``BlackboxAgentViews.pages[name] = function (params, body, setTitle) {…}`` and draws into
 * *body*; agent_profiles.js adds its two that way. Views only: every fact is the server's.
 * Prompt text is never shown here (the GET detail never carries it). Text uses textContent.
 */
(function (global) {
  "use strict";

  var V = global.BlackboxAgentViews;
  if (!V) return;
  var el = V.el, add = V.add, str = V.str, list = V.list, obj = V.obj, link = V.link, when = V.when;
  var TIMELINE_PAGE = 100, HISTORY_PAGE = 50, DAY_SECONDS = 86400;
  var PAGE_NAMES = { instance: "Session", history: "History", profiles: "Profiles", profile: "Profile" };
  var OUTCOMES = [["", "Any outcome"], ["stopped", "Had refusals or too-late"], ["refused", "Had refusals"], ["too-late", "Had too-late actions"]];
  var pages = V.pages = V.pages || {};
  var overlay = null, titleNode = null, body = null;

  function fact(grid, label, value, mono) {
    if (value == null || value === "") return;
    add(grid, el("div", "k", label), typeof value === "object" ? add(el("div"), value) : el("div", mono ? "mono" : "", str(value)));
  }
  function section(heading) { return add(el("section", "wev-sec"), el("h4", "", heading)); }
  function failed(target, error) { target.replaceChildren(el("div", "ai-empty", "Could not read this from Blackbox (" + str(error && error.message) + ").")); }
  function table(headings) {
    var node = el("table", "ai-table"), row = el("tr"), rows = el("tbody");
    headings.forEach(function (heading) { add(row, el("th", "", heading)); });
    add(node, add(el("thead"), row), rows);
    return [node, rows];   // [the table, the tbody its rows go in]
  }
  V.fact = fact; V.section = section; V.failed = failed; V.table = table;

  // ---------- one instance: facts, parent, sub-agents, timeline ----------
  function actionRow(action) {
    action = obj(action);
    var verdict = str(action.verdict), late = verdict === "too-late";
    var row = el("tr", late ? "ai-late" : "");
    // KI-584: the short columns keep their words whole; only What and Reason wrap.
    [[when(action.at), "ai-nowrap"], [str(action.kind), "ai-nowrap"], [str(action.tool), "ai-nowrap"], [str(action.what), "ai-wrap"]]
      .forEach(function (cell) { add(row, el("td", cell[1], cell[0])); });
    add(row, el("td", "ai-nowrap" + (late ? " ai-late-mark" : ""), (V.VERDICT_WORDS[verdict] || verdict) + (action.late ? " (arrived after the end)" : "")));
    add(row, el("td", "ai-wrap ai-reason", str(action.reason)));
    return row;
  }
  function timeline(id, target) {
    var parts = table(["Time", "Kind", "Tool", "What", "Verdict", "Reason"]), more = el("button", "ai-more", "Show more");
    more.type = "button";
    var shown = 0, cursor = null;
    function load() {
      more.disabled = true;
      V.agents().then(function (api) { return api.sessions.actions(id, { limit: TIMELINE_PAGE, cursor: cursor }); }).then(function (page) {
        var actions = list(obj(page).items);
        actions.forEach(function (action) { add(parts[1], actionRow(action)); });
        shown += actions.length;
        cursor = obj(page).nextCursor || null;
        more.hidden = !cursor;   // v1 says when there is no older page left
        more.disabled = false;
        if (!shown) parts[0].replaceWith(el("div", "ai-empty", "Nothing recorded for this instance yet."));
      }).catch(function (error) { failed(target, error); });
    }
    more.addEventListener("click", load);
    add(target, add(el("div", "table-scroll"), parts[0]), more);
    load();
  }
  /** How many sub-agents are read at once for one instance page. */
  var SUB_AGENT_READS = 4;
  /* Each of *ids* read with *read*, at most SUB_AGENT_READS at once, in order; one that fails is null. WHY: a session
   * can start many sub-agents, and one read that failed used to fail its whole page. */
  function readEach(ids, read) {
    var results = new Array(ids.length), next = 0;
    function worker() {
      if (next >= ids.length) return Promise.resolve();
      var index = next++;
      return read(ids[index]).then(function (found) { results[index] = found; }, function () { results[index] = null; }).then(worker);
    }
    var workers = [];
    for (var i = 0; i < Math.min(SUB_AGENT_READS, ids.length); i++) workers.push(worker());
    return Promise.all(workers).then(function () { return results; });
  }
  /* The instance with *id* and each of its sub-agents (v1 carries their ids), as instanceRow's rows:
   * [row, subRows, how many sub-agents could not be read]. */
  function instanceWithSubAgents(id) {
    return V.agents().then(function (api) {
      return api.sessions.get(id).then(function (instance) {
        instance = obj(instance);
        return readEach(list(instance.sub_agents).map(str), function (sub) { return api.sessions.get(sub); }).then(function (subs) {
          var found = subs.filter(Boolean);
          return [V.asRow(instance), found.map(function (sub) { return V.asRow(obj(sub)); }), subs.length - found.length];
        });
      });
    });
  }
  pages.instance = function (params, target, setTitle) {
    instanceWithSubAgents(str(params.get("key"))).then(function (found) {
      var row = found[0], subs = found[1], unread = found[2], grid = el("div", "wev-facts");
      target.replaceChildren();   // the loading note goes
      setTitle(row.kind === "sub-agent" ? "Sub-agent" : "Session", str(row.agent));
      fact(grid, "Status", [str(row.status), row.waiting_for ? "waiting for " + row.waiting_for : "", row.end_reason ? "ended: " + row.end_reason : ""].filter(Boolean).join(" · "));
      fact(grid, "Protection", str(row.protection_label));
      fact(grid, "Counts", [["checked", "checked"], ["refused", "refused"], ["flagged", "flagged"], ["too_late", "too late"], ["prompts", "prompts"]]
        .map(function (pair) { return (Number(row[pair[0]]) || 0) + " " + pair[1]; }).join(" · "));
      fact(grid, "Project", [str(row.project), str(row.cwd)].filter(Boolean).join(" — "), true);
      fact(grid, "Model", str(row.model));
      fact(grid, "Launched", str(row.launch));
      fact(grid, "Type", [str(row.type), str(row.task)].filter(Boolean).join(" — "));
      fact(grid, "Started", when(row.started));
      fact(grid, "Ended", when(row.ended));
      fact(grid, "Profile", link(V.href("profile", { agent: row.agent, home: row.profile, project: row.cwd }), str(row.profile) || "the default config home"));
      fact(grid, "Root", str(row.root_note));
      add(target, add(section("This instance"), grid));
      if (row.parent) add(target, add(section("Started by"), link(V.href("instance", { key: row.parent }), "Its session")));
      if (subs.length || unread) {
        var holder = section("Sub-agents (" + (subs.length + unread) + ")");
        subs.forEach(function (sub) { add(holder, V.instanceRow(sub, 0)); });
        if (unread) add(holder, el("div", "ai-head-note", unread + (unread === 1 ? " sub-agent" : " sub-agents") + " could not be read."));
        add(target, holder);
      }
      var steps = section("Timeline — oldest first");
      add(steps, el("div", "ai-head-note", "A too-late row is an action Blackbox decided to stop whose answer came after the agent's time limit: it ran."));
      add(target, steps);
      timeline(str(row.id), steps);
    }).catch(function (error) { failed(target, error); });
  };

  // ---------- the history: filters on the server, paged with v1's next cursor ----------
  function day(text, end) {
    var parsed = text ? new Date(text + "T00:00:00") : null;
    return parsed && !isNaN(parsed) ? Math.floor(parsed.getTime() / 1000) + (end ? DAY_SECONDS - 1 : 0) : 0;
  }
  function select(name, options, current) {
    var node = el("select", "ai-select");
    node.name = name;
    options.forEach(function (option) {
      var item = el("option", "", option[1]);
      item.value = option[0];
      item.selected = option[0] === current;
      add(node, item);
    });
    return node;
  }
  function historyForm(params, facets) {
    var form = el("form", "ai-filters");
    var agents = [["", "Every agent"]].concat(list(facets.agents).map(function (agent) { return [str(obj(agent).id), str(obj(agent).name)]; }));
    var projects = [["", "Every project"]].concat(list(facets.projects).map(function (name) { return [str(name), str(name)]; }));
    add(form, select("agent", agents, str(params.get("agent"))), select("project", projects, str(params.get("project"))),
        select("kind", [["session", "Sessions"], ["sub-agent", "Sub-agents"]], str(params.get("kind")) || "session"),
        select("outcome", OUTCOMES, str(params.get("outcome"))));
    ["from", "to"].forEach(function (name) {
      var input = el("input", "ai-select");
      input.type = "date"; input.name = name; input.value = str(params.get(name)); input.setAttribute("aria-label", name === "from" ? "Ended on or after" : "Ended on or before");
      add(form, input);
    });
    form.addEventListener("change", function () {
      var chosen = {};
      Array.prototype.forEach.call(form.elements, function (field) { chosen[field.name] = field.value; });
      location.hash = V.href("history", chosen);
    });
    form.addEventListener("submit", function (event) { event.preventDefault(); });
    return form;
  }
  pages.history = function (params, target, setTitle) {
    setTitle("History", "Agents");
    // Absent filters stay undefined: the client leaves them out, and the engine's defaults (kind "session") apply.
    var filters = { state: "ended", limit: HISTORY_PAGE };
    ["agent", "project", "kind", "outcome"].forEach(function (name) { if (params.get(name)) filters[name] = params.get(name); });
    if (day(params.get("from"), false)) filters.since = day(params.get("from"), false);
    if (day(params.get("to"), true)) filters.until = day(params.get("to"), true);
    var rows = el("div", "ai-body"), more = el("button", "ai-more", "Show older");
    more.type = "button"; more.hidden = true;
    var cursor = null, drawn = false;
    function load() {
      more.disabled = true;
      V.agents().then(function (api) {
        var page = api.sessions.list(Object.assign({}, filters, { cursor: cursor }));
        // The filters' choices come with the first page, as they did (one kind's agents and projects).
        return Promise.all([page, drawn ? null : api.sessions.facets({ kind: filters.kind || "session" })]);
      }).then(function (answers) {
        var page = obj(answers[0]);
        if (!drawn) { drawn = true; target.replaceChildren(historyForm(params, obj(answers[1])), rows, more); }
        list(page.items).forEach(function (raw) {
          var row = V.asRow(obj(raw));
          add(rows, add(V.instanceRow(row, 0), el("div", "ai-last", "Ended " + when(row.ended) + (row.project ? " · " + row.project : ""))));
        });
        if (!rows.childNodes.length) add(rows, el("div", "ai-empty", "No ended instance matches these filters."));
        cursor = page.nextCursor || null;
        more.hidden = !cursor;
        more.disabled = false;
      }).catch(function (error) { failed(target, error); });
    }
    more.addEventListener("click", load);
    load();
  };

  // ---------- the window and the router ----------
  function build() {
    overlay = el("div", "wev-overlay ai-view");
    overlay.hidden = true;
    overlay.setAttribute("role", "dialog");
    overlay.setAttribute("aria-modal", "true");
    overlay.setAttribute("aria-labelledby", "agent-page-title");
    var kicker = el("div", "wev-kicker", "Agents");
    titleNode = el("h2", "", "Agents");
    titleNode.id = "agent-page-title";
    var close = el("button", "wev-close", "✕");
    close.type = "button";
    close.setAttribute("aria-label", "Close");
    close.addEventListener("click", function () { history.replaceState(null, "", location.pathname + location.search); route(); });
    var nav = add(el("nav", "ai-links"), link(V.href("history", {}), "History"), link(V.href("profiles", {}), "Profiles"),
                  link("/docs#agents", "What Blackbox protects"));
    add(overlay, add(el("div", "wev-head"), add(el("div"), kicker, titleNode, nav), close));
    body = el("div", "ai-page");
    add(overlay, body);
    overlay.kicker = kicker;
    document.body.appendChild(overlay);
    document.addEventListener("keydown", function (event) { if (event.key === "Escape" && !overlay.hidden) close.click(); });
  }
  function route() {
    var match = /^#agents\/([a-z-]+)(?:\?(.*))?$/.exec(location.hash || "");
    var page = match && pages[match[1]];
    if (!page) {
      if (overlay && !overlay.hidden) { overlay.hidden = true; document.body.style.overflow = ""; }
      return;
    }
    if (!overlay) build();
    // KI-584: the page says it is loading, under its own name, until its answer is drawn — it was
    // blank (and kept the previous page's title) while the server read it.
    var target = add(el("div"), el("div", "ai-empty", "Loading…"));
    titleNode.textContent = PAGE_NAMES[match[1]] || "Agents";
    overlay.kicker.textContent = "Agents";
    page(new URLSearchParams(match[2] || ""), target, function (heading, kicker) {
      titleNode.textContent = heading;
      overlay.kicker.textContent = kicker || "Agents";
    });
    body.replaceChildren(target);
    overlay.hidden = false;
    overlay.scrollTop = 0;
    document.body.style.overflow = "hidden";
  }
  V.route = route;
  global.addEventListener("hashchange", route);
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", route);
  else route();
})(window);
