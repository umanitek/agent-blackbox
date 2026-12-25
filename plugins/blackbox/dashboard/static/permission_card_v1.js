// The sandbox permissions card's data, from the engine's v1 API (engine SDK A2, DEC-302): the card itself
// (`/permission-card.js`) is unchanged and draws what it always drew; only where its data comes from moved. Used by
// File Shield's page and the Security page, so the card moves on both at once.
//
//   const { source } = await import("/permission-card-v1.js");
//   BlackboxPermissionCard.mount({ api: "", getJSON: source.getJSON, post: source.post, hosts: { ... } });
//
// Adapter: the card asks `getJSON(api + "permissions" + query)` and `getJSON(api + "permission-requests")`, and makes
// its changes with `post(name, body)` (File Shield's own names). Here each becomes its v1 call, and each answer is put
// back into the shape the card reads:
// - the catalogue's `*_shown` fields go back into the card's `shown` object, `scope_words` into `scope.words`;
// - an ask's `deny` is File Shield's `keep-blocked` to the card (and to a notification's `#answer=` link);
// - a change answers a Response-like `{ ok, status, json() }`: applied, it answers the card's view again (fresh, every
//   agent); still held, 428 with the approval; refused, the engine's own words.
// A held change is confirmed by the page's approvals dialog (`/approvals.js` wraps fetch): v1 answers 428 with the
// same approval record, the person confirms, and the same request is sent again.
import { engine } from "/v1-client.js";

const HELD = 428;
const toCard = { deny: "keep-blocked" };
const toV1 = { "keep-blocked": "deny" };

function shown(fields) {
  const kept = {};
  Object.keys(fields).forEach((name) => { if (fields[name]) kept[name] = fields[name]; });
  return Object.keys(kept).length ? { shown: kept } : {};
}

/** The v1 catalogue in the shape the card (and the Security page's always-on lists) draws. */
export function cardView(catalogue) {
  return {
    scope: { agent: catalogue.scope_agent, project: catalogue.scope_project, words: catalogue.scope_words },
    sandbox_unavailable: catalogue.sandbox_unavailable, loosening_note: catalogue.loosening_note,
    permissions: catalogue.permissions,
    rules: catalogue.rules.map((row) => ({ permission: row.permission, mode: row.mode, agent: row.agent, project: row.project,
                                           target: row.target, ports: row.ports, ...shown({ project: row.project_shown }) })),
    folders: catalogue.folders.map((row) => ({ path: row.path, access: row.access, agent: row.agent, project: row.project,
                                               ...shown({ path: row.path_shown, project: row.project_shown }) })),
    unread: catalogue.unread,
    open_places: catalogue.open_places.map((row) => ({ path: row.path, ...shown({ path: row.path_shown }) })),
    not_closed: catalogue.not_closed.map((row) => ({ path: row.path, refused: row.refused, ...shown({ path: row.path_shown }) })),
    restart_needed: catalogue.restart_needed, always_on: catalogue.always_on, always_blocked: catalogue.always_blocked,
    never: catalogue.never, not_controllable: catalogue.not_controllable, scope_agents: catalogue.scope_agents,
  };
}

/** The v1 asks in the shape the card draws (File Shield's choice words). */
export function cardAsks(asks, heldBack) {
  return {
    requests: asks.map((ask) => ({ id: ask.id, text: ask.detail, what: ask.what, project_choice: ask.project_choice,
                                   default: toCard[ask.default] || ask.default,
                                   answers: ask.answers.map((each) => ({ choice: toCard[each.choice] || each.choice, label: each.label })) })),
    held_back: heldBack.map((each) => ({ text: each.text })),
  };
}

function scopeOf(url) {
  const query = url.indexOf("?") >= 0 ? new URLSearchParams(url.slice(url.indexOf("?") + 1)) : new URLSearchParams();
  return { agent: query.get("agent") || undefined, project: query.get("project") || undefined };
}

async function getJSON(url) {
  const permissions = engine().permissions;
  if (/permission-requests$/.test(url)) {
    const [asks, held] = await Promise.all([permissions.asks.list(), permissions.asks.heldBack()]);
    return cardAsks(asks.items, held.items);
  }
  return cardView(await permissions.catalogue(scopeOf(url)));
}

/** One of the card's changes, by File Shield's name, as its v1 call. */
function change(name, body) {
  const permissions = engine().permissions;
  switch (name) {
    case "permission-set":
      return permissions.set(body.permission, body.mode, { agents: body.agent ? [body.agent] : [], project: body.project || null });
    case "permission-clear":
      return permissions.clear({ permission: body.permission, agent: body.agent, project: body.project, target: body.target, row: body.row });
    case "folder-clear":
      return permissions.clearFolder({ path: body.path, agent: body.agent, project: body.project, row: body.row });
    case "open-place-accept":
      return permissions.acceptOpenPlace({ path: body.path });
    case "open-place-clear":
      return permissions.clearOpenPlace({ path: body.path, row: body.row });
    case "stop-agent":
      return engine().agents.sessions.stopForRestart(body.instance);
    case "permission-answer":
      return permissions.asks.answer(body.id, toV1[body.choice] || body.choice, { project: body.project === true });
    default:
      return Promise.reject(new Error("not a change the permissions card makes: " + name));
  }
}

function answered(status, body) {
  return { ok: status >= 200 && status < 300, status, json: () => Promise.resolve(body) };
}

async function post(name, body) {
  try {
    const done = await change(name, body);
    if (!done.applied) return answered(HELD, { approval: done.approval });   // still held: the person said no, or not yet
    return answered(200, cardView(await engine().permissions.catalogue({})));
  } catch (error) {
    return answered(error.status || 400, { error: (error && error.message) || "Not changed." });
  }
}

export const source = { getJSON, post };
