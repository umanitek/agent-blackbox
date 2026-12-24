// The dashboard page's way to the engine's v1 API (engine SDK M2, DEC-283): the TypeScript client's Node-free core
// (`/sdk/core/core.js`, served by the engine itself) over the browser's own fetch.
//
//   import { engine } from "/v1-client.js";
//   const page = await engine().findings.recent({ limit: 20 });
//
// WHY the page derives the bearer itself: on v1 the raw change token is not a credential; every owner program shows
// the bearer HMAC-SHA256(token, "blackbox-bearer/v1") instead. The page already holds the token (`/api/session`,
// behind the paired browser's cookie, FIX-0938) for every change it makes today, so deriving the bearer gives it
// nothing new. The engine served this page, so its origin IS the engine: no identity proof is needed here (the
// connection rule's proof is for programs that find the engine by its port). The browser boundary still checks
// Host and Origin on /api/v1; nothing here enables CORS.
//
// The read-only view (DEC-332): a proxy that shows this page to people who are not the person refuses /api/session
// and adds its own viewer key to the reads it lets through. A refused /api/session (an answer that is not OK) is that
// view: the request goes WITHOUT a token, for the proxy to add its key — never a failure. Its writes are refused, and
// such an error carries `readOnly` (the page then says changes are switched off in this view).
import { Agents, Approvals, Findings, Jobs, OwnerThreats, Permissions, Protection, Settings, Shields, fromAnswer, HELD }
  from "/sdk/core/core.js";

const BEARER_CONTEXT = "blackbox-bearer/v1";
let bearerPromise = null;

function hex(buffer) {
  return Array.from(new Uint8Array(buffer), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function bearerFrom(token) {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", encoder.encode(token), { name: "HMAC", hash: "SHA-256" }, false,
                                            ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", key, encoder.encode(BEARER_CONTEXT)));
}

/** The owner's bearer, or "" in the read-only view (/api/session refused: send no token, the view's proxy adds its
 * key). "" is never kept: the next request asks again (a dashboard that refused while it restarted answers later). */
function bearer() {
  if (!bearerPromise) {
    bearerPromise = fetch("/api/session", { credentials: "same-origin", headers: { Accept: "application/json" } })
      .then((answer) => {
        if (!answer.ok) { bearerPromise = null; return ""; }
        return answer.json().then((session) => (session && session.token ? bearerFrom(session.token)
                                                                          : Promise.reject(new Error("no session"))));
      })
      .catch((error) => { bearerPromise = null; throw error; });   // asked again next time (a browser paired later)
  }
  return bearerPromise;
}

/** Whether *error* is the read-only view refusing a change: the engine's `read_only_view`, or a change sent with no
 * token because the view refused /api/session (its proxy adds its key to reads only, so the engine answers 401). */
function readOnlyRefusal(error, method, token) {
  return error.code === "read_only_view" || (!token && method !== "GET" && error.code === "not_authorized");
}

/** How long a request may run: a long-poll is given the seconds it asked the engine to wait and a margin, any other
 * PLAIN_TIMEOUT_MS. WHY: the agents screen's live view waits up to 25 s for the next change, and a flat 10 s cut it off
 * as a failure on every quiet poll. */
const PLAIN_TIMEOUT_MS = 10000;
const WAIT_MARGIN_MS = 10000;
/** The longest the engine holds a long-poll (engine.instances.MAX_WAIT_SECONDS): a longer wait is never armed. */
const MAX_WAIT_SECONDS = 25;
function timeoutFor(query) {
  const wait = Math.min(Number(query && query.wait), MAX_WAIT_SECONDS);
  return wait > 0 ? wait * 1000 + WAIT_MARGIN_MS : PLAIN_TIMEOUT_MS;
}

/** The Requester the core namespaces call: same origin, the bearer, the error envelope as the client's errors. */
export const requester = {
  async request(method, path, options = {}) {
    const query = options.query && Object.keys(options.query).length ? "?" + new URLSearchParams(options.query) : "";
    const token = await bearer();
    const headers = token ? { Accept: "application/json", "X-Blackbox-Token": token } : { Accept: "application/json" };
    if (options.body !== undefined) headers["content-type"] = "application/json";
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), options.timeoutMs || timeoutFor(options.query));
    try {
      const answer = await fetch(path + query, { method, headers, credentials: "same-origin", signal: controller.signal,
                                                 body: options.body === undefined ? undefined : JSON.stringify(options.body) });
      const text = await answer.text();
      const body = text ? JSON.parse(text) : null;
      const requestId = answer.headers.get("X-Request-Id") || "";
      if (answer.status >= 300 && answer.status !== HELD) {
        const error = fromAnswer(answer.status, body, location.origin, requestId);
        if (readOnlyRefusal(error, method, token)) error.readOnly = true;
        throw error;
      }
      return { status: answer.status, body, requestId };
    } finally {
      clearTimeout(timer);
    }
  },
};

let namespaces = null;

/** The engine's v1 namespaces for this page (one set, built once). */
export function engine() {
  if (!namespaces) {
    namespaces = {
      findings: new Findings(requester), approvals: new Approvals(requester), agents: new Agents(requester),
      shields: new Shields(requester), threats: new OwnerThreats(requester), permissions: new Permissions(requester),
      personStop: new Protection(requester), settings: new Settings(requester), jobs: new Jobs(requester),
    };
  }
  return namespaces;
}
