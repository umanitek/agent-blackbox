/*
 * Blackbox dashboard: pair this browser before it may see or change anything (dashboard/session_gate).
 * Loaded first by every page. /api/session gives the session token only to a browser the person
 * paired with their password; an unpaired one is shown this card. Every request the page makes to its
 * own /api carries that token, reads as well as changes (FIX-0919: a read without it is refused).
 * All text is set with textContent.
 */
(() => {
  "use strict";
  const realFetch = window.fetch.bind(window);
  let session = null;   // one ask of /api/session, shared by the pairing check and every request
  function askSession() {
    session = realFetch("/api/session", { cache: "no-store" }).then((r) => r.json()).catch(() => ({ token: "" }));
    return session;
  }
  const sessionNow = () => session || askSession();
  function ownApi(input) {
    const url = new URL(typeof input === "string" || input instanceof URL ? String(input) : input.url, location.href);
    return url.origin === location.origin && url.pathname.startsWith("/api/") && url.pathname !== "/api/session";
  }
  async function withToken(input, init) {
    const options = Object.assign({}, init || {});
    const headers = new Headers(options.headers || (input instanceof Request ? input.headers : undefined));
    if (!headers.has("X-Blackbox-Token")) headers.set("X-Blackbox-Token", (await sessionNow()).token || "");
    options.headers = headers;
    return realFetch(input, options);
  }
  window.fetch = async (input, init) => {
    if (!ownApi(input)) return realFetch(input, init);
    const answer = await withToken(input, init);
    const method = String((init && init.method) || (input instanceof Request ? input.method : "GET")).toUpperCase();
    if (answer.status !== 403 || method !== "GET") return answer;
    askSession();                            // the dashboard restarted (a new token): ask once more, then retry
    return withToken(input, init);
  };
  const post = (path, body) => realFetch(path, { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}), cache: "no-store" });
  async function needsPairing() {
    const s = await sessionNow();
    return !s.token && s.pair === "needed";
  }
  function card() {
    const shade = document.createElement("div");
    shade.setAttribute("role", "dialog");
    shade.style.cssText = "position:fixed;inset:0;background:rgba(0,0,0,.6);display:flex;align-items:center;justify-content:center;z-index:100000;padding:16px";
    const box = document.createElement("div");
    box.style.cssText = "max-width:460px;width:100%;background:#16181d;color:#eee;border:1px solid #333;border-radius:12px;padding:20px;font:14px/1.45 system-ui,sans-serif";
    const title = document.createElement("h3");
    title.textContent = "Pair this browser with Blackbox";
    const text = document.createElement("p");
    text.textContent = "Only a browser you pair can see what Blackbox recorded or change its settings, so a program on this computer can not. Pair it once with your password.";
    const code = document.createElement("p");
    code.style.cssText = "font-family:ui-monospace,monospace";
    const status = document.createElement("p");
    status.setAttribute("aria-live", "polite");
    const button = document.createElement("button");
    button.textContent = "Pair with your password";
    box.append(title, text, code, status, button);
    shade.append(box);
    document.body.append(shade);
    button.addEventListener("click", async () => {
      button.disabled = true;
      const started = await post("/api/browser-pair");
      const held = await started.json();
      if (!started.ok) { status.textContent = held.error || "Blackbox did not start a pairing."; button.disabled = false; return; }
      code.textContent = "Code: " + held.code + " for " + held.asker + " (the password dialog names the same browser and code)";
      status.textContent = "Waiting for your password…";
      const answer = await post("/api/browser-pair/confirm", { id: held.id });
      if (answer.ok) { location.reload(); return; }
      status.textContent = "Not confirmed here. You can also run `blackbox approve` in a terminal: this page goes on as soon as you do.";
      const timer = setInterval(async () => {
        if ((await post("/api/browser-pair/claim", { id: held.id })).ok) { clearInterval(timer); location.reload(); }
      }, 2000);
    });
  }
  needsPairing().then((needed) => { if (needed) (document.body ? card() : addEventListener("DOMContentLoaded", card)); });
})();
