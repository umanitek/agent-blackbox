/**
 * Real-browser replay of captured shield payloads on the dashboard (LES-002, LES-018) — the browser half.
 *
 * Serves nothing itself: `tests/plugins/test_blackbox_shields_panel.py` runs the real app, and this
 * script answers `GET /api/v1/shields` and `GET /api/v1/shields/<id>/events` from the JSON files it is
 * given — captured in the old `/api/shields` shape and served as v1 pages (`v1Cards`, `v1Events`:
 * shield_id → id, mode.enabled → enabled, ts → at) — everything else is the real app. At desktop
 * (1440) and phone (390) widths it replays:
 *
 *   (each load's first shields list answers no shield: the page asks again until the cards arrive)
 *   engaged  — the captured payload: the card is drawn, its banner exists but stays hidden; a
 *              recent event opens the events window; Settings shows the shield's group, and a
 *              save sends only the "lines" entries the field's pattern accepts;
 *   off      — the same payload with the shield off: the banner shows, the card hides;
 *   sparse   — payloads missing every optional field (and a non-list): nothing throws.
 *
 * It writes one JSON summary per viewport: console errors, page errors, failed requests,
 * horizontal overflow per step, and what each step found on the page.
 *
 *   PW_EXEC=<chromium binary> node tests/plugins/shields_replay.mjs <base url> <cards.json> <events.json> <out dir>
 */
import { chromium } from "playwright";
import { readFileSync, writeFileSync } from "node:fs";

const [base, cardsFile, eventsFile, outDir] = process.argv.slice(2);
const cards = JSON.parse(readFileSync(cardsFile, "utf-8"));
const events = JSON.parse(readFileSync(eventsFile, "utf-8"));
const off = cards.map((card) => ({ ...card, mode: { ...card.mode, enabled: false } }));
// A captured card or event as v1 serves it; a payload that is not a list is served as it is (a page without items).
const v1Card = (card) => { const { shield_id: id, mode, ...rest } = card || {}; return { ...rest, id, enabled: !!(mode && mode.enabled === true) }; };
const v1Step = ({ ts, ...step }) => ({ ...step, at: ts });
const v1Event = ({ ts, sandbox, timeline, ...event }) => ({ ...event, at: ts, timeline: (timeline || []).map(v1Step) });
const v1Cards = (payload) => (Array.isArray(payload) ? { items: payload.map(v1Card), next_cursor: null } : payload);
const v1Events = { items: events.map(v1Event), next_cursor: null };
const SPARSE = [[{}], [{ shield_id: "trader" }], [{ shield_id: "trader", mode: { enabled: true }, sections: [{}, { rows: [{}] }] }], { not: "a list" }];
const viewports = [
  { name: "desktop", width: 1440, height: 900 },
  { name: "phone", width: 390, height: 844 },
];

const launch = process.env.PW_EXEC ? { executablePath: process.env.PW_EXEC } : {};
const browser = await chromium.launch(launch);
const summary = [];
for (const vp of viewports) {
  const context = await browser.newContext({ viewport: { width: vp.width, height: vp.height }, deviceScaleFactor: 1 });
  const page = await context.newPage();
  const consoleErrors = [];
  const pageErrors = [];
  const failedRequests = [];
  page.on("console", (msg) => { if (msg.type() === "error") consoleErrors.push(msg.text().slice(0, 300)); });
  page.on("pageerror", (err) => pageErrors.push(String(err.stack || err).slice(0, 600)));
  page.on("requestfailed", (req) => failedRequests.push(`${req.method()} ${req.url()} — ${req.failure()?.errorText}`));
  page.on("response", (res) => { if (res.status() >= 400) failedRequests.push(`${res.status()} ${res.url()}`); });

  // The first shields list of each page load answers no shield: the page must ask again and draw
  // the cards within seconds, not at its 30 s refresh.
  let served = cards, firstOfLoad = true;
  await page.route(/\/api\/v1\/shields$/, (route) => {
    const body = firstOfLoad ? v1Cards([]) : v1Cards(served);
    firstOfLoad = false;
    return route.fulfill({ contentType: "application/json", body: JSON.stringify(body) });
  });
  await page.route(/\/api\/v1\/shields\/[^/]+\/events$/, (route) => route.fulfill({ contentType: "application/json", body: JSON.stringify(v1Events) }));

  const overflow = (label) => page.evaluate((label) => {
    const doc = document.documentElement;
    return { label, scrollWidth: doc.scrollWidth, clientWidth: doc.clientWidth, horizontalOverflow: doc.scrollWidth > doc.clientWidth };
  }, label);
  const load = async () => {
    firstOfLoad = true;
    await page.goto(base, { waitUntil: "domcontentloaded", timeout: 30000 });
    try { await page.waitForLoadState("networkidle", { timeout: 15000 }); } catch { /* the page polls */ }
    await page.waitForTimeout(1500);
  };
  const shown = (selector) => page.evaluate((selector) => {
    const el = document.querySelector(selector);
    return el ? { present: true, hidden: el.hidden || el.closest("[hidden]") !== null, text: (el.innerText || "").replace(/\s+/g, " ").trim().slice(0, 4000) }
              : { present: false, hidden: true, text: "" };
  }, selector);

  // engaged: the captured payload
  await load();
  const checks = [await overflow("engaged")];
  const found = {
    card: await shown('[data-shield-card="trader"]'),
    banner: await shown('[data-shield-banner="trader"]'),
    cardLogos: await page.locator('[data-shield-card="trader"] img.wl').count(),
  };
  await page.locator('[data-shield-card="trader"] .wp-ev').first().click();
  await page.waitForTimeout(800);
  found.window = await shown(".wev-overlay");
  found.windowStory = await shown(".wev-overlay .wev-story");
  found.windowAsked = await shown(".wev-overlay .wev-asked");
  found.windowFacts = await page.locator(".wev-overlay .wev-facts .k").count();
  found.windowSteps = await page.locator(".wev-overlay .wev-step").count();
  found.injected = await page.evaluate(() => window.__shieldsReplayInjected === true || document.querySelector(".wev-story img, .wev-story script, .wev-asked img") !== null);
  checks.push(await overflow("events-window"));
  await page.keyboard.press("Escape");
  await page.waitForTimeout(300);
  found.windowAfterEscape = await shown(".wev-overlay");
  // The gear sits in the header (folded away on a phone); Settings itself is what is checked here.
  await page.evaluate(() => document.getElementById("settings-open").click());
  await page.waitForTimeout(1200);
  found.settings = await shown('[data-shield-settings="trader"]');
  found.settingsInputs = await page.locator('[data-shield-settings="trader"] input[data-field], [data-shield-settings="trader"] textarea[data-field]').count();
  checks.push(await overflow("settings"));
  // A "lines" field never sends a line its pattern refuses: type one accepted and one refused line,
  // save, and read what the shield's own save (POST /api/v1/shields/trader/settings, sent to the real app) carried.
  // Save sends only a shield the person changed, and the first width's save stands: the phone adds a second address
  // to it (a…a at desktop; a…a and b…b on a phone — one more, so nothing is held).
  const posted = page.waitForRequest((req) => req.method() === "POST" && /\/api\/v1\/shields\/trader\/settings$/.test(req.url()), { timeout: 15000 });
  const linesKey = await page.evaluate((lines) => {
    const box = document.querySelector('[data-shield-settings="trader"] textarea[data-field]');
    box.value = lines + "\nnot-an-address";
    box.dispatchEvent(new Event("input", { bubbles: true }));
    return box.getAttribute("data-field");
  }, ["a"].concat(vp.width > 1000 ? [] : ["b"]).map((digit) => "0x" + digit.repeat(40)).join("\n"));
  found.linesNote = await shown(`[data-shield-settings="trader"] [data-lines-note="${linesKey}"]`);
  await page.evaluate(() => document.getElementById("set-save").click());
  found.linesSent = ((await posted).postDataJSON().values ?? []).find((row) => row.key === linesKey)?.values ?? null;
  await page.waitForTimeout(800);
  await page.evaluate(() => document.getElementById("set-cancel").click());

  // off: the banner shows and the card hides
  served = off;
  await load();
  found.offBanner = await shown('[data-shield-banner="trader"]');
  found.offCard = await shown('[data-shield-card="trader"]');
  checks.push(await overflow("off"));

  // sparse: every optional field missing, and a payload that is not a list
  found.sparse = [];
  for (const payload of SPARSE) {
    served = payload;
    await load();
    found.sparse.push(await page.locator("[data-shield-card]").count());
    checks.push(await overflow("sparse"));
  }
  summary.push({ viewport: vp, consoleErrors, pageErrors, failedRequests, checks, found });
  await context.close();
}
await browser.close();
writeFileSync(`${outDir}/shields-replay-summary.json`, JSON.stringify(summary, null, 2));
