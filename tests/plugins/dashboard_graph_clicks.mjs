/**
 * Every graph bubble opens something — the browser half of
 * `tests/plugins/test_blackbox_dashboard_graph_clicks.py`.
 *
 * For each tier named on the command line, switches to that graph tab, waits for the force layout to come to rest,
 * then finds the bubbles the way a person does: points at each one and reads the hover card. It clicks each bubble
 * it found (closing any open window in between) and records whether the detail window opened and with which title.
 *
 * WHERE the bubbles are: an init script wraps `window.ForceGraph` as the page's own bundle defines it, so the
 * instance the page builds (`ForceGraph()(el)`) is kept as `window.__graphClicksGraph` — the test's handle only; the
 * page is not changed. Its nodes and `graph2ScreenCoords` give each bubble's point on screen, and the hover card at
 * that point still says what a person would see there. WHY not a sweep of the whole canvas (the old way): one mouse
 * move and one page round-trip per 9 px took about 300 s per run, past the test runner's cap, so the file was killed
 * instead of passing or failing.
 *
 * Every wait is on an event (the layout at rest, the hover card shown, the window open or closed), each bounded.
 *
 *   PW_EXEC=<chromium> node tests/plugins/dashboard_graph_clicks.mjs <base url> <out.json> local community
 */
import { chromium } from "playwright";
import { writeFileSync } from "node:fs";

const [base, out, ...tiers] = process.argv.slice(2);
//: How long the force layout may take to come to rest, a hover card to show, and a window to open or close.
const SETTLE_MS = 30_000;
const CARD_MS = 2_000;
const WINDOW_MS = 10_000;   // a detail window can open seconds after its click on a busy machine
//: A bubble at rest moves less than this (screen pixels) from one frame to the next, on each axis.
const AT_REST = 0.5;
//: Frames in a row the bubbles must stay put to count as at rest.
const STILL_FRAMES = 15;
//: How far past a bubble's centre (pixels, away from its nearest neighbour) it is tried when the centre shows another.
const NUDGES = [3, 6, 9, 12];
//: How many times a tab is swept for its bubbles before the test takes what it found.
const SWEEPS = 3;
//: A sweep stops when this many bubbles in a row show no hover card at all (a page whose cards never show).
const SILENT_BUBBLES = 4;

const launch = process.env.PW_EXEC ? { executablePath: process.env.PW_EXEC } : {};
const browser = await chromium.launch(launch);
const page = await browser.newPage({ viewport: { width: 1440, height: 1800 }, deviceScaleFactor: 1 });
page.setDefaultTimeout(15_000);
const pageErrors = [];
page.on("pageerror", (e) => pageErrors.push(String(e)));
await page.addInitScript(() => {
  let wrapped;
  Object.defineProperty(window, "ForceGraph", {
    configurable: true,
    get: () => wrapped,
    set: (factory) => {
      wrapped = (...options) => {
        const component = factory(...options);
        return (element) => (window.__graphClicksGraph = component(element));
      };
    },
  });
});
await page.goto(base, { waitUntil: "load" });

/** The canvas centred in the viewport, and its box (viewport coordinates, as the mouse uses them). WHY every time
 * before measuring: the canvas is scrolled into view before the tab's data comes, and what the page draws above it
 * then can push it below the viewport, where the mouse can not reach a bubble. */
const framed = async (canvas) => {
  await canvas.evaluate((element) => element.scrollIntoView({ block: "center", inline: "center" }));
  return canvas.boundingBox();
};

const hoverCard = () => page.evaluate(() => {
  const tip = document.querySelector(".graph-tip");
  return tip && tip.offsetParent ? tip.innerText.replace(/\n/g, " | ") : "";
});

/** Each drawn bubble's id, the names its hover card may open with, and the points to try it at (viewport coordinates,
 * inside both the canvas and the viewport): its centre, then a few pixels at a time AWAY from its nearest neighbour.
 * WHY: a threat bubble sits beside its larger type bubble, and pointing at its centre can pick the type instead. */
const bubbles = (box) => page.evaluate(({ box, nudges }) => {
  const graph = window.__graphClicksGraph;
  const canvas = document.querySelector("canvas");
  const rect = canvas.getBoundingClientRect();
  const inside = (p) => p.x > Math.max(box.x, 0) + 4 && p.x < Math.min(box.x + box.width, innerWidth) - 4
    && p.y > Math.max(box.y, 0) + 4 && p.y < Math.min(box.y + box.height, innerHeight) - 4;
  const screen = graph.graphData().nodes.map((node) => {
    const at = graph.graph2ScreenCoords(node.x, node.y);
    return { id: String(node.id), names: [node.label, node.name].filter(Boolean).map((n) => String(n).trim()),
             x: box.x + at.x * (box.width / rect.width), y: box.y + at.y * (box.height / rect.height) };
  });
  return screen.map((bubble) => {
    const others = screen.filter((other) => other !== bubble);
    const near = others.reduce((best, o) => (!best || Math.hypot(o.x - bubble.x, o.y - bubble.y)
      < Math.hypot(best.x - bubble.x, best.y - bubble.y) ? o : best), null);
    const away = near ? Math.hypot(bubble.x - near.x, bubble.y - near.y) || 1 : 1;
    const ux = near ? (bubble.x - near.x) / away : 0, uy = near ? (bubble.y - near.y) / away : 0;
    const points = [0, ...nudges].map((d) => ({ x: bubble.x + ux * d, y: bubble.y + uy * d })).filter(inside);
    return { id: bubble.id, names: bubble.names, points };
  }).filter((bubble) => bubble.points.length > 0);
}, { box, nudges: NUDGES });

/** The tab's graph is drawn — not the tab before's (*before*), more than its centre bubble (the tab's data comes on the page's poll, after the centre
 * is drawn) — and the same bubbles stayed where they are for :data:`STILL_FRAMES` frames in a row (the engine may stop
 * on a cooldown with some speed left, so where the bubbles ARE is the test, not their speed). */
const settled = (before = "") => page.evaluate(() => { window.__graphClicksLast = null; window.__graphClicksStill = 0; })
  .then(() => page.waitForFunction(({ rest, frames, before }) => {
    const graph = window.__graphClicksGraph;
    const nodes = graph ? graph.graphData().nodes : [];
    // Where each bubble is ON SCREEN: the page zooms to fit after the layout stops, which moves every bubble on
    // screen while its graph position stays put.
    const now = nodes.map((n) => { const at = graph.graph2ScreenCoords(n.x, n.y); return [String(n.id), at.x, at.y]; });
    const last = window.__graphClicksLast;
    window.__graphClicksLast = now;
    const fresh = !before || now.map(([id]) => id).sort().join("\n") !== before;
    const same = fresh && nodes.length > 1 && last !== null && last.length === now.length
      && now.every(([id, x, y], i) => Number.isFinite(x) && Number.isFinite(y) && id === last[i][0]
        && Math.abs(x - last[i][1]) < rest && Math.abs(y - last[i][2]) < rest);
    window.__graphClicksStill = same ? window.__graphClicksStill + 1 : 0;
    return window.__graphClicksStill >= frames;
  }, { rest: AT_REST, frames: STILL_FRAMES, before }, { timeout: SETTLE_MS, polling: "raf" }));

/** The bubbles' ids now, as one text ({@link settled}'s *before*: the tab switched from). */
const drawnIds = () => page.evaluate(() => window.__graphClicksGraph
  ? window.__graphClicksGraph.graphData().nodes.map((n) => String(n.id)).sort().join("\n") : "");

const cardAt = async (point) => {
  await page.mouse.move(point.x, point.y);
  try {
    await page.waitForFunction(() => {
      const tip = document.querySelector(".graph-tip");
      return !!(tip && tip.offsetParent && tip.innerText.trim());
    }, null, { timeout: CARD_MS, polling: "raf" });
  } catch {
    return "";                                          // nothing shows here (a bubble under another one)
  }
  return hoverCard();
};

const isOpen = () => page.locator("#threat-modal.open").count().then((n) => n > 0);

/** Close the detail window: Escape, as a person would, then its own close button if it is still open. */
const closeWindow = async () => {
  for (const close of [() => page.keyboard.press("Escape"), () => page.locator("#tm-close").click({ timeout: WINDOW_MS })]) {
    if (!(await isOpen())) return;
    await close();
    const shut = await page.waitForFunction(() => !document.querySelector("#threat-modal.open"), null,
                                            { timeout: WINDOW_MS }).then(() => true, () => false);
    if (shut) return;
  }
  throw new Error("the detail window does not close");
};

/** The bubble's own card where it is now, found as {@link bubbles} tries it; the point, or null. */
const pointOf = async (canvas, id, names) => {
  const now = (await bubbles(await framed(canvas))).find((b) => b.id === id);
  for (const point of now ? now.points : []) {
    const card = await cardAt(point);
    if (card && names.includes(card.split(" | ")[0].trim())) return point;
  }
  return null;
};

/** Click bubble *id* and say whether its detail window opened. WHY again once: the page's poll can re-feed the graph
 * between finding a bubble and clicking it, and the layout then moves it; each try waits for rest and points at the
 * bubble until its own card shows first, so a bubble that really opens nothing still fails both. */
const clickOpens = async (canvas, id, names) => {
  for (let attempt = 0; attempt < 2; attempt += 1) {
    await closeWindow();
    await settled();
    const point = await pointOf(canvas, id, names);
    if (!point) continue;
    await page.mouse.click(point.x, point.y);
    if (await page.locator("#threat-modal.open").waitFor({ timeout: WINDOW_MS }).then(() => true, () => false)) return true;
  }
  return false;
};

/** Each bubble's own card on the tab now: card text → its id and names. */
const sweep = async (canvas) => {
  const found = {};
  const drawn = await bubbles(await framed(canvas));
  let silent = 0;   // bubbles in a row where no card showed at any point
  for (const bubble of drawn) {
    let anyCard = false;
    for (const point of bubble.points) {
      const card = await cardAt(point);
      anyCard = anyCard || !!card;
      if (card && bubble.names.includes(card.split(" | ")[0].trim())) {   // this bubble's own card (its name opens it)
        if (!found[card]) found[card] = { id: bubble.id, names: bubble.names };
        break;
      }
    }
    silent = anyCard ? 0 : silent + 1;
    // WHY stop: with no card ever showing, every point of every bubble waits CARD_MS, over every sweep and tab — past
    // the budget, so the file would end killed with no report instead of failing with a reason (review, 2026-12-23).
    if (silent >= SILENT_BUBBLES && Object.keys(found).length === 0) return { found, drawn: drawn.length, silent: true };
  }
  return { found, drawn: drawn.length, silent: false };
};

const kindOf = (card) => /click for details/.test(card) ? "type" : /^(Local|Community|Verifiable)\b/.test(card) ? "centre" : "threat";

/** Switch to *tier*'s tab: close any window first (a click's window can open late and cover the tabs). */
const openTab = async (tier) => {
  for (let attempt = 0; attempt < 2; attempt += 1) {
    await closeWindow();
    if (await page.locator("#tab-" + tier).click({ timeout: WINDOW_MS }).then(() => true, () => false)) return;
  }
  throw new Error(`the ${tier} tab can not be opened`);
};

const result = { pageErrors, tiers: {} };
for (const tier of tiers) {
  // ONE graph is re-fed on a tab switch: the tab's own graph is the one whose bubbles differ from the tab before.
  const before = Object.keys(result.tiers).length ? await drawnIds() : "";
  await openTab(tier);
  const canvas = page.locator("canvas").first();
  await canvas.scrollIntoViewIfNeeded();
  // WHY up to SWEEPS times: the page's poll can re-feed the graph while it is swept, and the sweep then finds only
  // some bubbles. Only the FINDING is tried again; every bubble found must still open its window below.
  let seen = { found: {}, drawn: 0 };
  for (let sweepNumber = 0; sweepNumber < SWEEPS; sweepNumber += 1) {
    await settled(before);
    seen = await sweep(canvas);
    if (seen.silent) {
      throw new Error(`found no bubbles on the ${tier} tab: it drew ${seen.drawn}, and none of the first ${SILENT_BUBBLES} `
                      + "showed a hover card where the graph says it is");
    }
    const kinds = new Set(Object.keys(seen.found).map(kindOf));
    if (kinds.has("type") && kinds.has("threat")) break;
  }
  const clicks = [];
  for (const [card, { id, names }] of Object.entries(seen.found)) {
    const kind = kindOf(card);
    if (kind === "centre") continue;                    // the centre only reframes the graph
    const opened = await clickOpens(canvas, id, names);
    const title = opened ? await page.locator("#tm-title").innerText() : "";
    const rows = opened ? await page.locator("#tm-body [data-local-idx]").count() : 0;
    clicks.push({ card: card.slice(0, 80), kind, opened, title, rows });
  }
  await closeWindow();
  result.tiers[tier] = clicks;
  result.seen = { ...(result.seen || {}), [tier]: { bubbles: seen.drawn, cards: Object.keys(seen.found).length } };
}
writeFileSync(out, JSON.stringify(result, null, 1));
await browser.close();
