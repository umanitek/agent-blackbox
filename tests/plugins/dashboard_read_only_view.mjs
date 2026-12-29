/**
 * Real-browser check of the dashboard in a read-only view (2026-10-15: the demo's read-only view
 * refuses /api/session, and Save said "Network error. Settings not saved.") — the browser half.
 * Refuses /api/session the way such a view does, then opens Settings (the view reads no settings, so Save is off)
 * and presses Engage on a shield banner, and records what each says. Every /api read needs a key (FIX-0919), so whatever
 * serves a read-only view adds the dashboard's viewer key ($BLACKBOX_HOME/dashboard-viewer.key, never
 * the person's own token; DEC-332) to the reads it lets through, never to a change: this script does
 * the same with the viewer key it is given. tests/plugins/test_blackbox_dashboard_browser.py serves
 * the fixture app, runs this script and asserts on the summary.
 *
 *   PW_EXEC=<chromium binary> node tests/plugins/dashboard_read_only_view.mjs <base url> <out dir> <viewer key>
 */
import { chromium } from "playwright";
import { writeFileSync } from "node:fs";

const base = process.argv[2];
const outDir = process.argv[3] || ".";
const viewerKey = process.argv[4] || "";
const browser = await chromium.launch(process.env.PW_EXEC ? { executablePath: process.env.PW_EXEC } : {});
const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
const pageErrors = [];
page.on("pageerror", (err) => pageErrors.push(String(err)));
await page.route("**/api/**", (route) => {
  const request = route.request();
  if (new URL(request.url()).pathname === "/api/session") {
    return route.fulfill({ status: 403, contentType: "application/json", body: JSON.stringify({ error: "read-only demo" }) });
  }
  if (request.method() !== "GET") return route.continue();                    // a change goes as the page sent it
  return route.continue({ headers: { ...request.headers(), "x-blackbox-token": viewerKey } });
});

await page.goto(base + "/", { waitUntil: "domcontentloaded" });
const engage = page.locator('[data-shield-engage="trader"]');
await engage.waitFor({ state: "visible", timeout: 60000 });

// The view reads no settings (security review AS1: /api/settings is not a read it lists), so Settings opens with
// Save off and says why: changes are switched off in this view, never a network error.
await page.click("#settings-open");
await page.waitForFunction(() => /switched off in this view|Could not load|Network error/.test(document.getElementById("set-status")?.textContent || ""),
  null, { timeout: 30000 });
const saveStatus = await page.locator("#set-status").innerText();
const saveOff = await page.locator("#set-save").isDisabled();
await page.click("#set-close");

await engage.click();
await page.waitForFunction(() => /Engage /.test(document.querySelector('[data-shield-engage="trader"]')?.textContent || ""),
  null, { timeout: 30000 });
const engageButton = await engage.innerText();

writeFileSync(`${outDir}/read-only-view-summary.json`, JSON.stringify({ saveStatus, saveOff, engageButton, pageErrors }, null, 1));
await browser.close();
