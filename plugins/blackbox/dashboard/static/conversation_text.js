// The Settings window's conversation-text control (DEC-290, DEC-299): who may read the conversation Blackbox keeps
// around a finding (your messages, the agent's replies and tool output). It reads and writes the ONE switch through
// the page's v1 client — `settings.get` (`conversation_text`, `conversation_text_until`) and
// `settings.update({ conversation_text })` — and keeps no copy of its own.
//
//   const control = await import("/conversation-text.js");
//   await control.mount(document.getElementById("set-conversation-text"), await v1());
//
// A change applies at once (it is not part of the window's Save): a step up is held by the engine, and the page's
// approvals dialog (`/approvals.js`, which wraps fetch) asks the person and sends it again; one still held after that
// is said, never shown as done. The read-only view never sees it: this script is not served to it, and a refused read
// leaves the control hidden and unwired.

/** The three values, in the order they open more. */
export const CHOICES = [
  ["off", "Off"],
  ["this-dashboard", "This dashboard only"],
  ["on", "Any program with Blackbox's owner key, for 24 hours"],
];
const WORDS = "Who may read the conversation Blackbox keeps around a finding (your messages, the agent's replies and " +
  "tool output; known secrets removed). Off by default. Opening it asks for your approval.";
const HELD_WORDS = "Not changed: it waits for your approval.";

function esc(text) {
  return String(text).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

/** The row for *settings* (v1 `Settings`): the three values, the one in force selected, and while "on" lasts, until when. */
export function render(settings) {
  const value = settings && settings.conversation_text || "off";
  const until = value === "on" && settings.conversation_text_until
    ? ` On until ${esc(new Date(settings.conversation_text_until * 1000).toLocaleString())}, then back to what it was.` : "";
  const options = CHOICES.map(([key, label]) =>
    `<option value="${key}"${key === value ? " selected" : ""}>${esc(label)}</option>`).join("");
  return `<div class="set-row"><div class="set-rl"><div class="set-rt">Conversation text</div>` +
    `<div class="set-rh">${esc(WORDS)}${until}</div><div class="set-rh" data-conversation-status></div></div>` +
    `<div class="set-rc"><select id="set-conversation-text-value" aria-label="Who may read conversation text">${options}` +
    `</select></div></div>`;
}

/** Ask the engine for *value*; answers `{ applied, words }` (`words` says a change that still waits for approval). */
export async function change(api, value) {
  const done = await api.settings.update({ conversation_text: value });
  return done && done.applied ? { applied: true, words: "" } : { applied: false, words: HELD_WORDS };
}

/** Draw the control into *host* and wire it, or leave it hidden when the switch can not be read (the read-only view, a
 * refused or failed read). After each change it reads the switch again, so it shows what is in force. */
export async function mount(host, api) {
  let settings;
  try {
    settings = await api.settings.get();
  } catch (_refused) {
    host.hidden = true;
    return;
  }
  host.innerHTML = render(settings);
  host.hidden = false;
  host.querySelector("#set-conversation-text-value").addEventListener("change", async (event) => {
    let told = "";
    try {
      told = (await change(api, event.target.value)).words;
    } catch (failed) {
      told = `Not changed: ${failed && failed.message || "the engine refused it"}.`;
    }
    await mount(host, api);
    const status = host.querySelector("[data-conversation-status]");
    if (status) status.textContent = told;
  });
}
