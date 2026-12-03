// The page's one announcer: the #toast live region in index.html. A poll
// that says the same thing again is not re-announced; the memory of the
// last text fades after CLEAR_MS, and a user action's result passes
// { force: true } so the same text ("Message sent.") is heard every time.
// Visually hidden (app.css): the screens show their own results.
import { h } from "./dom.js";

export const CLEAR_MS = 1500;

let last = null;
let timer = null;

// announce(text, "assertive") or announce(text, { politeness, force }).
export function announce(text, opts = {}) {
  const o = typeof opts === "string" ? { politeness: opts } : opts || {};
  const s = String(text ?? "");
  if (s === "" || (s === last && !o.force)) return false;
  const d = globalThis.document;
  const el = d && typeof d.getElementById === "function" ? d.getElementById("toast") : null;
  if (!el) return false;
  last = s;
  if (timer !== null) clearTimeout(timer);
  timer = setTimeout(() => {
    last = null;
    timer = null;
  }, CLEAR_MS);
  if (timer && typeof timer.unref === "function") timer.unref();
  el.setAttribute("aria-live", o.politeness === "assertive" ? "assertive" : "polite");
  el.replaceChildren(h("p", {}, s));
  return true;
}
