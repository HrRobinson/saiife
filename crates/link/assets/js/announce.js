// The page's one announcer: the #toast live region in index.html. A screen
// reader hears a text once; the same text again (a poll that changed
// nothing) is not written. Visually hidden (app.css): the screens show
// their own results.
import { h } from "./dom.js";

let last = null;

export function announce(text, politeness = "polite") {
  const s = String(text ?? "");
  if (s === "" || s === last) return false;
  const d = globalThis.document;
  const el = d && typeof d.getElementById === "function" ? d.getElementById("toast") : null;
  if (!el) return false;
  last = s;
  el.setAttribute("aria-live", politeness === "assertive" ? "assertive" : "polite");
  el.replaceChildren(h("p", {}, s));
  return true;
}
