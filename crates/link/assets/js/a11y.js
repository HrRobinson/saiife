// Small shared accessibility helpers. No timers, no network.
import { h } from "./dom.js";
import { visible, spaced, grouped } from "./format.js";
import { t, tn, locale, reason } from "./i18n.js";
import { SOURCE } from "./i18n/locales.js";

const pressed = new WeakMap();
const lastText = new WeakMap();

// A toggle that stops a screen's automatic updates (WCAG 2.2.2). Its name
// stays the same; aria-pressed says whether updates are paused.
// `onChange(paused)` runs after each press.
export function pauseControl(label = t("common.pauseUpdates"), onChange = () => {}) {
  const b = h("button", { type: "button", class: "pause", "aria-pressed": "false" }, label);
  pressed.set(b, false);
  b.addEventListener("click", () => {
    const now = !pressed.get(b);
    pressed.set(b, now);
    b.setAttribute("aria-pressed", String(now));
    onChange(now);
  });
  return b;
}

export function isPaused(b) {
  return pressed.get(b) === true;
}

// Write `text` into `el` only when it differs from what this wrote last, so
// a live region is not re-announced by a poll that changed nothing.
// `nodes` (an array or a fragment): what to write instead of the plain
// text, when `text` changed (an errorNode line). -> whether it wrote.
export function setText(el, text, nodes) {
  const s = String(text);
  if (lastText.get(el) === s) return false;
  lastText.set(el, s);
  if (nodes === undefined) el.replaceChildren(s);
  else if (Array.isArray(nodes)) el.replaceChildren(...nodes);
  else el.replaceChildren(nodes);
  return true;
}

// A refusal as children for h(): the catalog sentence (i18n.reason) and,
// when the daemon said more, its own words as they came (escaped), marked
// lang="en" outside the source locale. In the source locale: the same
// single text as before.
export function errorNode(a, fallback) {
  const r = reason(a, fallback);
  const out = [];
  if (r.key !== null) out.push(t(r.key));
  if (r.detail !== null) {
    const v = visible(r.detail);
    if (locale() === SOURCE) out.push(v);
    else {
      if (out.length) out.push(" ");
      out.push(h("span", { lang: SOURCE }, v));
    }
  }
  return out;
}

// Message `key` with its "{why}" the refusal `a` (errorNode): one text
// when it is plain, else text nodes around a span.
export function withReason(key, a, fallback) {
  const parts = errorNode(a, fallback);
  if (parts.every((p) => typeof p === "string")) return [t(key, { why: parts.join("") })];
  return tn(key, { why: h("span", {}, ...parts) });
}

// Actions in flight (a send, a touch): the router does not show the
// screen again for a new locale while one runs (its outcome would be lost).
let active = 0;
export async function busyWhile(fn) {
  active++;
  try {
    return await fn();
  } finally {
    active--;
  }
}

export function isBusy() {
  return active > 0;
}

// A short code: grouped digits for the eye ("042 917", hidden from screen
// readers) and a visually hidden copy as single digits ("0 4 2 9 1 7")
// that a screen reader reads digit by digit. The digits are the code's
// own; a code already grouped ("042 917", as the pair screen gets it) is
// the same digits. A code that is not digits is shown once, as it came.
export function codeNode(code, attrs = {}) {
  const v = visible(code);
  const digits = /^[0-9]{3}( [0-9]{3})*$/.test(v) ? v.replaceAll(" ", "") : v;
  if (!/^[0-9]+$/.test(digits)) return h("span", { ...attrs, class: "code" }, v);
  return h(
    "span",
    { ...attrs, class: "code" },
    h("span", { "aria-hidden": "true" }, grouped(digits)),
    h("span", { class: "sr-only" }, spaced(digits)),
  );
}

// Move focus to `el` (a result line or a heading), making it focusable
// first, so the next Tab goes on from what just happened.
export function focusOn(el) {
  if (!el || typeof el.focus !== "function") return;
  if (typeof el.getAttribute !== "function" || el.getAttribute("tabindex") === null) el.setAttribute("tabindex", "-1");
  el.focus();
}

// The first heading of a prompt section (touchprompt.js puts it first).
export function focusHeading(section) {
  const head = section && section.children ? section.children[0] : null;
  if (head && typeof head.focus === "function") focusOn(head);
}

// Put a result in `out`. After a touch prompt had focus (it is gone now),
// focus moves to the result: a prompt section's heading, else the line.
export function showResult(out, node, moveFocus) {
  out.replaceChildren(node);
  if (!moveFocus) return;
  if (node && node.tag === undefined && node.tagName === undefined) return;
  const first = node && node.children ? node.children[0] : null;
  const isSection = (node.tagName || node.tag || "").toLowerCase() === "section";
  if (isSection && first) focusOn(first);
  else focusOn(node);
}
