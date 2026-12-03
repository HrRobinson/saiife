// Small shared accessibility helpers. No timers, no network.
import { h } from "./dom.js";
import { visible, spaced, grouped } from "./format.js";
import { t } from "./i18n.js";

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
// -> whether it wrote.
export function setText(el, text) {
  const s = String(text);
  if (lastText.get(el) === s) return false;
  lastText.set(el, s);
  el.replaceChildren(s);
  return true;
}

// A short code: grouped digits for the eye ("042 917", hidden from screen
// readers) and a visually hidden copy as single digits ("0 4 2 9 1 7")
// that a screen reader reads digit by digit. The digits are the code's
// own; a code that is not all digits is shown once, as it came.
export function codeNode(code, attrs = {}) {
  const v = visible(code);
  if (!/^[0-9]+$/.test(v)) return h("span", { ...attrs, class: "code" }, v);
  return h(
    "span",
    { ...attrs, class: "code" },
    h("span", { "aria-hidden": "true" }, grouped(code)),
    h("span", { class: "sr-only" }, spaced(code)),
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
