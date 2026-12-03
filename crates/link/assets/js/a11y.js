// Small shared accessibility helpers. No timers, no network.
import { h } from "./dom.js";

const pressed = new WeakMap();
const lastText = new WeakMap();

// A toggle that stops a screen's automatic updates (WCAG 2.2.2). Its name
// stays the same; aria-pressed says whether updates are paused.
// `onChange(paused)` runs after each press.
export function pauseControl(label = "Pause updates", onChange = () => {}) {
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
