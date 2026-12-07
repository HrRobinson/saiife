// The one way to build elements. Strings become text nodes, never markup.
// The document is read lazily so a test can supply a fake one.

const PLAIN = new Set([
  "class", "id", "type", "name", "value", "placeholder", "for", "role",
  "disabled", "rows", "maxlength", "href", "title", "lang", "tabindex",
  // Covered by the aria-* rule too; listed so the allowlist says what the
  // screens rely on.
  "aria-current", "aria-invalid", "aria-describedby", "aria-pressed", "aria-busy",
]);
const PREFIXED = /^(aria|data)-[a-z0-9-]+$/;
const EVENT = /^[a-z]+$/;

function doc() {
  return globalThis.document;
}

function allowed(name) {
  return PLAIN.has(name) || PREFIXED.test(name);
}

export function h(tag, attrs = {}, ...children) {
  const d = doc();
  const el = d.createElement(tag);
  for (const [name, value] of Object.entries(attrs || {})) {
    if (name === "on") {
      for (const [ev, fn] of Object.entries(value)) {
        if (!EVENT.test(ev) || typeof fn !== "function") {
          throw new Error(`listener for ${ev} must be a function`);
        }
        el.addEventListener(ev, fn);
      }
      continue;
    }
    if (!allowed(name)) {
      throw new Error(`attribute ${name} is not allowed`);
    }
    if (name === "href" && !(typeof value === "string" && value.startsWith("#/"))) {
      throw new Error("href must start with #/");
    }
    if (value === false || value === null || value === undefined) continue;
    el.setAttribute(name, value === true ? "" : String(value));
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(typeof c === "object" ? c : d.createTextNode(String(c)));
  }
  return el;
}

export function clear(el) {
  el.replaceChildren();
}

export const APP_TITLE = "saiife Workspace";

// Put a screen in the page. `title`: the screen's name for the tab
// ("<title> · saiife Workspace"). `focus`: move focus to the screen's h1,
// so a keyboard or screen reader user starts at the new screen.
export function mount(view, { title, focus = false } = {}) {
  const d = doc();
  const root = d.getElementById("view");
  root.replaceChildren(view);
  // The language the screen was rendered in (i18n.js keeps <html lang> on
  // the active locale): a screen not rendered again after a locale change
  // stays marked with its own (WCAG 3.1.2).
  const lang = d.documentElement && d.documentElement.lang;
  if (lang && typeof root.setAttribute === "function") root.setAttribute("lang", lang);
  if (typeof title === "string" && title !== "") d.title = `${title} · ${APP_TITLE}`;
  if (!focus || !view || typeof view.querySelector !== "function") return;
  const h1 = view.querySelector("h1");
  if (!h1) return;
  h1.setAttribute("tabindex", "-1");
  h1.focus();
}
