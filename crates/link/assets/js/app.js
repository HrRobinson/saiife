// Hash router. An unpaired browser always lands on #/pair.
import { mount, h, APP_TITLE } from "./dom.js";
import { loadDevice } from "./keystore.js";
import { render as overview } from "./views/overview.js";
import { render as review } from "./views/review.js";
import { render as steer } from "./views/steer.js";
import { render as inbox } from "./views/inbox.js";
import { render as spawn } from "./views/spawn.js";
import { render as pair } from "./views/pair.js";
import { t, initLocale, languagePicker, LOCALE_EVENT } from "./i18n.js";
import { isBusy } from "./a11y.js";

const BOX_ID = /^[a-z0-9][a-z0-9-]{0,39}$/;

// Unpaired unless the keystore holds a device record (loadDevice never throws).
export async function paired() {
  return (await loadDevice()) !== null;
}

// Maps a hash to a route; unknown hashes and bad box ids become the overview.
export function parse(hash) {
  const parts = String(hash || "").replace(/^#\/?/, "").split("/");
  const [head, id, sub] = parts;
  if (head === "" || head === "overview") return { name: "overview", render: overview };
  if (head === "inbox" && parts.length === 1) return { name: "inbox", render: inbox };
  if (head === "spawn" && parts.length === 1) return { name: "spawn", render: spawn };
  if (head === "pair" && parts.length === 1) return { name: "pair", render: pair };
  if (head === "box" && id !== undefined && BOX_ID.test(id)) {
    if (parts.length === 2) return { name: "review", id, render: review };
    if (parts.length === 3 && sub === "steer") return { name: "steer", id, render: steer };
  }
  return { name: "overview", render: overview };
}

// The tab title of a route (WS-A11Y-7); ids are checked by parse().
const TITLES = { overview: "nav.titleOverview", inbox: "nav.titleInbox", spawn: "nav.titleSpawn", pair: "nav.titlePair" };
export function titleFor(r) {
  if (r.name === "review") return t("nav.titleReview", { id: r.id });
  if (r.name === "steer") return t("nav.titleSteer", { id: r.id });
  return t(Object.hasOwn(TITLES, r.name) ? TITLES[r.name] : "nav.titleOverview");
}

// The page chrome in index.html (nav names, its label) in the active
// locale, and the language picker once.
const NAV = { "#/overview": "nav.overview", "#/inbox": "nav.inbox", "#/spawn": "nav.spawn" };
function chrome(d = globalThis.document) {
  const nav = d.querySelector("nav");
  if (!nav) return;
  nav.setAttribute("aria-label", t("nav.label"));
  for (const a of nav.querySelectorAll("a")) {
    const k = NAV[a.getAttribute("href")];
    if (k) a.textContent = t(k);
  }
  if (!nav.querySelector("select")) nav.append(languagePicker({ id: "language" }));
}

// aria-current="page" on the nav link of the screen shown, if it has one.
function markNav(name, d = globalThis.document) {
  for (const a of d.querySelectorAll("nav a")) {
    if (a.getAttribute("href") === `#/${name}`) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
}

let latest = 0;
// The first screen keeps the browser's own focus; later ones move it to
// the new screen's h1.
let first = true;
// A re-render for a new locale keeps focus where it is (the picker).
let keepFocus = false;
// The route shown last; a pairing in progress (it holds an unsaved key in
// memory) is not re-rendered for a new locale.
let shown = null;
// The "#pair=" fragment taken at boot, before the locale is read.
let pending = null;

// A pairing link "#pair=<offer>": the secret leaves the address bar and
// this history entry at once (replaceState fires no hashchange), before any
// await; the pair view gets it in memory. -> the hash | null.
export function takeFragment(loc = globalThis.location, hist = globalThis.history) {
  const hash = String(loc.hash || "");
  if (!hash.startsWith("#pair=")) return null;
  hist.replaceState(null, "", loc.pathname);
  return hash;
}

async function route() {
  const mine = ++latest;
  const stay = keepFocus;
  keepFocus = false;
  const fragment = pending ?? takeFragment();
  pending = null;
  const r = fragment !== null ? { name: "pair", fragment, render: pair } : parse(location.hash);
  if (r.name !== "pair" && !(await paired())) {
    // The hashchange this triggers renders the pair screen.
    if (mine === latest) {
      document.title = `${titleFor({ name: "pair" })} · ${APP_TITLE}`;
      location.hash = "#/pair";
    }
    return;
  }
  if (mine !== latest) return;
  const focus = !first && !stay;
  first = false;
  shown = r;
  try {
    mount(r.render(r), { title: titleFor(r), focus });
  } catch {
    mount(h("p", {}, t("common.pageNotShown")), { title: t("nav.titleNotShown") });
  }
  markNav(r.name);
}

// Whether a new locale may show route `r` again: not a pairing in progress
// (it holds an unsaved key) and not while an action is in flight (a send
// or a touch; its outcome would be lost). Skipped, the screen keeps its
// words until the next one.
export function rerenderable(r, busy = isBusy()) {
  return !(r && r.fragment) && !busy;
}

// A new locale: the chrome, then the screen again. The screens stop their
// polls on hashchange, so a synthetic one ends them and re-runs the router.
function relocalize() {
  chrome();
  if (!rerenderable(shown)) return;
  keepFocus = true;
  window.dispatchEvent(new Event("hashchange"));
}

if (typeof window !== "undefined") {
  // The pairing secret leaves the address bar before any await.
  pending = takeFragment();
  window.addEventListener("hashchange", route);
  window.addEventListener(LOCALE_EVENT, relocalize);
  initLocale()
    .catch(() => {})
    .then(() => {
      chrome();
      route();
    });
}
