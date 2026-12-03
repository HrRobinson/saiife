// The Workspace UI's words in the reader's language. No network; the one
// stored thing is the chosen locale (IndexedDB "saiife-prefs", store
// "prefs", key "locale"; kept in memory when IndexedDB is not there).
// Catalogs are flat frozen objects of ICU-lite messages: "{name}" puts a
// param in, "{n, plural, one {# file} other {# files}}" picks a form by
// Intl.PluralRules ("#" is n in the locale's digits). A param is put in
// once, as text: a daemon summary that holds "{x}" stays as it came.
// Never in a catalog: daemon text, codes, ids, digests, CLI commands.
import { h } from "./dom.js";
import { LOCALES, SOURCE, supported } from "./i18n/locales.js";
import * as EN from "./i18n/en.js";
import * as DA from "./i18n/da.js";

export const LOCALE_EVENT = "saiife:locale";

const catalogs = new Map();
for (const c of [EN, DA]) catalogs.set(c.LOCALE, { ...c.MESSAGES });

let current = SOURCE;

export function locale() {
  return current;
}

// Site-only messages (the hosted Workspace's own screens). A registered
// locale only; built-in keys keep their text.
export function register(code, messages) {
  if (!supported(code) || !messages || typeof messages !== "object") return;
  const cat = catalogs.get(code) ?? {};
  for (const [k, v] of Object.entries(messages)) {
    if (typeof v === "string" && !Object.hasOwn(cat, k)) cat[k] = v;
  }
  catalogs.set(code, cat);
}

function lookup(code, key) {
  const cat = catalogs.get(code);
  return cat && Object.hasOwn(cat, key) && typeof cat[key] === "string" ? cat[key] : null;
}

// Whether some catalog (the active one or the source) has `key`.
export function has(key) {
  return lookup(current, key) !== null || lookup(SOURCE, key) !== null;
}

// ---- numbers -------------------------------------------------------------

const formatters = new Map();
function numberFormat(loc, opts) {
  const id = `${loc}|${JSON.stringify(opts)}`;
  let f = formatters.get(id);
  if (!f) {
    try {
      f = new Intl.NumberFormat(loc, opts);
    } catch {
      const { useGrouping, ...rest } = opts;
      f = new Intl.NumberFormat(loc, rest);
    }
    formatters.set(id, f);
  }
  return f;
}

// A number as JavaScript writes it (every digit kept), with the active
// locale's decimal separator: "37.25" -> "37,25" in Danish.
export function plainNum(n) {
  const s = String(n);
  const sep = numberFormat(current, { minimumFractionDigits: 1 }).formatToParts(1.5).find((p) => p.type === "decimal");
  return sep ? s.replace(".", sep.value) : s;
}

// A number in the active locale. Grouping starts at five digits ("8192",
// "12,345"), so limits and byte counts read as before.
export function num(n, opts = {}, loc = current) {
  return numberFormat(loc, { useGrouping: "min2", ...opts }).format(n);
}

// "5 min", "3 GB": a number with an Intl unit, short form.
export function unit(n, u, opts = {}) {
  return numberFormat(current, { style: "unit", unit: u, unitDisplay: "short", ...opts }).format(n);
}

// "2 minutes ago" / "in 3 hours" from a signed number of seconds.
export function relTime(seconds) {
  const s = Number(seconds) || 0;
  const a = Math.abs(s);
  const [n, u] = a < 60 ? [s, "second"] : a < 3600 ? [s / 60, "minute"] : a < 86400 ? [s / 3600, "hour"] : [s / 86400, "day"];
  return new Intl.RelativeTimeFormat(current, { numeric: "auto" }).format(Math.trunc(n), u);
}

// ---- messages ------------------------------------------------------------

// Index just past the "}" that closes the "{" at i, or -1.
function closing(msg, i) {
  let depth = 0;
  for (let j = i; j < msg.length; j++) {
    if (msg[j] === "{") depth++;
    else if (msg[j] === "}" && --depth === 0) return j + 1;
  }
  return -1;
}

const SIMPLE = /^\s*([A-Za-z_]\w*)\s*$/;
const PLURAL = /^\s*([A-Za-z_]\w*)\s*,\s*plural\s*,([\s\S]*)$/;
const BRANCH = /\s*(=\d+|zero|one|two|few|many|other)\s*\{/y;

function branches(body) {
  const out = new Map();
  let k = 0;
  while (k < body.length) {
    BRANCH.lastIndex = k;
    const m = BRANCH.exec(body);
    if (!m) break;
    const end = closing(body, BRANCH.lastIndex - 1);
    if (end < 0) break;
    out.set(m[1], body.slice(BRANCH.lastIndex, end - 1));
    k = end;
  }
  return out;
}

function value(v, loc) {
  return typeof v === "number" ? num(v, {}, loc) : String(v);
}

function arg(inner, params, loc) {
  let m = SIMPLE.exec(inner);
  if (m) {
    return Object.hasOwn(params, m[1]) && params[m[1]] !== undefined && params[m[1]] !== null ? value(params[m[1]], loc) : null;
  }
  m = PLURAL.exec(inner);
  if (!m) return null;
  const forms = branches(m[2]);
  const n = Object.hasOwn(params, m[1]) && params[m[1]] !== null ? Number(params[m[1]]) : NaN;
  // No number: the "other" form with "?" for "#", never the message source.
  if (!Number.isFinite(n)) return forms.has("other") ? format(forms.get("other"), params, loc, "?") : "?";
  const pick = forms.get(`=${n}`) ?? forms.get(new Intl.PluralRules(loc).select(n)) ?? forms.get("other");
  return pick === undefined ? "?" : format(pick, params, loc, num(n, {}, loc));
}

// One pass over `msg`; text from params is never read again.
function format(msg, params, loc, hash) {
  let out = "";
  let i = 0;
  while (i < msg.length) {
    const ch = msg[i];
    if (ch === "#" && hash !== undefined) {
      out += hash;
      i++;
    } else if (ch === "{") {
      const j = closing(msg, i);
      if (j < 0) return out + msg.slice(i);
      const got = arg(msg.slice(i + 1, j - 1), params, loc);
      out += got === null ? msg.slice(i, j) : got;
      i = j;
    } else {
      out += ch;
      i++;
    }
  }
  return out;
}

// The message `key` in the active locale; missing there, the source
// locale's; missing everywhere, the key itself.
export function t(key, params = {}) {
  let loc = current;
  let msg = lookup(current, key);
  if (msg === null) {
    loc = SOURCE;
    msg = lookup(SOURCE, key);
  }
  if (msg === null) return String(key);
  return format(msg, params || {}, loc);
}

// The message `key` as nodes: its text as text nodes, each "{name}" the
// node (or text) in `slots`. No markup is ever parsed. A DocumentFragment;
// a document without fragments (a test's fake) gets an array, which h()
// takes as children.
export function tn(key, slots = {}) {
  const d = globalThis.document;
  const msg = t(key);
  const parts = [];
  const re = /\{([A-Za-z_]\w*)\}/g;
  let last = 0;
  let m;
  while ((m = re.exec(msg)) !== null) {
    if (!Object.hasOwn(slots, m[1])) continue;
    if (m.index > last) parts.push(d.createTextNode(msg.slice(last, m.index)));
    const v = slots[m[1]];
    parts.push(v !== null && typeof v === "object" ? v : d.createTextNode(String(v ?? "")));
    last = re.lastIndex;
  }
  if (last < msg.length) parts.push(d.createTextNode(msg.slice(last)));
  if (typeof d.createDocumentFragment !== "function") return parts;
  const f = d.createDocumentFragment();
  f.append(...parts);
  return f;
}

// ---- refusals --------------------------------------------------------------

let sentences = null;
// The page's own fixed English sentences (wire.js, pairing.js, ...) -> key.
function sentenceKeys() {
  if (sentences) return sentences;
  sentences = new Map();
  for (const [k, v] of Object.entries(EN.MESSAGES)) {
    if (k.startsWith("errors.") && !v.includes("{")) sentences.set(v, k);
  }
  return sentences;
}

// What a refusal {error, rule, message} says: {key, detail}. `key` is a
// catalog sentence (or null), `detail` the daemon's own text to show as it
// came (or null). The page's own sentences are their key. A known daemon
// code (`rule ?? error`) is errors.<code> outside the source locale, with
// the daemon's text as detail when it says more than the code's English
// sentence; in the source locale the daemon's text alone. Anything else:
// the daemon's text (after errors.generic outside the source locale), or
// `fallback` when there is none.
export function reason(a, fallback = "common.failed") {
  const msg = a && typeof a.message === "string" && a.message !== "" ? a.message : null;
  if (msg !== null && sentenceKeys().has(msg)) return { key: sentenceKeys().get(msg), detail: null };
  const code = a ? a.rule ?? a.error : null;
  const key = typeof code === "string" ? `errors.${code}` : null;
  if (key !== null && lookup(SOURCE, key) !== null) {
    if (msg === null) return { key, detail: null };
    if (current !== SOURCE) return { key, detail: msg === lookup(SOURCE, key) ? null : msg };
  }
  // Unknown: outside the source locale, a generic sentence in the reader's
  // language before the daemon's own words.
  if (msg !== null) return { key: current !== SOURCE ? "errors.generic" : null, detail: msg };
  return { key: fallback, detail: null };
}

// reason() as one string, not yet escaped (the caller puts it through
// visible()): "Danish sentence. Daemon detail". Screens use a11y.errorNode,
// which marks the detail's language.
export function errorText(a, fallback = "common.failed") {
  const r = reason(a, fallback);
  return [r.key === null ? null : t(r.key), r.detail].filter((x) => x !== null).join(" ");
}

// ---- the chosen locale -----------------------------------------------------

const DB = "saiife-prefs";
const STORE = "prefs";
const KEY = "locale";
let memory = null;

function open() {
  return new Promise((resolve, reject) => {
    const idb = globalThis.indexedDB;
    if (!idb || typeof idb.open !== "function") return reject(new Error("no IndexedDB"));
    const req = idb.open(DB, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
    req.onblocked = () => reject(new Error("IndexedDB blocked"));
  });
}

async function run(mode, fn) {
  const db = await open();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, mode);
      const req = fn(tx.objectStore(STORE));
      tx.oncomplete = () => resolve(req.result);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error ?? new Error("aborted"));
    });
  } finally {
    db.close();
  }
}

async function readChoice() {
  try {
    return await run("readonly", (s) => s.get(KEY));
  } catch {
    return memory;
  }
}

async function saveChoice(code) {
  memory = code;
  try {
    await run("readwrite", (s) => s.put(code, KEY));
  } catch {
    // No IndexedDB: the choice lasts as long as the page.
  }
}

function apply(code) {
  current = code;
  const d = globalThis.document;
  if (d && d.documentElement) d.documentElement.lang = code;
}

// Choose a locale: a registered one only (anything else changes nothing).
// Saved for the next visit; <html lang> follows; the "saiife:locale" event
// tells the router to show the screen again.
export async function setLocale(code) {
  if (!supported(code)) return;
  const changed = code !== current;
  apply(code);
  if (changed && typeof globalThis.dispatchEvent === "function" && typeof CustomEvent === "function") {
    globalThis.dispatchEvent(new CustomEvent(LOCALE_EVENT, { detail: { locale: code } }));
  }
  await saveChoice(code);
}

// The locale at boot: the saved choice, else the first of the browser's
// languages whose primary subtag is registered, else the source locale.
// `languages` is navigator.languages unless a test hands it in.
export async function initLocale({ languages } = {}) {
  const saved = await readChoice();
  if (supported(saved)) return apply(saved);
  const nav = globalThis.navigator;
  const list = languages ?? (nav && (nav.languages || [nav.language])) ?? [];
  for (const l of Array.isArray(list) ? list : []) {
    if (typeof l !== "string") continue;
    const primary = l.trim().toLowerCase().split(/[-_]/)[0];
    if (supported(primary)) return apply(primary);
  }
  apply(SOURCE);
}

// The language picker for the nav: a labelled <select>, each option in its
// own language (and marked with its lang). Built with h(): text only.
export function languagePicker({ id = "language" } = {}) {
  const label = h("label", { for: id }, t("common.language"));
  const select = h("select", { id, name: "language" }, ...LOCALES.map((l) => h("option", { value: l.code, lang: l.code }, l.name)));
  select.value = current;
  const sync = () => {
    label.replaceChildren(t("common.language"));
    select.value = current;
  };
  select.addEventListener("change", async () => {
    await setLocale(select.value);
    sync();
  });
  if (typeof globalThis.addEventListener === "function") globalThis.addEventListener(LOCALE_EVENT, sync);
  return h("span", { class: "language" }, label, select);
}
