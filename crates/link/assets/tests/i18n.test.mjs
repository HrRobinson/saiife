import test from "node:test";
import assert from "node:assert/strict";
import { t, tn, num, unit, relTime, locale, setLocale, initLocale, register, errorText, languagePicker } from "../js/i18n.js";
import { LOCALES, SOURCE } from "../js/i18n/locales.js";
import { ago, bytes } from "../js/format.js";
import { countsLine, loadLine, counter } from "../js/overviewlogic.js";
import { timeLeft, checkTask } from "../js/inboxlogic.js";
import { touchNow } from "../js/touchprompt.js";
import { defaultLabel, DEFAULT_LABEL } from "../js/pairing.js";
import { errorNode, busyWhile, isBusy } from "../js/a11y.js";
import { show } from "../js/touchprompt.js";
import { rerenderable } from "../js/app.js";

// A tiny IndexedDB: one database of stores of key -> value, with the
// request/transaction callbacks i18n.js uses.
function fakeIndexedDB() {
  const dbs = new Map();
  const later = (fn) => queueMicrotask(fn);
  return {
    dbs,
    open(name) {
      const req = {};
      later(() => {
        let stores = dbs.get(name);
        const fresh = !stores;
        if (fresh) dbs.set(name, (stores = new Map()));
        const db = {
          objectStoreNames: { contains: (s) => stores.has(s) },
          createObjectStore: (s) => stores.set(s, new Map()),
          close() {},
          transaction(s) {
            const tx = {};
            const store = stores.get(s);
            const done = (r, v) => later(() => {
              r.result = v;
              later(() => tx.oncomplete && tx.oncomplete());
            });
            tx.objectStore = () => ({
              get(k) { const r = {}; done(r, store.get(k)); return r; },
              put(v, k) { const r = {}; store.set(k, v); done(r, k); return r; },
            });
            return tx;
          },
        };
        req.result = db;
        if (fresh && req.onupgradeneeded) req.onupgradeneeded();
        req.onsuccess && req.onsuccess();
      });
      return req;
    },
  };
}

// Text nodes and elements, enough for tn() and the picker.
class El {
  constructor(tag) { this.nodeType = 1; this.tag = tag; this.children = []; this.attrs = {}; this.listeners = {}; }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  addEventListener(t, f) { this.listeners[t] = f; }
  append(...kids) {
    for (const k of kids) {
      if (typeof k === "string") this.children.push({ nodeType: 3, text: k });
      else if (k && k.frag) this.children.push(...k.children);
      else this.children.push(k);
    }
  }
  replaceChildren(...kids) { this.children = []; this.append(...kids); }
}
const fakeDoc = {
  documentElement: { lang: "en" },
  createElement: (t) => new El(t),
  createTextNode: (s) => ({ nodeType: 3, text: s }),
  createDocumentFragment: () => Object.assign(new El("#fragment"), { nodeType: 11, frag: true }),
};
globalThis.document = fakeDoc;
const texts = (n) => (n.text !== undefined ? [n.text] : n.children.flatMap(texts));
const all = (n) => texts(n).join("");

async function reset() {
  await setLocale(SOURCE);
}

test("the registry lists en first, then da", () => {
  assert.deepEqual(LOCALES.map((l) => [l.code, l.name]), [["en", "English"], ["da", "Dansk"]]);
  assert.equal(SOURCE, "en");
});

test("t falls back to English, then to the key", async () => {
  await setLocale("da");
  register("en", { "x.missing": "Only in English" });
  assert.equal(t("x.missing"), "Only in English");
  assert.equal(t("x.nowhere.at.all"), "x.nowhere.at.all");
  await reset();
});

test("plural and number formats follow the locale", async () => {
  await setLocale("da");
  assert.equal(t("review.files", { n: 1 }), "1 fil");
  assert.equal(t("review.files", { n: 2 }), "2 filer");
  assert.equal(num(1.5), "1,5");
  await reset();
  assert.equal(t("review.files", { n: 1 }), "1 file");
  assert.equal(t("review.files", { n: 2 }), "2 files");
  assert.equal(num(1.5), "1.5");
  // Four digits stay ungrouped (byte counters, limits); five group.
  assert.equal(num(8192), "8192");
  assert.equal(num(12345), "12,345");
});

test("params are put in once and never read as a message", async () => {
  await reset();
  assert.equal(t("touch.asked", { what: "{n, plural, one {x} other {y}} {what}" }), "Asked: {n, plural, one {x} other {y}} {what}");
  assert.equal(t("touch.asked", {}), "Asked: {what}");
});

test("setLocale refuses a locale that is not in the registry", async () => {
  await reset();
  await setLocale("klingon");
  assert.equal(locale(), "en");
  await setLocale("da");
  await setLocale("xx");
  assert.equal(locale(), "da");
  await reset();
});

test("setLocale sets <html lang> and tells the router", async () => {
  await reset();
  const seen = [];
  const target = new EventTarget();
  const prev = globalThis.dispatchEvent;
  globalThis.dispatchEvent = (ev) => target.dispatchEvent(ev);
  target.addEventListener("saiife:locale", (ev) => seen.push(ev.detail.locale));
  try {
    await setLocale("da");
    assert.equal(fakeDoc.documentElement.lang, "da");
    assert.deepEqual(seen, ["da"]);
  } finally {
    await reset();
    globalThis.dispatchEvent = prev;
  }
  assert.equal(fakeDoc.documentElement.lang, "en");
});

test("the stored choice wins over navigator.languages; garbage falls back", async () => {
  const idb = fakeIndexedDB();
  globalThis.indexedDB = idb;
  try {
    await setLocale("da"); // persisted in "saiife-prefs" / "prefs" / "locale"
    assert.equal(idb.dbs.get("saiife-prefs").get("prefs").get("locale"), "da");
    await reset();
    idb.dbs.get("saiife-prefs").get("prefs").set("locale", "da");
    await initLocale({ languages: ["en-US", "en"] });
    assert.equal(locale(), "da");
    assert.equal(fakeDoc.documentElement.lang, "da");

    idb.dbs.get("saiife-prefs").get("prefs").set("locale", "klingon");
    await initLocale({ languages: ["fr-FR"] });
    assert.equal(locale(), "en");

    idb.dbs.get("saiife-prefs").get("prefs").delete("locale");
    await initLocale({ languages: ["da-DK", "en"] });
    assert.equal(locale(), "da");
    await initLocale({ languages: ["*"] });
    assert.equal(locale(), "en");
  } finally {
    delete globalThis.indexedDB;
    await reset();
  }
});

test("without IndexedDB the choice is kept in memory", async () => {
  assert.equal(typeof globalThis.indexedDB, "undefined");
  await setLocale("da");
  await initLocale({ languages: ["en"] });
  assert.equal(locale(), "da");
  await reset();
  await initLocale({ languages: ["en"] });
  assert.equal(locale(), "en");
});

test("tn returns text nodes and the slot nodes, no markup", async () => {
  await reset();
  const code = fakeDoc.createElement("code");
  const f = tn("review.baseCommit", { commit: code, digest: "abc<b>" });
  assert.equal(f.nodeType, 11);
  for (const c of f.children) assert.ok(c.nodeType === 1 || c.nodeType === 3, JSON.stringify(c));
  assert.deepEqual(f.children.map((c) => c.text ?? c.tag), ["Base commit ", "code", " · Diff ", "abc<b>"]);
});

test("Intl helpers use the active locale", async () => {
  await setLocale("da");
  assert.equal(bytes(2048), "2,0 KiB");
  assert.equal(ago(180), "3 min.");
  assert.equal(timeLeft(1300, 1000).text, "5 min. tilbage");
  assert.equal(loadLine({ load: { cpu_pct: 37, mem_used_mb: 6144, mem_total_mb: 16384 } }), "CPU 37\u00a0% · RAM 6,0/16,0 GB");
  assert.equal(counter("é").text, "2 / 4096 byte");
  assert.equal(checkTask("a".repeat(8193)), "Opgaven må højst være på 8192 byte.");
  assert.match(unit(5, "minute"), /5/);
  assert.equal(typeof relTime(-120), "string");
  assert.equal(countsLine({ boxes: [], slots_free: 1 }), "0 kører · 0 i kø · 1 ledig plads");
  await reset();
  assert.equal(bytes(2048), "2.0 KiB");
  assert.equal(ago(180), "3 min");
  assert.equal(counter("é").text, "2 / 4096 bytes");
});

test("daemon codes map to errors.*; unknown codes keep the daemon's text", async () => {
  await reset();
  // English: the daemon's own words stay as they came.
  assert.equal(errorText({ ok: false, error: "busy", message: "the box is busy right now" }), "the box is busy right now");
  assert.equal(errorText({ ok: false, error: "forbidden", rule: "some_new_rule", message: "nope" }), "nope");
  assert.equal(errorText({ ok: false }), "That did not work.");
  await setLocale("da");
  // Danish sentence, then the daemon's own detail.
  assert.equal(errorText({ ok: false, error: "busy", message: "the box is busy right now" }), `${t("errors.busy")} the box is busy right now`);
  assert.equal(errorText({ ok: false, error: "busy" }), t("errors.busy"));
  assert.notEqual(t("errors.busy"), "errors.busy");
  assert.equal(errorText({ ok: false, error: "forbidden", rule: "some_new_rule", message: "nope" }), "Det virkede ikke. nope");
  // The page's own sentences (wire.js) are found by their English text.
  assert.equal(errorText({ ok: false, error: "unreachable", message: "The saiife daemon is not reachable" }), t("errors.daemonUnreachable"));
  assert.equal(errorText({ ok: false }), "Det virkede ikke.");
  await reset();
});

test("the touch prompt shows the daemon's summary unchanged in every locale", async () => {
  for (const l of LOCALES) {
    await setLocale(l.code);
    const s = "land b-1 into main {n}";
    assert.ok(all(touchNow({ id: "b-1", summary: s, short_code: "042917", minutes: 2 })).includes(s));
    // Empty summary: the fixed text, never a client description.
    const empty = all(touchNow({ action: "box.steer", id: "b-1", summary: "", short_code: "042917" }));
    assert.ok(empty.includes(t("touch.noDescription")));
    assert.ok(!empty.includes(t("touch.whatSteer")));
  }
  await reset();
});

test("the default label follows the locale; the constant stays English", async () => {
  assert.equal(DEFAULT_LABEL, "Browser on this machine");
  await setLocale("da");
  assert.equal(defaultLabel(), "Browser på denne maskine");
  await reset();
  assert.equal(defaultLabel(), "Browser on this machine");
});

test("the language picker: a labelled select, own-language names with lang", async () => {
  await reset();
  const p = languagePicker({ id: "lang" });
  const label = p.children.find((c) => c.tag === "label");
  const select = p.children.find((c) => c.tag === "select");
  assert.equal(label.attrs.for, "lang");
  assert.equal(all(label), "Language");
  assert.equal(select.attrs.id, "lang");
  assert.deepEqual(select.children.map((o) => [o.attrs.value, o.attrs.lang, all(o)]), [["en", "en", "English"], ["da", "da", "Dansk"]]);
  select.value = "da";
  await select.listeners.change();
  assert.equal(locale(), "da");
  assert.equal(all(label), "Sprog");
  await reset();
});

test("errorNode: Danish keeps the daemon's reason, verbatim and marked English", async () => {
  const a = { ok: false, error: "forbidden", rule: "touch_unavailable", message: "no passkey is enrolled for device ab‮12" };
  await reset();
  // English: one text, byte-identical to the old visible(a.message).
  assert.deepEqual(errorNode(a), ["no passkey is enrolled for device ab⟨U+202E⟩12"]);
  assert.deepEqual(errorNode({ ok: false }), ["That did not work."]);
  assert.deepEqual(errorNode({ ok: false, error: "x", message: "The saiife daemon is not reachable" }), ["The saiife daemon is not reachable"]);
  await setLocale("da");
  const parts = errorNode(a);
  assert.equal(parts[0], t("errors.touch_unavailable"));
  assert.equal(parts[1], " ");
  assert.equal(parts[2].tag, "span");
  assert.equal(parts[2].attrs.lang, "en");
  assert.equal(all(parts[2]), "no passkey is enrolled for device ab⟨U+202E⟩12");
  // The same words as the code's English sentence: no detail.
  assert.deepEqual(errorNode({ ok: false, error: "busy", message: "The machine is busy. Try again in a moment." }), [t("errors.busy")]);
  // An unknown code: the daemon's text alone, marked English.
  // An unknown code: the generic Danish sentence, then the daemon's text
  // marked English.
  const u = errorNode({ ok: false, error: "forbidden", rule: "brand_new", message: "nope" });
  assert.equal(u.length, 3);
  assert.equal(u[0], "Det virkede ikke.");
  assert.equal(u[0], t("errors.generic"));
  assert.equal(u[2].attrs.lang, "en");
  assert.equal(all(u[2]), "nope");
  // The page's own sentence: Danish only.
  assert.deepEqual(errorNode({ ok: false, error: "unreachable", message: "The saiife daemon is not reachable" }), [t("errors.daemonUnreachable")]);
  // The machine prompt shows both too.
  const text = all(show(a, { action: "box.steer", id: "b-1" }));
  assert.ok(text.includes(t("errors.touch_unavailable")) && text.includes("no passkey is enrolled"), text);
  assert.ok(text.includes("Anmodning: Send en besked til boksen"), text);
  await reset();
  assert.ok(all(show(a, { action: "box.steer", id: "b-1" })).includes("Asked: Send a message to the box"));
});

test("a plural without its number uses the other form with ?", async () => {
  await reset();
  assert.equal(t("review.files", {}), "? files");
  assert.equal(t("review.files", { n: "x" }), "? files");
  await setLocale("da");
  assert.equal(t("review.files"), "? filer");
  await reset();
});

test("the CPU figure keeps every digit; a missing one is a dash", async () => {
  await reset();
  const l = (cpu_pct) => loadLine({ load: { cpu_pct, mem_used_mb: 1024, mem_total_mb: 2048 } });
  assert.equal(l(37.25), "CPU 37.25% · RAM 1.0/2.0 GB");
  assert.equal(l(3), "CPU 3% · RAM 1.0/2.0 GB");
  assert.equal(l(undefined), "CPU — · RAM 1.0/2.0 GB");
  assert.equal(l(null), "CPU — · RAM 1.0/2.0 GB");
  assert.ok(!l(NaN).includes("NaN"));
  await setLocale("da");
  assert.equal(l(37.25), "CPU 37,25\u00a0% · RAM 1,0/2,0 GB");
  await reset();
});

test("no re-render for a new locale during a pairing or an action in flight", async () => {
  assert.equal(rerenderable({ name: "overview" }, false), true);
  assert.equal(rerenderable({ name: "pair", fragment: "#pair=x" }, false), false);
  assert.equal(rerenderable({ name: "steer", id: "b-1" }, true), false);
  let release;
  const held = busyWhile(() => new Promise((r) => { release = r; }));
  assert.equal(isBusy(), true);
  assert.equal(rerenderable({ name: "steer", id: "b-1" }), false);
  release();
  await held;
  assert.equal(isBusy(), false);
  assert.equal(rerenderable({ name: "steer", id: "b-1" }), true);
  // A failing action settles too.
  await busyWhile(async () => { throw new Error("x"); }).catch(() => {});
  assert.equal(isBusy(), false);
});

test("mount marks the view with the locale it was rendered in", async () => {
  const { mount, h } = await import("../js/dom.js");
  const view = new El("main");
  const prev = fakeDoc.getElementById;
  fakeDoc.getElementById = (id) => (id === "view" ? view : null);
  try {
    await setLocale("da");
    mount(h("p", {}, "x"));
    assert.equal(view.attrs.lang, "da");
    // A locale change that skips the re-render leaves the old marking.
    await setLocale("en");
    assert.equal(view.attrs.lang, "da");
    mount(h("p", {}, "y"));
    assert.equal(view.attrs.lang, "en");
  } finally {
    fakeDoc.getElementById = prev;
    await reset();
  }
});
