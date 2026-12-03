import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { b64u } from "../js/wire.js";

// A fake document closer to a browser's than the other tests' fakes: nodes
// know their parent, `children` holds elements only, and a node taken out
// of the page takes focus with it (as a browser blurs a removed element).
class El {
  constructor(tag) {
    this.tag = tag; this.attrs = {}; this.kids = []; this.parent = null;
    this.listeners = {}; this.className = ""; this.hidden = false; this.disabled = false;
  }
  get children() { return this.kids.filter((k) => k instanceof El); }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return Object.hasOwn(this.attrs, k) ? this.attrs[k] : null; }
  removeAttribute(k) { delete this.attrs[k]; }
  addEventListener(t, f) { this.listeners[t] = f; }
  _take(k) {
    if (!k.parent) return;
    const p = k.parent;
    p.kids.splice(p.kids.indexOf(k), 1);
    k.parent = null;
    const a = document.activeElement;
    if (a && k instanceof El && k.contains(a)) document.activeElement = document.body;
  }
  _norm(k) { return typeof k === "string" ? { text: k } : k; }
  append(...ks) {
    for (const k0 of ks) {
      const k = this._norm(k0);
      if (k.parent) k.parent._take(k);
      this.kids.push(k);
      k.parent = this;
    }
  }
  replaceChildren(...ks) {
    for (const k of [...this.kids]) this._take(k);
    this.append(...ks);
  }
  insertBefore(n, ref) {
    if (n.parent) n.parent._take(n);
    const i = ref ? this.kids.indexOf(ref) : this.kids.length;
    this.kids.splice(i < 0 ? this.kids.length : i, 0, n);
    n.parent = this;
    return n;
  }
  remove() { if (this.parent) this.parent._take(this); }
  contains(x) {
    for (let n = x; n; n = n.parent) if (n === this) return true;
    return false;
  }
  focus() { document.activeElement = this; }
  querySelector(sel) {
    const want = sel.toLowerCase();
    const walk = (n) => {
      for (const c of n.children) {
        if (c.tag === want) return c;
        const x = walk(c);
        if (x) return x;
      }
      return null;
    };
    return walk(this);
  }
}

const texts = (n) => (n.text !== undefined ? [n.text] : n.kids.flatMap(texts));
const all = (n) => texts(n).join("");
function find(n, f) {
  if (n instanceof El && f(n)) return n;
  for (const c of n.kids || []) {
    const x = find(c, f);
    if (x) return x;
  }
  return null;
}
function every(n, f, out = []) {
  if (n instanceof El) {
    if (f(n)) out.push(n);
    for (const c of n.kids) every(c, f, out);
  }
  return out;
}

const toast = new El("div");
toast.setAttribute("id", "toast");
toast.setAttribute("role", "status");
toast.setAttribute("aria-live", "polite");
const viewRoot = new El("main");
let toastWrites = 0;
const realReplace = toast.replaceChildren.bind(toast);
toast.replaceChildren = (...k) => { toastWrites++; realReplace(...k); };

globalThis.document = {
  title: "saiife Workspace",
  body: new El("body"),
  activeElement: null,
  visibilityState: "visible",
  createElement: (t) => new El(t),
  createTextNode: (s) => ({ text: s }),
  getElementById: (id) => (id === "toast" ? toast : id === "view" ? viewRoot : null),
  addEventListener() {},
  removeEventListener() {},
};
const winListeners = {};
globalThis.window = {
  confirm: () => true,
  addEventListener: (t, f) => { winListeners[t] = f; },
  removeEventListener: () => {},
};
globalThis.location = { hash: "", hostname: "localhost" };

const settle = async () => {
  for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r));
};

const { h, mount } = await import("../js/dom.js");
const { patchList } = await import("../js/keyed.js");
const { announce, CLEAR_MS } = await import("../js/announce.js");
const { touch } = await import("../js/touch.js");
const { pauseControl, isPaused } = await import("../js/a11y.js");
const { touchNow, notApproved } = await import("../js/touchprompt.js");

const CSS = readFileSync(new URL("../app.css", import.meta.url), "utf8");
const rule = (sel) => {
  const i = CSS.indexOf(`${sel}{`);
  if (i < 0) return null;
  return CSS.slice(i + sel.length + 1, CSS.indexOf("}", i));
};

// --- WS-A11Y-1: keyed list patching -------------------------------------

const rows = (xs) => xs.map((x) => ({ key: x, data: x, render: () => h("article", {}, h("button", { type: "button", "data-focus": "go" }, x)) }));
const sig = (it) => it.data;

test("patchList with identical data keeps node identity and focus", () => {
  const list = h("div", {});
  patchList(list, rows(["a", "b"]), sig);
  const [a, b] = list.children;
  const btn = b.children[0];
  btn.focus();
  patchList(list, rows(["a", "b"]), sig);
  assert.equal(list.children.length, 2);
  assert.equal(list.children[0], a);
  assert.equal(list.children[1], b);
  assert.equal(document.activeElement, btn);
});

test("patchList with a new item inserted keeps the focused row node", () => {
  const list = h("div", {});
  patchList(list, rows(["a", "b"]), sig);
  const b = list.children[1];
  const btn = b.children[0];
  btn.focus();
  patchList(list, rows(["n", "a", "b"]), sig);
  assert.deepEqual(list.children.map((c) => all(c)), ["n", "a", "b"]);
  assert.equal(list.children[2], b);
  assert.equal(document.activeElement, btn);
});

test("patchList moving the focused row keeps focus on it", () => {
  const list = h("div", {});
  patchList(list, rows(["a", "b"]), sig);
  const b = list.children[1];
  const btn = b.children[0];
  btn.focus();
  patchList(list, rows(["b", "a"]), sig);
  assert.deepEqual(list.children.map((c) => all(c)), ["b", "a"]);
  assert.equal(list.children[0], b);
  assert.equal(document.activeElement, btn);
});

test("patchList rebuilding the focused row focuses the same control in the new row", () => {
  const list = h("div", {});
  patchList(list, [{ key: "a", data: "1", render: () => h("article", {}, h("button", { "data-focus": "go" }, "1")) }], sig);
  list.children[0].children[0].focus();
  patchList(list, [{ key: "a", data: "2", render: () => h("article", {}, h("button", { "data-focus": "go" }, "2")) }], sig);
  assert.equal(all(document.activeElement), "2");
  // A removed row drops out of the list.
  patchList(list, [], sig);
  assert.equal(list.children.length, 0);
});

// --- WS-A11Y-22: one announcer -------------------------------------------

test("announce writes the same text once, forced or after a while again", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const before = toastWrites;
  announce("Message sent.");
  announce("Message sent.");
  assert.equal(toastWrites - before, 1);
  assert.equal(all(toast), "Message sent.");
  // A user action's result is heard every time.
  announce("Message sent.", { force: true });
  assert.equal(toastWrites - before, 2);
  // The memory fades: the same text is heard again later.
  t.mock.timers.tick(CLEAR_MS);
  announce("Message sent.");
  assert.equal(toastWrites - before, 3);
  announce("Box paused.", "assertive");
  assert.equal(toastWrites - before, 4);
  assert.equal(toast.getAttribute("aria-live"), "assertive");
  announce("Box resumed.");
  assert.equal(toast.getAttribute("aria-live"), "polite");
});

// --- WS-A11Y-2: pause control ---------------------------------------------

test("pauseControl is a toggle button with aria-pressed", () => {
  let seen = null;
  const b = pauseControl("Pause updates", (p) => { seen = p; });
  assert.equal(b.tag, "button");
  assert.equal(b.getAttribute("aria-pressed"), "false");
  assert.equal(isPaused(b), false);
  b.listeners.click();
  assert.equal(b.getAttribute("aria-pressed"), "true");
  assert.equal(isPaused(b), true);
  assert.equal(seen, true);
  assert.equal(all(b), "Pause updates", "a toggle keeps its name");
});

// --- RISK-1, WS-A11Y-3: the touch prompt --------------------------------

test("touchNow with an empty summary shows the fixed text, never a client description", () => {
  for (const summary of ["", "   ", undefined]) {
    const t = all(touchNow({ action: "box.steer", id: "b-1", summary, short_code: "042917" }));
    assert.ok(t.includes("Asked: (no description from the machine)"), t);
    assert.ok(!t.includes("Send a message to the box"), t);
  }
  const t = all(touchNow({ action: "box.steer", id: "b-1", summary: "box.steer box b-1", short_code: "042917" }));
  assert.ok(t.includes("Asked: box.steer box b-1"), t);
});

test("touch code is spaced digits with no aria-label", () => {
  const node = touchNow({ action: "box.land", id: "b-1", summary: "land b-1", short_code: "042917", minutes: 2 });
  // Grouped for the eye (hidden from screen readers), single digits for
  // screen readers (visually hidden); no aria-label anywhere.
  const code = find(node, (n) => n.getAttribute("class") === "code");
  const [eye, ear] = code.children;
  assert.equal(eye.getAttribute("aria-hidden"), "true");
  assert.equal(all(eye), "042 917");
  assert.equal(ear.getAttribute("class"), "sr-only");
  assert.equal(all(ear), "0 4 2 9 1 7");
  assert.deepEqual(every(node, (n) => n.getAttribute("aria-label") !== null), []);
  assert.ok(rule(".sr-only,#toast"), "an sr-only rule");
  assert.ok(all(node).includes("2 minutes"), all(node));
  // One alert, a heading that can take focus.
  assert.equal(every(node, (n) => n.getAttribute("role") === "alert").length, 1);
  assert.equal(find(node, (n) => n.tag === "h2").getAttribute("tabindex"), "-1");
});

test("codeNode takes a grouped pair code (\"042 917\") as digits", async () => {
  const { codeNode } = await import("../js/a11y.js");
  const code = codeNode("042 917");
  const [eye, ear] = code.children;
  assert.equal(eye.getAttribute("aria-hidden"), "true");
  assert.equal(all(eye), "042 917");
  assert.equal(ear.getAttribute("class"), "sr-only");
  assert.equal(all(ear), "0 4 2 9 1 7");
  // Not a digit code: shown once, as it came.
  assert.equal(codeNode("04 2x").children.length, 0);
  assert.equal(all(codeNode("04 2x")), "04 2x");
  assert.equal(all(codeNode("0429 17")), "0429 17");
});

test("css: the code keeps its margin (inline-block)", () => {
  const code = rule(".code");
  assert.ok(code && code.includes("display:inline-block") && code.includes("margin:16px 0"), code);
});

test("notApproved offers Try again when it can", () => {
  let hit = 0;
  const node = notApproved({ action: "box.steer", id: "b-1", summary: "x" }, { retry: () => hit++ });
  const b = find(node, (n) => n.tag === "button" && all(n) === "Try again");
  assert.ok(b);
  b.listeners.click();
  assert.equal(hit, 1);
  assert.equal(find(notApproved({ action: "box.steer" }), (n) => n.tag === "button"), null);
  // One rule for "Asked:": the daemon's summary or the fixed text.
  const t = all(notApproved({ action: "box.steer", id: "b-1", summary: "" }));
  assert.ok(t.includes("Asked: (no description from the machine)"), t);
  assert.ok(!t.includes("Send a message to the box"), t);
});

// --- RISK-1 end to end, and focus after a touch (WS-A11Y-3) ---------------

test("touch() with an empty daemon summary never shows client text; Not approved takes focus", async () => {
  const BEGIN_EMPTY = { challenge: "ab".repeat(32), allow: [b64u(CRED)], short_code: "042917", summary: "", request_id: "7" };
  const mounted = [];
  const sent = [];
  const client = {
    async send(action, args) {
      sent.push(action);
      return action === "workspace.touch.begin" ? { ok: true, result: BEGIN_EMPTY } : { ok: true, result: {} };
    },
  };
  let atGet = null;
  const creds = { async get() { atGet = document.activeElement; return null; } }; // cancelled
  const a = await touch(client, { action: "box.steer", args: { id: "b-1", msg: "hi" }, credentials: creds, rpId: "localhost", mount: (n) => mounted.push(n), retry: () => {} });
  assert.equal(a.error, "not_approved");
  assert.deepEqual(sent, ["workspace.touch.begin"]);
  assert.equal(mounted.length, 2);
  for (const n of mounted) {
    const t = all(n);
    assert.ok(t.includes("Asked: (no description from the machine)"), t);
    assert.ok(!t.includes("Send a message to the box"), t);
  }
  // The Touch now heading had focus when the dialog opened (no pause).
  assert.equal(atGet, mounted[0].children[0]);
  // Then the Not approved heading; Try again is the next control.
  const no = mounted[1];
  assert.equal(document.activeElement, no.children[0]);
  assert.equal(all(no.children[0]), "Not approved");
  assert.ok(find(no, (n) => n.tag === "button" && all(n) === "Try again"));
});

test("steer: after a touch, focus moves to the outcome line", async (t) => {
  t.mock.timers.enable({ apis: ["setInterval"] });
  const { view } = await import("../js/views/steer.js");
  const client = {
    async send(action) {
      if (action === "box.term.read") return { ok: true, result: { frames: [], ended: true } };
      if (action === "box.pause") return { ok: false, error: "forbidden", rule: "touch_required", message: "" };
      if (action === "workspace.touch.begin") return { ok: false, error: "nope", rule: "nope", message: "The machine said no." };
      return { ok: false, error: "x", rule: "x", message: "x" };
    },
  };
  const root = view(client, "b-1");
  await settle();
  const pause = find(root, (n) => n.tag === "button" && all(n) === "Pause box");
  pause.focus();
  pause.listeners.click();
  await settle();
  const line = find(root, (n) => n.tag === "p" && all(n) === "The machine said no.");
  assert.ok(line);
  assert.equal(document.activeElement, line);
  assert.equal(line.getAttribute("tabindex"), "-1");
  winListeners.hashchange?.();
});

// --- WS-A11Y-4: the digest button keeps its visible name -----------------

const SHA = "cd".repeat(32);
const CRED = new Uint8Array([1, 2, 3, 4]);
const buf = (a) => new Uint8Array(a).buffer;
const credentials = {
  async get() {
    return { type: "public-key", rawId: buf(CRED), response: { authenticatorData: buf([1]), clientDataJSON: buf([2]), signature: buf([3]) } };
  },
};

test("review digest button has no aria-label and its name includes the SHA", async () => {
  const { view } = await import("../js/views/review.js");
  const client = {
    async send(action) {
      if (action === "box.diff") return { ok: true, result: { diff_sha256: SHA, base_commit: "0".repeat(40), files: [], unified: "", truncated: false, tests: null } };
      if (action === "workspace.whoami") return { ok: true, result: { passkeys: [b64u(CRED)] } };
      return { ok: true, result: { items: [] } };
    },
  };
  const root = view(client, "b-done", { credentials });
  await settle();
  const b = find(root, (n) => n.tag === "button" && (n.getAttribute("class") || "").includes("digest"));
  assert.ok(b);
  assert.equal(b.getAttribute("aria-label"), null);
  assert.ok(all(b).includes(SHA.slice(0, 8)), all(b));
  // The live result area is a plain container now.
  assert.equal(every(root, (n) => n.getAttribute("aria-live") !== null && n.kids.length === 0).length, 0);
});

// --- WS-A11Y-6 / WS-A11Y-1: inbox -----------------------------------------

test("an expired inbox card says Expired and the CSS does not fade it", async (t) => {
  t.mock.timers.enable({ apis: ["setInterval"] });
  const { view } = await import("../js/views/inbox.js");
  const client = {
    async send(action) {
      if (action === "box.inbox") return { ok: true, result: { items: [{ request_id: "1", class: "deploy", summary: "deploy x", short_code: "123456", expires_at: 1 }] } };
      return { ok: true, result: { items: [] } };
    },
  };
  const root = view(client);
  await settle();
  const card = find(root, (n) => n.tag === "article");
  assert.ok((card.getAttribute("class") || "").split(" ").includes("expired"));
  const badge = find(card, (n) => (n.getAttribute("class") || "").includes("badge"));
  assert.equal(all(badge), "Expired");
  const code = find(card, (n) => n.getAttribute("class") === "code");
  assert.equal(all(code.children[0]), "123 456");
  assert.equal(all(code.children[1]), "1 2 3 4 5 6");
  const r = rule(".card.expired");
  assert.ok(r !== null, "a .card.expired rule");
  assert.ok(!r.includes("opacity"), r);
  assert.ok(!/opacity/.test(CSS.split(".card.expired")[1]?.split("}")[0] || ""));
  winListeners.hashchange?.();
});

test("an inbox poll keeps focus on a row's button", async (t) => {
  t.mock.timers.enable({ apis: ["setInterval"] });
  const { view } = await import("../js/views/inbox.js");
  const later = Math.floor(Date.now() / 1000) + 3600;
  let n = 0;
  const client = {
    async send(action) {
      if (action === "box.inbox") {
        n++;
        // The second poll brings a new item before the focused one.
        const items = [{ class: "deploy", summary: "deploy x", short_code: "123456", expires_at: later }];
        if (n > 1) items.unshift({ class: "deploy", summary: "deploy y", short_code: "654321", expires_at: later });
        return { ok: true, result: { items } };
      }
      return { ok: true, result: { items: [] } };
    },
  };
  const root = view(client);
  await settle();
  const open = find(root, (n) => n.tag === "button" && all(n) === "Open");
  open.focus();
  t.mock.timers.tick(5000);
  await settle();
  assert.equal(n, 2);
  assert.equal(every(root, (x) => x.tag === "article").length, 2);
  assert.equal(document.activeElement, open);
  winListeners.hashchange?.();
});

// --- WS-A11Y-1: the overview keeps focus and Show all across polls --------

test("an overview poll with unchanged data keeps the focused Show all button and its state", async (t) => {
  t.mock.timers.enable({ apis: ["setInterval"] });
  const { view } = await import("../js/views/overview.js");
  const ov = { ok: true, result: { boxes: [{ id: "b-1", state: "running", task: "x".repeat(300), template: "t", repo: "r", started_at: 1 }], slots_free: 1, load: { cpu_pct: 3, mem_used_mb: 1024, mem_total_mb: 2048 } } };
  let calls = 0;
  const client = { async send() { calls++; return ov; } };
  const root = view(client);
  await settle();
  const more = find(root, (n) => n.tag === "button" && all(n) === "Show all");
  more.listeners.click();
  more.focus();
  const head = find(root, (n) => n.getAttribute("role") === "status");
  assert.ok(!all(head).includes("CPU"), "load is not in the live header");
  assert.ok(all(root).includes("CPU 3%"));
  t.mock.timers.tick(3000);
  await settle();
  assert.equal(calls, 2);
  assert.equal(document.activeElement, more);
  assert.equal(more.getAttribute("aria-expanded"), "true");
  assert.equal(all(more), "Show less");
  // Paused: no more polls.
  const pause = find(root, (n) => n.tag === "button" && n.getAttribute("aria-pressed") !== null);
  pause.listeners.click();
  t.mock.timers.tick(3000);
  await settle();
  assert.equal(calls, 2);
  winListeners.hashchange?.();
});

// --- WS-A11Y-7: route change ----------------------------------------------

test("mount sets the title and focuses the view h1", () => {
  const v = h("section", {}, h("h1", {}, "Overview"), h("p", {}, "x"));
  mount(v, { title: "Overview", focus: true });
  assert.equal(document.title, "Overview · saiife Workspace");
  const h1 = v.children[0];
  assert.equal(h1.getAttribute("tabindex"), "-1");
  assert.equal(document.activeElement, h1);
  assert.equal(viewRoot.children[0], v);
});

test("dom allows the a11y attributes", () => {
  const el = h("p", { lang: "en", tabindex: -1, "aria-current": "page", "aria-invalid": "true", "aria-describedby": "x", "aria-pressed": "false", "aria-busy": "true" });
  assert.equal(el.getAttribute("lang"), "en");
  assert.equal(el.getAttribute("tabindex"), "-1");
});

// --- WS-A11Y-5, 9, 12, 23: CSS ---------------------------------------------

test("css: terminal scrolls itself, fields have a visible border, focus clears the sticky bar", () => {
  const term = rule(".term");
  assert.ok(term && term.includes("overflow:auto"), term);
  assert.ok(term.includes("max-height:60vh"), term);
  assert.ok(/--field-line:#8a949e/.test(CSS), "light field border");
  assert.ok(/--field-line:#6b7480/.test(CSS), "dark field border");
  assert.ok(rule("input,textarea,select").includes("var(--field-line)"));
  assert.ok(rule("html").includes("scroll-padding-bottom:72px"));
  assert.ok(CSS.includes("--ok:#17702f") && CSS.includes("--warn:#8a5100"));
});
