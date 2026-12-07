// The Approve inbox: what waits for a touch. Nothing approves without this
// browser's passkey (touch.js), and there is no URL that approves (§9.6).
// A box's land is approved on its Review screen, next to its diff; a v2
// approval request is approved here, with a touch for exactly that request.
import { h } from "../dom.js";
import { visible } from "../format.js";
import { ACTIONS } from "../actions.js";
import { Client } from "../wire.js";
import { className, promptAction, timeLeft } from "../inboxlogic.js";
import { show } from "../touchprompt.js";
import { leaveIfUnpaired } from "../unpaired.js";
import { poller } from "../poller.js";
import { touch } from "../touch.js";
import { patchList } from "../keyed.js";
import { announce } from "../announce.js";
import { pauseControl, isPaused, setText, codeNode, showResult, errorNode, busyWhile } from "../a11y.js";
import { t, tn, errorText } from "../i18n.js";

export const POLL_MS = 5000;
const BOX_ID = /^[a-z0-9][a-z0-9-]{0,39}$/;

// A row's key for keyed.js: what the owner sees of the item (its class,
// box, code and deadline). Only a list key, never a link or an action.
function itemKey(p, i) {
  const parts = [p.class, p.box_id, p.short_code, p.expires_at];
  return parts.every((x) => x === undefined) ? `item:#${i}` : `item:${JSON.stringify(parts)}`;
}

export function view(client) {
  const head = h("p", { role: "status", "aria-live": "polite" }, t("common.loading"));
  const note = h("p", { class: "error", role: "alert" });
  const list = h("div", { class: "inbox" });
  // A plain container: the prompts in it carry their own role (one alert).
  const prompt = h("div", {});
  const pause = pauseControl(t("common.pauseUpdates"), (paused) => {
    if (!paused) refresh.tick();
  });
  const root = h("section", { class: "inbox-screen" }, h("h1", {}, t("inbox.title")), head, h("p", {}, pause), note, list, prompt);
  let timer = null;
  let stopped = false;
  // The "N left" text of each row, updated in place every poll.
  const lefts = new Map();

  function row(p, now, key) {
    const tl = timeLeft(p.expires_at, now);
    const boxId = typeof p.box_id === "string" && BOX_ID.test(p.box_id) ? p.box_id : null;
    const left = h("span", {}, tl.text);
    lefts.set(key, left);
    const kids = [
      h("h2", {}, visible(className(p.class)), tl.expired ? " " : "", tl.expired ? h("span", { class: "badge" }, t("common.expired")) : ""),
      h("p", {}, visible(p.summary)),
      boxId ? h("p", {}, tn("common.box", { box: h("a", { href: `#/box/${boxId}`, "data-focus": "box" }, boxId) })) : null,
      h("p", {}, tn("common.code", { code: codeNode(p.short_code) })),
      h("p", { class: "muted" }, left),
    ];
    if (!tl.expired && p.class === "land" && boxId) {
      // The diff is on the Review screen; Approve there asks the touch.
      const review = () => {
        location.hash = `#/box/${boxId}`;
      };
      kids.push(h("p", {}, h("button", { type: "button", class: "primary", "data-focus": "go", on: { click: review } }, t("inbox.reviewAndApprove"))));
    } else if (!tl.expired) {
      const open = () =>
        prompt.replaceChildren(
          show(
            { short_code: p.short_code },
            { action: promptAction(p.class), id: boxId ?? "", summary: `${visible(className(p.class))}: ${p.summary}` },
          ),
        );
      kids.push(h("p", {}, h("button", { type: "button", class: "primary", "data-focus": "go", on: { click: open } }, t("inbox.open"))));
    }
    return h("article", { class: tl.expired ? "card expired" : "card" }, ...kids);
  }

  let approving = false;

  // A v2 approval request (approval.list): with a touch class, Approve asks
  // the daemon for a touch bound to that request and this browser's passkey.
  function approvalRow(r) {
    const n = Number.isSafeInteger(r.id) && r.id >= 0 ? r.id : null;
    const cls = typeof r.touch_class === "string" ? r.touch_class : null;
    const what = [r.type, r.service, r.operation].filter((x) => typeof x === "string").join(" ");
    const kids = [
      h("h2", {}, t("inbox.request", { id: n === null ? "?" : String(n) }), cls ? ` · ${visible(className(cls))}` : ""),
      h("p", {}, visible(what)),
      typeof r.project === "string" ? h("p", { class: "muted" }, t("inbox.project", { project: visible(r.project) })) : null,
    ];
    if (n !== null && cls) {
      // An approval in flight holds off a re-render for a new locale.
      const approve = () => busyWhile(async () => {
        if (approving) return;
        approving = true;
        let a;
        try {
          a = await touch(client, {
            action: ACTIONS.approve,
            args: { id: n },
            mount: (node) => prompt.replaceChildren(node),
            retry: approve,
          });
        } finally {
          approving = false;
        }
        if (stopped || (await leaveIfUnpaired(a))) return;
        if (a.error === "not_approved") return; // the prompt says so
        // The touch prompt had focus; the outcome takes it.
        if (a.ok) {
          const done = t("inbox.approved", { id: String(n) });
          showResult(prompt, h("p", {}, done), true);
          announce(done, { force: true });
          refresh.now();
          return;
        }
        showResult(prompt, h("p", { class: "error", role: "alert" }, errorNode(a)), true);
      });
      kids.push(h("p", {}, h("button", { type: "button", class: "primary", "data-focus": "go", on: { click: approve } }, t("common.approveWithTouch"))));
    } else {
      kids.push(h("p", { class: "muted" }, t("inbox.onMachine")));
    }
    return h("article", { class: "card" }, ...kids);
  }

  async function poll() {
    if (stopped) return;
    const a = await client.send(ACTIONS.inbox, {});
    if (stopped) return;
    if (await leaveIfUnpaired(a)) return;
    if (!a.ok) {
      setText(head, t("inbox.loadFailed"));
      setText(note, errorText(a), errorNode(a));
      return;
    }
    setText(note, "");
    const items = Array.isArray(a.result?.items) ? a.result.items : [];
    // v2 approval requests this owner may decide; none when unavailable.
    const r = await client.send(ACTIONS.approvals, {});
    if (stopped) return;
    const reqs = r.ok && Array.isArray(r.result?.items) ? r.result.items.filter((x) => x && typeof x === "object") : [];
    const now = Math.floor(Date.now() / 1000);
    const n = items.length + reqs.length;
    // Written only when it changes: the header is a live region.
    setText(head, n ? t("inbox.waiting", { n }) : t("inbox.nothing"));
    // Rows keyed by request: an unchanged row keeps its node and focus
    // (WS-A11Y-1); its time left is updated in place.
    const keyed = [
      ...items.map((p, i) => {
        const key = itemKey(p, i);
        const t = timeLeft(p.expires_at, now);
        return { key, sig: JSON.stringify([p.class, p.summary, p.box_id, p.short_code, t.expired]), render: () => row(p, now, key) };
      }),
      ...reqs.map((r, i) => ({
        key: `req:${Number.isSafeInteger(r.id) ? r.id : `#${i}`}`,
        sig: JSON.stringify(r),
        render: () => approvalRow(r),
      })),
    ];
    patchList(list, keyed, (it) => it.sig);
    const live = new Set(keyed.map((it) => it.key));
    for (const key of lefts.keys()) if (!live.has(key)) lefts.delete(key);
    items.forEach((p, i) => {
      const span = lefts.get(itemKey(p, i));
      if (span) setText(span, timeLeft(p.expires_at, now).text);
    });
  }

  const refresh = poller(poll);

  function tick() {
    if (document.visibilityState === "visible" && !isPaused(pause)) refresh.tick();
  }

  function stop() {
    stopped = true;
    if (timer !== null) clearInterval(timer);
    timer = null;
    window.removeEventListener("hashchange", stop);
    document.removeEventListener("visibilitychange", tick);
  }

  refresh.tick();
  timer = setInterval(tick, POLL_MS);
  document.addEventListener("visibilitychange", tick);
  window.addEventListener("hashchange", stop);
  return root;
}

export function render() {
  return view(new Client());
}
