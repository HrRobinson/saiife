// The overview: one card per box, polled every 3 s while the tab is visible.
import { h } from "../dom.js";
import { visible, runtime } from "../format.js";
import { ACTIONS } from "../actions.js";
import { Client } from "../wire.js";
import { countsLine, loadLine, preview, hrefFor, reorderIds, stateClass, showsRuntime, doneText } from "../overviewlogic.js";
import { leaveIfUnpaired } from "../unpaired.js";
import { poller } from "../poller.js";
import { patchList } from "../keyed.js";
import { pauseControl, isPaused, setText } from "../a11y.js";
import { t, errorText } from "../i18n.js";

export const POLL_MS = 3000;

function message(a) {
  return visible(errorText(a));
}

function taskNode(task) {
  const p = preview(task);
  const text = h("span", {}, visible(p.text));
  if (!p.cut) return h("p", {}, text);
  let open = false;
  const more = h("button", { type: "button", "aria-expanded": "false", "data-focus": "more" }, t("overview.showAll"));
  more.addEventListener("click", () => {
    open = !open;
    text.replaceChildren(visible(open ? task : p.text));
    more.replaceChildren(open ? t("overview.showLess") : t("overview.showAll"));
    more.setAttribute("aria-expanded", String(open));
  });
  return h("p", {}, text, "… ", more);
}

export function view(client) {
  // The live header: box counts only, written when they change.
  const head = h("p", { role: "status", "aria-live": "polite" }, t("common.loading"));
  // CPU and RAM change every poll: plain text, not announced.
  const load = h("p", { class: "muted" });
  // The result of the last action: polls never touch it.
  const status = h("p", { role: "status", "aria-live": "polite" });
  // Why the last poll failed; cleared by the next good one.
  const note = h("p", { class: "error", role: "alert" });
  const list = h("div", { class: "boxes" });
  const lock = h("button", { type: "button", class: "danger" }, t("overview.lockdown"));
  const pause = pauseControl(t("common.pauseUpdates"), (paused) => {
    if (!paused) refresh.tick();
  });
  const root = h("section", { class: "overview" }, h("h1", {}, t("overview.title")), head, load, h("p", {}, pause), h("p", {}, lock), status, note, list);
  let last = [];
  // The "Running for" text of each card, updated in place every poll.
  const runtimes = new Map();
  let timer = null;
  let stopped = false;

  async function act(action, args) {
    const a = await client.send(action, args);
    if (stopped) return;
    if (await leaveIfUnpaired(a)) return;
    status.className = a.ok ? "" : "error";
    status.replaceChildren(a.ok ? doneText(action) : message(a));
    // Always show the machine's state after an action, even mid-poll.
    refresh.now();
  }

  function card(b, now) {
    const href = hrefFor(b);
    const title = h("h2", {}, href ? h("a", { href, "data-focus": "title" }, visible(b.id)) : visible(b.id));
    const kids = [
      title,
      h("p", {}, h("span", { class: `badge ${stateClass(b.state)}` }, visible(b.state))),
      taskNode(b.task),
      h("p", { class: "muted" }, `${visible(b.template)} · ${visible(b.repo)}`),
    ];
    if (showsRuntime(b)) {
      const span = h("span", {}, t("overview.runningFor", { time: runtime(b.started_at, now) }));
      runtimes.set(b.id, span);
      kids.push(h("p", { class: "muted" }, span));
    }
    if (b.state === "queued") {
      const move = (dir, key) => {
        const ids = reorderIds(last, b.id, dir);
        return h(
          "button",
          { type: "button", disabled: ids === null, "aria-label": t(key, { id: visible(b.id) }), "data-focus": dir < 0 ? "up" : "down", on: { click: () => act(ACTIONS.reorder, { ids: reorderIds(last, b.id, dir) }) } },
          dir < 0 ? "↑" : "↓",
        );
      };
      kids.push(h("p", {}, move(-1, "overview.moveUp"), " ", move(1, "overview.moveDown")));
    }
    return h("article", { class: "card" }, ...kids);
  }

  async function poll() {
    if (stopped) return;
    const a = await client.send(ACTIONS.overview, {});
    if (stopped) return;
    if (await leaveIfUnpaired(a)) return;
    if (!a.ok) {
      setText(head, t("overview.loadFailed"));
      setText(note, message(a));
      return;
    }
    setText(note, "");
    const ov = a.result;
    last = Array.isArray(ov.boxes) ? ov.boxes : [];
    setText(head, countsLine(ov));
    setText(load, loadLine(ov));
    const now = Math.floor(Date.now() / 1000);
    // Rows keyed by box id: an unchanged card keeps its node, so focus and
    // an open "Show all" survive the poll (WS-A11Y-1). The running time is
    // not part of the key's data; it is updated in place below.
    const items = last.map((b) => ({
      key: `box:${b.id}`,
      sig: JSON.stringify([b, reorderIds(last, b.id, -1) === null, reorderIds(last, b.id, 1) === null]),
      render: () => card(b, now),
    }));
    if (items.length === 0) items.push({ key: "empty", sig: "", render: () => h("p", { class: "muted" }, t("overview.empty")) });
    patchList(list, items, (it) => it.sig);
    const ids = new Set(last.map((b) => b.id));
    for (const id of runtimes.keys()) if (!ids.has(id)) runtimes.delete(id);
    for (const b of last) {
      const span = runtimes.get(b.id);
      if (span && showsRuntime(b)) setText(span, t("overview.runningFor", { time: runtime(b.started_at, now) }));
    }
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

  lock.addEventListener("click", () => {
    if (window.confirm(t("overview.confirmLockdown"))) act(ACTIONS.lockdownOn, {});
  });
  refresh.tick();
  timer = setInterval(tick, POLL_MS);
  // Coming back to the tab refreshes at once.
  document.addEventListener("visibilitychange", tick);
  window.addEventListener("hashchange", stop);
  return root;
}

export function render() {
  return view(new Client());
}
