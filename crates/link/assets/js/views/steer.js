// Steer one box: a message, Pause, Resume, Stop, and the box's terminal,
// read only (plan 31). Steer and Resume need a touch unless a steer window
// for this box is open; the touch is asked here (touch.js).
import { h } from "../dom.js";
import { visible } from "../format.js";
import { ACTIONS, outcome } from "../actions.js";
import { Client } from "../wire.js";
import { counter } from "../overviewlogic.js";
import { show } from "../touchprompt.js";
import { leaveIfUnpaired } from "../unpaired.js";
import { touch } from "../touch.js";
import { poller, render as renderTerm, lines as termLines } from "../term.js";
import { announce } from "../announce.js";
import { pauseControl, isPaused, setText, showResult, errorNode, withReason, busyWhile } from "../a11y.js";
import { t, errorText } from "../i18n.js";

// The pane: one <pre> of text, no controls. Polled while the page is
// visible and not paused, at most once per second; stops when the box's
// terminal ended and when the page leaves this screen. The <pre> stays
// the same node (a labelled region the keyboard can scroll, WS-A11Y-8/10);
// only its text changes, and only when the screen did.
function terminal(client, id) {
  const pre = renderTerm(null, h, { tabindex: 0, role: "region", "aria-labelledby": "term-title" });
  const note = h("p", { class: "muted", role: "status", "aria-live": "polite" }, t("term.loading"));
  let shown = null;
  const pause = pauseControl(t("common.pauseUpdates"), (paused) => {
    setText(note, paused ? t("common.updatesPaused") : t("steer.readOnly"));
    if (!paused) p.tick();
  });
  const p = poller({
    client,
    id,
    isVisible: () => document.visibilityState === "visible" && !isPaused(pause),
    onUpdate: async ({ screen, ended, failed, error }) => {
      if (error) {
        if (await leaveIfUnpaired(error)) return p.stop();
        // Stopped for good: a plain sentence. Busy: say so and keep trying.
        if (!failed) setText(note, t("steer.termBusy"));
        else if (!error.message) setText(note, t("term.unreadableBecause", { why: "" }).trim());
        else {
          // Trimmed as before; nodes only when the reason carries a lang span.
          const text = t("term.unreadableBecause", { why: errorText(error) }).trim();
          const plain = errorNode(error).every((x) => typeof x === "string");
          setText(note, text, plain ? undefined : withReason("term.unreadableBecause", error));
        }
        return;
      }
      const ls = termLines(screen);
      const joined = ls.join("");
      if (joined !== shown) {
        shown = joined;
        pre.replaceChildren(...ls);
      }
      // The status line is a live region: written only when it changes.
      setText(note, ended ? t("term.ended") : isPaused(pause) ? t("common.updatesPaused") : t("steer.readOnly"));
    },
  });
  p.start();
  window.addEventListener("hashchange", () => p.stop(), { once: true });
  // The pause button sits after the pane: nothing inside the pane can act.
  return [h("section", { class: "terminal" }, h("h2", { id: "term-title" }, t("term.title")), pre, note), h("p", {}, pause)];
}

export function view(client, id) {
  // The counter is the field's description, not a live region: it would
  // speak on every key. Going over the limit is announced once.
  const input = h("textarea", { id: "steer-msg", name: "msg", rows: 4, "aria-describedby": "steer-count" });
  const count = h("p", { id: "steer-count", class: "muted" }, counter("").text);
  // A plain container: what goes in it carries its own role (one alert).
  const out = h("div", {});
  const send = h("button", { type: "submit", class: "primary" }, t("steer.send"));

  // An action in flight holds off a re-render for a new locale.
  function run(...a) {
    return busyWhile(() => runNow(...a));
  }

  async function runNow(action, args, summary, okText) {
    out.replaceChildren(h("p", { class: "muted" }, t("common.working")));
    // After a touch, focus goes to the outcome (the prompt it was on is gone).
    let touched = false;
    const result = (node) => showResult(out, node, touched);
    let a = await client.send(action, args);
    if (await leaveIfUnpaired(a)) return;
    if (outcome(a) === "needs_touch") {
      // No open steer window: ask this browser's passkey.
      touched = true;
      a = await touch(client, { action, args, mount: (n) => out.replaceChildren(n), retry: () => run(action, args, summary, okText) });
      if (await leaveIfUnpaired(a)) return;
      if (a.error === "not_approved") return; // the prompt says "Not approved"
      if (a.rule === "touch_unavailable") return result(show(a, { action, id, summary }));
    }
    const o = outcome(a);
    if (o === "needs_touch") return result(show(a, { action, id, summary }));
    if (o === "done") {
      result(h("p", {}, okText));
      announce(okText, { force: true });
      return;
    }
    result(h("p", { class: "error", role: "alert" }, errorNode(a)));
  }

  let over = false;
  input.addEventListener("input", () => {
    const c = counter(input.value);
    count.replaceChildren(c.text);
    count.className = c.over ? "error" : "muted";
    send.disabled = c.over;
    input.setAttribute("aria-invalid", String(c.over));
    if (c.over && !over) announce(t("steer.tooLong", { count: c.text }));
    over = c.over;
  });
  const submit = (ev) => {
    ev.preventDefault();
    const msg = input.value;
    if (msg === "" || counter(msg).over) return;
    run(ACTIONS.steer, { id, msg }, t("touch.whatSteer"), t("steer.sent"));
  };
  const simple = (label, action, okText, cls, ask) =>
    h("button", {
      type: "button",
      class: cls,
      on: {
        click: () => {
          if (ask && !window.confirm(ask)) return;
          run(action, { id }, label, okText);
        },
      },
    }, label);

  return h(
    "section",
    { class: "steer" },
    h("h1", {}, t("steer.title", { id: visible(id) })),
    h("p", {}, h("a", { href: "#/overview" }, t("common.backToOverview"))),
    h("form", { on: { submit } }, h("label", { for: "steer-msg" }, t("steer.messageLabel")), input, count, h("p", {}, send)),
    h(
      "div",
      { class: "actions" },
      simple(t("steer.pause"), ACTIONS.pause, t("steer.paused"), ""),
      simple(t("steer.resume"), ACTIONS.resume, t("steer.resumed"), ""),
      simple(t("steer.stop"), ACTIONS.stop, t("steer.stopped"), "danger", t("steer.confirmStop")),
    ),
    out,
    ...terminal(client, id),
  );
}

export function render(route) {
  return view(new Client(), route.id);
}
