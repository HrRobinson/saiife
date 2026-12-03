// The panels for an action that needs a touch. They never look like success.
// `show`: the machine route (no passkey here, or no touch to answer).
// `touchNow` / `notApproved`: the browser's own touch (plan 31, touch.js);
// the short code is on the page before the passkey dialog opens (§8.3).
import { h } from "./dom.js";
import { visible } from "./format.js";
import { codeNode } from "./a11y.js";
import { machineCommand } from "./overviewlogic.js";
import { t, tn, errorText } from "./i18n.js";

// Client-made descriptions for the machine route only (show()); never
// under "Asked:" during a touch.
const WHAT = {
  "box.steer": "touch.whatSteer",
  "box.resume": "touch.whatResume",
  "box.land": "touch.whatLand",
};

// -> a node to put in the page. `summary` is a short text of what was asked.
export function show(refusal, { action, id, summary } = {}) {
  const code = refusal && typeof refusal.short_code === "string" ? refusal.short_code : null;
  const what = summary || (Object.hasOwn(WHAT, action) ? t(WHAT[action]) : String(action));
  const cmd = id ? machineCommand(action, id) : null;
  return h(
    "section",
    { class: "touchprompt", role: "alert" },
    h("h2", { tabindex: -1 }, t("touch.notDone")),
    h("p", {}, t("touch.asked", { what: visible(what) })),
    id ? h("p", {}, t("common.box", { box: visible(id) })) : null,
    code ? h("p", {}, tn("common.code", { code: codeNode(code) })) : null,
    h("p", {}, t("touch.needsTouch")),
    cmd ? h("p", { class: "muted" }, t("touch.runOnMachine")) : h("p", { class: "muted" }, t("touch.approveOnMachine")),
    cmd ? h("pre", {}, cmd) : null,
    refusal && refusal.message ? h("p", { class: "muted" }, visible(errorText(refusal))) : null,
  );
}

// English source texts (the catalogs' touch.uv / touch.noDescription); the
// prompts show the active locale's.
export const UV = "Needs Face ID, fingerprint or PIN.";

// Shown under "Asked:" when the daemon's touch request has no summary. The
// page never puts its own words there: during a real touch, "Asked:" is
// only ever the machine's text (RISK-1). This fixed line is translated; the
// daemon's summary never is.
export const NO_DESCRIPTION = "(no description from the machine)";

// The touch prompt while the passkey dialog is open. `summary` and the
// short code come from the daemon's touch request; `minutes` is how long
// the dialog waits. The heading can take focus (touch.js moves it there).
function asked(summary) {
  return typeof summary === "string" && summary.trim() !== "" ? visible(summary) : t("touch.noDescription");
}

export function touchNow({ id, summary, short_code, minutes } = {}) {
  return h(
    "section",
    { class: "touchprompt", role: "alert" },
    h("h2", { tabindex: -1 }, t("touch.now")),
    h("p", {}, t("touch.asked", { what: asked(summary) })),
    id ? h("p", {}, t("common.box", { box: visible(id) })) : null,
    h("p", {}, tn("common.code", { code: codeNode(short_code) })),
    h("p", {}, t("touch.checkCode")),
    Number.isFinite(minutes) && minutes > 0 ? h("p", {}, t("touch.minutes", { minutes })) : null,
    h("p", { class: "muted" }, t("touch.uv")),
  );
}

// A touch that was cancelled, timed out, failed or used another passkey.
// "Asked:" follows touchNow's rule: the daemon's summary or NO_DESCRIPTION.
// `retry`: when given, a "Try again" button that calls it. The heading can
// take focus (touch.js moves it there), so Tab goes on to "Try again".
export function notApproved({ id, summary } = {}, { retry } = {}) {
  return h(
    "section",
    { class: "touchprompt", role: "alert" },
    h("h2", { tabindex: -1 }, t("touch.notApproved")),
    h("p", {}, t("touch.asked", { what: asked(summary) })),
    id ? h("p", {}, t("common.box", { box: visible(id) })) : null,
    h("p", {}, t("touch.nothingSent")),
    h("p", { class: "muted" }, t("touch.uv")),
    typeof retry === "function" ? h("p", {}, h("button", { type: "button", on: { click: () => retry() } }, t("touch.tryAgain"))) : null,
  );
}
