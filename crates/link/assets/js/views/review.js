// Review one done box: its diff and tests, then Approve / Reject / Revise.
// Approve and Revise ask this browser's passkey (touch.js, plan 31).
// One box.diff answer is shown as is; the renderer caps it at 2000 lines.
import { h } from "../dom.js";
import { visible, short } from "../format.js";
import { ACTIONS, outcome } from "../actions.js";
import { Client } from "../wire.js";
import { parse, render as renderDiff } from "../diff.js";
import { show } from "../touchprompt.js";
import { leaveIfUnpaired } from "../unpaired.js";
import { touch, pendingLand } from "../touch.js";
import { announce } from "../announce.js";
import { showResult, errorNode, withReason, busyWhile } from "../a11y.js";
import { t, tn, num } from "../i18n.js";

function statusOf(f) {
  const s = f.status;
  if (s === "added") return t("review.added");
  if (s === "deleted") return t("review.deleted");
  if (s && typeof s === "object" && s.renamed) return t("review.renamed", { from: visible(s.renamed.from) });
  return t("review.modified");
}

function fileRow(f) {
  const counts = f.binary ? t("review.binary") : `+${num(Number(f.added) || 0)} −${num(Number(f.removed) || 0)}`;
  return h("li", {}, h("code", {}, visible(f.path)), ` · ${statusOf(f)} · ${counts}`);
}

function testsLine(r) {
  if (!r) return h("p", { class: "muted" }, t("review.noTests"));
  const failed = Number(r.failed) || 0;
  return h(
    "p",
    { class: failed > 0 ? "error" : "" },
    // The summary is the machine's text, put in as it came (escaped).
    t("review.tests", { passed: Number(r.passed) || 0, failed, skipped: Number(r.skipped) || 0, summary: visible(r.summary) }),
  );
}

// FU1: the box changed files while its in-box guard reported no checks.
// Verbatim saiife_wire::source::GUARD_SKIPPED_WHY (crates/link/tests/assets.rs checks it).
export const GUARD_SKIPPED =
  "the box changed files but its in-box guard reported no checks; the hook may have been disabled (a signal only: the box boundary still applies)";

// A warning badge when the daemon flagged the box; nothing otherwise.
function guardNote(g) {
  if (!g || g.skipped !== true) return null;
  return h(
    "p",
    { class: "banner", role: "note" },
    h("span", { class: "badge", title: GUARD_SKIPPED }, t("review.guardSkipped")),
    " ",
    GUARD_SKIPPED.charAt(0).toUpperCase() + GUARD_SKIPPED.slice(1),
  );
}

// The digest, short; a tap shows all of it. Its name is the digest itself
// (no aria-label): what a screen reader says is what the land binds to.
function digest(sha) {
  let open = false;
  const b = h("button", { type: "button", class: "digest", "aria-expanded": "false" }, short(visible(sha)));
  b.addEventListener("click", () => {
    open = !open;
    b.replaceChildren(open ? visible(sha) : short(visible(sha)));
    b.setAttribute("aria-expanded", String(open));
  });
  return b;
}

// `credentials` is navigator.credentials unless a test hands in a fake.
export function view(client, id, { credentials } = {}) {
  const head = h("div", {}, h("p", { role: "status", "aria-live": "polite" }, t("review.loading")));
  const body = h("div", {});
  // A plain container: what goes in it carries its own role (one alert).
  const out = h("div", {});
  const approve = h("button", { type: "button", class: "primary", disabled: true }, t("review.approve"));
  const reject = h("button", { type: "button", class: "danger", disabled: true }, t("review.reject"));
  const reviseBtn = h("button", { type: "button", "aria-expanded": "false" }, t("review.revise"));
  const note = h("textarea", { id: "revise-comment", name: "comment", rows: 3 });
  const submitRevise = h("button", { type: "submit", class: "primary" }, t("review.reviseSend"));
  const reviseForm = h(
    "form",
    {},
    h("label", { for: "revise-comment" }, t("review.reviseLabel")),
    note,
    h("p", {}, submitRevise),
  );
  reviseForm.hidden = true;
  let sha = null;
  let loaded = false; // the diff is on the page (Reject needs it)
  let inFlight = false; // one request at a time
  let left = false;
  // A touch prompt had focus during the last request: its outcome takes it.
  let touched = false;
  const result = (node) => showResult(out, node, touched);

  // Approve needs the digest, Reject the diff; nothing while a request runs.
  const buttons = () => {
    approve.disabled = inFlight || sha === null;
    reject.disabled = inFlight || !loaded;
    reviseBtn.disabled = inFlight;
    submitRevise.disabled = inFlight;
  };

  const leave = () => {
    left = true;
  };
  window.addEventListener("hashchange", leave, { once: true });

  // An action in flight holds off a re-render for a new locale.
  function run(...a) {
    return busyWhile(() => runNow(...a));
  }

  async function runNow(action, args, summary, onDone) {
    if (inFlight) return;
    inFlight = true;
    buttons();
    out.replaceChildren(h("p", { class: "muted" }, t("common.working")));
    let a;
    touched = false;
    const mount = (n) => {
      touched = true;
      if (!left) out.replaceChildren(n);
    };
    const opts = {
      ...(credentials ? { credentials } : {}),
      retry: () => run(action, args, summary, onDone),
    };
    try {
      if (action === ACTIONS.land) {
        // A land always needs a touch (no steer window covers it): answer
        // the box's pending land straight away, with no proof-less frame
        // first. None pending, or no passkey here: the machine prompt.
        const p = await pendingLand(client, id);
        if (left) return;
        a = p
          ? await touch(client, { action, args, ...p, mount, ...opts })
          : { ok: false, error: "forbidden", rule: "touch_required", message: "" };
      } else {
        a = await client.send(action, args);
        // Revise asks the daemon for a touch when no steer window is open.
        if (!left && outcome(a) === "needs_touch") a = await touch(client, { action, args, mount, ...opts });
      }
    } finally {
      inFlight = false;
      buttons();
    }
    if (left) return;
    if (await leaveIfUnpaired(a)) return;
    if (a.error === "not_approved") return; // the prompt says "Not approved"
    if (a.rule === "touch_unavailable") return result(show(a, { action, id, summary }));
    const o = outcome(a);
    // A touch-level action is never shown as done here.
    if (o === "needs_touch") return result(show(a, { action, id, summary }));
    if (o === "done") return onDone();
    result(h("p", { class: "error", role: "alert" }, errorNode(a)));
  }

  approve.addEventListener("click", () => {
    if (sha === null) return;
    run(ACTIONS.land, { id, diff_sha256: sha }, t("touch.whatLand"), () => {
      const done = t("review.accepted");
      result(h("p", {}, done));
      announce(done, { force: true });
    });
  });
  reject.addEventListener("click", () => {
    if (!loaded || inFlight) return;
    if (!window.confirm(t("review.confirmDiscard"))) return;
    run(ACTIONS.discard, { id }, t("review.summaryDiscard"), () => {
      location.hash = "#/overview";
    });
  });
  reviseBtn.addEventListener("click", () => {
    reviseForm.hidden = !reviseForm.hidden;
    reviseBtn.setAttribute("aria-expanded", String(!reviseForm.hidden));
    if (!reviseForm.hidden) note.focus();
  });
  reviseForm.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const comment = note.value;
    if (comment.trim() === "") return;
    run(ACTIONS.revise, { id, comment }, t("review.summaryRevise"), () => {
      const done = t("review.revising");
      result(h("p", {}, done));
      announce(done, { force: true });
    });
  });

  async function load() {
    const a = await client.send(ACTIONS.diff, { id });
    if (left) return;
    if (await leaveIfUnpaired(a)) return;
    if (!a.ok) {
      head.replaceChildren(h("p", { class: "error", role: "alert" }, withReason("review.loadFailed", a)));
      return;
    }
    const d = a.result || {};
    sha = typeof d.diff_sha256 === "string" ? d.diff_sha256 : null;
    const files = Array.isArray(d.files) ? d.files : [];
    const guard = guardNote(d.guard);
    const kids = [
      ...(guard ? [guard] : []),
      h("p", {}, tn("review.baseCommit", { commit: h("code", {}, short(visible(d.base_commit))), digest: sha === null ? "?" : digest(sha) })),
      h("p", {}, t("review.filesChanged", { files: t("review.files", { n: files.length }) })),
      h("ul", { class: "files" }, files.map(fileRow)),
      testsLine(d.tests),
    ];
    if (d.truncated) {
      kids.push(
        h(
          "p",
          { class: "banner", role: "note" },
          // The command is never translated.
          tn("review.truncated", { command: h("code", {}, `saiife box diff ${id}`) }),
        ),
      );
    }
    head.replaceChildren(...kids);
    const r = renderDiff(parse(d.unified), h, {});
    body.replaceChildren(...r.nodes);
    loaded = true;
    buttons();
  }

  load();
  return h(
    "section",
    { class: "review" },
    h("h1", {}, t("review.title", { id: visible(id) })),
    h("p", {}, h("a", { href: "#/overview" }, t("common.backToOverview"))),
    head,
    body,
    reviseForm,
    out,
    h("div", { class: "actions" }, approve, reject, reviseBtn),
  );
}

export function render(route) {
  return view(new Client(), route.id);
}
