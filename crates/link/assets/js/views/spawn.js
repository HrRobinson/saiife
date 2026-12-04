// Start a new box from a template: Start now or Queue.
import { h } from "../dom.js";
import { visible } from "../format.js";
import { ACTIONS, outcome } from "../actions.js";
import { Client } from "../wire.js";
import { templateLabel, credentialLabel, noticeText, taskCounter, checkRepo, checkTask, needsTouchBadge, spawnArgs } from "../inboxlogic.js";
import { show } from "../touchprompt.js";
import { leaveIfUnpaired } from "../unpaired.js";
import { touch } from "../touch.js";
import { announce } from "../announce.js";
import { showResult, errorNode, busyWhile } from "../a11y.js";
import { t } from "../i18n.js";

export function view(client) {
  const select = h("select", { id: "spawn-template", name: "template" });
  const info = h("p", { class: "muted", "aria-live": "polite" });
  const repo = h("input", { id: "spawn-repo", name: "repo", type: "text", maxlength: 200 });
  // The counter describes the field; it is not a live region (it would
  // speak on every key). Going over the limit is announced once.
  const task = h("textarea", { id: "spawn-task", name: "task", rows: 6, "aria-describedby": "spawn-count" });
  const count = h("p", { id: "spawn-count", class: "muted" }, taskCounter("").text);
  // A plain container: what goes in it carries its own role (one alert).
  const out = h("div", {});
  const now = h("button", { type: "button", class: "primary", disabled: true }, t("spawn.startNow"));
  const queue = h("button", { type: "button", disabled: true }, t("spawn.queue"));
  let templates = [];
  let inFlight = false;

  const buttons = (on) => {
    now.disabled = !on;
    queue.disabled = !on;
  };

  function describe() {
    const tpl = templates.find((x) => x.name === select.value);
    if (!tpl) return info.replaceChildren();
    info.replaceChildren(
      visible(tpl.description),
      needsTouchBadge(tpl) ? " " : "",
      needsTouchBadge(tpl) ? h("span", { class: "badge" }, t("spawn.needsTouch")) : "",
      tpl.beta ? " " : "",
      tpl.beta ? h("span", { class: "badge" }, t("spawn.beta")) : "",
      " ",
      h("span", { class: "muted" }, credentialLabel(tpl)),
      noticeText(tpl) ? " " : "",
      noticeText(tpl) ? h("span", { class: "muted" }, noticeText(tpl)) : "",
    );
  }

  async function load() {
    const a = await client.send(ACTIONS.templates, {});
    if (await leaveIfUnpaired(a)) return;
    if (!a.ok || !Array.isArray(a.result)) {
      out.replaceChildren(h("p", { class: "error", role: "alert" }, errorNode(a, "spawn.loadFailed")));
      return;
    }
    templates = a.result;
    select.replaceChildren(...templates.map((tpl) => h("option", { value: tpl.name }, templateLabel(tpl))));
    describe();
    buttons(templates.length > 0);
    if (templates.length === 0) out.replaceChildren(h("p", { class: "muted" }, t("spawn.noTemplates")));
  }

  // Mark the field a problem is about, tie the message to it, focus it
  // (WS-A11Y-14). null clears both fields.
  function invalid(field, problem) {
    repo.setAttribute("aria-invalid", String(field === repo));
    task.setAttribute("aria-invalid", String(field === task));
    if (field === repo) repo.setAttribute("aria-describedby", "spawn-error");
    else repo.removeAttribute("aria-describedby");
    task.setAttribute("aria-describedby", field === task ? "spawn-count spawn-error" : "spawn-count");
    if (!field) return;
    out.replaceChildren(h("p", { id: "spawn-error", class: "error", role: "alert" }, problem));
    field.focus();
  }

  // A spawn in flight holds off a re-render for a new locale.
  function go(startNow) {
    return busyWhile(() => goNow(startNow));
  }

  async function goNow(startNow) {
    if (inFlight) return;
    const repoProblem = checkRepo(repo.value);
    const taskProblem = repoProblem ? null : checkTask(task.value);
    if (repoProblem) return invalid(repo, repoProblem);
    if (taskProblem) return invalid(task, taskProblem);
    invalid(null);
    inFlight = true;
    buttons(false);
    out.replaceChildren(h("p", { class: "muted" }, t("common.working")));
    const args = spawnArgs(select.value, repo.value, task.value, startNow);
    // After a touch, focus goes to the outcome (the prompt it was on is gone).
    let touched = false;
    const result = (node) => showResult(out, node, touched);
    let a;
    try {
      a = await client.send(ACTIONS.spawn, args);
      // A template with secrets or egress: this browser's passkey, with the
      // daemon's summary (shown through visible(): a repo may carry bidi).
      if (outcome(a) === "needs_touch") {
        touched = true;
        a = await touch(client, { action: ACTIONS.spawn, args, mount: (n) => out.replaceChildren(n), retry: () => go(startNow) });
      }
    } finally {
      inFlight = false;
      buttons(templates.length > 0);
    }
    if (await leaveIfUnpaired(a)) return;
    if (a.error === "not_approved") return; // the prompt says "Not approved"
    const o = outcome(a);
    if (o === "done") {
      location.hash = "#/overview";
      return;
    }
    if (o === "needs_touch" || a.rule === "touch_unavailable") {
      return result(show(a, { action: ACTIONS.spawn, id: "", summary: t("spawn.summary", { template: visible(args.template), repo: visible(args.repo) }) }));
    }
    result(h("p", { class: "error", role: "alert" }, errorNode(a)));
  }

  select.addEventListener("change", describe);
  let over = false;
  task.addEventListener("input", () => {
    const c = taskCounter(task.value);
    count.replaceChildren(c.text);
    count.className = c.over ? "error" : "muted";
    if (c.over && !over) announce(t("spawn.tooLong", { count: c.text }));
    over = c.over;
  });
  now.addEventListener("click", () => go(true));
  queue.addEventListener("click", () => go(false));
  load();

  return h(
    "section",
    { class: "spawn" },
    h("h1", {}, t("spawn.title")),
    h("form", { on: { submit: (ev) => ev.preventDefault() } },
      h("p", {}, h("label", { for: "spawn-template" }, t("spawn.template")), select),
      info,
      h("p", {}, h("label", { for: "spawn-repo" }, t("spawn.repo")), repo),
      h("p", {}, h("label", { for: "spawn-task" }, t("spawn.task")), task),
      count,
      h("p", {}, now, " ", queue),
    ),
    out,
  );
}

export function render() {
  return view(new Client());
}
