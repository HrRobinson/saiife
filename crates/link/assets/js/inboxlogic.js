// Pure helpers for the Approve inbox and Spawn screens. No DOM.
import { ago, visible } from "./format.js";
import { t } from "./i18n.js";

export const MAX_TASK_BYTES = 8192;
export const MAX_REPO_CHARS = 200;

// The touch classes with words (inbox.class.<class> in the catalogs): every
// TouchClass::name() in crates/touch/src/action.rs.
const CLASSES = new Set([
  "land",
  "push_protected",
  "deploy",
  "secret:sensitive",
  "egress:external",
  "touch_enrol",
  "touch_remove",
  "touch_test",
  "steer",
  "blind:release",
  "blind:reveal",
  "blind:keys",
  "blind:loosen",
  "blind:approve",
  "blind:name",
  "blind:show",
  "ask",
  "rules_loosen",
]);

// A touch class as words; an unknown class is shown as it came (the view escapes it).
export function className(c) {
  return typeof c === "string" && CLASSES.has(c) ? t(`inbox.class.${c}`) : String(c);
}

// Time left until expires_at (unix seconds) at `now`.
export function timeLeft(expiresAt, now) {
  const left = Number(expiresAt) - now;
  if (!Number.isFinite(left) || left <= 0) return { expired: true, text: t("inbox.expired") };
  return { expired: false, text: t("inbox.left", { time: ago(left) }) };
}

export function byteLength(s) {
  return new TextEncoder().encode(String(s)).length;
}

export function taskCounter(s) {
  const n = byteLength(s);
  return { text: t("common.byteCount", { n, max: MAX_TASK_BYTES }), over: n > MAX_TASK_BYTES };
}

// -> a message, or null when fine.
export function checkRepo(s) {
  const n = Array.from(String(s)).length;
  if (n === 0) return t("spawn.repoEmpty");
  if (n > MAX_REPO_CHARS) return t("spawn.repoTooLong", { max: MAX_REPO_CHARS });
  return null;
}

export function checkTask(s) {
  if (String(s) === "") return t("spawn.taskEmpty");
  if (byteLength(s) > MAX_TASK_BYTES) return t("spawn.taskTooLong", { max: MAX_TASK_BYTES });
  return null;
}

export function templateLabel(tpl) {
  const name = visible(tpl.name);
  return tpl.beta === true ? t("spawn.withBeta", { name }) : name;
}

export function credentialLabel(tpl) {
  const c = tpl && tpl.credential;
  if (!c || c === "gateway") return t("spawn.credGateway");
  if (c === "in_box") return t("spawn.credInBox");
  return t("spawn.credUnknown");
}

export function noticeText(t) {
  return t && t.notice ? visible(t.notice) : "";
}

export function needsTouchBadge(t) {
  return Boolean(t && (t.has_secrets || t.has_egress));
}

// The args of box.spawn; the daemon's names and values.
export function spawnArgs(template, repo, task, now) {
  return { template, repo, task, start: now ? "now" : "queue" };
}

// The action name the touch prompt gets for an inbox row: only land has a
// known machine command; any other class is not an action name.
export function promptAction(cls) {
  return cls === "land" ? "box.land" : `class:${cls}`;
}
