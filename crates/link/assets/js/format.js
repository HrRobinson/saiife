// Pure text helpers. No DOM.
import { isUnsafe } from "./unsafe.js";
import { t, num } from "./i18n.js";

// Show the characters the shared sanitizer refuses (`is_unsafe_char` in
// crates/wire/src/text.rs: controls, bidi, zero-width, private use and the
// rest of unsafe.js) as visible escapes. Tab and newline stay as they are.
export function visible(s) {
  if (s === null || s === undefined) return "";
  let out = "";
  for (const ch of String(s)) {
    const c = ch.codePointAt(0);
    if (c === 0x09 || c === 0x0a) out += ch;
    else if (c === 0x1b) out += "⟨ESC⟩";
    else if (isUnsafe(c)) {
      out += "⟨U+" + c.toString(16).toUpperCase().padStart(4, "0") + "⟩";
    } else out += ch;
  }
  return out;
}

// "5 s", "3 min", "2 h", "1 d" in the active locale (common.seconds ...).
export function ago(seconds) {
  const s = Math.max(0, Math.floor(seconds));
  if (s < 60) return t("common.seconds", { n: s });
  if (s < 3600) return t("common.minutes", { n: Math.floor(s / 60) });
  if (s < 86400) return t("common.hours", { n: Math.floor(s / 3600) });
  return t("common.days", { n: Math.floor(s / 86400) });
}

export function runtime(started, now) {
  return ago(now - started);
}

export function short(hex, n = 8) {
  return String(hex).slice(0, n);
}

// One decimal in the active locale ("2.0", "2,0").
export function dec1(x) {
  return num(x, { minimumFractionDigits: 1, maximumFractionDigits: 1 });
}

export function bytes(n) {
  if (n < 1024) return `${num(n)} B`;
  if (n < 1024 * 1024) return `${dec1(n / 1024)} KiB`;
  if (n < 1024 * 1024 * 1024) return `${dec1(n / 1048576)} MiB`;
  return `${dec1(n / 1073741824)} GiB`;
}

// "1 file", "2 files": English words given by the caller (the screens use
// catalog plurals instead); the number is in the active locale.
export function plural(n, one, many = `${one}s`) {
  return `${num(n)} ${n === 1 ? one : many}`;
}

// A digit code as spaced digits ("042917" -> "0 4 2 9 1 7"), so a screen
// reader says each digit rather than a number. Anything that is not all
// digits is shown as it came (escaped).
export function spaced(code) {
  const v = visible(code);
  return /^[0-9]+$/.test(v) ? Array.from(v).join(" ") : v;
}

// A digit code in groups of three for the eye ("042917" -> "042 917"),
// as the site's pair view shows it. Anything that is not all digits is
// shown as it came (escaped).
export function grouped(code) {
  const v = visible(code);
  if (!/^[0-9]+$/.test(v)) return v;
  const out = [];
  for (let i = 0; i < v.length; i += 3) out.push(v.slice(i, i + 3));
  return out.join(" ");
}
