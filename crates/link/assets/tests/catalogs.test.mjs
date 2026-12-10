import test from "node:test";
import assert from "node:assert/strict";
import { LOCALES, SOURCE } from "../js/i18n/locales.js";
import * as en from "../js/i18n/en.js";
import * as da from "../js/i18n/da.js";

const CATALOGS = [en, da];

// The argument names of an ICU-lite message: "{name}" and the "{n, plural,
// ...}" argument, also inside plural branches. Branch selectors and "#"
// are not names.
function names(msg, out = new Set()) {
  let i = 0;
  while (i < msg.length) {
    if (msg[i] !== "{") {
      i++;
      continue;
    }
    let depth = 1;
    let j = i + 1;
    while (j < msg.length && depth > 0) {
      if (msg[j] === "{") depth++;
      else if (msg[j] === "}") depth--;
      j++;
    }
    const inner = msg.slice(i + 1, j - 1);
    const m = /^\s*([A-Za-z_][\w]*)\s*(?:,\s*plural\s*,([\s\S]*))?$/.exec(inner);
    assert.ok(m, `bad placeholder {${inner}} in ${JSON.stringify(msg)}`);
    out.add(m[1]);
    if (m[2] !== undefined) {
      const re = /\s*(=\d+|zero|one|two|few|many|other)\s*\{/g;
      let rest = m[2];
      let k = 0;
      while (k < rest.length) {
        re.lastIndex = k;
        const b = re.exec(rest);
        if (!b || b.index !== k) break;
        let d = 1;
        let e = re.lastIndex;
        const start = e;
        while (e < rest.length && d > 0) {
          if (rest[e] === "{") d++;
          else if (rest[e] === "}") d--;
          e++;
        }
        names(rest.slice(start, e - 1), out);
        k = e;
        while (k < rest.length && /\s/.test(rest[k])) k++;
      }
    }
    i = j;
  }
  return out;
}

// The showable charset of a device label (daemon showable_text): printable
// ASCII and space, U+00C0-U+00D6, U+00D8-U+00F6, U+00F8-U+017F; single
// inner spaces, none at the ends; NFC; at most 40 characters.
function showable(s) {
  if (typeof s !== "string" || s.length === 0) return false;
  if (s !== s.normalize("NFC")) return false;
  const cs = Array.from(s);
  if (cs.length > 40) return false;
  if (s.startsWith(" ") || s.endsWith(" ") || s.includes("  ")) return false;
  return cs.every((ch) => {
    const c = ch.codePointAt(0);
    return (
      c === 0x20 ||
      (c >= 0x21 && c <= 0x7e) ||
      (c >= 0xc0 && c <= 0xd6) ||
      (c >= 0xd8 && c <= 0xf6) ||
      (c >= 0xf8 && c <= 0x17f)
    );
  });
}

test("the showable predicate itself", () => {
  assert.ok(showable("Browser on this machine"));
  assert.ok(showable("Browser på denne maskine"));
  for (const bad of ["a – b", "a · b", "a…", "»a«", "„a", "a b", "a  b", " a", "a ", "", "x".repeat(41), "å"]) {
    assert.ok(!showable(bad), JSON.stringify(bad));
  }
});

test("each catalog names a registered locale; en is the source", () => {
  assert.equal(en.LOCALE, SOURCE);
  const codes = LOCALES.map((l) => l.code);
  for (const c of CATALOGS) {
    assert.ok(codes.includes(c.LOCALE), c.LOCALE);
    assert.ok(Object.isFrozen(c.MESSAGES), c.LOCALE);
  }
  assert.deepEqual(CATALOGS.map((c) => c.LOCALE).sort(), codes.slice().sort());
});

test("every catalog has every English key with the same placeholder names", () => {
  for (const c of CATALOGS) {
    for (const [k, v] of Object.entries(en.MESSAGES)) {
      assert.ok(Object.hasOwn(c.MESSAGES, k), `${c.LOCALE} misses ${k}`);
      assert.equal(typeof c.MESSAGES[k], "string", `${c.LOCALE} ${k}`);
      assert.notEqual(c.MESSAGES[k].trim(), "", `${c.LOCALE} ${k} is empty`);
      assert.deepEqual([...names(c.MESSAGES[k])].sort(), [...names(v)].sort(), `${c.LOCALE} ${k}`);
    }
    for (const k of Object.keys(c.MESSAGES)) assert.ok(Object.hasOwn(en.MESSAGES, k), `${c.LOCALE} has extra ${k}`);
  }
});

test("keys are namespaced", () => {
  const NS = /^(nav|overview|inbox|review|steer|spawn|pair|touch|diff|term|errors|common)\.[A-Za-z0-9_.:-]+$/;
  for (const k of Object.keys(en.MESSAGES)) assert.match(k, NS);
});

test("pair.defaultLabel is showable in every locale", () => {
  for (const c of CATALOGS) assert.ok(showable(c.MESSAGES["pair.defaultLabel"]), `${c.LOCALE}: ${c.MESSAGES["pair.defaultLabel"]}`);
});

test("no catalog value is a CLI command or a protocol constant", () => {
  for (const c of CATALOGS) {
    for (const [k, v] of Object.entries(c.MESSAGES)) {
      assert.doesNotMatch(v, /^saiife /, `${c.LOCALE} ${k}`);
      assert.doesNotMatch(v, /saiife (box|workspace) [a-z]/, `${c.LOCALE} ${k} carries a command`);
      assert.doesNotMatch(v, /saiife-pair/, `${c.LOCALE} ${k}`);
      assert.ok(!v.includes("in-box guard reported no checks"), `${c.LOCALE} ${k} carries GUARD_SKIPPED`);
    }
  }
});

test("Danish uses no English leftovers for the screen titles", () => {
  for (const k of ["nav.overview", "review.approve", "pair.title", "touch.now", "touch.notApproved"]) {
    assert.notEqual(da.MESSAGES[k], en.MESSAGES[k], k);
  }
});
