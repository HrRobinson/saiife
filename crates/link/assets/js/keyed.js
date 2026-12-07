// Patch a list in place by key, so a poll does not throw away what the
// reader is on: a row whose data did not change keeps its node (its focus,
// an open "Show all"); a changed row is rebuilt; new rows go in where they
// belong. No DOM of its own: it works on the nodes it is given.
//
// patchList(parent, items, sig): `items` are {key, render}; `render()` makes
// the row's element; `sig(item)` is a string that changes when the row must
// be rebuilt. Rows carry data-key. A control inside a row can carry
// data-focus: when its row is rebuilt while it has focus, the new row's
// control with the same data-focus gets it (else the row itself).

const sigs = new WeakMap();

function attr(el, name) {
  return el && typeof el.getAttribute === "function" ? el.getAttribute(name) : null;
}

function elements(parent) {
  return Array.from(parent.children).filter((el) => typeof el.getAttribute === "function");
}

function holds(el, x) {
  return !!x && (el === x || (typeof el.contains === "function" && el.contains(x)));
}

// The first element under `el` (or `el`) with data-focus = `want`.
function byFocusKey(el, want) {
  if (attr(el, "data-focus") === want) return el;
  for (const c of el.children ? Array.from(el.children) : []) {
    const x = byFocusKey(c, want);
    if (x) return x;
  }
  return null;
}

export function patchList(parent, items, sig) {
  const doc = globalThis.document;
  const active = doc ? doc.activeElement : null;
  const old = new Map();
  for (const el of elements(parent)) {
    const k = attr(el, "data-key");
    if (k !== null && !old.has(k)) old.set(k, el);
  }
  let focusedRow = null;
  for (const el of old.values()) if (holds(el, active)) focusedRow = el;
  const focusKey = focusedRow ? attr(active, "data-focus") : null;

  let rebuiltFocus = null;
  const want = [];
  for (const it of items) {
    const key = String(it.key);
    const s = String(sig(it));
    const prev = old.get(key);
    old.delete(key);
    if (prev && sigs.get(prev) === s) {
      want.push(prev);
      continue;
    }
    const el = it.render();
    el.setAttribute("data-key", key);
    sigs.set(el, s);
    want.push(el);
    if (prev && prev === focusedRow) rebuiltFocus = el;
  }

  const keep = new Set(want);
  for (const el of elements(parent)) if (!keep.has(el)) el.remove();
  // Text left in the container (a "nothing here" line) goes too.
  for (const n of Array.from(parent.childNodes || [])) if (!keep.has(n) && typeof n.remove === "function") n.remove();
  want.forEach((el, i) => {
    const at = elements(parent)[i];
    if (at !== el) parent.insertBefore(el, at ?? null);
  });

  if (!doc || !active) return;
  if (rebuiltFocus) {
    const target = (focusKey !== null && byFocusKey(rebuiltFocus, focusKey)) || rebuiltFocus;
    if (target === rebuiltFocus && attr(rebuiltFocus, "tabindex") === null) rebuiltFocus.setAttribute("tabindex", "-1");
    if (typeof target.focus === "function" && !target.disabled) target.focus();
    else if (typeof rebuiltFocus.focus === "function") {
      rebuiltFocus.setAttribute("tabindex", "-1");
      rebuiltFocus.focus();
    }
  } else if (focusedRow && keep.has(focusedRow) && doc.activeElement !== active && typeof active.focus === "function") {
    // A moved row: the browser blurred it; put focus back where it was.
    active.focus();
  }
}
