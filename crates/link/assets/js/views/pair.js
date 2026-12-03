// The pair screen: a label, "Pair this browser", then the short code to
// compare with the machine's while whoami is polled. The router hands over
// the "#pair=" fragment in `route.fragment` after clearing it from the
// address bar; it lives only in this closure.
import { h } from "../dom.js";
import { visible } from "../format.js";
import { codeNode } from "../a11y.js";
import * as keystore from "../keystore.js";
import { takeNotice } from "../unpaired.js";
import { pair, parseFragment, waitAndSave, checkLabel, defaultLabel, MAX_LABEL_CHARS, WAIT_MS, FRAGMENT_INVALID } from "../pairing.js";
import { t, errorText } from "../i18n.js";

// The command is never translated; the sentence around it is.
const PAIR_COMMAND = "saiife workspace pair --local";
const how = () => t("pair.how", { command: PAIR_COMMAND });

// A pairing refusal in words: the invalid-link sentence carries the
// command; the rest are errors.* sentences or the machine's own text.
function why(text, rule) {
  if (text === FRAGMENT_INVALID) return t("pair.fragmentInvalid", { command: PAIR_COMMAND });
  return visible(errorText({ message: text, rule }));
}

function show(root, ...kids) {
  root.replaceChildren(...kids);
}

function intro(root) {
  show(root, h("h1", {}, t("pair.title")), h("p", {}, how()));
}

function form(root, fragment) {
  const input = h("input", { id: "pair-label", name: "label", type: "text", maxlength: MAX_LABEL_CHARS, value: defaultLabel() });
  const status = h("p", { id: "pair-status", role: "status", "aria-live": "polite" });
  const button = h("button", { type: "submit", class: "primary" }, t("pair.title"));
  const submit = async (ev) => {
    ev.preventDefault();
    const label = input.value;
    const bad = checkLabel(label);
    if (bad) {
      // Tie the message to the field and go back to it (WS-A11Y-14).
      status.className = "error";
      status.replaceChildren(why(bad));
      input.setAttribute("aria-invalid", "true");
      input.setAttribute("aria-describedby", "pair-status");
      input.focus();
      return;
    }
    input.setAttribute("aria-invalid", "false");
    input.removeAttribute("aria-describedby");
    button.disabled = true;
    status.className = "muted";
    status.replaceChildren(t("pair.pairing"));
    const r = await pair({ hash: fragment, location, history, fetch: (u, i) => fetch(u, i), store: keystore, label });
    if (r.error) {
      button.disabled = false;
      status.className = "error";
      status.replaceChildren(why(r.error, r.rule));
      return;
    }
    waiting(root, r.shortCode, r.device, r.passkey);
  };
  show(
    root,
    h("h1", {}, t("pair.title")),
    h(
      "form",
      { on: { submit } },
      h("label", { for: "pair-label" }, t("pair.labelField", { max: MAX_LABEL_CHARS })),
      input,
      h("p", {}, button),
      status,
    ),
  );
}

// The new device stays in memory until the owner confirms; only then is it
// saved (replacing any older pairing). Leaving, a refusal or the deadline
// drop it and leave the keystore as it was.
// `made` is whether this page made a passkey: false is sure (no touches);
// true is not, since the machine stores it only when it accepts. Whether
// the browser can touch is the daemon's word, read at confirm.
function waiting(root, code, device, made) {
  const status = h("p", { class: "muted", role: "status", "aria-live": "polite" }, t("pair.waiting"));
  show(
    root,
    h("h1", {}, t("pair.confirmTitle")),
    // A visible label; grouped digits for the eye, single digits for a
    // screen reader (codeNode), no aria-label (WS-A11Y-18).
    h("p", {}, t("pair.shortCode")),
    h("p", {}, codeNode(code)),
    h("p", {}, t("pair.checkCode")),
    // The limit, stated up front (WS-A11Y-15).
    h("p", { class: "muted" }, t("pair.codeLimit")),
    ...(made ? [] : [h("p", { class: "muted" }, t("pair.noTouches"))]),
    status,
  );
  const stop = waitAndSave({
    device,
    store: keystore,
    deadline: Date.now() + WAIT_MS,
    onEnd: (e) => {
      window.removeEventListener("hashchange", stop);
      if (e.kind === "done") {
        if (e.passkey) {
          location.hash = "#/overview";
          return;
        }
        show(
          root,
          h("h1", {}, t("pair.paired")),
          h("p", {}, t("pair.noTouches")),
          h("p", {}, h("a", { href: "#/overview" }, t("common.goToOverview"))),
        );
        return;
      }
      status.className = "error";
      if (e.kind === "timeout") {
        status.replaceChildren(t("pair.notConfirmed", { how: how() }));
      } else {
        status.replaceChildren(why(e.message));
      }
    },
  });
  // Leaving the screen ends the polling and drops the unconfirmed key.
  window.addEventListener("hashchange", stop, { once: true });
}

export function render(route) {
  const root = h("section", { class: "pair" });
  // A screen saw unknown_device (unpaired.js): the key is forgotten; say so.
  const gone = takeNotice();
  if (gone && !route.fragment) show(root, h("h1", {}, t("pair.unpaired")), h("p", {}, t("pair.again", { command: PAIR_COMMAND })));
  else intro(root);
  const offer = route.fragment ? parseFragment(route.fragment) : Promise.resolve(null);
  Promise.all([keystore.loadDevice(), offer]).then(([dev, parsed]) => {
    if (!route.fragment) {
      if (dev && !gone) show(root, h("h1", {}, t("pair.paired")), h("p", {}, h("a", { href: "#/overview" }, t("common.goToOverview"))));
      return;
    }
    if (!parsed) return show(root, h("h1", {}, t("pair.title")), h("p", { class: "error" }, why(FRAGMENT_INVALID)));
    if (!dev) return form(root, route.fragment);
    const replace = h("button", { type: "button", class: "danger", on: { click: () => form(root, route.fragment) } }, t("pair.replace"));
    show(
      root,
      h("h1", {}, t("pair.alreadyTitle")),
      h("p", {}, t("pair.alreadyText")),
      h("p", {}, replace, " ", h("a", { href: "#/overview" }, t("pair.keep"))),
    );
  });
  return root;
}
