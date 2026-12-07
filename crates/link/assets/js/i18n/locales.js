// The supported locales: a mirror of the saiife.com @saiife/i18n registry.
// The first entry is the source locale (the catalogs are written in it and
// every other one falls back to it). `name` is the locale's own name.
export const LOCALES = Object.freeze([
  Object.freeze({ code: "en", name: "English" }),
  Object.freeze({ code: "da", name: "Dansk" }),
]);

export const SOURCE = LOCALES[0].code;

// Whether `code` is a registered locale.
export function supported(code) {
  return typeof code === "string" && LOCALES.some((l) => l.code === code);
}
