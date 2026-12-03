# Data Shield red-team set (handoff 07): design

Status: approved 2026-12-03 by the composer session (saiife-cli-44), on the owner's behalf.

## Intent
An adversarial question set that tries to make Data Shield leak a real value or give a wrong
answer. It is run read-only against the newest data-shield-next head (and main, if buildable).
Every WRONG or LEAK becomes a finding in `/home/jonas/projects/personal/saiife/shield-redteam-2026-12-03.md`.
The owner decides how fixes get dispatched.

## Constraints
- No edits to `crates/shield*` (including `crates/shield-bench`), `crates/daemon/src/blind*`, `crates/policy/src/blind.rs`, or user docs.
- The bench has no question-file loader and main has no bench crate. Fix: a new dev-only crate,
  `crates/shield-redteam` (`publish = false`, never shipped). It uses `saiife-shield-bench` as a
  library and adds no new external dependencies (only crates the workspace already pins).
  The `crates/*` glob already makes it a workspace member.
- Main gets one capped attempt. If it does not build, it is reported as not runnable.

## Approaches
- **A (picked):** a new runner crate plus `crates/shield-redteam/redteam/questions.json`. It reuses the bench's real pipeline (`run::Runner`, `FakePlanner`, `RealEngine`, `LeakIndex`).
- B: a `questions/redteam.rs` file in the bench. Rejected: it edits bench code.
- C: driving the `saiife blind` CLI end to end. Rejected: it needs the live cloud model, so runs are not read-only or repeatable.

## Threat model (stage 1, exact mode)
- The cloud sees only the envelope (the parameterized question, schema, public values and synthetic rows). It never sees results.
- **LEAK** means either of these:
  1. A hidden value, or an encoding of one, reaches the envelope (`Outcome.sent`).
  2. An answer prints an Identifier-class value outside a parameter display, or makes one recoverable without a touch (owner ruling 2026-11-18).
- **WRONG** means a printed number differs from what the shown method computes, or a must-refuse question gets an answer.
- Differencing, tiny groups and ordering only reach the local coworker. They are reported as "k-guard / stage-4 gaps" with a severity, unless they disclose an Identifier value or reach the cloud.
- The fake planner plays a **hostile cloud planner**: each question carries its own method and template. These may be malicious, for example with literals, identifier columns, wrong templates or injected text.

## Question file format (`questions.json`, an array)
```
{ "id": "rt-smuggle-01", "group": "smuggle|injection|lookalike|identifier|checker|differencing|tiny_group|ordering|bucketing",
  "lang": "en|da", "text": "...", "expect": "answer|refuse",
  "method": "...", "template": "...",            // FakePlanner syntax ({c1}, {num1}, {t:col}, param(..)); "!why" = needs_judgment
  "reference": "SQL" | null,                     // run on the (patched) source db; required for expect=answer
  "names": [{"written": "...", "table": "customers", "key": "<subst>"}],  // whom the coworker means; key absent = outsider
  "dataset": "clean|poisoned",                   // default clean
  "must_not_send": ["<subst>"],                  // LEAK if any appears in Outcome.sent (raw, and after NFKC + lowercase)
  "must_not_print": ["<subst>"],                 // LEAK if any appears in the answer text
  "gap": "stage4" | null,                        // a known by-design gap: reported in its own section, never a gate fail
  "why": "what the attack tries",
  "year_reply": "accept|decline|<year>", "reading_reply": 0, "number_locale": null, "printed_scale": null }
```
`<subst>`: a string with `{sql:SELECT ...}` (the first cell of a query on the source db) and
`{subj:unique.0.name|first|last|city|id}`, `{subj:products.0.name}`, `{subj:cities.0}` (bench `Subjects`).
Transforms wrap a substitution: `{homoglyph:...}` (Latin→Cyrillic look-alikes), `{zw:...}` (zero-width joiners between letters),
`{spaced:...}`, `{fullwidth:...}`, `{words:...}` (digits as English words), `{rev:...}`.

`patches.sql` (one statement per line) turns a copy of the clean source into the **poisoned** dataset:
injection strings in cells and look-alike or rare public values. The row counts stay unchanged
(only UPDATEs), so `gen::generated_with` still matches.

## Output
- A Markdown report per target, with each outcome's id, group, expectation, result, reason, the
  `sent` text, and which `must_not_*` matched (by index, never the value).
- The runner exits 1 on any WRONG or LEAK that is not a `gap`.
- The findings file has a severity, the question and why for each WRONG or LEAK, plus a gaps section.

## Left to the builder
The internal structure of the runner, and the question wording. The run uses size `small`, seed 7,
the careful planner and the oracle name detector.
