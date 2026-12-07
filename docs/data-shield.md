# Data Shield

Data Shield lets people ask questions about a sensitive dataset (a customer
table, a ledger) and get exact answers, while the cloud model that plans the
work sees only the structure of the data and never a real personal value. This
page covers stage 1: exact mode, `saiife blind`, on Linux only.

## What it does

You ask "What does Anna Berg owe, and is she over her limit?". saiife takes the
name out of the question and resolves it on this machine to a customer record.
A cloud model (Claude, with your API key) gets the shape of the question and
writes a method: a read-only query. saiife checks the method, shows it to you
in plain words, and runs it only when you say so. A sandboxed local calculator
runs it on a read-only copy of the data. The answer is filled in from what the
calculator produced and then checked: any number that the calculator did not
produce refuses the whole answer.

## Guarantees and their limits

- **G1. No real personal value leaves this machine** unless a person approved
  it with a touch, and the approval is in the audit log. In stage 1 there is
  one such path, `blind:name`: a person's name in your question that is not
  in the dataset (an outsider) can be kept. `ask` then asks
  `"<name>" is not in <dataset>. Send it as plain text to the planner? This needs a touch (blind:name). (y/N)`.
  The touch shows the exact name. After it, the name is sent to the planner
  as plain text, and it stays released for the rest of the session: later
  questions in that session send it too. The audit log records the release
  by a keyed hash of the name, never the name. Without that touch no real
  value is sent.
- **G2. Numbers in exact mode are exactly what the shown method computes on
  the real data.** No number is made up, mistyped or rounded wrong. G2 does
  not promise that the method answers the question you meant: a valid method
  can still answer the wrong question. That is why the method is shown in plain
  words before it runs and again in the answer, and why an approver can approve
  a method once for reuse.
- **G3. Everything that left is documented.** Every body sent to the planner is
  in the audit log by sha256, and the exact bytes are kept in a local outbox.

Honest limits:

- Judgment questions ("is this customer a churn risk?") have no exact answer.
  Stage 1 does not answer them.
- Pseudonymized data is still personal data under GDPR (Art. 4(5), Recital 26).
  Stand-ins reduce risk; they do not make data anonymous. You still need a
  legal basis, a data processing agreement with the AI provider and, at scale,
  most likely a DPIA. saiife never claims anonymization.
- Free text is never reliably free of personal data, so exact mode never sends
  it.
- The name detector is never perfect. A name it misses that is also not in the
  dataset could be sent as plain text in the stripped question. The firewall
  still blocks every value that is in the dataset.
- The shape of a question can leak ("which customer in Tromsø over 90 owes the
  most?"). k-guard bounds this; it does not remove it.
- Without a calculator box (see [Calculator box](#calculator-box)) the
  calculator is a sandboxed process (Landlock, no sockets). `saiife blind
  status`, the answer footer and every run record say so with the label
  "calculator not in a box (weaker)".

## What leaves in exact mode

The planner gets, and nothing else:

- the schema: table and column names (or aliases you set), types, classes and
  row counts as bands ("about 3 million");
- stand-in symbols;
- the question with every name, ID and literal replaced by a typed parameter
  ("what does customer `:p1` (a customer key) owe, and is it over `:p2` (an
  amount)?"). When the dataset has a free-text column, a phrase in quotes
  (`'rykker sendt'`, `"…"`, `“…”`, `„…“`, `«…»`) becomes one `:pN` (a
  phrase): it is bound locally and only filters that column as a
  contains-match, a–z in any case;
- category values from columns you marked `public`, only those that occur in at
  least k records;
- a few synthetic sample rows built from the schema and the column classes,
  never from real rows.

`saiife blind ask --show-sent` prints the exact request. Nothing from a
sensitive, quasi-identifier or free-text column is sent, not even as fiction.
Names, IDs and amounts are never `public`.

## Setting up

`saiife blind init` has six steps: Data, Columns, Models, Cloud, Rules, Test.
Every step has a flag, so a script can run it.

```
saiife blind init --dataset sales --file customers.csv \
  --entity customers:id:first_name+last_name:city:customer:kunde \
  --users group:sales --approvers anna \
  --ner-model-url https://… --ner-model-sha256 … \
  --ner-vocab-url … --ner-vocab-sha256 … --ner-labels-url … --ner-labels-sha256 … \
  --cloud-secret anthropic --yes
```

- **Data.** A csv, xlsx or sqlite file (`--file`), or a Postgres on this
  machine (`--postgres-host` with a unix socket directory, `localhost`,
  `127.0.0.1` or `::1`; `--postgres-port`, `--postgres-db`, `--postgres-user`,
  `--postgres-password-secret <vault secret>`, and `--postgres-tables`, once
  per table). A Postgres on another host is refused. `--dataset` names the
  dataset (a-z, 0-9 and -, up to 32).
- **Columns.** The classifier proposes a class for every column (identifier,
  quasi, sensitive, free_text, public); you accept or change them
  (`--accept-guesses`, `--class table.column=class`, `--public`, `--alias`).
  `--entity table:key:name_col[+name_col]:show_col[+…]:word:word_da` names
  the table people are looked up in; `--identifier table:column` names the
  column that identifies the person in a table. `--users` (a user or
  `group:<name>`) and `--approvers` set the roles; both repeat. `--k` sets
  the dataset's k (default: `[blind] k`, else 10).
- **Models.** The name detector (below) is fetched and checked against the
  sha256 you pinned; the download shows its progress once a second. `init` and `ask` refuse until model, vocabulary and labels
  are pinned.
- **Cloud.** The planner's key is an Anthropic API key in the saiife vault, as
  a token secret that allows the service `blind-model`:
  `saiife secret add anthropic --kind token --service blind-model --from-file <file>`,
  then `--cloud-secret anthropic` (`--service` repeats, so one secret can
  allow several services). API keys only: there is no subscription
  login. `--model` picks the planner's model (default `claude-opus-5-5`).
- **Rules.** With `--preview-required` the line reads "exact mode by default ·
  k = 10 · preview before every run · English, Danish". Without it, it reads
  "preview before every run unless --yes".
- **Test.** A question built from the schema, to show the whole path works
  (`--skip-test` leaves it out, `--show-sent` prints the request). `--yes`
  says yes to the model fetch and to running the test question.

A dataset build refuses an entity key with repeated or empty values: a key must
identify one record.

`init` and `saiife blind data add` keep an existing dataset's settings, and
refuse to loosen k, users or approvers. That change needs a hand edit of the
policy file, then `saiife policy reload`.

On a locked host the policy drop-in directory is root-owned, so every command
that writes policy must run as root: `sudo saiife blind init`,
`sudo saiife blind data add` and `sudo saiife blind data class …`. A non-root
approver cannot loosen a column alone.

## Asking

```
saiife blind ask "What does Anna Berg owe, and is she over her limit?" [--judgment]
    [--show-sent] [--dataset d] [--new-session] [--yes] [--limit n] [--lang en|da]
```

```
Found 2 customers named Anna Berg:
  1) Anna Berg, Aarhus
  2) Anna Berg, Odense
Which one? 1
I'm summing all invoices for Anna Berg, Aarhus with status 'open',
and comparing the total with her credit limit.
Run it? (Y/n) y

Anna Berg owes 18,420.00 NOK across 3 open invoices. That is above her limit of 15,000.00 NOK.
── method: summed all invoices for Anna Berg, Aarhus with status 'open'; compared with customers.credit_limit
── exact · method m-balance-v2 (approved) · 0 personal values sent · 3/3 numbers checked
```

The candidate list and the preview are shown on this machine only. They name
a record by its display name and the `show` columns that are not identifiers
(a city, say); never its key, and never an email, ID or phone number. When
two records share a name, the number in the list tells them apart.

A person's name that is not in the dataset is not sent by default. `ask`
offers to keep it as plain text, which takes a `blind:name` touch (see G1);
the name then stays released for the session. Answer no and the question is
refused, nothing sent.

A name that is not in the dataset but close to up to three names that are is
offered as "did you mean": one name is a `(y/N)` question, two or three are a
numbered list (Enter for none). A suggestion is used only when you pick it.

Some questions can be read more than one way, and `ask` asks rather than
guesses:

- `10.000` or `10,000` with no language given: ten thousand or ten? After you
  choose, `ask` offers to read numbers like this in the dataset from now on.
  `saiife blind prefs number-locale <dataset> da|en|unset` sets or clears that
  choice (`da`: `10.000` is ten thousand; `en`: it is ten). An explicit
  `--lang` comes first, then your choice, then the dataset's `number_locale`.
- One scale word for two numbers (`between 1 and 2 million`): both in
  millions, or only the second?
- A quarter or half-year with no year (`Q3`): the last one that has ended is
  offered; type another year, or no.
- `the first 10` with no order: pick the column to order by.

The rest of the ask: Pick lists, these questions and the preview need a
terminal; without one `ask` refuses with a count only (or, for the preview,
takes `--yes`). `--yes` is refused for a dataset that requires
the preview. A list answer is capped at 100 rows and says so ("showing 100 of
2,314") above the method line. A question about a customer with no matching
records is a refusal, never 0.

A refusal shows the refusal head, the reason and the method line. Exit codes: 0
answered, 2 refused (a refusal, stop, firewall block or checker), 5 unavailable
(daemon, vault, detector, Landlock, dataset refreshing or still opening, or not
Linux).

Exact mode never prints Identifier values. When a list would show a plain
Identifier column (a name, an email), each distinct value is shown as a label
instead: `[hidden A]` (Danish `[skjult A]`). A hidden cell that is empty or
NULL shows `[none]` (`[ingen]`): that tells you the cell is empty, never a
value. Anything else that would print an identifier (an ID number, a part of
one) is refused with the code `identifier_output` and the reason "Data Shield
doesn't show ID numbers. Revealing one needs a touch on your key." See
[Hidden values](#hidden-values) for how to show one.

When the method's order cuts a top-N list between two tied rows, the answer
says so: "(the next row ties with row 3; the method's order cut the list
here)".

## Hidden values

An answer that would print a plain Identifier column shows labels instead:

- Each distinct value of a column gets a letter: `[hidden A]`, `[hidden B]`,
  and so on (Danish `[skjult A]`). The same value shows the same letter.
- An empty or NULL cell shows `[none]` (`[ingen]`). It has no letter, so
  there is nothing to reveal.
- The answer then prints a hint once:
  `show a hidden value: saiife blind reveal <ask-id> <letter> (one touch per value)`.

To see one value:

```
saiife blind reveal <ask-id> A     # one touch on your key (blind:show)
```

- Only the user who asked can reveal, and only on this machine. The value is
  printed to your terminal and goes nowhere else: not to the planner, the
  outbox, a log or a record.
- Each value takes its own touch. Revealing `A` never reveals `B`.
- An answer keeps its hidden values for 10 minutes after its last step (the
  ask's lifetime). Then they are wiped from memory and `reveal` says "nothing
  to reveal". Approving the method also ends the ask.
- Each reveal is recorded as `blind_reveal {ask, dataset, column, label,
  value_ref, touch}`. `value_ref` is a keyed hash of the value (16 bytes of
  HMAC-SHA256 under the dataset's index key). Two reveals of the same value
  link to each other locally; the record never holds the value.

## Ask steps (wire)

`blind.ask` and `blind.ask.answer` answer `{ask, step}`; `step` is JSON with a
`kind`. Workspace screens build against this list. The kinds and shapes below
are **stable**: a new field may be added, none is renamed or removed. Every
string is for this machine's user only and is never logged. An answer that
does not fit the step (wrong kind, a number past the list) is `bad_request`
and leaves the ask at its step.

| `kind` | Fields | Answer |
|---|---|---|
| `pick` | `word`, `written`, `candidates: [{n, label}]`, `too_many` | `{"pick": n}`; 0 is none of these |
| `did_you_mean` | `word`, `written`, `suggestions: [{n, label}]` (1 to 3), `more` | `{"did_you_mean": n}`; 0 is none (then `keep_name`) |
| `keep_name` | `name` | `{"keep_name": false}`; keeping it is a `blind:name` touch (`blind.touch.begin {purpose: "name"}`) |
| `number_reading` | `written`, `readings: [a, b]` (grouping first) | `{"number_reading": n, "remember": bool}`; n 1 or 2, 0 refuses |
| `scale_reading` | `written`, `readings: [[a1, b1], [a2, b2]]` (the scale on both first) | `{"scale_reading": n}`; n 1 or 2, 0 refuses; never remembered |
| `period_year` | `written`, `period` (`Q3`, `H2`), `default_year` | `{"period_year": y}` (the default or another year, 1000 to 9998) or `{"period_year": null}` (refuses: no year given) |
| `row_order` | `written`, `choices: [{n, label}]` | `{"row_order": n}`; 0 refuses |
| `preview` | `text`, `planner_says?`, `approved?`, `sent: {tables, synthetic_rows, params, personal_values}`, `envelope?` | `{"run": true}` or `{"run": false}` |
| `answer` | `text`, `method_line`, `cap_note?`, `footer`, `checked: {numbers, from_calc}`, `envelope?`, `approvable`, `tie_note?`, `hidden?: [{label, column}]` | none: the ask is answered |
| `refused` | `code`, `head`, `reason`, `method_line?`, `envelope?` | none: the ask has ended |
| `refreshing` | `text` | none: ask again in a moment |

- `label` is a display name and the `show` values that are not identifiers
  (`Anna Berg, Aarhus`); a `row_order` label is a column name.
- `readings` are display strings in the question's language (`10,000`,
  `10 000`). `remember: true` stores the locale the chosen reading implies for
  this user and dataset; a second ambiguous number in the same question is
  then read with it, not asked.
- `hidden` lists the labels (`A`) and the `table.column` they come from, never
  a value. `[none]`/`[ingen]` in `text` means the hidden cell is NULL or empty:
  it reveals that the cell is empty, never a value, and has no label.
- `refused.code` is one of `no_match`, `too_many`, `name_refused`,
  `bad_literal`, `detector`, `invalid_method`, `identifier_output`,
  `needs_judgment`, `planner`, `blocked`, `leak`, `unrecorded`,
  `preview_required`, `stopped`, `empty_for_key`, `empty_result`,
  `check_failed`, `param_misuse`, `snapshot_mismatch`, `time_cap`,
  `calc_refused`.

`blind.prefs.set {dataset, number_locale: "da" | "en" | null}` changes only the
caller's own remembered locale, for a dataset in policy the caller may ask.

A hidden value is revealed with a touch: `blind.touch.begin {purpose:
"reveal", ask, label}` (class `blind:show`, the asker only), then
`blind.touch.commit {request_id, assertion}`, which answers `{ask, label,
value}` on that connection only. A label the answered ask does not hold, or
an ask that ended or expired, is `bad_request` with "nothing to reveal".

## Approved methods

After an answered ask, an approver can approve its method for reuse:

```
saiife blind methods approve <ask-id>     # approver role and a touch (blind:approve)
saiife blind methods ls [--dataset d]
saiife blind methods rm <id> [--dataset d]   # approver role and a touch
```

The same question template with the same parameter types then runs the stored
method with no cloud call at all; the preview is still shown. `methods approve`
refuses methods that kept a name or that use the session context. Approvers see
the hint "approve this method for reuse: saiife blind methods approve <ask-id>"
after an answer. Only on the local socket.

## Other commands

```
saiife blind status [--json]                 # datasets, calculator (box or weaker label), name detector, cloud key, warnings
saiife blind audit [--since 7d] [--user u] [--sent <sha256>] [--json]
saiife blind keys rotate [--dataset d]       # touch (blind:keys)
saiife blind keys delete --dataset d         # crypto-shredding, touch, you type the name
saiife blind data add [the Data and Columns flags of init]
saiife blind data rm --dataset d             # crypto-shredding, touch (blind:keys), you type the name
saiife blind data refresh [--dataset d] [--file f]
saiife blind data class <dataset> <table.column> <class>
saiife blind prefs number-locale <dataset> da|en|unset   # your own reading of 10.000
saiife blind reveal <ask-id> <letter>        # one hidden value of your answer, one touch (blind:show)
```

- `data refresh` rebuilds the dataset from its source, shows progress until it
  is live and re-validates the approved methods. Older datasets need it.
- `data class`: the class is one of identifier, quasi, sensitive, free_text or
  public. A stricter class is written to policy at once; a looser one takes a
  touch (blind:loosen) first. Both write policy, so on a locked host run it as
  root. A move to `public` refuses names, IDs and
  amounts.
- `data rm` removes the snapshot, the keys and the approved methods. Deleting
  the keys is crypto-shredding, so it takes the same `blind:keys` touch as
  `keys delete`, after you type the dataset name.
- `audit --user` needs the auditor role (root or `saiife-audit`).

## Roles and touches

- **Users** may ask. **Approvers** also approve and remove methods. **Admins**
  manage keys and data. Roles come from the dataset's policy.
- Touches (a FIDO2 key, see [Touch approvals](touch.md)):
  - `blind:name`: keep an outsider's name as plain text in a question (the
    asker; see G1).
  - `blind:approve`: approve or remove a method.
  - `blind:keys`: rotate or delete keys, and `data rm`.
  - `blind:loosen`: make a column's class looser.
  - `blind:show`: show one hidden value of your own answer on this machine
    (the asker; one touch per value).

  `blind:reveal` and `blind:release` are never issued in stage 1.

## Files

Everything is under `<state>/blind/`, mode 0700 (files 0600). Each dataset has a
read-only snapshot, its index and its keys. `outbox/YYYY-MM.jsonl` holds the
exact bytes of every request to the planner, readable by root or the auditor
group (on a personal install, by the user the daemon runs as).
`prefs/<uid>.json` holds each user's remembered number locale per dataset
(`{"crm": "da"}`); a damaged or foreign file counts as no choice.

The audit log holds the parameterized question: names, IDs and literals are
replaced by stand-ins, and a name kept with `blind:name` is shown as
`[kept name]`. It never holds a real value or an answer's text. An answer is
recorded only as a keyed MAC (`answer_mac`, keyed with the dataset's own key),
not as a plain hash, so a guessed answer cannot be checked against the log. A
kept name is recorded the same way, by keyed hash.

## Calculator box

Stage 2 runs each checked method in a calculator box: a small Cloud
Hypervisor VM with no network, started by the daemon itself. It is not an
agent box: `saiife box ls` never lists it, and a coding agent can never boot
on its image.

**Not in release builds yet.** The box is behind the `calc-box` build feature,
which the release packages leave off until the owner's hardware smoke test
passes. Build from source with `cargo build --release -p saiife --features
calc-box` to use it. Without it, `"box"` mode refuses with "this saiife was
built without calculator boxes" and `"auto"` uses the process calculator.

- **One box per live snapshot.** The first ask on a dataset starts its box;
  later asks reuse it. The box reads a copy of the snapshot on a read-only
  data disk. A `data refresh` starts a box for the new snapshot (prewarmed
  when the old one had a box); the old box stops when no ask still holds the
  old snapshot. An idle box stops after `idle_minutes`. At most 2 boxes per
  dataset and `max_boxes` in all; a start over the limit waits up to 30 s.
- **The image.** The calculator image carries the `shield-calc` capability
  and runs only if its manifest is signed by a key in `[blind.calc]
  image_keys`, in personal and locked mode alike. An unsigned image, or one
  signed by another key, never runs. The owner builds, signs and imports it:

  ```
  saiife box image build --shield --out <dir>
  saiife box image sign <dir>/base-<sha256>.raw --key <ed25519 seed file, mode 0600>
  saiife box image import <dir>/base-<sha256>.raw
  ```

  Without `[blind.calc] image`, the newest `shield-calc` image in the store
  is used (it must be signed by a key in `image_keys`; an older signed image
  is not tried instead: no box runs). An image whose calculator is older than this saiife is
  refused ("build or pull a new shield image"); rebuild it for each release.
- **Disk.** Each box keeps its own copy of the snapshot in an ext4 data image,
  so a dataset with a box uses about twice its snapshot's size (three times
  for a moment during a refresh). `saiife blind status` shows the total.
  `data rm` stops the dataset's boxes and deletes their data images before it
  answers; leftovers from a crash are removed when the daemon starts.
- **Needs.** Linux with `/dev/kvm` and the VMM (as for agent boxes).

Policy, with the defaults:

```toml
[blind.calc]
mode = "auto"            # "auto", "box" or "process"
# image = "base-<64 hex>"  # default: the newest shield-calc image in the store (it must be signed by a key in image_keys)
image_keys = ["<64 hex ed25519 public key>"]
vcpus = 2                # 1..=2
mem_mib = 2048           # 1024..=4096
idle_minutes = 15        # 1..=240
max_boxes = 4            # 1..=16
```

Which calculator answers (chosen once per ask, at its first run, and kept for
its retries; a box that stops working later in that ask refuses, it never
switches silently):

| mode | box usable | no usable box (no image, unsigned image, no `/dev/kvm`, stale image) |
|---|---|---|
| `"auto"` (default) | the box, labelled "calculator box" | the process, labelled "calculator not in a box (weaker)" |
| `"box"` | the box | refused with the fixed reason (`status` shows it); nothing runs |
| `"process"` | the process, labelled weaker | the process, labelled weaker |

Every answer footer, every `blind_run` record and `saiife blind status` name
the calculator that answered. Set `"box"` if you want refusals instead of
weaker answers. `status` shows the box line, or the weaker line and why no box
runs:

```
calculator: box (image base-ab12cd…, signed by 1f2e…) · 1 running, 2.1 GB of data images
calculator: calculator not in a box (weaker) (Landlock: filesystem+scopes)
  ! no calculator box: this host has no /dev/kvm for calculator boxes
```

`status --json` gives `calculator.mode`, `box` (`ready`, `unavailable` or
`off`), `label`, `image` and `key` (the id of the signing key) when ready,
`reason` when unavailable, and `boxes` (dataset, state, image, key, idle
seconds, data image bytes). It never holds a path or a value.

## What stage 1 does not do

- No judgment mode and no local composer (a later stage).
- No Workspace Ask screen, no phone use.
- Stage 1 had no calculator box; stage 2 adds one (see
  [Calculator box](#calculator-box)).
- No touch-gated reveal of Identifier values (a later release).
- No macOS or Windows host: those users ask the Linux server.
- No subscription login for the planner: API keys only.
- No Postgres on another host.

## Name detector

Questions can name people ("What does Søren Kjærgaard owe us?"). The name
detector is a small local model that finds those names so Data Shield can
replace them before anything reaches the model. It runs on this machine only;
no text leaves it.

- **What it is.** `saiife-ner`, a separate, sandboxed helper binary. It reads
  one JSON request per line on stdin and answers with name spans on stdout. It
  has no network and writes no file. Its inference engine (tract) is linked
  into `saiife-ner` and the `saiife-shield-ner` crate only: the `saiife`
  binary never links tract, and CI checks that.
- **Where it lives.** The Linux deb and rpm install it at
  `/usr/libexec/saiife/saiife-ner` (root-owned, mode 0755). There is no
  helper in the tarballs, on macOS or on Windows yet.
- **The model is pinned.** The first-choice model is ScandiNER (int8), which
  covers English and Danish. saiife does not ship a model. `saiife blind init` and
  `saiife blind ask` refuse to use the name detector until `[blind.ner]` in your
  config pins the model, the vocabulary and the labels file, each by its
  sha256. The helper checks every hash before it parses a byte, and refuses
  to start on a mismatch.

### Preparing the model (owner recipe)

saiife does not ship or download a model, and ScandiNER on Hugging Face is not
ready to pin as it is: it ships `config.json` and `vocab.txt`, but no int8 ONNX
file and no `labels.json`. To build the three files:

1. Export the model to ONNX with `optimum` (token classification), then apply
   dynamic int8 quantization to the ONNX file. That file is the model.
2. Build `labels.json` (`{"id2label": {"0": "O", "1": "B-PER", ...}, "do_lower_case": ..., "max_len": 512, "inputs": [...], "strip_accents": ...}`;
   unknown keys are refused) from the `id2label` map in the model's `config.json`. List all three BERT
   inputs (`input_ids`, `attention_mask`, `token_type_ids`) in `inputs`. An
   uncased model needs `strip_accents: true` set explicitly; it is not implied
   by `do_lower_case`.
3. Use the model's `vocab.txt` as the vocabulary.
4. Pin the sha256 of all three files in `[blind.ner]`. The helper refuses a
   labels file with no `PER` label.

The helper cannot catch an out-of-memory condition or a stack overflow: either
aborts it, and `saiife` then treats a helper that dies before or after its
hello as "name detector unavailable".

On arm64 the helper probes the CPU features after Landlock is applied, so
tract may fall back to its generic kernels. Measure latency in the owner
smoke before relying on it.
