# OWNER-RUN ONLY (sourced by scripts/blind-smoke.sh; never run by agents).
# Plan 53 smoke: the calculator box on real hardware. In a personal daemon
# (`saiife daemon --user` built with `--features calc-box`, HOME and XDG_*
# inside $SMOKE_WORK) it
#   1. builds a small synthetic sqlite database (made-up people only);
#   2. stores your API key, enrols your touch key, runs `saiife blind init`
#      with flags (as the ask fragment does), imports your signed calculator
#      image (`saiife box image import`) and sets `[blind.calc] mode = "box"`
#      with your public key in `image_keys` (a policy.d drop-in, then
#      `saiife policy reload`);
#   3. asks a count question: it must answer from the box (the footer says
#      "calculator box", never "not in a box"), and `status` shows the box
#      line with no path in `status --json`;
#   4. runs `data refresh` while an ask is under way: both finish, and the
#      next ask answers from a box too;
#   5. runs `data rm` (type the name, touch your key) and checks that the
#      calc dir (`<state>/calc-run`) holds no box dir afterwards.
# Run it on its own: bash scripts/blind-smoke.sh --only calcbox. Defines
# smoke_calcbox; no top-level effects.
#
# The prompts are driven through the debug-only SAIIFE_TEST_BLIND_STDIN seam,
# so this smoke uses the debug build; the box, the image, the touch key, the
# model and the planner are real.
#
# Needs: /dev/kvm; Cloud Hypervisor and its firmware in your own saiife data
# dir (run `saiife box vmm fetch` first: it puts `cloud-hypervisor` and
# `CLOUDHV.fd` in ${XDG_DATA_HOME:-~/.local/share}/saiife/vmm, which this
# smoke links into its own data dir); python3 (sqlite3 module), a FIDO2 key,
# and these variables:
#   SAIIFE_BLIND_SMOKE_KEY_FILE            a file holding your Anthropic API key
#   SAIIFE_BLIND_SMOKE_NER_{MODEL,VOCAB,LABELS}_{URL,SHA256}   as for `ner`
#   SAIIFE_BLIND_SMOKE_CALC_IMAGE          the signed base-<sha256>.raw from
#                                          `saiife box image build --shield` and
#                                          `saiife box image sign` (its .json beside)
#   SAIIFE_BLIND_SMOKE_CALC_KEY            the 64-hex ed25519 public key it is
#                                          signed with
# The key file is read by the vault import and never printed.
# A full run (no --only) without the calc variables records a FAIL from the
# first check ("KVM, the signed image, ...") and skips the rest.

P53_WORK=""
P53_PID=""
P53_BIN=""
P53_ME=""
# The owner's real VMM dir (from `saiife box vmm fetch`), read before p53_env.
P53_VMM=""

p53_log() { printf '%s\n' "$*" >&2; }

# p53_step DESC CMD...: check, and return 1 when the step failed.
p53_step() {
  local before="$FAILED"
  check "$@"
  [ "$FAILED" = "$before" ]
}

p53_result() { RESULTS+=("$1=${2-}"); }

p53_need() {
  local v missing=0
  for v in SAIIFE_BLIND_SMOKE_KEY_FILE \
    SAIIFE_BLIND_SMOKE_NER_MODEL_URL SAIIFE_BLIND_SMOKE_NER_MODEL_SHA256 \
    SAIIFE_BLIND_SMOKE_NER_VOCAB_URL SAIIFE_BLIND_SMOKE_NER_VOCAB_SHA256 \
    SAIIFE_BLIND_SMOKE_NER_LABELS_URL SAIIFE_BLIND_SMOKE_NER_LABELS_SHA256 \
    SAIIFE_BLIND_SMOKE_CALC_IMAGE SAIIFE_BLIND_SMOKE_CALC_KEY; do
    [ -n "${!v:-}" ] || { p53_log "set $v"; missing=1; }
  done
  [ -f "${SAIIFE_BLIND_SMOKE_KEY_FILE:-/nonexistent}" ] || { p53_log "SAIIFE_BLIND_SMOKE_KEY_FILE is not a file"; missing=1; }
  [ -f "${SAIIFE_BLIND_SMOKE_CALC_IMAGE:-/nonexistent}" ] || { p53_log "SAIIFE_BLIND_SMOKE_CALC_IMAGE is not a file"; missing=1; }
  [ -f "${SAIIFE_BLIND_SMOKE_CALC_IMAGE%.raw}.json" ] || { p53_log "no manifest beside the calculator image"; missing=1; }
  [[ "${SAIIFE_BLIND_SMOKE_CALC_KEY:-}" =~ ^[0-9a-f]{64}$ ]] || { p53_log "SAIIFE_BLIND_SMOKE_CALC_KEY is not 64 lowercase hex digits"; missing=1; }
  [ -r /dev/kvm ] && [ -w /dev/kvm ] || { p53_log "no usable /dev/kvm"; missing=1; }
  [ -x "$P53_VMM/cloud-hypervisor" ] || { p53_log "no $P53_VMM/cloud-hypervisor: run saiife box vmm fetch"; missing=1; }
  [ -f "$P53_VMM/CLOUDHV.fd" ] || { p53_log "no $P53_VMM/CLOUDHV.fd: run saiife box vmm fetch"; missing=1; }
  command -v python3 >/dev/null || { p53_log "python3 is needed"; missing=1; }
  [ "$missing" = 0 ]
}

p53_build() {
  (cd "$REPO_ROOT" && cargo build --locked -q -p saiife --features calc-box &&
    cargo build --locked -q -p saiife-shield-ner --bin saiife-ner) || return 1
  P53_BIN="${CARGO_TARGET_DIR:-$REPO_ROOT/target}/debug/saiife"
  [ -x "$P53_BIN" ] || { p53_log "no $P53_BIN"; return 1; }
  [ -x "$(dirname "$P53_BIN")/saiife-ner" ] || { p53_log "no saiife-ner beside $P53_BIN"; return 1; }
}

p53_env() {
  export HOME="$P53_WORK/home"
  export XDG_CONFIG_HOME="$P53_WORK/xdg/config"
  export XDG_DATA_HOME="$P53_WORK/xdg/data"
  export XDG_STATE_HOME="$P53_WORK/xdg/state"
  export XDG_RUNTIME_DIR="$P53_WORK/run"
  # Off the owner's login keyring; the touch key is a real hardware key.
  export DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent
  export SAIIFE_TEST_BLIND_STDIN=1
  mkdir -p "$HOME" "$XDG_CONFIG_HOME" "$XDG_DATA_HOME/saiife" "$XDG_STATE_HOME" "$XDG_RUNTIME_DIR"
  chmod 700 "$XDG_RUNTIME_DIR"
  # The VMM and its firmware: the owner's fetched copy, linked in.
  ln -sfn "$P53_VMM" "$XDG_DATA_HOME/saiife/vmm"
}

# A small synthetic shop: 2,000 customers, 6,000 invoices; $1 is the file.
# A second call with a different seed makes the refresh's new snapshot.
p53_sqlite() {
  local db="$1" seed="$2"
  rm -f "$db"
  python3 - "$db" "$seed" <<'PY' || return 1
import random, sqlite3, sys
dbp, seed = sys.argv[1], int(sys.argv[2])
rnd = random.Random(seed)
db = sqlite3.connect(dbp)
db.execute("""CREATE TABLE customers (id INTEGER PRIMARY KEY, first_name TEXT, last_name TEXT,
  email TEXT, phone TEXT, city TEXT, postcode TEXT, birth_date TEXT, segment TEXT,
  credit_limit REAL, ref_code TEXT)""")
db.execute("""CREATE TABLE invoices (id INTEGER PRIMARY KEY, customer_id INTEGER, amount REAL,
  status TEXT, issued TEXT, notes TEXT)""")
firsts = ["Ane", "Bo", "Cille", "Dorte", "Emil", "Frej", "Gry", "Holger"]
lasts = ["Testsen", "Prøvesen", "Eksempel", "Fiktiv"]
cities = ["Aarhus", "Odense", "Aalborg", "Esbjerg"]
for cid in range(1, 2001):
    f, l = rnd.choice(firsts), rnd.choice(lasts)
    db.execute("INSERT INTO customers VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (cid, f, l, f"c{cid}@example.invalid", "+45 00 00 00 00", rnd.choice(cities),
         "8000", "1980-01-01", rnd.choice(["retail", "business"]), 15000.0, f"ref-{cid}"))
for iid in range(1, 6001 + seed):
    db.execute("INSERT INTO invoices VALUES (?,?,?,?,?,?)",
        (iid, rnd.randint(1, 2000), round(rnd.uniform(10, 5000), 2),
         rnd.choice(["open", "paid"]), "2025-03-01", ""))
db.commit()
db.close()
PY
}

p53_daemon_start() {
  "$P53_BIN" daemon --user >"$P53_WORK/daemon.log" 2>&1 &
  P53_PID=$!
  local i
  for i in $(seq 1 50); do
    if find "$P53_WORK/xdg" "$P53_WORK/home" -maxdepth 5 -type d -name blind 2>/dev/null | grep -q .; then
      return 0
    fi
    kill -0 "$P53_PID" 2>/dev/null || { p53_log "the daemon stopped; see $P53_WORK/daemon.log"; return 1; }
    sleep 0.2
  done
  p53_log "the daemon made no blind state dir; see $P53_WORK/daemon.log"
  return 1
}

p53_daemon_stop() {
  if [ -n "$P53_PID" ]; then
    kill "$P53_PID" 2>/dev/null || true
    wait "$P53_PID" 2>/dev/null || true
    P53_PID=""
  fi
}

p53_dir() { find "$P53_WORK/xdg" "$P53_WORK/home" -maxdepth 6 -type d -name "$1" 2>/dev/null | head -n 1; }

p53_setup() {
  "$P53_BIN" secret add anthropic --kind token --service blind-model \
    --from-file "$SAIIFE_BLIND_SMOKE_KEY_FILE" || return 1
  if [ "$("$P53_BIN" touch ls --json 2>/dev/null | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))' 2>/dev/null || echo 0)" = 0 ]; then
    p53_log "enrolling your touch key (PIN, then touch)"
    "$P53_BIN" touch enrol --label smoke-key || return 1
  fi
  "$P53_BIN" blind init --dataset shop --file "$P53_WORK/shop.sqlite" \
    --accept-guesses \
    --entity customers:id:first_name+last_name:city:customer:kunde \
    --identifier invoices:customer_id \
    --users "$P53_ME" --approvers "$P53_ME" \
    --ner-model-url "$SAIIFE_BLIND_SMOKE_NER_MODEL_URL" --ner-model-sha256 "$SAIIFE_BLIND_SMOKE_NER_MODEL_SHA256" \
    --ner-vocab-url "$SAIIFE_BLIND_SMOKE_NER_VOCAB_URL" --ner-vocab-sha256 "$SAIIFE_BLIND_SMOKE_NER_VOCAB_SHA256" \
    --ner-labels-url "$SAIIFE_BLIND_SMOKE_NER_LABELS_URL" --ner-labels-sha256 "$SAIIFE_BLIND_SMOKE_NER_LABELS_SHA256" \
    --cloud-secret anthropic --skip-test --yes 2>&1 | tee "$P53_WORK/init.out"
  [ "${PIPESTATUS[0]}" = 0 ]
}

# Imports the signed image and turns on mode "box" with its key.
p53_box_mode() {
  local dropins
  "$P53_BIN" box image import "$SAIIFE_BLIND_SMOKE_CALC_IMAGE" || return 1
  dropins="$(p53_dir policy.d)"
  [ -n "$dropins" ] || { p53_log "no policy.d dir (did blind init run?)"; return 1; }
  printf '[blind.calc]\nmode = "box"\nimage_keys = ["%s"]\n' "$SAIIFE_BLIND_SMOKE_CALC_KEY" \
    >"$dropins/calc.toml"
  chmod 600 "$dropins/calc.toml"
  "$P53_BIN" policy reload
}

# p53_ask NAME QUESTION: `saiife blind ask` with "y" for its Run it? prompt;
# output in $P53_WORK/NAME.out, exit code in NAME.rc.
p53_ask() {
  local name="$1" q="$2" rc=0
  printf 'y\n' | "$P53_BIN" blind ask "$q" --dataset shop >"$P53_WORK/$name.out" 2>&1 || rc=$?
  printf '%s' "$rc" >"$P53_WORK/$name.rc"
  cat "$P53_WORK/$name.out"
  return 0
}

# Answered (exit 0), from the box, never from the weaker process.
p53_from_box() {
  [ "$(cat "$P53_WORK/$1.rc")" = 0 ] &&
    grep -qF "calculator box" "$P53_WORK/$1.out" &&
    ! grep -qF "not in a box" "$P53_WORK/$1.out"
}

p53_status_box_line() {
  "$P53_BIN" blind status >"$P53_WORK/status.out" || return 1
  cat "$P53_WORK/status.out"
  grep -qE '^calculator: box \(image .*, signed by .*\) .* [0-9]+ running' "$P53_WORK/status.out"
}

# `status --json` holds no path of this smoke's world (the dataset dir, the
# calc dir, the image).
p53_status_no_path() {
  "$P53_BIN" blind status --json >"$P53_WORK/status.json" || return 1
  ! grep -qF -- "$P53_WORK" "$P53_WORK/status.json" &&
    ! grep -qF -- "calc-run" "$P53_WORK/status.json" &&
    ! grep -qF -- "data.img" "$P53_WORK/status.json"
}

# A refresh while an ask is under way: both finish; the next ask is from a box.
p53_refresh_during_ask() {
  local ask_pid rc=0
  p53_sqlite "$P53_WORK/shop2.sqlite" 7 || return 1
  p53_ask q_during "How many open invoices are there?" &
  ask_pid=$!
  sleep 1
  "$P53_BIN" blind data refresh --dataset shop --file "$P53_WORK/shop2.sqlite" || rc=1
  wait "$ask_pid" || rc=1
  [ "$rc" = 0 ] && p53_from_box q_during || return 1
  p53_ask q_after "How many open invoices are there?"
  p53_from_box q_after
}

# `data rm`: type the name, touch the key; no box dir is left in calc-run.
p53_rm_empties_calc_dir() {
  local calc
  calc="$(p53_dir calc-run)"
  [ -n "$calc" ] || { p53_log "no calc-run dir: did a box ever start?"; return 1; }
  p53_log "removing the dataset: touch your key"
  printf 'shop\n' | "$P53_BIN" blind data rm --dataset shop || return 1
  if [ -n "$(find "$calc" -mindepth 1 -maxdepth 1 2>/dev/null | head -n 1)" ]; then
    p53_log "left in $calc:"
    ls -la "$calc" >&2
    return 1
  fi
}

smoke_calcbox() {
  P53_WORK="$SMOKE_WORK/calcbox"
  mkdir -p "$P53_WORK"
  chmod 700 "$P53_WORK"
  P53_ME="$(id -un)"
  P53_VMM="${XDG_DATA_HOME:-$HOME/.local/share}/saiife/vmm"
  p53_step "calcbox: KVM, the VMM, the signed image, its key and the name model are in place" p53_need || return 0
  p53_step "calcbox: build saiife with calc-box" p53_build || return 0
  p53_step "calcbox: the synthetic shop database" p53_sqlite "$P53_WORK/shop.sqlite" 0 || return 0

  # Not a subshell: the checks write RESULTS and FAILED. The daemon's
  # environment is undone at the end.
  local saved_env
  saved_env="$(export -p | grep -E '^declare -x (HOME|XDG_[A-Z_]*|DBUS_SESSION_BUS_ADDRESS|SAIIFE_TEST_BLIND_STDIN)=' || true)"
  p53_env
  if p53_daemon_start && sleep 1 &&
    p53_step "calcbox: init with flags" p53_setup &&
    p53_step "calcbox: image imported, mode \"box\" with its key" p53_box_mode; then
    p53_run
  else
    p53_log "the daemon, init or the box policy failed: see $P53_WORK/daemon.log"
  fi
  p53_daemon_stop
  # Everything p53_env set; then what was exported before comes back.
  unset HOME XDG_CONFIG_HOME XDG_DATA_HOME XDG_STATE_HOME XDG_RUNTIME_DIR \
    DBUS_SESSION_BUS_ADDRESS SAIIFE_TEST_BLIND_STDIN
  eval "$saved_env"
}

p53_run() {
  local t0 t1
  t0="$(date +%s%N)"
  p53_ask q_count "How many customers are there in each city?"
  t1="$(date +%s%N)"
  p53_result calcbox_first_ask_ms "$(((t1 - t0) / 1000000))"
  check "calcbox: a count question answers from the box (footer)" p53_from_box q_count
  check "calcbox: status shows the box line" p53_status_box_line
  p53_result calcbox_status "$(head -n 1 "$P53_WORK/status.out" 2>/dev/null || true)"
  check "calcbox: status --json holds no path" p53_status_no_path
  check "calcbox: a refresh during an ask; the next ask is from a box" p53_refresh_during_ask
  check "calcbox: data rm leaves the calc dir empty" p53_rm_empties_calc_dir
}
