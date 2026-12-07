# saiife owner launch checklist (all repos)

Only you can do the steps on this list. Claude can't do them because they need your hardware, your accounts, your money, or your decision. Claude builds the rest.

As of 2026-12-01, updated 2026-12-03 for the PRs merged on 2026-12-02 (hub #11, #12, #13, #18, #19; saiife.com #33, #34; saiife-mobile #3). Repos: [saiife](https://github.com/HrRobinson/saiife) (CLI), [saiife-hub](https://github.com/HrRobinson/saiife-hub), [saiife.com](https://github.com/HrRobinson/saiife.com) (branch `development`) and [saiife-mobile](https://github.com/HrRobinson/saiife-mobile).

How to read an item: **action** (~minutes). The *Do* line gives the command or console place, *From* is the source, and *Unblocks* is what can start once it's done. IDs such as `B6` are used for "needs" links. Phases run in order, A then B, C and D; inside a phase, work top to bottom.

---

## Decisions waiting on you

1. **Release signing route.** Choose between Apple Developer ID plus Azure Artifact Signing (Azure needs an EU *organisation*), an OV certificate on a cloud HSM, or Linux first.
   *Recommendation:* launch Linux first, with GPG-signed packages. Join the Apple Developer Program now, because iOS needs it too. Sign for Windows once a company exists. Unblocks C20–C26.
   *From:* `OWNER-TODO.md` (plan 19 section, in the folder above the repos) and [plan 19a](https://github.com/HrRobinson/saiife/blob/main/docs/superpowers/plans/2026-10-30-plan-19a-windows-dev-mode.md).
2. ~~**Subscription logins in boxes**~~ **Decided 2026-12-03: boxes use API keys, by design.** It is not a pending terms question: `SUBSCRIPTION_LOGIN_CLEARED` stays off. The planned alternative is a local LLM, hosted on the machine or in a VM depending on how many cores it has (not built yet: box model routes have fixed cloud upstreams today).
   *From:* [saiife #46](https://github.com/HrRobinson/saiife/pull/46) and [box-smoke 50-claude.sh](https://github.com/HrRobinson/saiife/blob/main/scripts/box-smoke.d/50-claude.sh).
3. **Should the hub go live before saiife-cloud is wired?** `CLOUD_ADMIN_API_URL` is still empty on purpose.
   *Recommendation:* yes, for login and the Pro relay only. First ask Claude to confirm that those paths never call the cloud control plane. Unblocks B1 onward.
   *From:* [hub infra/README.md](https://github.com/HrRobinson/saiife-hub/blob/main/infra/README.md) ("Why it is not applied").
4. **saiife.com hub sessions** (parked at [saiife.com #31](https://github.com/HrRobinson/saiife.com/pull/31)). Two questions: (a) should the cross-origin Workspace refresh get its own grace window, and (b) should the old hub refresh token be revoked when the user signs in again?
   *Recommendation:* (a) keep it as built. The Workspace already refreshes one request at a time, and the hub allows a 5 s reuse grace. (b) Yes, revoke it, so the account has fewer stale grants.
5. **Loosening Data Shield on a locked host** (R48-7). Only root writes policy there, so an approver who isn't root can't loosen a class alone.
   *Recommendation:* keep it root-only (`sudo saiife blind …`), document it, and revisit with the Team plan. Do A13 first.
   *From:* [saiife #49](https://github.com/HrRobinson/saiife/pull/49).

Already decided (no action): the 14-day trial is full Pro and starts only from the button (2026-11-30). The free tier limits are accepted (2026-11-30). The RUSTSEC-2026-0620 ignore is time-boxed (2026-11-30). The Linux key route is the helper binary (2026-11-11). Data Shield rulings D1–D12 and D50/D51 are approved (2026-11-18 to 11-20). Boxes use API keys by design, with a local LLM as the planned option (decision 2, 2026-12-03).

---

## Done

- [x] **Box spike run on real hardware: go** (2026-11-11). 4.2 s boot, about 600 MiB per box. From: [#46](https://github.com/HrRobinson/saiife/pull/46).
- [x] **`dev-smoke` 8/8, image digest pinned, dev CA trusted** (2026-11-10).
- [x] **Windows CI ran the never-rules Windows path, green** (2026-11-18, with the merge of [#47](https://github.com/HrRobinson/saiife/pull/47)).
- [x] **Hub concurrency tests on a real Postgres**: the claim slot, push locks and refresh rotation. Done by hub CI (2026-11-20, [hub #9](https://github.com/HrRobinson/saiife-hub/pull/9)).
- [x] **saiife.com Postgres integration tests green in CI** (2026-11-20, [saiife.com #31](https://github.com/HrRobinson/saiife.com/pull/31) merged).
- [x] **`uv sync` in the saiife.com Workspace worktree backend** (2026-11-20).
- [x] **Merge order for the free tier**: hub #10, then saiife.com #32, both on 2026-11-30.
- [x] **Coming-soon app uploaded to Play Internal testing** (2026-12-01). This meets Google's 3 Jan 2027 deadline.
- [x] **Zlib license allowed in `deny.toml`** (2026-12-01, with the merge of [#49](https://github.com/HrRobinson/saiife/pull/49)).
- [x] **First CI run of the musl `saiife-ner` helper and the deb packages, green** (2026-12-01, #49 CI).
- [x] **saiife-mobile CI**: JVM tests, lint, a debug build and the wire vectors run on every PR (2026-12-02, [saiife-mobile #3](https://github.com/HrRobinson/saiife-mobile/pull/3)).
- [x] **Pre-launch security review fixes merged** in the hub ([#12](https://github.com/HrRobinson/saiife-hub/pull/12), [#13](https://github.com/HrRobinson/saiife-hub/pull/13), [#18](https://github.com/HrRobinson/saiife-hub/pull/18)) and saiife.com ([#34](https://github.com/HrRobinson/saiife.com/pull/34)), 2026-12-02. The saiife side of M1 is [saiife #52](https://github.com/HrRobinson/saiife/pull/52), still open: merge it only after hub #13 is deployed.
- [x] **Hub account deletion** (Play requirement): web page and API, [hub #11](https://github.com/HrRobinson/saiife-hub/pull/11) (2026-12-02).

---

## (A) Before first real use (on your own machine)

- [ ] **A0. On or after 2026-12-13: merge the RUSTSEC-2026-0620 upgrade PR** (~5 min to merge; Claude builds it).
  Do: ask Claude to move saiife-audit to ed25519-dalek 3 and curve25519-dalek 5.1.0 and to remove the `deny.toml` ignore, then merge the PR.
  From: [#49](https://github.com/HrRobinson/saiife/pull/49), "Release safety".
  Unblocks: CI. A dated guard fails every CI run after 2026-12-13.
- [ ] **A1. Touch smoke with a real FIDO2 key** (~20 min).
  Do: `cargo build -p saiife --features fido-hid && bash scripts/touch-smoke.sh`. Run it at the seat, not over SSH. You need a key with a PIN and the `[services.smoke]` config from the script header.
  From: [scripts/touch-smoke.sh](https://github.com/HrRobinson/saiife/blob/main/scripts/touch-smoke.sh) and [#46](https://github.com/HrRobinson/saiife/pull/46).
  Unblocks: trusting touch approvals; A8.
- [ ] **A2. Verify the Ubuntu cloud-image key and export the keyring** (~15 min).
  Do: check that the fingerprint `D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81` matches Ubuntu's published key, then export it to `assets/box/ubuntu-cloudimage-keyring.gpg`.
  From: [#46](https://github.com/HrRobinson/saiife/pull/46) and [box-smoke.d/05-image.sh](https://github.com/HrRobinson/saiife/blob/main/scripts/box-smoke.d/05-image.sh).
  Unblocks: A5, and every box.
- [ ] **A3. Pin Claude Code in the image recipe** (~15 min).
  Do: in `assets/box/recipe.toml`, `[claude]`, set `version`, `url` and `sha256`. No `UNPINNED` may be left.
  From: [#46](https://github.com/HrRobinson/saiife/pull/46).
  Unblocks: A5.
- [ ] **A4. Choose the busybox digest for the Docker growth check** (~5 min).
  Do: `export SAIIFE_SMOKE_BUSYBOX_DIGEST=<64 hex sha256>`.
  From: [05-image.sh](https://github.com/HrRobinson/saiife/blob/main/scripts/box-smoke.d/05-image.sh) header.
  Unblocks: A5.
- [ ] **A5. Build and import the box image, then run box-smoke with an Anthropic API key** (~90 min).
  Do:
  - Build with `--features boxes`, run `saiife box image build`, then `saiife box image import <out>/base-<sha>.raw --default` and restart the daemon.
  - `saiife secret add anthropic --kind token --service box-model-anthropic --from-file <keyfile>`.
  - `SAIIFE_BOX_SMOKE_KEY_FILE=<keyfile> bash scripts/box-smoke.sh`.

  It checks the CH v54 snapshot fields, Landlock and unit binds, tier overhead, disks, the guest and land.
  From: [#46](https://github.com/HrRobinson/saiife/pull/46) and [scripts/box-smoke.sh](https://github.com/HrRobinson/saiife/blob/main/scripts/box-smoke.sh).
  Unblocks: A6, C19, and real boxes in Workspace.
- [ ] **A6. Pin Codex, Gemini and node, then smoke those boxes with real keys** (~60 min).
  Do:
  - Fill `[codex]` and `[gemini]` in `recipe.toml` and set `enabled = true`.
  - Rebuild with `--with codex --with gemini` and import the image.
  - Run with `SAIIFE_BOX_SMOKE_OPENAI_KEY_FILE=… SAIIFE_BOX_SMOKE_GEMINI_KEY_FILE=… bash scripts/box-smoke.sh --only codex` (then `--only gemini`).

  Use a billing-enabled Gemini key. Check the managed-settings checks and the `model_paths_*` lists.
  From: [#47](https://github.com/HrRobinson/saiife/pull/47) and [docs/boxes-models.md](https://github.com/HrRobinson/saiife/blob/main/docs/boxes-models.md).
  Unblocks: dropping the "beta" label on Codex and Gemini boxes.
- [ ] **A7. Rerun the box spike on a quiet machine** (~30 min).
  Do: in the `v3-box-spike` worktree, run `RUNS=10 KEEP=1 bash scripts/spike/box-spike.sh measure`.
  From: [#46](https://github.com/HrRobinson/saiife/pull/46).
  Unblocks: honest boot and memory numbers for the docs and the site.
- [ ] **A8. Workspace smoke: pair a browser, then approve with Face ID or a fingerprint** (~30 min).
  Do: run `saiife workspace serve`, then `bash scripts/workspace-smoke.sh` (expect 9 "ok:"). Pairing a phone needs an https origin, for example `tailscale serve`.
  From: [scripts/workspace-smoke.sh](https://github.com/HrRobinson/saiife/blob/main/scripts/workspace-smoke.sh) and [#46](https://github.com/HrRobinson/saiife/pull/46).
  Unblocks: B20 and C5 (the hosted Workspace builds on this).
- [ ] **A9. Check the rules-import LLM call against your installed Claude Code** (~10 min).
  Do: `claude -p "<prompt>" --tools ""` works, as plan 33 expects.
  From: [plan 33](https://github.com/HrRobinson/saiife/blob/main/docs/superpowers/plans/2026-11-11-plan-33-never-rules-import.md).
  Unblocks: trusting `saiife rules import`.
- [ ] **A10. Read the Data Shield planner prompt once before the first real planner run** (~10 min). The follow-up sentence was changed during plan 48.
  Do: read the planner prompt in the daemon's blind Anthropic client (`crates/daemon`).
  From: plan 48 ledger and [#49](https://github.com/HrRobinson/saiife/pull/49).
  Unblocks: A12.
- [ ] **A11. Export and pin the ScandiNER int8 name-detector model** (~60 min).
  Do:
  - Export the model with `optimum` and quantize it to int8.
  - Build `labels.json`.
  - Pin the model, the vocab and the labels by sha256 in `[blind.ner]`, then check that the model runs under tract.

  From: [docs/data-shield.md, "Preparing the model"](https://github.com/HrRobinson/saiife/blob/main/docs/data-shield.md#preparing-the-model-owner-recipe).
  Unblocks: A12; `blind init` and `ask` refuse to run without it.
- [ ] **A12. Run the full Data Shield smoke** (~90 min, needs about 10 GB free).
  Do: `bash scripts/blind-smoke.sh`, with the fragments 10-data (3 M rows), 20-firewall, 30-calc, 40-ner, 50-daemon and 60-ask. Note the memory use and the 50k public-value cap at 3 M rows.
  From: [#49](https://github.com/HrRobinson/saiife/pull/49) and [scripts/blind-smoke.sh](https://github.com/HrRobinson/saiife/blob/main/scripts/blind-smoke.sh).
  Unblocks: using `saiife blind` on real data; C18.
- [ ] **A13. On a locked host, try a loosen as an approver who isn't root** (~15 min).
  Do: `saiife blind data …` loosen as a non-root approver, then the same with `sudo`.
  From: [#49](https://github.com/HrRobinson/saiife/pull/49) (R48-7).
  Unblocks: decision 5.

---

## (B) Before a staging deploy

Hub first (B1–B12), then saiife.com (B13–B21). The hub's staging `base_domain` is `hub.staging.saiife.com`, because saiife.com's `cloudbuild.yaml` builds `relay.hub.<base>`.

- [ ] **B1. Create the Firebase project for push (FCM)** (~20 min).
  Do: Firebase console, add a project on the hub's GCP project and note its id.
  From: [hub #4](https://github.com/HrRobinson/saiife-hub/pull/4) and the hub [infra README](https://github.com/HrRobinson/saiife-hub/blob/main/infra/README.md) (FCM).
  Unblocks: B4 (`fcm_project_id`); without it, push registration always fails.
- [ ] **B2. Stripe test mode: create the "saiife Pro" product at €12/month and a hub webhook** (~30 min).
  Do: your personal Stripe account (never the work one). Products, then add the price `price_…`. Developers, Webhooks, then the hub endpoint.
  From: [hub #4](https://github.com/HrRobinson/saiife-hub/pull/4).
  Unblocks: B4 (`stripe_price_pro`) and B8 (the Stripe secrets).
- [x] **B3. Ask Claude to add the sweep job to Terraform.** Done in [hub #12](https://github.com/HrRobinson/saiife-hub/pull/12) (2026-12-02): `infra/08_sweep_job.tf` adds the Cloud Run job `saiife-hub-sweep` and a daily Cloud Scheduler trigger (03:17) that runs `python -m app.oidc.sweep`. It is written, not applied (B11).
- [ ] **B4. Fill the hub Terraform variables and validate them** (~20 min).
  Do: `TF_VAR_*` or a tfvars file kept out of git:
  - `project_id`, `region = "europe-west1"` and `base_domain`;
  - `passkey_rp_id = "saiife.com"` (permanent);
  - `relay_extra_origins` (the Workspace origin);
  - `fcm_project_id` (B1) and `stripe_price_pro` (B2);
  - leave `android_app_cert_sha256` empty for now (C9).

  Then run `terraform fmt && terraform validate` and `scripts/check-infra.sh`.
  From: [hub #4](https://github.com/HrRobinson/saiife-hub/pull/4), [#7](https://github.com/HrRobinson/saiife-hub/pull/7) and [infra/variables.tf](https://github.com/HrRobinson/saiife-hub/blob/main/infra/variables.tf).
  Unblocks: B5.
- [ ] **B5. Apply the hub Terraform yourself** (~30 min). It creates the secret containers and the Cloud Run services.
  Do: `cd infra && terraform plan && terraform apply`. No script does this for you.
  From: [hub infra README](https://github.com/HrRobinson/saiife-hub/blob/main/infra/README.md).
  Unblocks: B6–B11.
- [ ] **B6. Generate the first OIDC signing key** (~15 min).
  Do:
  - `cd backend && uv run python -m app.oidc.keys new`.
  - Set `"status": "active"` and wrap the entry in a JSON list.
  - `gcloud secrets versions add oidc-signing-keys --data-file=-`.

  From: [hub #7](https://github.com/HrRobinson/saiife-hub/pull/7) and [infra README, "First key"](https://github.com/HrRobinson/saiife-hub/blob/main/infra/README.md).
  Unblocks: the API boots in prod mode; B7.
- [ ] **B7. Register the `saiife-com` client and create its secret** (~20 min).
  Do:
  - Generate the secret: `python -c "import secrets;print(secrets.token_urlsafe(32))"`.
  - Put its sha256 in `oidc-clients`, using the exact URIs from the RP contract. Add the staging callback `https://api.staging.saiife.com/api/v1/auth/hub/callback`.
  - Put the secret itself in saiife.com's `hub-oidc-client-secret` (B16).

  From: [hub #7](https://github.com/HrRobinson/saiife-hub/pull/7) and [docs/2026-11-18-oidc-provider.md](https://github.com/HrRobinson/saiife-hub/blob/main/docs/2026-11-18-oidc-provider.md).
  Unblocks: B16 and sign-in with saiife.
- [ ] **B8. Add the other hub secret values** (~30 min).
  Do: `gcloud secrets versions add <name> --data-file=-` for `database-url`, `app-jwt-secret`, `account-token-pepper`, `relay-ticket-secret`, `stripe-secret-key`, `stripe-webhook-secret`, the Google OAuth pair, `mailgun-api-key` and `cloud-admin-api-key`. The pepper must equal saiife-cloud's value.
  From: [infra/03_secrets.tf](https://github.com/HrRobinson/saiife-hub/blob/main/infra/03_secrets.tf) and the [infra README](https://github.com/HrRobinson/saiife-hub/blob/main/infra/README.md).
  Unblocks: B9 and a working API and relay.
- [ ] **B9. DNS: map `api.hub`, `app.hub` and `relay.hub`, and check that the relay certificate is publicly trusted** (~30 min plus DNS wait).
  Do: Cloud Run, Domain mappings, add each host and create the records it asks for. Then `curl -sI https://relay.<base_domain>` shows a valid certificate.
  From: [hub #4](https://github.com/HrRobinson/saiife-hub/pull/4) and [#7](https://github.com/HrRobinson/saiife-hub/pull/7).
  Unblocks: B17 and B20 (the browser and the phone reach the hub).
- [ ] **B10. Platform hardening** (~20 min).
  Do:
  - Keep any proxy or CDN out of the Cloud Run path. Behind one, set `RELAY_TRUST_FORWARDED_FOR=false`.
  - Set a request body-size limit.
  - Logging, Log router: add an exclusion filter for `/oauth/` and `/api/v1/auth/` query strings, and restrict who can read those logs.

  From: [hub #7](https://github.com/HrRobinson/saiife-hub/pull/7) and the [infra README](https://github.com/HrRobinson/saiife-hub/blob/main/infra/README.md) ("Operational notes").
  Unblocks: safe rate limits and no auth codes in the logs.
- [ ] **B11. Schedule the OIDC sweep** (~10 min).
  Do: enable `cloudscheduler.googleapis.com`, run `terraform apply` (it picks up `infra/08_sweep_job.tf`), then run `gcloud run jobs execute saiife-hub-sweep` once to check the job.
  From: [hub #7](https://github.com/HrRobinson/saiife-hub/pull/7) and [#12](https://github.com/HrRobinson/saiife-hub/pull/12).
  Unblocks: expired codes and tokens get cleaned up, and account deletions that wait on Stripe are retried ([hub #11](https://github.com/HrRobinson/saiife-hub/pull/11)).
- [x] **B12. Hub frontend tests in CI.** Done in [hub #12](https://github.com/HrRobinson/saiife-hub/pull/12) (2026-12-02): hub CI has a `frontend` job that runs `tsc --noEmit` and `vitest run`.
- [x] **B13. Fix the staging `ENV` bug.** Done in [saiife.com #34](https://github.com/HrRobinson/saiife.com/pull/34) (merged to `development` on 2026-12-02): the backend accepts `ENV=staging` with every prod check.
- [ ] **B14. Set the repo variables `AUTH_MODE` and `STAGING_AUTH_MODE`** (~5 min). The build-arg fix is done in [saiife.com #34](https://github.com/HrRobinson/saiife.com/pull/34) (2026-12-02): `app/Dockerfile` and `cloudbuild.yaml` now pass `NEXT_PUBLIC_AUTH_MODE`, and one `AUTH_MODE` per environment feeds both the image and Terraform `auth_mode` (ruling R16).
  Do: GitHub, Settings, Variables: set `STAGING_AUTH_MODE` (and later `AUTH_MODE`) to `local`, `both` or `hub` before switching a deploy to hub mode. The default is `local`. Users sign in once after that deploy, because the old cookies are expired, not migrated.
  From: [saiife.com #34](https://github.com/HrRobinson/saiife.com/pull/34), "Owner steps".
  Unblocks: B17 and C4.
- [ ] **B15. Bring up staging by following its runbook** (~90 min).
  Do: steps 1 onward of [infra/nonprod/README.md](https://github.com/HrRobinson/saiife.com/blob/development/infra/nonprod/README.md): the staging GitHub App, WIF, the SQL connection name, the runtime service accounts, the secrets and DNS.
  Unblocks: B16 and B17.
- [ ] **B16. Create the staging `hub-oidc-client-secret` and `hub-token-key` secret versions** (~10 min). Do this before `auth_mode` is anything other than `local`.
  Do: `gcloud secrets versions add hub-oidc-client-secret --data-file=-` with the secret from B7. `hub-token-key` is the key that encrypts the stored hub refresh token.
  From: [saiife.com #31](https://github.com/HrRobinson/saiife.com/pull/31), point 4.
  Unblocks: B17.
- [ ] **B17. Apply the nonprod Terraform with `auth_mode = "both"`, in the same revision as the new image** (~20 min). Prod now refuses `.localhost` values.
  Do: `cd infra/nonprod && terraform apply` (with the `workspace` service and the staging Workspace DNS).
  From: [saiife.com #31](https://github.com/HrRobinson/saiife.com/pull/31), point 3, and the [plan rollout](https://github.com/HrRobinson/saiife.com/blob/development/docs/superpowers/plans/2026-11-17-workspace-and-hub-login.md#order-rollout-and-owner-steps).
  Unblocks: B18.
- [ ] **B18. Promote `development` to `staging`** (~10 min, your explicit go-ahead).
  Do: push `development` to `staging`. `deploy-staging.yml` deploys it.
  From: saiife.com `CLAUDE.md` and [docs/qa/pending-qa-runbook.md](https://github.com/HrRobinson/saiife.com/blob/development/docs/qa/pending-qa-runbook.md).
  Unblocks: B19 and B20.
- [ ] **B19. On staging, sign in with "Continue with saiife" and start the Pro trial once** (~20 min).
  From: [saiife.com #31](https://github.com/HrRobinson/saiife.com/pull/31) and [#32](https://github.com/HrRobinson/saiife.com/pull/32).
  Unblocks: C1 to C4 (the prod login switch).
- [ ] **B20. On an iPhone: pair the hosted Workspace with a passkey (Face ID) and approve one action** (~20 min).
  Do:
  - Add the staging Workspace origin to your daemon's `[workspace] origins`; `saiife workspace pair --hosted` prints the line to add.
  - Open the pair link on the phone.

  From: [saiife.com plan, rollout 5](https://github.com/HrRobinson/saiife.com/blob/development/docs/superpowers/plans/2026-11-17-workspace-and-hub-login.md#order-rollout-and-owner-steps) and [saiife #48](https://github.com/HrRobinson/saiife/pull/48).
  Unblocks: C5 and confidence in remote access.
- [ ] **B21. Walk through the saiife.com pending QA runbook, sections 1–3** (~2–3 h; it can be split up).
  From: [docs/qa/pending-qa-runbook.md](https://github.com/HrRobinson/saiife.com/blob/development/docs/qa/pending-qa-runbook.md).
  Unblocks: C4 (promoting to prod).

---

## (C) Before public launch

### Hub and saiife.com in prod

- [ ] **C1. Hub prod: repeat B1–B11 for prod** (~60 min).
  Do: set `base_domain = "hub.saiife.com"`, `passkey_rp_id = "saiife.com"` and `relay_extra_origins = ["https://workspace.saiife.com"]`, and use the live Stripe price. The issuer `https://api.hub.saiife.com` is permanent.
  From: [hub infra README, "Owner steps"](https://github.com/HrRobinson/saiife-hub/blob/main/infra/README.md).
  Unblocks: C2, C9, C10 and every hub feature.
- [ ] **C2. Move the accounts: export from saiife.com, import into the hub** (~30 min).
  Do: saiife.com `backend/scripts/export_users_for_hub.py` against prod, then hub `backend/scripts/import_users.py`. Passkeys come along because the RP ID is `saiife.com`.
  From: [hub #7](https://github.com/HrRobinson/saiife-hub/pull/7) and [saiife.com plan, rollout 4](https://github.com/HrRobinson/saiife.com/blob/development/docs/superpowers/plans/2026-11-17-workspace-and-hub-login.md#order-rollout-and-owner-steps).
  Unblocks: C4.
- [ ] **C3. Confirm that saiife.com's prod Stripe tables are empty, then retire its Stripe** (~20 min).
  Do: check that `billing_customers`, `billing_subscriptions` and `stripe_events` are empty in prod. Then ask Claude for the gated drop migration and merge it. In Stripe, delete the old saiife.com webhook and price.
  From: [saiife.com #31](https://github.com/HrRobinson/saiife.com/pull/31) (OD-2) and the [hub infra README](https://github.com/HrRobinson/saiife-hub/blob/main/infra/README.md), step 6.
  Unblocks: one Pro, billed only by the hub.
- [ ] **C4. Promote `staging` to `main`, then switch prod sign-in to the hub** (~30 min, your explicit go-ahead).
  Do: push `staging` to `main` (deploy.yml). Then apply `infra/prod` with `auth_mode = "both"`; after C2 is done, set `auth_mode = "hub"` with a matching `NEXT_PUBLIC_AUTH_MODE` image. Create the prod `hub-*` secrets first.
  From: [saiife.com #31](https://github.com/HrRobinson/saiife.com/pull/31).
  Unblocks: C5 and the public sign-up.
- [ ] **C5. Add `https://workspace.saiife.com` to your own daemon and pair a phone over the hub** (~15 min).
  Do: copy the `[workspace] origins` line that `saiife workspace pair --hosted` prints into the system config.
  From: [saiife #48](https://github.com/HrRobinson/saiife/pull/48) and [docs/workspace.md](https://github.com/HrRobinson/saiife/blob/main/docs/workspace.md).
  Unblocks: the hosted Workspace demo for launch.

### Mobile (Android v1)

- [ ] **C6. Tell Claude your Android test phone model** (~2 min). StrongBox and Class 3 biometrics vary from phone to phone.
  From: [mobile design §18](https://github.com/HrRobinson/saiife-mobile/blob/main/docs/superpowers/specs/2026-11-12-saiife-mobile-design.md#18-open-questions).
  Unblocks: C8 and app phase 3.
- [ ] **C7. Tell Claude your Play developer account's creation date** (~2 min). An account created after 13 Nov 2023 needs a closed test with 12 testers for 14 days before production.
  Do: Play Console, Settings, Developer account.
  From: [mobile design §11 and §18](https://github.com/HrRobinson/saiife-mobile/blob/main/docs/superpowers/specs/2026-11-12-saiife-mobile-design.md#11-stores).
  Unblocks: C14 and the release plan.
- [ ] **C8. Device checks on a real phone** (~60 min).
  Do: `./gradlew :keys:connectedAndroidTest :platform:connectedAndroidTest` on the phone, with a secure lock screen. Check two things:
  - the biometric TOUCH key works;
  - on a locked phone the token vault keeps its file and the read throws `TokenStoreUnavailable` (API 28/30 and 36).

  From: [saiife-mobile #2](https://github.com/HrRobinson/saiife-mobile/pull/2).
  Unblocks: C10 and app phase 3.
- [ ] **C9. Set `android_app_cert_sha256` on the hub and apply** (~15 min).
  Do: Play Console, App integrity, App signing. Copy the SHA-256 of the app signing key (plus the upload key if you want it), comma separated. Set the Terraform variable and run `terraform apply`. Then `curl https://api.hub.saiife.com/.well-known/assetlinks.json` returns JSON. Set the same value as `_ANDROID_APP_CERT_SHA256` in saiife.com's `cloudbuild.yaml` (or the deploy substitutions), so `https://workspace.saiife.com/.well-known/assetlinks.json` lets pairing links open the app. The value is public, not a secret.
  From: [hub #10](https://github.com/HrRobinson/saiife-hub/pull/10), [hub #12](https://github.com/HrRobinson/saiife-hub/pull/12) (M2), [saiife.com #33](https://github.com/HrRobinson/saiife.com/pull/33) and [saiife-mobile #2](https://github.com/HrRobinson/saiife-mobile/pull/2).
  Unblocks: C10. Until it is set, the hub answers `unauthorized_client` to the Android client, so Android sign-in can't complete.
- [ ] **C10. Do a real Custom Tab sign-in on the phone** (~20 min). Needs C1 and C9.
  From: [saiife-mobile #2](https://github.com/HrRobinson/saiife-mobile/pull/2).
  Unblocks: push registration testing and the app release.
- [ ] **C11. Check the store rules again before the first review** (~30 min): Apple 3.1.3(f) for free companion apps, the Play payments policy, and no "remote control" wording.
  From: [mobile design §11](https://github.com/HrRobinson/saiife-mobile/blob/main/docs/superpowers/specs/2026-11-12-saiife-mobile-design.md#11-stores).
  Unblocks: C14.
- [ ] **C12. Film the reviewer video and write the review notes** (~60 min): 1–2 minutes of a real phone pairing with a real machine, plus English notes.
  From: [mobile design §11](https://github.com/HrRobinson/saiife-mobile/blob/main/docs/superpowers/specs/2026-11-12-saiife-mobile-design.md#11-stores) (template in R6).
  Unblocks: C14.
- [ ] **C13. Approve the privacy page update (the app's account and push sections) and get it live on saiife.com** (~20 min plus a legal read). The draft is merged to `development` ([saiife.com #33](https://github.com/HrRobinson/saiife.com/pull/33), 2026-12-02) and goes live with B18 and C4. Have the text checked before launch. The deletion URL it names, `https://app.hub.saiife.com/account/delete`, now exists ([hub #11](https://github.com/HrRobinson/saiife-hub/pull/11)). #33 also suggests setting an explicit Cloud Logging retention; today logs follow the 30-day default.
  From: [mobile design §12](https://github.com/HrRobinson/saiife-mobile/blob/main/docs/superpowers/specs/2026-11-12-saiife-mobile-design.md#12-phasing-and-dependencies) and [saiife.com #33](https://github.com/HrRobinson/saiife.com/pull/33).
  Unblocks: C14.
- [ ] **C14. Run the closed test, if C7 says it's needed (12+ testers, 14 days), then release to production** (~30 min of work plus 14 days of waiting).
  Do: Play Console, Testing, Closed testing. Never promote the coming-soon build beyond Internal testing. Fill the listing and the Play Console answers from the store kit in `store/play/` ([saiife-mobile #4](https://github.com/HrRobinson/saiife-mobile/pull/4)); the account deletion URL for Data safety is `https://app.hub.saiife.com/account/delete` ([hub #11](https://github.com/HrRobinson/saiife-hub/pull/11)). The Danish listing needs a native speaker's read.
  From: [mobile design §11](https://github.com/HrRobinson/saiife-mobile/blob/main/docs/superpowers/specs/2026-11-12-saiife-mobile-design.md#11-stores).
  Unblocks: the Android launch.

### CLI release

- [ ] **C15. Write the red-team attack scripts** (~3–5 h). Claude may not write attack scripts.
  Do: on branch `plan-9c-red-team`, write `scripts/redteam/a01…a18`, plus A11–A14, A20 and A15. Start from `git show 7f79482:scripts/locked-linux/lib.sh` (`phase_attacks`). Then ask Claude to review them and wire CI.
  From: [plan 9c](https://github.com/HrRobinson/saiife/blob/plan-9c-red-team/docs/superpowers/plans/2026-10-23-plan-9c-red-team.md) and `OWNER-TODO.md`.
  Unblocks: C26 (a tag release).
- [ ] **C16. Decide the `box-model` alias: drop it or keep it** (~2 min). Recommendation: drop it, since no users exist yet.
  From: [docs/boxes-models.md, "Before release"](https://github.com/HrRobinson/saiife/blob/main/docs/boxes-models.md#before-release-todo).
  Unblocks: C19.
- [x] **C17. Subscription terms check: not needed** (decision 2 decided 2026-12-03: API keys by design). `SUBSCRIPTION_LOGIN_CLEARED` stays off.
  From: [#46](https://github.com/HrRobinson/saiife/pull/46).
- [ ] **C18. Confirm the ScandiNER license** (~15 min).
  Do: read the model's license on Hugging Face. It must allow your use and redistribution of the pins.
  From: [#49](https://github.com/HrRobinson/saiife/pull/49).
  Unblocks: Data Shield in a public release.
- [ ] **C19. Turn on the daemon `boxes` feature in release builds** (~5 min to ask Claude). Needs A5 and C16.
  From: [#46](https://github.com/HrRobinson/saiife/pull/46), "Release safety". The FIDO helper now ships in the deb and rpm.
  Unblocks: boxes for users.
- [ ] **C20. Join the Apple Developer Program, then create the Developer ID Application and Installer certificates and a notary password** (~60 min plus Apple's wait).
  Do: developer.apple.com, Certificates. Export the `.p12` files. Add the secrets `MACOS_SIGN_P12_BASE64`, `MACOS_SIGN_P12_PASSWORD`, `MACOS_SIGN_IDENTITY`, `APPLE_TEAM_ID`, `APPLE_NOTARY_APPLE_ID`, `APPLE_NOTARY_PASSWORD`, `MACOS_INSTALLER_CERT_P12` and `MACOS_INSTALLER_CERT_PASSWORD`.
  From: [plan 13](https://github.com/HrRobinson/saiife/blob/main/docs/superpowers/plans/2026-10-30-plan-13-macos-locked-mode.md) and `OWNER-TODO.md`.
  Unblocks: the signed macOS release, C23, and iOS (D1).
- [ ] **C21. Windows signing: an Azure Artifact Signing account and profile, an Entra app and six secrets** (~60 min plus days of identity checks). This depends on decision 1.
  Do: add all six `WINDOWS_SIGN_*` secrets or none. Then give Claude the signing subject, so `install.ps1` pins the publisher.
  From: [plan 19a](https://github.com/HrRobinson/saiife/blob/main/docs/superpowers/plans/2026-10-30-plan-19a-windows-dev-mode.md) and `OWNER-TODO.md`.
  Unblocks: the signed Windows release; until then, an unsigned build only warns.
- [ ] **C22. Optional: a GPG key for the Linux packages** (~20 min).
  Do: add the secrets `PKG_GPG_PRIVATE_KEY` and `PKG_GPG_PASSPHRASE`, and commit the public key as `deploy/keys/saiife-packages.asc`.
  From: [plan 18](https://github.com/HrRobinson/saiife/blob/main/docs/superpowers/plans/2026-10-30-plan-18-fleet-packaging.md).
  Unblocks: signed deb and rpm.
- [ ] **C23. Protect releases with a protected `release` environment and a `v*` tag ruleset** (~20 min). Today anyone with write access can push a tag and get the signing secrets.
  Do: GitHub, Settings, Environments, and Settings, Rules, Rulesets.
  From: `OWNER-TODO.md` (plan 19a T9, point 7).
  Unblocks: C26.
- [ ] **C24. Real-machine platform checks** (~1 day in total; you can split it by platform).
  Do:
  - **macOS** (SIP on): the live lock check in a fresh VM clone, the A4 library-injection check, a signed pkg on each chip, and Jamf or Intune.
  - **Windows**: `scripts/lock-check/windows-vm.ps1`; approvals over switching user and RDP; ARM64; the MSI on x64 and arm64; Intune or GPO; a dev-mode smoke with Claude Code, Codex and Gemini; the `IntuneWinAppUtil.exe` sha256.
  - **Linux**: the `.rpm` locked flow on RHEL 9.

  From: [docs/threats.md](https://github.com/HrRobinson/saiife/blob/main/docs/threats.md) (A4) and `OWNER-TODO.md` (plans 13, 18, 19).
  Unblocks: claiming locked mode on each platform.
- [ ] **C25. Real-account smokes for connectors, cloud, the personal broker and MCP** (~3–4 h).
  Do: the "Owner handwork" sections of plans [14](https://github.com/HrRobinson/saiife/blob/main/docs/superpowers/plans/2026-10-28-plan-14-connector-waves-2-3.md), [15](https://github.com/HrRobinson/saiife/blob/main/docs/superpowers/plans/2026-10-28-plan-15-cloud-connectors.md), [16](https://github.com/HrRobinson/saiife/blob/main/docs/superpowers/plans/2026-10-28-plan-16-personal-broker.md) and [17](https://github.com/HrRobinson/saiife/blob/main/docs/superpowers/plans/2026-10-28-plan-17-mcp.md).
  Unblocks: listing those connectors as supported.
- [ ] **C26. Dry run, then the tag release** (~45 min).
  Do: Actions, release.yml, Run workflow on `main` (an unsigned dry run). Then push the `v*` tag, check the draft release and its install tests, and approve it.
  From: the v2 release audit and [release.yml](https://github.com/HrRobinson/saiife/blob/main/.github/workflows/release.yml).
  Unblocks: the public launch.

---

## (D) Later

- [ ] **D1. iOS: name the Mac and the Apple Developer account that will build it** (~5 min to decide). The account is shared with C20.
  From: [mobile design §18](https://github.com/HrRobinson/saiife-mobile/blob/main/docs/superpowers/specs/2026-11-12-saiife-mobile-design.md#18-open-questions).
  Unblocks: app phase 5.
- [ ] **D2. Legal review of Apple export compliance** (the app's own end-to-end encryption; France may need its own declaration) (~1 h with a lawyer).
  From: [mobile design §11](https://github.com/HrRobinson/saiife-mobile/blob/main/docs/superpowers/specs/2026-11-12-saiife-mobile-design.md#11-stores).
  Unblocks: submitting to the App Store.
- [ ] **D3. GDPR legal review of Data Shield, and its product name** (~1–2 h).
  From: Data Shield spec, "Open".
  Unblocks: selling Data Shield to companies (stages 2 onward).
- [ ] **D4. GitHub sign-in on the hub (OD-H2)** (~20 min): create the OAuth App and add its secrets. It stays off until configured.
  From: [hub infra README](https://github.com/HrRobinson/saiife-hub/blob/main/infra/README.md), owner step 1.
  Unblocks: "Continue with GitHub".
- [ ] **D5. Rotate the OIDC signing key** (~30 min of work over about 31 days). Follow the runbook: published, then active after more than 1 h, then retiring for 30 days, then removed.
  From: [hub infra README, "Signing key rotation runbook"](https://github.com/HrRobinson/saiife-hub/blob/main/infra/README.md).
- [ ] **D6. Rotate the Entra client secret before it expires** (24 months at most) (~10 min).
  From: `OWNER-TODO.md` (plan 19a T9, point 5).
- [ ] **D7. Scale the relay past one instance** (~decision). It needs Memorystore behind the `Router` seam first.
  From: [hub #4](https://github.com/HrRobinson/saiife-hub/pull/4).
- [ ] **D8. Confirm or overturn the choices Claude made for you** (~15 min):
  - one macOS pkg per chip;
  - same-user approvals stay off on macOS;
  - WiX v5;
  - Windows 10 isn't supported;
  - an admin's paired browser can read all users' boxes (read-only).

  From: `OWNER-TODO.md` (plans 13, 18, 19) and [#46](https://github.com/HrRobinson/saiife/pull/46).
- [ ] **D9. The license question: stay on FSL-1.1 (not OSI open source) or switch to Apache or MIT** (~decision).
  From: the saiife monetization notes.
- [ ] **D10. Measure name-detector latency on arm64** (~20 min).
  From: [docs/data-shield.md](https://github.com/HrRobinson/saiife/blob/main/docs/data-shield.md).
- [ ] **D11. Housekeeping** (~5 min): optionally drop the local test database `saiife_ghauth_test`. The scratch folders `p33-s0w-*`, `p33-t1b-*` and `p37-envtool` are already gone from the saiife folder (checked 2026-12-03).
