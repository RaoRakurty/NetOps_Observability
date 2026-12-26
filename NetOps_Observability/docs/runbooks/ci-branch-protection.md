# Runbook: make the CI gates enforce on `main`

The CI workflows run on every PR, but a green workflow does **not** block a merge
until `main` is configured to *require* the blocking jobs. This runbook does that.
It must be run by a repo **admin** (branch-protection is an admin setting; it can't
be set from the CI token or from this agent).

**Corrected 2026-09-03.** Two defects in the previous version of this page:

1. It named a required check `build · vet · test · race · fuzz`. **No job has
   that name** — live fuzzing left the per-PR gate for `fuzz-nightly.yml`, and the
   job is `build · vet · test · race`. A required check whose name matches no
   real job pins every PR at *"Expected — Waiting for status to be reported"*
   forever, so this was worse than listing nothing.
2. It listed **five** checks while the gate had grown to sixteen. Everything the
   list omits is a gate that runs, goes green, and enforces nothing — including
   the whole `supply-chain` workflow. This is also the precondition for Renovate
   automerge (`docs/design/PATCH_AUTOMATION_PLAN_2026-09-03.md` §4.3: automerge is
   exactly as strong as this list).

**Extended 2026-09-05** (tracker 238). The required list grew to **nineteen**:
`supply-chain` · `OCI image compliance (inherited layers, blocking)`. It is the
gate that makes the FINAL OCI image the compliance boundary — software inherited
from a base image's layers (BusyBox is the confirmed case) is named in no
manifest of ours, so every other gate on this page is blind to it.

**Extended 2026-09-04** (pre-`v0.9.0-rc1`). Three changes: the required list grew
to **eighteen** (`ingest-contract-ci` and `telemetry-catalog-ci` were blocking
gates that nothing enforced); §2.1 documents the **tag** gate
(`.github/workflows/release-gate.yml`), because branch protection does not cover
tags and the two publishing workflows had no test gate at all; and the whole page
is now machine-checked against the workflows by
`NetOps_Observability/tests/test_required_checks_consistency.py` (§5).

## Live state 2026-09-13 — APPLIED, and what is actually enforced

Until this date the page described a ruleset that was only **partly** enforced:
16 required checks, `strict: false`, `enforce_admins: false`, no conversation
resolution. The owner's Decision 5 closed that. Read back from the live GitHub
API after the change:

| Setting | Live value on `main` |
|---|---|
| required status checks | **21** — the 19 of §1.1 **plus** `integrity` (§1.2) and `tracker staleness (blocking on HIGH)` (§1.3), both already required before today |
| `strict` (require branches to be up to date) | **true** |
| `enforce_admins` (no bypass, admins included) | **true** |
| `required_conversation_resolution` | **true** |
| `required_approving_review_count` | **0** — deliberate, see below |
| `allow_force_pushes` / `allow_deletions` | **false** / **false** |
| `required_linear_history` | **false** — deliberate: merge commits must stay possible |
| push restrictions | none |
| bypass actors | none — `/rulesets` was empty, collaborators = the owner only (admin), no teams, no deploy keys, no webhooks; check runs come only from `github-actions` (app_id 15368) and `dependabot`, whose default workflow permission is `read` and which cannot approve PRs |

**Why approvals are 0 while §4's payload says 1.** There is one authorized
maintainer. `required_approving_review_count: 1` with `enforce_admins: true` and
nobody able to approve would deadlock every PR, `main` included. §4 keeps `1` as
the **target for when a second independent maintainer exists** — apply it then,
not before. Do not "fix" the live value to match §4.

Names were applied in the **BARE** form (`offline vendor build (blocking)`, not
`gate / backend / offline vendor build (blocking)`) — see §2 and
`docs/release/BRANCH_PROTECTION_DECISION5_2026-09-13.md`, which records the
enumeration and the exact payload.

Deliberately still NOT required: the `bundle` check, which is red on `main`
because the customer bundle is ~210 commits stale. Requiring it would make `main`
unmergeable. Revisit after the bundle rebuild.

## 1. Required status checks (the blocking jobs)

Use exactly these check names — they are the `name:` of each blocking job (or the
job **id**, where a job declares no `name:`). Every one of them runs `pull_request`
**unfiltered**, so all nineteen report on every PR to `main` (see §2).

These three tables are the **single list**. `.github/workflows/release-gate.yml`
(the tag gate, §2.1) calls exactly the workflows named in §1.1 + §1.2, and
`NetOps_Observability/tests/test_required_checks_consistency.py` fails the build if
this page, the `gh api` payload in §4 and the workflows' real `name:` fields ever
disagree — including if a new blocking job appears in none of the three tables.
Keep the rows in the machine-readable shape they are in: a workflow name, then the
check name in backticks.

### 1.1 Required — put every one of these in the ruleset

| Workflow | Required check name |
|---|---|
| backend-ci | `build · vet · test · race` |
| backend-ci | `offline vendor build (blocking)` |
| backend-ci | `Postgres integration (blocking)` |
| backend-ci | `govulncheck (blocking)` |
| backend-ci | `staticcheck + gosec (crypto/trust packages, blocking)` |
| backend-ci | `golangci-lint (repo-wide, blocking)` |
| correlation-ci | `pytest (blocking)` |
| correlation-ci | `ruff · bandit · mypy · pip-audit (blocking)` |
| frontend-ci | `tsc -b && vite build (blocking)` |
| frontend-ci | `npm audit (blocking)` |
| frontend-ci | `Playwright E2E (blocking)` |
| frontend-ci | `panel↔metric contract (blocking)` |
| supply-chain | `Trivy filesystem scan (blocking)` |
| supply-chain | `gitleaks secret scan (blocking, full history)` |
| supply-chain | `CIS-Docker policy gate (blocking)` |
| supply-chain | `Third-party licence gate (blocking)` |
| supply-chain | `OCI image compliance (inherited layers, blocking)` |
| ingest-contract-ci | `ingest + storage contracts (blocking)` |
| telemetry-catalog-ci | `invariants · conformance · pytest (blocking)` |

The last two were added 2026-09-04. Both are blocking gates that already run
`pull_request` unfiltered, and both are in the tag gate — leaving them out of the
ruleset was the exact "runs, goes green, enforces nothing" failure this page
exists to prevent.

**`build · vet · test · race` is an aggregator since 2026-11-12** (CI audit C2).
The work it used to do in one job runs in parallel jobs — `gofmt · build · vet ·
go test -race (every package but the root)` and the four-leg matrix `go test
-race (root package, shard N of 4)` — and the required job passes only when all
of them passed (it runs `scripts/ci/ci_gate.py` over its `needs`). So the name in
the ruleset is unchanged and still blocks a merge on any gofmt, build, vet or
-race failure. Do **not** add the shard checks to the ruleset: their names carry
the shard index and would change with the shard count; the aggregator already
holds them. `ci-gate (backend-ci)` checks them as well and fails on any selected
job that failed, but `ci-gate (backend-ci)` itself is not named in the ruleset —
which is exactly why the aggregator keeps the required name. ("Enforced through
`ci-gate`" below means: a failure there turns `ci-gate` red; it blocks a merge
only where `ci-gate` is itself a required check.)

### 1.2 Optional in the ruleset — mandatory in the tag gate

A repo admin may leave these off `main`'s ruleset with the cost understood; they
are **not** optional for a release, because `release-gate.yml` runs the whole
`fresh-install-integrity` workflow before any artifact is published.

| Workflow | Check name | Note |
|---|---|---|
| fresh-install-integrity | `integrity` | the job declares no `name:`, so the check name is the **job id**. Static preflight + real config load |
| fresh-install-integrity | `ruff (scripts/*.py, blocking)` | job id `scripts-lint` |
| fresh-install-integrity | `install.py --tls=yes two-phase boot (blocking)` | a real two-phase install on a scratch runner — the slowest check in the repo (~45 min); require it on PRs only if you want every PR to pay for it |
| fresh-install-integrity | `install.py --tls=yes as a non-root uid 1234 · key custody (blocking)` | job id `tls-install-boot-nonroot` (2026-11-09, `docs/design/OPENSEARCH_ACCESS_2026-11-09.md`): the same TLS install, run by a non-root account with uid 1234 (neither 0, which the sudo leg above uses, nor the lab's 1000), plus `install.py --verify-custody`, admin.key 0600 under 1234 and no key open to other users. The only CI proof of the cross-uid key custody; same ~45-min PR-cost trade-off |
| fresh-install-integrity | `install.py --tls=yes self-heal · postgres SIGKILL between phases · re-run · stability window (blocking)` | job id `tls-install-selfheal` (2026-09-15, installer self-healing FMEA §5): the same real boot with postgres SIGKILLed between TLS phase A and B, a second install on the same host, and a RestartCount/StartedAt stability window instead of one state sample. Two installs — slower than the single boot (budget 100 min); same PR-cost trade-off |
| fresh-install-integrity | `helm chart lint · template · kubeconform (blocking)` | job id `helm-chart`; the chart is rendered and schema-validated (Kubernetes 1.30), NOT cluster-proven — tracker 271 carries the cluster leg |
| backend-ci | `ClickHouse integration (blocking)` | job id `ch-integration` (2026-11-13, tracker 400): the link-level flow statements against the pinned ClickHouse 24.8 image with the shipped settings — exact numbers, and two tenants on one exporter address never summed by the row policy alone. Already enforced on every PR through `ci-gate (backend-ci)`, which fails on a selected job that failed; add it to the ruleset to name it directly |
| correlation-ci | `ClickHouse integration (blocking)` | job id `ch-integration` (2026-12-25): the seven engine tests of `test_clickhouse_integration.py` against the pinned ClickHouse 24.8 image with the shipped settings. A missing server is a failure (`CH_TEST_REQUIRED=1`), never a skip. It is skipped on a PR that cannot touch the engine; `ci-gate (correlation-ci)` checks that skip |

Live as of 2026-09-13: `integrity` **is** required on `main` (it is cheap and it
is the one check that loads a real config). The others in this table are not,
and the ~45-min boot tests are the reason.

### 1.3 Deliberately NOT required — and why

| Workflow | Check name | Why not |
|---|---|---|
| renovate | `renovate-config-validator (blocking)` | `renovate.yml`'s `pull_request` trigger carries a `paths:` filter (`.github/renovate.json`, `.github/workflows/renovate.yml`), so on any PR that does not touch those files the check never reports and the PR sticks at "Expected" — exactly the pitfall in §2. It still blocks the PRs that matter (the ones editing the config). Drop its `paths:` filter first if you want it required |
| tracker-ci | `tracker staleness (blocking on HIGH)` | document hygiene, not artifact correctness. A stale tracker row must not be able to block a release, so it is out of the tag gate — and a check in the ruleset but not the tag gate would break the one-list invariant |

Live as of 2026-09-13: `tracker staleness (blocking on HIGH)` **is** required on
`main` — it predates this page's rationale and was already in the ruleset. The
rationale above still holds for the **tag** gate, which it stays out of; if a
stale tracker row ever blocks a needed merge, drop it from the branch ruleset
rather than weakening the check.

> A check only appears in GitHub's picker **after it has run at least once** on the
> repo. Open one PR first (or push to a branch) so every check reports, then add
> them. Verify the names against the workflows rather than this table if a check
> refuses to appear — the `name:` is the contract, and this page has drifted before.

## 2. The path-filter pitfall (already handled)

A required check that never runs leaves a PR stuck on *“Expected — Waiting for
status to be reported.”* This happens two ways: the workflow is skipped by a
`paths:` filter, or the required name matches no job at all (§1, defect 1).

Against the first: the workflows keep `paths:` on **`push`** (fast feedback on
feature branches) but run **`pull_request` unfiltered** — so every check in §1.1
always reports on every PR to `main`. Don't re-add `paths:` to the `pull_request`
triggers of a required workflow. `renovate.yml` is the one workflow that *does*
filter `pull_request`, which is why its job must not be required (§1.3).

Against the second: after any job rename, re-run §4's verify command and compare
it with the live `name:` values —
`grep -n '    name:' .github/workflows/*.yml`.

### 2.1 The same pitfall on a TAG — the release gate

Branch protection does not exist on tags, and a tag push carries no file diff for
a `paths:` filter to match, so the path-filtered `push` triggers cannot be what
gates a release. Until 2026-09-04 nothing did: `publish-images.yml` pushed four
images to GHCR, and `release-bundle.yml` attached the customer bundle to the
release, with **no `needs:` on any test job**.

`.github/workflows/release-gate.yml` closes that. It is a `workflow_call`-only
workflow that *calls* every gate workflow in §1.1 + §1.2, and both publishing
workflows run it as their first job and `needs:` it from every other job. Two
properties make it fail-closed by construction:

- `workflow_call` accepts **no `paths:` filter**, so a tag runs *all* jobs of
  *all* gate workflows against the tag's exact commit, regardless of the diff.
  The per-workflow `push` filters stay honest for branch feedback.
- `needs:` is enforced by Actions: a failed, cancelled **or skipped** gate leaves
  the publish job unreachable. There is no token, no polling, no TOCTOU window.

The alternative considered and rejected — a `gate` job that queries the GitHub API
for check runs on `github.sha` — is documented at the top of `release-gate.yml`.
Short version: the check runs attached to a commit are a function of that commit's
diff (path-filtered `push`) and PR check runs live on GitHub's ephemeral merge
commit, not on the commit that lands on `main`, so such a gate is either
permanently blocking or quietly fail-open. It also inspects history rather than
testing the tree being published.

When you add a gate workflow, add it to §1.1/§1.2 **and** to `release-gate.yml`.
The test named in §1 fails if you do only one.

### 2.2 Tag immutability — a tag ruleset now exists (2026-09-13)

`release-gate.yml` (§2.1) gates what a tag may *publish*. It does not stop a tag
from being **moved** afterwards, which would silently re-point a published
version at a different commit. As of 2026-09-13 a tag ruleset closes that:

| Field | Value |
|---|---|
| name | `release-tags-immutable` (id `23134136`) |
| target | tag · enforcement **active** |
| include | `refs/tags/v*` |
| rules | `deletion` · `update` · `non_fast_forward` |
| bypass actors | none |

Tag **creation** is deliberately not restricted — the release owner pushes the
release tag once, and restricting creation would only block that. Development
tags (`correlation-v2-*`, `review/*`, …) do not match `refs/tags/v*` and are
untouched.

## 3. Enable it — UI

All four boxes below are **ticked on `main` as of 2026-09-13** (see "Live state
2026-09-13"). This section stays as the reproduction procedure — for a fork, a
mirror, or a re-apply after an accidental reset.

Settings → Branches → Add branch ruleset (or “Add rule”) for `main`:
- ☑ Require a pull request before merging. Approvals stay at **0** while there is
  one authorized maintainer — require ≥1 *once a second independent maintainer
  exists*, because 1 approval with no second approver deadlocks every PR.
- ☑ Require status checks to pass → **Require branches to be up to date**, then add
  every check from §1.
- ☑ Do not allow bypassing the above settings (apply to admins).
- ☑ Block force pushes.
- ☑ Require conversation resolution before merging.

Leave **linear history off**: merge commits must stay possible.

## 4. Enable it — `gh` CLI (scriptable)

```bash
# Requires: gh auth login as a repo admin.
gh api -X PUT repos/RaoRakurty/NetOps_Observability/branches/main/protection \
  -H "Accept: application/vnd.github+json" \
  --input - <<'JSON'
{
  "required_status_checks": {
    "strict": true,
    "checks": [
      {"context": "build · vet · test · race"},
      {"context": "offline vendor build (blocking)"},
      {"context": "Postgres integration (blocking)"},
      {"context": "govulncheck (blocking)"},
      {"context": "staticcheck + gosec (crypto/trust packages, blocking)"},
      {"context": "golangci-lint (repo-wide, blocking)"},
      {"context": "pytest (blocking)"},
      {"context": "ruff · bandit · mypy · pip-audit (blocking)"},
      {"context": "tsc -b && vite build (blocking)"},
      {"context": "npm audit (blocking)"},
      {"context": "Playwright E2E (blocking)"},
      {"context": "panel↔metric contract (blocking)"},
      {"context": "Trivy filesystem scan (blocking)"},
      {"context": "gitleaks secret scan (blocking, full history)"},
      {"context": "CIS-Docker policy gate (blocking)"},
      {"context": "Third-party licence gate (blocking)"},
      {"context": "OCI image compliance (inherited layers, blocking)"},
      {"context": "ingest + storage contracts (blocking)"},
      {"context": "invariants · conformance · pytest (blocking)"}
    ]
  },
  "enforce_admins": true,
  "required_pull_request_reviews": {"required_approving_review_count": 1},
  "restrictions": null,
  "allow_force_pushes": false,
  "allow_deletions": false
}
JSON
```

Verify: `gh api repos/RaoRakurty/NetOps_Observability/branches/main/protection | jq '.required_status_checks.checks'`

> **Two deliberate divergences between this payload and the live ruleset**
> (2026-09-13). (a) `required_approving_review_count` is **1** here as the target
> for a two-maintainer repo; the live value is **0** and must stay 0 until a
> second maintainer exists. (b) The live required set is **21**: this payload's 19
> (§1.1) plus `integrity` and `tracker staleness (blocking on HIGH)`. The
> `checks:` list above is pinned to §1.1 exactly by
> `tests/test_required_checks_consistency.py` — so a PUT of this payload verbatim
> would *drop* those two. Build the payload from the live protection, as
> `docs/release/BRANCH_PROTECTION_DECISION5_2026-09-13.md` step 1 says.

## 5. Keeping this list correct

There are **no** `continue-on-error` jobs left in `.github/workflows/` — the triage
tier described here previously (backend `full-lint`, correlation `lint`, frontend
`audit`) was promoted to blocking, which is why §1 grew. The failure mode is now
the reverse one: a job is added or renamed and this page (and the ruleset) is not
updated, so a gate runs green and enforces nothing.

When you add or rename a blocking job:

1. add/rename its `name:` here in §1.1 (or §1.2 / §1.3, with the reason) **and**
   in §4's JSON;
2. confirm its workflow's `pull_request` trigger has no `paths:` filter;
3. add its workflow to `.github/workflows/release-gate.yml` if the job is in
   §1.1/§1.2, and give the workflow a `workflow_call:` trigger;
4. re-run §4's verify command and diff it against §1.1.

Steps 1–3 are now **mechanically enforced**:
`NetOps_Observability/tests/test_required_checks_consistency.py` (run by
`ingest-contract-ci`, which pytest's the whole `tests/` tree) fails if

- a check name in §1 matches no real job `name:`/id in that workflow,
- §4's `gh api` payload and the §1.1 table disagree, in content or order,
- a job whose `name:` says "blocking" appears in none of §1.1/§1.2/§1.3,
- the set of workflows called by `release-gate.yml` differs from §1.1 ∪ §1.2,
- a called gate workflow lacks a `workflow_call:` trigger, or filters
  `pull_request` by `paths:`,
- a job in `publish-images.yml` or `release-bundle.yml` does not `needs:` the gate.

What it cannot check is **GitHub's ruleset itself** — that is not in the repo, so
§4 remains the manual half. The live readings of 2026-09-13 are transcribed in
"Live state 2026-09-13" above; re-read them from the API rather than trusting
either page if the two ever disagree. `tests/test_toolchain_pin.py` guards the toolchain
version of the same drift class.

## 6. Related security follow-ups (not done here)

- ~~**Secrets in git history.**~~ **Not a leak (verified 2026-11-19).**
  `deployment/docker/.env` was tracked in exactly two commits (`4f37c7b`, removed
  in `6c02200`, 2026-05-30) and both hold only the scaffold's **placeholder
  comment** — no secret was ever committed (`git show 4f37c7b:NetOps_Observability/deployment/docker/.env`).
  Nothing to rotate or scrub on its account. Rotation itself is
  `python3 scripts/install.py --rotate-app-secrets` + `docs/runbooks/secret-rotation.md`.
  The secret-scan gate this item recommended is live: `supply-chain` ·
  `gitleaks secret scan` is **blocking** on every PR. Local `.env` backups
  (`.env.*`, `env.bak-*`) are git-ignored so they cannot be staged.
- ~~**Container image CVE scanning** (trivy/grype) and **SBOM** are not yet wired.~~
  **Done (corrected 2026-09-04, was stale).** All three shipped: `supply-chain` ·
  `Trivy filesystem scan (blocking)` and `gitleaks secret scan (blocking, full
  history)` are required checks (§1.1); `supply-chain` · `SBOM (CycloneDX)` emits
  a whole-tree CycloneDX SBOM on every build; `publish-images.yml` attaches a
  per-image CycloneDX SBOM **and** a keyless SLSA build-provenance attestation to
  each pushed digest. **Image signing landed 2026-09-13** (owner Decision 4,
  tracker 313): `publish-images.yml` pushes each image BY DIGEST, signs the
  digest with Cosign keyless (Actions OIDC — no stored key), and runs an
  identity-pinned `cosign verify` before the release tags are applied. GPG
  signing of the bundle's `SHA256SUMS` is implemented and fail-closed too, and
  waits only on the owner creating `CORRELIX_DIST_SIGNING_KEY`. Neither has
  ever executed: no `v*` tag exists yet. See `docs/RELEASE_CHECKLIST.md`
  §4.8/§4.9/§4.16.

## 7. CI secrets

| Secret | Used by | Required? |
|---|---|---|
| `DOCKERHUB_USERNAME`, `DOCKERHUB_TOKEN` | `.github/actions/dockerhub-login` in the jobs that pull public images (install-boot ×3, miniladder, release-bundle, oci-compliance, ch-integration, ingest-contract) | **Optional.** Without them a run pulls anonymously and logs a notice; it never fails on a missing credential. With them, pulls are authenticated and escape Docker Hub's shared anonymous rate limit (`toomanyrequests`). |

Set them under **GitHub → repository Settings → Secrets and variables →
Actions → New repository secret**, one secret each, with exactly those names:
`DOCKERHUB_USERNAME` = the Docker Hub account name (not the e-mail),
`DOCKERHUB_TOKEN` = a Docker Hub **personal access token** with *Public Repo
Read-only* scope (Docker Hub → Account settings → Personal access tokens →
Generate; the value starts `dckr_pat_` and is shown once). A run proves it
worked when the job log shows `Login Succeeded`; `credentials are not available`
means the secrets are missing or misnamed. Fork and Dependabot runs never see
them, by design.
