# Actions Hardener

**Workflow scanners stop at findings. Actions Hardener finishes the job: it hands you back a hardened workflow you can commit.**

You copied a GitHub Actions workflow from a blog or an AI chat. It works — but it runs with a write-capable token, actions pinned to movable tags, and a PR title spliced straight into a shell script. Actions Hardener audits it in plain language and rewrites it, 100% locally:

1. **Hardened copy** — a rewritten workflow that keeps your comments and formatting (line-based transforms, never YAML re-serialization): `permissions: {}` at the top, each job granted only what its steps actually do (a Pages deploy gets `pages: write` + `id-token: write`; a test job gets `contents: read`), `persist-credentials: false` on checkouts that never push, `timeout-minutes` where missing, a concurrency guard for deploys, and script-injection lines (`${{ github.event… }}` inside `run:`) moved into `env:`.
2. **Pin plan, both routes** — for every unpinned action: the exact command that resolves the real commit (`gh api repos/<owner>/<repo>/commits/<tag> --jq .sha`) and the pinned line with its version comment — plus GitHub's `actions.lock` lockfile route explained as the now-preferred option, with when each fits. Actions Hardener **never invents a SHA**; placeholders look like `<paste-sha-here>` until you fill them.
3. **Dangerous-pattern rewrites** — `pull_request_target` + PR-head checkout becomes the safe split pattern (unprivileged `pull_request` build + privileged `workflow_run` actor reading artifacts as data), generated as two files. `curl | sh` becomes a download-then-verify skeleton with a checksum placeholder.
4. **Plain-language risk** — every finding says what an attacker actually gets ("this tag can be repointed; tj-actions did exactly this in March 2025 and printed secrets into public logs") and the one-line fix, ordered by blast radius: dangerous triggers first, pinning second, hygiene last.
5. **Prevention pack** — a ready-to-commit `dependabot.yml` for the `github-actions` ecosystem with a 7-day cooldown, and an enforcement checklist with exact click paths (Settings → Actions → General: read-only default token, require full-length SHA pins).

**Live demo:** https://noctsaku.github.io/actions-hardener/ — paste a workflow or pick a file. Everything runs in your browser tab.

## Why not just use a normal scanner?

Normal scanners are excellent at detection. Actions Hardener is built for the gap after detection, aimed at solo developers and AI-built repos at the pre-push moment:

- **Inference, not just flags.** Permissions are inferred from what each job's steps do — checkout-only → `contents: read`; Pages deploy → `pages: write` + `id-token: write`; comment/label steps → `pull-requests: write`; release/push steps → `contents: write`; cloud OIDC login → `id-token: write`. Unknown → read-only plus a review note, never silent write. A hardened copy that breaks your deploy is worse than a finding that asks.
- **Traps stay silent.** Already-hardened workflows, legitimate OIDC `id-token: write`, local `./.github/actions/…` composite actions, and digest-pinned containers are listed under "Checked and fine" with reasons — so you can trust the silence.
- **Honest about 2026.** GitHub's workflow lockfile now outranks manual SHA pinning for covered workflows, and Dependabot updates SHA pins but raises no vulnerability alerts for them. The pin plan compares both routes and the prevention pack adds the cooldown that covers the gap.

## Use it

### Browser (no install)

Open the [live demo](https://noctsaku.github.io/actions-hardener/), paste a workflow (or load a sample), hit **Audit + harden**. Download the hardened copy, the split-pattern files when relevant, the prevention pack, and a JSON report. Works offline once loaded — the whole tool is one self-contained HTML file.

### CLI (Node ≥ 18, zero dependencies)

```bash
node actions-hardener.mjs <workflow.yml|dir...> [--json] [--write] [--out <dir>] [--pack <dir>]
```

```bash
node actions-hardener.mjs .github/workflows/ci.yml            # audit + report
node actions-hardener.mjs .github/workflows/ --write          # also write *.hardened.yml beside each file
node actions-hardener.mjs .github/workflows/ --out hardened/  # write hardened copies to a folder
node actions-hardener.mjs .github/workflows/ci.yml --pack .   # also write the prevention pack
node actions-hardener.mjs .github/workflows/ci.yml --json     # machine-readable report
```

Exit code is `1` when a critical or high finding exists (CI-friendly), `0` otherwise, `2` on usage error. Directories are walked recursively for `.yml`/`.yaml` files. When a workflow uses the `pull_request_target` pattern, `--write` also emits the two split-pattern files.

## What it checks

- **Dangerous triggers:** `pull_request_target` checking out PR-head code (critical — the "pwn request"), privileged-context warnings, `workflow_run` noted as the safe half of the split.
- **Permissions:** missing block (permissive default token), `write-all`/`read-all`, top-level writes inherited by every job, per-job writes no step uses.
- **Pinning:** tag pins, branch pins (ranked higher), missing refs, unpinned `docker://` actions and container images, and known-compromised actions on movable refs (tj-actions/changed-files, CVE-2025-30066; aquasecurity/trivy-action).
- **Script injection:** attacker-influenced expressions (`github.event.*`, `github.head_ref`, `github.ref_name`, `inputs.*`, and `secrets.*`) inside `run:`.
- **Remote code:** `curl | sh` / `wget | sh`.
- **Secrets:** real secrets passed to third-party actions (with the OIDC alternative); `GITHUB_TOKEN` to a scanner is noted, not flagged.
- **Hygiene:** checkout credential persistence, missing `timeout-minutes`, deploy jobs without a concurrency guard.

Deliberately not flagged (listed under "Checked and fine"): SHA-pinned actions, local actions, digest-pinned images, `permissions: {}` + matching per-job grants, justified OIDC `id-token: write`, `persist-credentials: false`, existing timeouts.

## Honest limits

- Actions Hardener covers the **one-time harden-and-commit pass for a solo repo**. For continuous CI enforcement and org policy, use [zizmor](https://github.com/zizmorcore/zizmor), [pinact](https://github.com/suzuki-shunsuke/pinact), GitHub's `actions.lock` lockfile, and the SHA-pinning enforcement setting — the prevention pack explains how to turn them on.
- It cannot resolve tags to SHAs offline, by design: it emits the exact `gh api` command and a visible placeholder. Pinning freezes code; it does not bless it — review the commit the command returns.
- The parser is a hand-rolled, line-based YAML subset. Anchor/alias-heavy workflows are reported for manual review instead of being rewritten on a guess.
- Permission inference is conservative: when unsure it grants less and says so. If a step fails with 403 after hardening, add the scope the error names.

## Tests

```bash
node --test
```

24 tests: seeded risky workflows (blog-copied Pages deploy, `pull_request_target` labeler checking out PR head, template-injection `run:`, `write-all`, `curl | sh`, branch pins, a known-compromised action) and a false-positive trap set (already-hardened workflow, legitimate OIDC `id-token: write`, local composite actions, digest-pinned containers, a job that pushes). They verify the hardened output never invents a SHA, that hardening is idempotent (a hardened copy re-audits with zero critical/high), and a dogfood cross-check: the gitleaks workflow generated by [Secret Sweeper](https://github.com/noctsaku/secret-sweeper) hardens cleanly. The browser demo embeds the exact same core as the CLI (`node scripts/build-demo.mjs` regenerates `index.html`), so both are covered by the same tests.

## Privacy

100% local: no network calls with workflow content, no tag→SHA resolution by the tool, no storage, no telemetry. In the browser, files are read in-tab only.

## License

MIT — see [LICENSE](LICENSE).
