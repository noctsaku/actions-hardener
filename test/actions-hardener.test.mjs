import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { ActionsHardenerCore as core } from "../actions-hardener.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const SHA = "11bd71901bbe5e1630ceea73d27597364c9af683"; // actions/checkout v4.2.2 (public, well-known)

const pagesDeploy = `name: Deploy to GitHub Pages
# copied from a blog post, works great
on:
  push:
    branches: [main]
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/configure-pages@v5
      - uses: actions/upload-pages-artifact@v3
        with:
          path: .
      - uses: actions/deploy-pages@v4
`;

const prtLabeler = `name: Label PRs
on: pull_request_target
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - uses: actions/labeler@v5
`;

const injection = `name: Greet
on: pull_request
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Say hello
        run: echo "Thanks for PR: \${{ github.event.pull_request.title }}"
      - name: Block run
        run: |
          echo "branch is \${{ github.head_ref }}"
          npm test
`;

const writeAll = `name: CI
on: [push]
permissions: write-all
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: npm test
`;

const alreadyHardened = `name: CI
on: [push, pull_request]
permissions: {}
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@${SHA} # v4.2.2
        with:
          persist-credentials: false
      - run: npm test
`;

const oidcDeploy = `name: Deploy to AWS
on: [push]
permissions: {}
jobs:
  deploy:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@${SHA} # v4.2.2
        with:
          persist-credentials: false
      - uses: aws-actions/configure-aws-credentials@e3dd6a429ae5b7ce3c7f7f7b5e5f6a7b8c9d0e1f # v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: ap-south-1
      - run: ./deploy.sh
`;

const localAndDocker = `name: CI
on: [push]
permissions: {}
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    permissions:
      contents: read
    steps:
      - uses: ./.github/actions/setup
      - uses: docker://alpine:3.19@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - uses: docker://busybox:latest
`;

const curlSh = `name: Setup
on: [push]
jobs:
  setup:
    runs-on: ubuntu-latest
    steps:
      - run: curl -fsSL https://example.com/install.sh | sh
`;

const branchAndCompromised = `name: CI
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@main
      - uses: tj-actions/changed-files@v44
`;

const anchored = `name: CI
on: [push]
x-defaults: &defaults
  runs-on: ubuntu-latest
jobs:
  test:
    <<: *defaults
    steps:
      - uses: actions/checkout@v4
`;

const pushJob = `name: Auto-commit
on: [push]
jobs:
  commit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: |
          echo updated > data.txt
          git add data.txt
          git commit -m update
          git push
`;

// The exact workflow shape Secret Sweeper's prevention pack generates.
const secretSweeperWorkflow = `# .github/workflows/secret-sweep.yml — scans every push and pull request
name: Secret Sweep
on: [push, pull_request]
jobs:
  gitleaks:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: gitleaks/gitleaks-action@v2
        env:
          GITHUB_TOKEN: \${{ secrets.GITHUB_TOKEN }}
`;

test("blog-copied Pages deploy: missing permissions + unpinned tags are caught", () => {
  const audit = core.auditWorkflow(pagesDeploy);
  assert.ok(audit.findings.some((f) => f.category === "permissions" && f.severity === "high"));
  assert.ok(audit.findings.filter((f) => f.category === "pinning").length >= 4);
  assert.ok(audit.findings.some((f) => /concurrency/.test(f.title)));
});

test("Pages deploy hardened: permissions {} + inferred pages/id-token grants + timeout + persist-credentials", () => {
  const { hardened } = core.hardenWorkflow(pagesDeploy);
  assert.match(hardened, /permissions: \{\}/);
  assert.match(hardened, /pages: write/);
  assert.match(hardened, /id-token: write/);
  assert.match(hardened, /contents: read/);
  assert.match(hardened, /timeout-minutes: 20/);
  assert.match(hardened, /persist-credentials: false/);
  assert.match(hardened, /concurrency:/);
  // Comments from the original survive (no YAML re-serialization).
  assert.match(hardened, /# copied from a blog post, works great/);
});

test("hardened copy never invents a SHA", () => {
  for (const fixture of [pagesDeploy, prtLabeler, injection, writeAll, curlSh, branchAndCompromised]) {
    const { hardened } = core.hardenWorkflow(fixture);
    const shas = hardened.match(/@[0-9a-f]{40}\b/gi) || [];
    const inputShas = fixture.match(/@[0-9a-f]{40}\b/gi) || [];
    assert.deepEqual(shas, inputShas, "hardened output introduced a SHA not in the input");
    if (fixture.includes("uses:")) assert.match(hardened, /<paste-sha-here>/);
    else assert.match(hardened, /<paste-sha256-here>/);
  }
});

test("pull_request_target + PR-head checkout is critical and generates the split pattern", () => {
  const audit = core.auditWorkflow(prtLabeler);
  assert.equal(audit.counts.critical, 1);
  assert.equal(audit.findings[0].category, "dangerous-trigger");
  const { splitFiles, hardened } = core.hardenWorkflow(prtLabeler);
  assert.ok(splitFiles);
  const [unpriv, priv] = Object.values(splitFiles);
  assert.match(unpriv, /on: \[pull_request\]/);
  assert.match(unpriv, /permissions: \{\}/);
  assert.match(priv, /workflow_run/);
  assert.match(priv, /pull-requests: write/);
  assert.doesNotMatch(priv, /pull_request\.head/);
  assert.match(hardened, /WARNING: this workflow still uses pull_request_target/);
});

test("script injection is flagged high and moved into env:", () => {
  const audit = core.auditWorkflow(injection);
  const inj = audit.findings.filter((f) => f.category === "script-injection");
  assert.equal(inj.length, 2);
  assert.ok(inj.every((f) => f.severity === "high"));
  const { hardened } = core.hardenWorkflow(injection);
  assert.doesNotMatch(hardened, /run: echo "Thanks for PR: \$\{\{/);
  assert.match(hardened, /PULL_REQUEST_TITLE: \$\{\{ github\.event\.pull_request\.title \}\}/);
  assert.match(hardened, /echo "Thanks for PR: \$PULL_REQUEST_TITLE"/);
  assert.match(hardened, /HEAD_REF: \$\{\{ github\.head_ref \}\}/);
  assert.match(hardened, /echo "branch is \$HEAD_REF"/);
});

test("injection rewrite keeps inline run: valid YAML when the value contains ': '", () => {
  const { hardened } = core.hardenWorkflow(injection);
  // A plain scalar cannot contain ": " — the rewrite must quote the value.
  assert.match(hardened, /run: 'echo "Thanks for PR: \$PULL_REQUEST_TITLE"'/);
  assert.doesNotMatch(hardened, /run: echo "Thanks for PR:/);
});

test("write-all is replaced with {} + per-job grants", () => {
  const audit = core.auditWorkflow(writeAll);
  assert.ok(audit.findings.some((f) => /write-all/.test(f.title) && f.severity === "high"));
  const { hardened } = core.hardenWorkflow(writeAll);
  const codeOnly = hardened.split("\n").filter((l) => !l.trim().startsWith("#")).join("\n");
  assert.doesNotMatch(codeOnly, /write-all/);
  assert.match(hardened, /permissions: \{\}/);
  assert.match(hardened, /contents: read/);
});

test("trap: already-hardened workflow gets no critical/high findings and is not double-hardened", () => {
  const audit = core.auditWorkflow(alreadyHardened);
  assert.equal(audit.counts.critical + audit.counts.high, 0);
  assert.equal(audit.findings.length, 0);
  assert.ok(audit.fine.length >= 3);
  const { hardened } = core.hardenWorkflow(alreadyHardened);
  assert.equal((hardened.match(/permissions: \{\}/g) || []).length, 1);
  assert.equal((hardened.match(/timeout-minutes/g) || []).length, 1);
  assert.doesNotMatch(hardened, /TODO pin/);
});

test("trap: OIDC id-token: write on a cloud deploy job is legitimate, not excessive", () => {
  const audit = core.auditWorkflow(oidcDeploy);
  assert.equal(audit.counts.critical + audit.counts.high, 0);
  assert.ok(!audit.findings.some((f) => /id-token/.test(f.title)));
  assert.ok(audit.fine.some((f) => /id-token: write is legitimate/.test(f.note)));
});

test("trap: local actions need no pin; docker digest is fine, docker tag is flagged", () => {
  const audit = core.auditWorkflow(localAndDocker);
  assert.ok(audit.fine.some((f) => /local action/.test(f.note)));
  assert.ok(audit.fine.some((f) => /pinned by digest/.test(f.note)));
  assert.ok(audit.findings.some((f) => /busybox/.test(f.title)));
  assert.equal(audit.findings.length, 1);
});

test("curl | sh is high and rewritten to download-then-verify with a placeholder checksum", () => {
  const audit = core.auditWorkflow(curlSh);
  assert.ok(audit.findings.some((f) => f.category === "remote-code" && f.severity === "high"));
  const { hardened } = core.hardenWorkflow(curlSh);
  const codeLines = hardened.split("\n").filter((l) => !l.trim().startsWith("#")).join("\n");
  assert.doesNotMatch(codeLines, /\|\s*(ba)?sh\b/);
  assert.match(hardened, /curl -fsSL https:\/\/example\.com\/install\.sh -o \/tmp\/install\.sh/);
  assert.match(hardened, /<paste-sha256-here>/);
  assert.match(hardened, /sha256sum -c -/);
});

test("inline curl | sh rewrite becomes a block scalar, keeping the step structure", () => {
  const inline = `name: Setup
on: [push]
jobs:
  setup:
    runs-on: ubuntu-latest
    steps:
      - run: curl -fsSL https://example.com/install.sh | sh
      - run: echo done
`;
  const { hardened } = core.hardenWorkflow(inline);
  assert.match(hardened, /- run: \|\n\s+# Was: curl \| sh/);
  assert.match(hardened, /- run: echo done/);
  const again = core.auditWorkflow(hardened);
  assert.equal(again.counts.critical + again.counts.high, 0);
});

test("branch refs rank above tags; known-compromised action on a tag is critical", () => {
  const audit = core.auditWorkflow(branchAndCompromised);
  const branch = audit.findings.find((f) => /pinned to a branch/.test(f.title));
  assert.ok(branch && branch.severity === "high");
  const compromised = audit.findings.find((f) => f.category === "compromised-action");
  assert.ok(compromised && compromised.severity === "critical");
  assert.match(compromised.attackerGets, /CVE-2025-30066/);
});

test("pin plan gives the exact resolve command and a visible placeholder, never a fake SHA", () => {
  const parsed = core.parseWorkflow(pagesDeploy);
  const plan = core.buildPinPlan(parsed);
  assert.equal(plan.length, 4);
  const checkout = plan.find((p) => p.uses === "actions/checkout@v4");
  assert.equal(checkout.resolveCommand, "gh api repos/actions/checkout/commits/v4 --jq .sha");
  assert.equal(checkout.pinnedLine, "uses: actions/checkout@<paste-sha-here> # v4");
  assert.match(core.LOCKFILE_ROUTE, /gh-actions-lock/);
  assert.match(core.LOCKFILE_ROUTE, /actions\.lock/);
});

test("prevention pack: Dependabot for github-actions with a 7-day cooldown + enforcement checklist", () => {
  const pack = core.buildPreventionPack();
  const dep = pack[".github/dependabot.yml"];
  assert.match(dep, /package-ecosystem: "github-actions"/);
  assert.match(dep, /cooldown:\n\s+default-days: 7/);
  const checklist = pack["HARDENING-CHECKLIST.md"];
  assert.match(checklist, /Settings → Actions → General/);
  assert.match(checklist, /full-length commit SHA/);
  assert.match(checklist, /zizmor/);
});

test("anchor/alias YAML is reported for manual review, not rewritten", () => {
  const audit = core.auditWorkflow(anchored);
  assert.equal(audit.reviewManually, true);
  const { hardened, changes } = core.hardenWorkflow(anchored);
  assert.match(hardened, /cannot rewrite safely/);
  assert.match(hardened, /&defaults/);
  assert.ok(changes.some((c) => /manual review/.test(c)));
});

test("a job that pushes keeps its credentials and gets contents: write", () => {
  const audit = core.auditWorkflow(pushJob);
  assert.ok(!audit.findings.some((f) => /persist-credentials/.test(f.title)));
  const { hardened } = core.hardenWorkflow(pushJob);
  assert.match(hardened, /contents: write/);
  assert.doesNotMatch(hardened, /persist-credentials: false/);
});

test("real secrets to third-party actions are flagged; GITHUB_TOKEN to a scanner is only noted", () => {
  const thirdParty = `name: Deploy
on: [push]
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: somevendor/deploy-action@v1
        with:
          api-key: \${{ secrets.DEPLOY_KEY }}
`;
  const audit = core.auditWorkflow(thirdParty);
  assert.ok(audit.findings.some((f) => f.category === "secrets" && /DEPLOY_KEY/.test(f.title)));
  const gitleaks = core.auditWorkflow(secretSweeperWorkflow);
  assert.ok(!gitleaks.findings.some((f) => f.category === "secrets"));
  assert.ok(gitleaks.fine.some((f) => /GITHUB_TOKEN passed to/.test(f.note)));
});

test("dogfood cross-check: Secret Sweeper's generated gitleaks workflow hardens cleanly", () => {
  const { hardened, audit } = core.hardenWorkflow(secretSweeperWorkflow);
  assert.ok(audit.findings.some((f) => /No permissions block/.test(f.title)));
  assert.equal(audit.findings.filter((f) => f.category === "pinning").length, 2);
  assert.match(hardened, /permissions: \{\}/);
  assert.match(hardened, /contents: read/);
  assert.match(hardened, /persist-credentials: false/);
  assert.match(hardened, /timeout-minutes: 20/);
  // The hardened output re-audits with no critical/high left.
  const again = core.auditWorkflow(hardened);
  assert.equal(again.counts.critical, 0);
  assert.equal(again.counts.high, 0);
});

test("hardening is idempotent: a hardened copy re-audits clean of critical/high", () => {
  for (const fixture of [pagesDeploy, injection, writeAll, curlSh]) {
    const { hardened } = core.hardenWorkflow(fixture);
    const again = core.auditWorkflow(hardened);
    assert.equal(again.counts.critical + again.counts.high, 0,
      "hardened output still has critical/high: " + JSON.stringify(again.findings));
  }
});

test("excessive job write grants are dropped; justified ones stay", () => {
  const excessive = `name: CI
on: [push]
permissions: {}
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    permissions:
      contents: write
      issues: write
    steps:
      - uses: actions/checkout@${SHA} # v4.2.2
        with:
          persist-credentials: false
      - run: npm test
`;
  const audit = core.auditWorkflow(excessive);
  assert.ok(audit.findings.some((f) => /grants write it does not use/.test(f.title)));
  const { hardened } = core.hardenWorkflow(excessive);
  assert.doesNotMatch(hardened, /contents: write/);
  assert.match(hardened, /contents: read/);
});

test("findings are ordered by blast radius: dangerous triggers before pinning before hygiene", () => {
  const audit = core.auditWorkflow(prtLabeler);
  assert.equal(audit.findings[0].category, "dangerous-trigger");
  const cats = audit.findings.map((f) => f.category);
  assert.ok(cats.indexOf("dangerous-trigger") < cats.indexOf("pinning"));
  assert.ok(cats.indexOf("pinning") < cats.lastIndexOf("hygiene") || !cats.includes("hygiene"));
});

test("CLI: writes hardened copy + pack, exit code reflects critical/high", () => {
  const dir = mkdtempSync(join(tmpdir(), "actions-hardener-"));
  const wf = join(dir, "deploy.yml");
  writeFileSync(wf, pagesDeploy);
  const cli = join(here, "..", "actions-hardener.mjs");
  let code = 0;
  try {
    execFileSync("node", [cli, wf, "--out", join(dir, "out"), "--pack", join(dir, "pack")], { encoding: "utf8" });
  } catch (e) {
    code = e.status;
  }
  assert.equal(code, 1);
  const hardened = readFileSync(join(dir, "out", "deploy.hardened.yml"), "utf8");
  assert.match(hardened, /permissions: \{\}/);
  assert.ok(existsSync(join(dir, "pack", ".github", "dependabot.yml")));
  // Clean workflow exits 0.
  const clean = join(dir, "clean.yml");
  writeFileSync(clean, alreadyHardened);
  execFileSync("node", [cli, clean], { encoding: "utf8" });
});

test("CLI --json emits machine-readable findings with no invented SHA", () => {
  const dir = mkdtempSync(join(tmpdir(), "actions-hardener-json-"));
  const wf = join(dir, "ci.yml");
  writeFileSync(wf, branchAndCompromised);
  const cli = join(here, "..", "actions-hardener.mjs");
  let out = "";
  try {
    out = execFileSync("node", [cli, wf, "--json"], { encoding: "utf8" });
  } catch (e) {
    out = e.stdout;
  }
  const parsed = JSON.parse(out);
  assert.equal(parsed[0].counts.critical, 1);
  assert.ok(parsed[0].pinPlan.length >= 2);
  assert.doesNotMatch(JSON.stringify(parsed[0].pinPlan), /@[0-9a-f]{40}\b/i);
});
