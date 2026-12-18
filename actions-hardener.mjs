#!/usr/bin/env node
// Actions Hardener — audit a GitHub Actions workflow and get back a hardened
// copy you can commit: top-level permissions closed, each job given only the
// permissions its steps actually need, script-injection lines moved into env,
// and an honest pin plan (SHA pin or GitHub's lockfile). 100% local, zero
// dependencies. It never invents a SHA: unpinned actions get the exact
// command that resolves the real commit.
//
// The core between the markers is shared verbatim with the browser demo
// (scripts/build-demo.mjs embeds it into index.html), so the CLI and the demo
// can never drift apart.

// === ACTIONS HARDENER CORE START ===
const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
// Within one severity, order by blast radius: dangerous triggers first.
const CATEGORY_ORDER = {
  "dangerous-trigger": 0,
  "compromised-action": 1,
  permissions: 2,
  "script-injection": 3,
  "remote-code": 4,
  pinning: 5,
  secrets: 6,
  hygiene: 7,
};

// Actions with a public compromise history. Tag/branch refs to these are
// critical; a SHA pin still deserves a "verify this commit" note.
const KNOWN_COMPROMISED = {
  "tj-actions/changed-files":
    "In March 2025 this action's tags were repointed to malicious code (CVE-2025-30066); 23,000+ repositories ran it and secrets were printed into public logs. SHA-pinned workflows did not run the malicious code.",
  "aquasecurity/trivy-action":
    "In March 2026, 76 of this action's 77 tags were force-pushed to credential-stealing code. SHA-pinned workflows did not run the malicious code.",
};

const BRANCH_REFS = new Set(["main", "master", "develop", "dev", "trunk", "head", "stable", "latest"]);
const SHA_RE = /^[0-9a-f]{40}$/i;
const VERSION_RE = /^v?\d+(\.\d+){0,3}([-.+][0-9A-Za-z-.]+)?$/;

// Expressions an attacker can influence through a PR title, branch name, etc.
// Inside run: these are shell-injection vectors; they belong in env:.
const INJECTION_RE = /\$\{\{\s*(github\.event\.[\w.]+|github\.head_ref|github\.ref_name|inputs\.[\w.-]+|secrets\.[\w.-]+)\s*\}\}/g;

function indentOf(line) {
  const m = line.match(/^( *)/);
  return m ? m[1].length : 0;
}
function isBlankOrComment(line) {
  const t = line.trim();
  return t === "" || t.startsWith("#");
}
// Match a YAML mapping key at the start of (already dedented) text.
function keyMatch(text) {
  const m = text.match(/^(?:"([^"]+)"|'([^']+)'|([A-Za-z0-9_.-]+))\s*:(?:\s+(.*))?$/);
  if (!m) return null;
  return { key: m[1] || m[2] || m[3], value: (m[4] || "").trim() };
}
function stripInlineComment(value) {
  // Values we read (refs, scopes) never contain " #"; safe to strip.
  const i = value.indexOf(" #");
  return (i >= 0 ? value.slice(0, i) : value).trim();
}

function classifyUses(rawUses) {
  const uses = stripInlineComment(rawUses).replace(/^["']|["']$/g, "");
  if (/^\.{1,2}\//.test(uses) || uses.startsWith("/")) return { uses, kind: "local" };
  if (uses.startsWith("docker://")) {
    const image = uses.slice("docker://".length);
    return { uses, kind: "docker", ref: image, pinned: /@sha256:[0-9a-f]{64}/i.test(image) };
  }
  const at = uses.lastIndexOf("@");
  if (at < 0) return { uses, kind: "missing-ref", ref: null, pinned: false };
  const ref = uses.slice(at + 1);
  const repoPath = uses.slice(0, at);
  const parts = repoPath.split("/");
  const ownerRepo = parts.length >= 2 ? parts[0] + "/" + parts[1] : repoPath;
  if (SHA_RE.test(ref)) return { uses, kind: "sha", ref, ownerRepo, pinned: true };
  if (VERSION_RE.test(ref)) return { uses, kind: "tag", ref, ownerRepo, pinned: false };
  if (BRANCH_REFS.has(ref.toLowerCase()) || !/\d/.test(ref)) {
    return { uses, kind: "branch", ref, ownerRepo, pinned: false };
  }
  return { uses, kind: "tag", ref, ownerRepo, pinned: false };
}

function parsePermissions(lines, keyIdx, keyIndent) {
  const km = keyMatch(lines[keyIdx].slice(keyIndent));
  const value = stripInlineComment(km ? km.value : "");
  if (value === "{}") return { kind: "empty", grants: {}, endIdx: keyIdx };
  if (value === "write-all") return { kind: "write-all", grants: {}, endIdx: keyIdx };
  if (value === "read-all") return { kind: "read-all", grants: {}, endIdx: keyIdx };
  if (value !== "") return { kind: "inline", grants: {}, endIdx: keyIdx, raw: value };
  const grants = {};
  let endIdx = keyIdx;
  for (let i = keyIdx + 1; i < lines.length; i++) {
    if (isBlankOrComment(lines[i])) continue;
    const ind = indentOf(lines[i]);
    if (ind <= keyIndent) break;
    const sub = keyMatch(lines[i].slice(ind));
    if (sub) grants[sub.key] = stripInlineComment(sub.value);
    endIdx = i;
  }
  return { kind: "block", grants, endIdx };
}

function parseWorkflow(text) {
  const lines = String(text).split(/\r?\n/);
  const parsed = {
    lines,
    name: null,
    triggers: [],
    topPermissions: null, // {kind, grants, lineIdx, endIdx}
    topConcurrency: false,
    jobs: [],
    reviewReasons: [],
  };
  if (lines.some((l) => /^\t| \t/.test(l))) parsed.reviewReasons.push("tab indentation (invalid YAML)");
  if (lines.some((l) => /(^|\s)[&*][A-Za-z0-9_-]+/.test(l) && !l.trim().startsWith("#")) ||
      lines.some((l) => /<<\s*:/.test(l))) {
    parsed.reviewReasons.push("YAML anchors/aliases or merge keys");
  }

  // Top-level keys (indent 0).
  const topKeys = [];
  for (let i = 0; i < lines.length; i++) {
    if (indentOf(lines[i]) !== 0 || isBlankOrComment(lines[i])) continue;
    const km = keyMatch(lines[i]);
    if (km) topKeys.push({ key: km.key, value: km.value, lineIdx: i });
  }
  const top = (k) => topKeys.find((t) => t.key === k);
  if (top("name")) parsed.name = stripInlineComment(top("name").value).replace(/^["']|["']$/g, "");
  if (top("concurrency")) parsed.topConcurrency = true;
  const permTop = top("permissions");
  if (permTop) {
    const p = parsePermissions(lines, permTop.lineIdx, 0);
    parsed.topPermissions = { ...p, lineIdx: permTop.lineIdx };
  }

  // Triggers from the `on:` key (inline list/string or block).
  const onKey = top("on");
  if (onKey) {
    const v = stripInlineComment(onKey.value);
    if (v.startsWith("[")) {
      parsed.triggers = v.replace(/[[\]]/g, "").split(",").map((s) => s.trim()).filter(Boolean);
    } else if (v) {
      parsed.triggers = [v.split(/\s+/)[0]];
    } else {
      let triggerIndent = null;
      for (let i = onKey.lineIdx + 1; i < lines.length; i++) {
        if (isBlankOrComment(lines[i])) continue;
        const ind = indentOf(lines[i]);
        if (ind === 0) break;
        if (triggerIndent === null) triggerIndent = ind;
        if (ind === triggerIndent) {
          const km = keyMatch(lines[i].slice(ind));
          if (km) parsed.triggers.push(km.key);
        }
      }
    }
  }

  // Jobs.
  const jobsKey = top("jobs");
  if (!jobsKey) {
    parsed.reviewReasons.push("no top-level jobs: key found");
    return parsed;
  }
  parsed.jobsLineIdx = jobsKey.lineIdx;
  let jobIndent = null;
  const jobStarts = [];
  for (let i = jobsKey.lineIdx + 1; i < lines.length; i++) {
    if (isBlankOrComment(lines[i])) continue;
    const ind = indentOf(lines[i]);
    if (ind === 0) break;
    if (jobIndent === null) jobIndent = ind;
    if (ind === jobIndent) {
      const km = keyMatch(lines[i].slice(ind));
      if (km) jobStarts.push({ id: km.key, lineIdx: i });
    }
  }
  for (let j = 0; j < jobStarts.length; j++) {
    const start = jobStarts[j].lineIdx;
    let end = lines.length - 1;
    if (j + 1 < jobStarts.length) end = jobStarts[j + 1].lineIdx - 1;
    else {
      for (let i = start + 1; i < lines.length; i++) {
        if (indentOf(lines[i]) === 0 && !isBlankOrComment(lines[i])) { end = i - 1; break; }
      }
    }
    parsed.jobs.push(parseJob(lines, jobStarts[j].id, start, end, jobIndent));
  }
  return parsed;
}

function parseJob(lines, id, start, end, jobIndent) {
  const job = {
    id, lineIdx: start, endIdx: end, indent: jobIndent,
    keyIndent: null, runsOnLineIdx: null, permissions: null,
    timeout: false, concurrency: false, environment: false,
    reusableUses: null, steps: [], containerImages: [],
  };
  let stepsIdx = null;
  for (let i = start + 1; i <= end; i++) {
    if (isBlankOrComment(lines[i])) continue;
    const ind = indentOf(lines[i]);
    if (job.keyIndent === null && ind > jobIndent) job.keyIndent = ind;
    if (ind !== job.keyIndent) continue;
    const km = keyMatch(lines[i].slice(ind));
    if (!km) continue;
    if (km.key === "runs-on") job.runsOnLineIdx = i;
    else if (km.key === "permissions") {
      const p = parsePermissions(lines, i, ind);
      job.permissions = { ...p, lineIdx: i };
    } else if (km.key === "timeout-minutes") job.timeout = true;
    else if (km.key === "concurrency") job.concurrency = true;
    else if (km.key === "environment") job.environment = true;
    else if (km.key === "uses") job.reusableUses = { value: stripInlineComment(km.value), lineIdx: i };
    else if (km.key === "steps") stepsIdx = i;
  }
  // Container / service images pinned by digest?
  for (let i = start + 1; i <= end; i++) {
    const m = lines[i].match(/^\s*image:\s*(\S+)/);
    if (m) job.containerImages.push({ image: stripInlineComment(m[1]), lineIdx: i });
  }
  if (stepsIdx === null) return job;
  let stepIndent = null;
  const stepStarts = [];
  for (let i = stepsIdx + 1; i <= end; i++) {
    if (isBlankOrComment(lines[i])) continue;
    const ind = indentOf(lines[i]);
    if (ind <= job.keyIndent) break;
    if (/^-\s/.test(lines[i].slice(ind)) || lines[i].trim() === "-") {
      if (stepIndent === null) stepIndent = ind;
      if (ind === stepIndent) stepStarts.push(i);
    }
  }
  for (let s = 0; s < stepStarts.length; s++) {
    const sStart = stepStarts[s];
    const sEnd = s + 1 < stepStarts.length ? stepStarts[s + 1] - 1 : end;
    job.steps.push(parseStep(lines, sStart, sEnd, stepIndent));
  }
  return job;
}

function parseStep(lines, start, end, stepIndent) {
  const step = {
    lineIdx: start, endIdx: end, indent: stepIndent,
    keyIndent: stepIndent + 2, name: null, uses: null, usesLineIdx: null,
    runLines: [], runKeyLineIdx: null, withLineIdx: null, withKeys: {},
    envLineIdx: null, envKeys: {}, scriptText: "",
  };
  // Keys can sit on the "- key: value" line or on following lines.
  const keyLines = [];
  const first = lines[start].slice(stepIndent).replace(/^-\s*/, "");
  if (first) keyLines.push({ idx: start, text: first });
  for (let i = start + 1; i <= end; i++) {
    if (isBlankOrComment(lines[i])) continue;
    const ind = indentOf(lines[i]);
    if (ind === step.keyIndent) keyLines.push({ idx: i, text: lines[i].slice(ind) });
  }
  for (const { idx, text } of keyLines) {
    const km = keyMatch(text);
    if (!km) continue;
    if (km.key === "name") step.name = stripInlineComment(km.value);
    else if (km.key === "uses") { step.uses = stripInlineComment(km.value); step.usesLineIdx = idx; }
    else if (km.key === "with") step.withLineIdx = idx;
    else if (km.key === "env") step.envLineIdx = idx;
    else if (km.key === "run") {
      step.runKeyLineIdx = idx;
      const v = km.value.trim();
      if (/^[>|][+-]?\d*$/.test(v)) {
        for (let i = idx + 1; i <= end; i++) {
          if (lines[i].trim() === "") { step.runLines.push(i); continue; }
          if (indentOf(lines[i]) <= step.keyIndent) break;
          step.runLines.push(i);
        }
      } else if (v) {
        step.runLines.push(idx);
      }
    }
  }
  // with:/env: sub-keys.
  const collect = (keyLineIdx, into) => {
    if (keyLineIdx === null) return;
    for (let i = keyLineIdx + 1; i <= end; i++) {
      if (isBlankOrComment(lines[i])) continue;
      const ind = indentOf(lines[i]);
      if (ind <= step.keyIndent) break;
      const km = keyMatch(lines[i].slice(ind));
      if (km && ind === step.keyIndent + 2) into[km.key] = { value: stripInlineComment(km.value), lineIdx: i };
      if (km && km.key === "script") {
        const parts = [km.value];
        for (let k = i + 1; k <= end; k++) {
          if (lines[k].trim() !== "" && indentOf(lines[k]) <= ind) break;
          parts.push(lines[k]);
        }
        step.scriptText = parts.join("\n");
      }
    }
  };
  collect(step.withLineIdx, step.withKeys);
  collect(step.envLineIdx, step.envKeys);
  step.runText = step.runLines.map((i) => lines[i]).join("\n");
  return step;
}

function jobPushes(job) {
  return job.steps.some((s) => {
    const uses = (s.uses || "").toLowerCase();
    return /git push/.test(s.runText || "") ||
      uses.includes("git-auto-commit") || uses.includes("github-push-action") ||
      uses.includes("action-gh-release") || /gh release (create|upload)/.test(s.runText || "");
  });
}
function jobIsDeploy(job) {
  return job.environment || job.steps.some((s) => {
    const uses = (s.uses || "").toLowerCase();
    return uses.includes("deploy-pages") || uses.includes("upload-pages-artifact") ||
      uses.includes("configure-pages") || uses.includes("action-gh-release") ||
      /gh release (create|upload)/.test(s.runText || "");
  });
}

const GRANT_ORDER = ["contents", "pages", "id-token", "pull-requests", "issues", "packages", "security-events", "attestations", "actions", "checks", "statuses", "deployments"];
function inferJobPermissions(job) {
  const grants = {};
  const notes = [];
  const add = (scope, level, why) => {
    if (grants[scope] !== "write") grants[scope] = level;
    if (why) notes.push(why);
  };
  let classified = false;
  for (const s of job.steps) {
    const uses = (s.uses || "").toLowerCase();
    const run = s.runText || "";
    const script = s.scriptText || "";
    if (uses.startsWith("actions/checkout")) { add("contents", "read"); classified = true; }
    if (uses.includes("deploy-pages") || uses.includes("upload-pages-artifact") || uses.includes("configure-pages")) {
      add("contents", "read"); add("pages", "write", "Pages deploy step"); add("id-token", "write", "Pages deploy uses OIDC"); classified = true;
    }
    if (uses.includes("action-gh-release") || uses.includes("create-release") || /gh release (create|upload)/.test(run)) {
      add("contents", "write", "creates/uploads a release"); classified = true;
    }
    if (/git push/.test(run) || uses.includes("git-auto-commit") || uses.includes("github-push-action")) {
      add("contents", "write", "pushes commits"); classified = true;
    }
    if (/gh (pr|issue) comment|gh pr edit|gh label/.test(run) ||
        /createComment|createIssueComment|addLabels|setLabels/.test(script)) {
      add("pull-requests", "write", "comments on or labels pull requests"); classified = true;
    }
    if (/docker push/.test(run) && /ghcr\.io/.test(run)) { add("packages", "write", "pushes an image to GHCR"); classified = true; }
    if (uses.includes("configure-aws-credentials") || uses.includes("google-github-actions/auth") || uses.includes("azure/login")) {
      add("id-token", "write", "cloud login via OIDC (no long-lived keys)"); add("contents", "read"); classified = true;
    }
    if (uses.includes("attest-build-provenance")) {
      add("id-token", "write", "build attestation"); add("attestations", "write", "build attestation"); add("contents", "read"); classified = true;
    }
    if (uses.includes("codeql-action")) { add("security-events", "write", "uploads CodeQL results"); classified = true; }
    if (/npm (publish|ci|test|run)|yarn|pnpm|pytest|go test|cargo (test|build)|mvn|gradle/.test(run)) {
      add("contents", "read"); classified = true;
    }
  }
  if (job.reusableUses) { add("contents", "read"); notes.push("reusable workflow call — the called workflow may need more; review"); }
  if (!classified) {
    add("contents", "read");
    notes.push("no step matched a known pattern — granted read-only; if a step fails with 403, add the scope it names");
  }
  const ordered = {};
  for (const scope of GRANT_ORDER) if (grants[scope]) ordered[scope] = grants[scope];
  for (const scope of Object.keys(grants)) if (!ordered[scope]) ordered[scope] = grants[scope];
  return { grants: ordered, notes };
}

function finding(severity, category, title, line, attackerGets, fix) {
  return { severity, category, title, line, attackerGets, fix };
}

function auditWorkflow(text) {
  const parsed = parseWorkflow(text);
  const findings = [];
  const fine = [];
  const lines = parsed.lines;
  const hasPRT = parsed.triggers.includes("pull_request_target");

  // --- Dangerous triggers ---
  let prtHeadCheckout = false;
  for (const job of parsed.jobs) {
    for (const s of job.steps) {
      const ref = s.withKeys.ref ? s.withKeys.ref.value : "";
      if (hasPRT && (s.uses || "").toLowerCase().startsWith("actions/checkout") &&
          /pull_request\.head|head_ref/.test(ref)) {
        prtHeadCheckout = true;
        findings.push(finding("critical", "dangerous-trigger",
          "pull_request_target checks out the pull request's own code",
          s.usesLineIdx + 1,
          "pull_request_target runs with a write-capable token and your secrets, in the base repository. Checking out the PR head means a stranger's fork code executes with that token — the classic \"pwn request\". One malicious PR can steal secrets or push to your repo.",
          "Split it: an unprivileged pull_request workflow builds/tests the PR code with a read-only token and uploads results as an artifact; a privileged workflow_run workflow reads that artifact as data and does the commenting/labelling. Actions Hardener generates both files for you."));
      }
    }
  }
  if (hasPRT && !prtHeadCheckout) {
    findings.push(finding("medium", "dangerous-trigger",
      "pull_request_target trigger (privileged context)",
      (parsed.jobsLineIdx || 0) + 1,
      "This trigger runs in the base repo with secrets and a write token, even for fork PRs. It is safe only while no step executes code from the pull request.",
      "Keep PR code out of this workflow: never check out the PR head here, and pin permissions to the minimum (the hardened copy does)."));
  }
  if (parsed.triggers.includes("workflow_run")) {
    fine.push({ line: 1, note: "workflow_run trigger — privileged half of the safe split pattern; treat downloaded artifacts as untrusted data, never execute them." });
  }

  // --- Permissions ---
  const top = parsed.topPermissions;
  const jobsWithPerms = parsed.jobs.filter((j) => j.permissions);
  if (!top && jobsWithPerms.length === 0) {
    findings.push(finding("high", "permissions",
      "No permissions block — the token gets the permissive default",
      (parsed.jobsLineIdx || 0) + 1,
      "Without a permissions block, GITHUB_TOKEN can write to contents, issues, pull requests and more (depending on repo settings). If any step is compromised, that is the blast radius.",
      "Add `permissions: {}` at the top and grant each job only what its steps need. The hardened copy infers those grants for you."));
  } else if (top && top.kind === "write-all") {
    findings.push(finding("high", "permissions",
      "Top-level permissions: write-all",
      top.lineIdx + 1,
      "Every job runs with write access to everything. A compromised step can push code, edit releases, or close issues.",
      "Replace with `permissions: {}` plus per-job grants (done in the hardened copy)."));
  } else if (top && top.kind === "read-all") {
    findings.push(finding("low", "permissions",
      "Top-level permissions: read-all",
      top.lineIdx + 1,
      "Read-all is safer than the default, but still hands every job read access to scopes it never uses.",
      "Narrow to `permissions: {}` plus per-job grants (done in the hardened copy)."));
  } else if (top && top.kind === "block") {
    const writes = Object.entries(top.grants).filter(([, v]) => v === "write").map(([k]) => k);
    if (writes.length) {
      findings.push(finding("medium", "permissions",
        "Top-level write grants inherited by every job (" + writes.join(", ") + ")",
        top.lineIdx + 1,
        "Jobs that only test code also receive write access, so a compromised test step inherits it too.",
        "Move writes into the one job that needs them (done in the hardened copy)."));
    }
  }
  if (top && top.kind === "empty") fine.push({ line: top.lineIdx + 1, note: "Top-level `permissions: {}` — jobs start from zero access. Exactly right." });

  for (const job of parsed.jobs) {
    const inferred = inferJobPermissions(job);
    if (job.permissions && job.permissions.kind === "write-all") {
      findings.push(finding("high", "permissions",
        "Job \"" + job.id + "\" uses permissions: write-all",
        job.permissions.lineIdx + 1,
        "This job's token can write everywhere, far beyond what its steps do.",
        "Replace with the inferred grants: " + Object.entries(inferred.grants).map(([k, v]) => k + ": " + v).join(", ") + " (done in the hardened copy)."));
    } else if (job.permissions && job.permissions.kind === "block") {
      const excessive = Object.entries(job.permissions.grants)
        .filter(([scope, level]) => level === "write" && inferred.grants[scope] !== "write")
        .map(([scope]) => scope);
      if (excessive.length) {
        findings.push(finding("medium", "permissions",
          "Job \"" + job.id + "\" grants write it does not use (" + excessive.join(", ") + ")",
          job.permissions.lineIdx + 1,
          "No step in this job needs write access to " + excessive.join(", ") + ". Unused write access is pure blast radius if a step is compromised.",
          "Drop those grants (done in the hardened copy); re-add a scope only if a step fails with 403 naming it."));
      } else {
        fine.push({ line: job.permissions.lineIdx + 1, note: "Job \"" + job.id + "\" permissions match what its steps do." });
      }
      if (job.permissions.grants["id-token"] === "write" && inferred.grants["id-token"] === "write") {
        fine.push({ line: job.permissions.lineIdx + 1, note: "Job \"" + job.id + "\": id-token: write is legitimate here — a step logs in via OIDC instead of a stored cloud key." });
      }
    }
  }

  // --- Per-step checks ---
  for (const job of parsed.jobs) {
    const pushes = jobPushes(job);
    const checkUses = (rawUses, lineIdx) => {
      const c = classifyUses(rawUses);
      const line = lineIdx + 1;
      const compromised = c.ownerRepo ? KNOWN_COMPROMISED[c.ownerRepo.toLowerCase()] : null;
      if (c.kind === "local") {
        fine.push({ line, note: c.uses + " is a local action in this repo — no pin needed." });
        return c;
      }
      if (c.kind === "docker") {
        if (c.pinned) fine.push({ line, note: c.uses + " is pinned by digest." });
        else findings.push(finding("medium", "pinning",
          "Container action not pinned by digest: " + c.uses, line,
          "An image tag can be repointed to different code at any time; your workflow would run it with your token.",
          "Pin by digest: docker://image@sha256:<digest> (get it with `docker buildx imagetools inspect <image>`)."));
        return c;
      }
      if (compromised && !c.pinned) {
        findings.push(finding("critical", "compromised-action",
          "Known-compromised action on a movable ref: " + c.uses, line,
          compromised,
          "Pin this action to a full commit SHA you have verified, or replace it. Do not run it on a tag or branch ref."));
        return c;
      }
      if (compromised && c.pinned) {
        fine.push({ line, note: c.uses + " is SHA-pinned, but this action has a compromise history — verify the pinned commit is one you trust." });
        return c;
      }
      if (c.pinned) {
        fine.push({ line, note: c.uses + " is pinned to a full commit SHA." });
      } else if (c.kind === "branch") {
        findings.push(finding("high", "pinning",
          "Action pinned to a branch: " + c.uses, line,
          "A branch ref runs whatever code is newest on that branch — including code pushed five minutes ago by a compromised account. There is no review between their push and your CI.",
          "Pin to a commit SHA (see the pin plan), or adopt GitHub's actions.lock lockfile."));
      } else if (c.kind === "missing-ref") {
        findings.push(finding("high", "pinning",
          "Action with no ref at all: " + c.uses, line,
          "Without a ref this cannot resolve to reviewed code; GitHub rejects or floats it unpredictably.",
          "Add a full commit SHA pin (see the pin plan)."));
      } else {
        findings.push(finding("medium", "pinning",
          "Action pinned to a movable tag: " + c.uses, line,
          "Tags can be repointed. In March 2025 the tj-actions/changed-files tags were moved to malicious code that printed secrets into public logs — tag-pinned workflows ran it automatically; SHA-pinned ones did not.",
          "Pin to the commit SHA behind the tag (exact command in the pin plan), or adopt GitHub's actions.lock lockfile."));
      }
      return c;
    };
    if (job.reusableUses) checkUses(job.reusableUses.value, job.reusableUses.lineIdx);
    for (const img of job.containerImages) {
      if (!/@sha256:[0-9a-f]{64}/i.test(img.image)) {
        findings.push(finding("medium", "pinning",
          "Container image not pinned by digest: " + img.image, img.lineIdx + 1,
          "The image tag can be repointed to different code; your job would run it with your token and secrets.",
          "Pin by digest: image@sha256:<digest>."));
      } else {
        fine.push({ line: img.lineIdx + 1, note: "Container image " + img.image + " is pinned by digest." });
      }
    }
    for (const s of job.steps) {
      if (s.uses) {
        const c = checkUses(s.uses, s.usesLineIdx);
        // Secrets handed to third-party actions.
        const owner = c.ownerRepo ? c.ownerRepo.split("/")[0].toLowerCase() : null;
        const secretRefs = [];
        for (const bag of [s.envKeys, s.withKeys]) {
          for (const [k, v] of Object.entries(bag)) {
            const m = v.value.match(/secrets\.([\w-]+)/g);
            if (m) secretRefs.push(...m.map((x) => x.slice("secrets.".length)));
          }
        }
        const realSecrets = secretRefs.filter((x) => x !== "GITHUB_TOKEN");
        if (owner && owner !== "actions" && realSecrets.length) {
          findings.push(finding("medium", "secrets",
            "Secret(s) " + realSecrets.join(", ") + " passed to third-party action " + c.uses,
            s.usesLineIdx + 1,
            "Third-party code receives your secret directly. If that action is compromised or simply logs its inputs, the secret is gone.",
            "Prefer OIDC where the provider supports it (id-token: write + a cloud login action, no stored key). If a secret is unavoidable, pin the action to a verified SHA first."));
        } else if (owner && owner !== "actions" && secretRefs.includes("GITHUB_TOKEN")) {
          fine.push({ line: s.usesLineIdx + 1, note: "GITHUB_TOKEN passed to " + c.uses + " — normal, but keep this job's permissions minimal so the token is worth little if leaked." });
        }
        // Checkout credential persistence.
        if ((s.uses || "").toLowerCase().startsWith("actions/checkout")) {
          const pc = s.withKeys["persist-credentials"];
          if (!pc && !pushes) {
            findings.push(finding("low", "hygiene",
              "Checkout leaves credentials on disk (persist-credentials defaults to true)",
              s.usesLineIdx + 1,
              "The token is written into the local git config, where any later step (or compromised dependency script) can read and reuse it.",
              "Add `persist-credentials: false` — this job never pushes (done in the hardened copy)."));
          } else if (pc && pc.value === "true" && !pushes) {
            findings.push(finding("low", "hygiene",
              "Checkout explicitly persists credentials, but this job never pushes",
              pc.lineIdx + 1,
              "The token stays in the local git config for later steps to read, with no benefit — nothing here pushes.",
              "Set `persist-credentials: false` (done in the hardened copy)."));
          } else if (pc && pc.value === "false") {
            fine.push({ line: pc.lineIdx + 1, note: "Checkout uses persist-credentials: false." });
          }
        }
      }
      // Script injection + remote code in run:.
      for (const li of s.runLines) {
        const text = lines[li];
        if (text.trim().startsWith("#")) continue; // shell comment, not code
        INJECTION_RE.lastIndex = 0;
        let m;
        const seenExprs = new Set();
        while ((m = INJECTION_RE.exec(text)) !== null) {
          if (seenExprs.has(m[1])) continue;
          seenExprs.add(m[1]);
          const isSecret = m[1].startsWith("secrets.");
          findings.push(finding(isSecret ? "medium" : "high", "script-injection",
            (isSecret ? "Secret interpolated directly in run: " : "Script injection: ${{ " + m[1] + " }} inside run:"),
            li + 1,
            isSecret
              ? "Secrets spliced into the shell line can leak through process listings, error messages, or a crafted value that breaks out of its quoting."
              : "GitHub substitutes this expression into the shell script before it runs. A pull-request title or branch name containing shell syntax (quotes, $(), backticks) executes as code in your workflow — with your token.",
            "Move it to env: and reference the shell variable (done in the hardened copy). Env values are data, never parsed as script."));
        }
        if (/(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba)?sh\b/.test(text)) {
          findings.push(finding("high", "remote-code",
            "curl | sh — executes remote code sight-unseen",
            li + 1,
            "Whatever the server returns at that moment runs immediately, with your token and secrets in the environment. A compromised or spoofed download is instant code execution, and there is no record of what ran.",
            "Download to a file, verify its SHA-256 against a value you pinned, then run it (skeleton in the hardened copy)."));
        }
      }
    }
    // Hygiene: timeout + concurrency.
    if (!job.timeout && !job.reusableUses) {
      findings.push(finding("low", "hygiene",
        "Job \"" + job.id + "\" has no timeout-minutes",
        job.lineIdx + 1,
        "A hung step can burn runner minutes for up to 6 hours (the default job limit) before GitHub kills it.",
        "Add timeout-minutes (the hardened copy adds 20 — raise it if your build legitimately needs longer)."));
    }
    if (jobIsDeploy(job) && !job.concurrency && !parsed.topConcurrency) {
      findings.push(finding("low", "hygiene",
        "Deploy job \"" + job.id + "\" has no concurrency guard",
        job.lineIdx + 1,
        "Two pushes in quick succession can race two deploys; the older, slower one can finish last and overwrite the newer release.",
        "Add a concurrency group with cancel-in-progress: false so deploys queue instead of racing (done in the hardened copy)."));
    }
  }

  findings.sort((a, b) =>
    (SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]) ||
    ((CATEGORY_ORDER[a.category] ?? 9) - (CATEGORY_ORDER[b.category] ?? 9)) ||
    (a.line - b.line));
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity]++;
  return {
    findings, fine, counts,
    triggers: parsed.triggers,
    name: parsed.name,
    jobs: parsed.jobs.map((j) => ({ id: j.id, steps: j.steps.length, inferred: inferJobPermissions(j) })),
    reviewManually: parsed.reviewReasons.length > 0,
    reviewReasons: parsed.reviewReasons,
    prtHeadCheckout,
    parsed,
  };
}

function envVarName(expr) {
  if (expr.startsWith("secrets.")) return expr.slice("secrets.".length).replace(/[^\w]/g, "_").toUpperCase();
  let rest = expr.replace(/^github\.event\./, "").replace(/^github\./, "").replace(/^inputs\./, "input_");
  return rest.replace(/[^\w]/g, "_").toUpperCase();
}

function buildPinPlan(parsed) {
  const plan = [];
  const seen = new Set();
  const addUses = (rawUses, lineIdx) => {
    const c = classifyUses(rawUses);
    if (c.kind === "local" || c.pinned) return;
    if (seen.has(c.uses)) return;
    seen.add(c.uses);
    if (c.kind === "docker") {
      plan.push({
        uses: c.uses, line: lineIdx + 1, kind: "docker",
        resolveCommand: "docker buildx imagetools inspect " + c.ref,
        pinnedLine: "uses: docker://<image>@sha256:<paste-digest-here>",
        note: "Pin the image by digest so a repointed tag cannot change what runs.",
      });
      return;
    }
    const ownerRepo = c.ownerRepo || c.uses.split("@")[0];
    const ref = c.ref || "<tag>";
    plan.push({
      uses: c.uses, line: lineIdx + 1, kind: c.kind,
      resolveCommand: "gh api repos/" + ownerRepo + "/commits/" + ref + " --jq .sha",
      pinnedLine: "uses: " + ownerRepo + "@<paste-sha-here> # " + ref,
      note: c.kind === "branch"
        ? "Branch refs float to the newest commit. Resolve the branch tip today, review that commit, then pin it."
        : "Resolves the tag to the commit it points at today. Review that commit before pinning — pinning freezes code, it does not bless it.",
    });
  };
  for (const job of parsed.jobs) {
    if (job.reusableUses) addUses(job.reusableUses.value, job.reusableUses.lineIdx);
    for (const s of job.steps) if (s.uses) addUses(s.uses, s.usesLineIdx);
  }
  return plan;
}

const LOCKFILE_ROUTE = [
  "GitHub's workflow lockfile (the route GitHub now recommends first):",
  "  gh extension install github/gh-actions-lock",
  "  gh actions-lock   # resolves every action — including ones your actions call — into .github/workflows/actions.lock",
  "Commit actions.lock alongside the workflow. The lockfile covers transitive actions that manual SHA pinning misses,",
  "and GitHub can enforce it. SHA pinning (the per-action commands above) remains the right choice when you want",
  "each pin visible in the workflow itself, or for actions the lockfile does not cover. Either way, add the",
  "Dependabot cooldown from the prevention pack so a freshly compromised release is not adopted on day one:",
  "Dependabot updates SHA pins (keeping the version comment) but does not raise vulnerability alerts for",
  "SHA-pinned actions, so the cooldown is your safety margin.",
].join("\n");

function buildSplitFiles(parsed, audit) {
  if (!audit.prtHeadCheckout) return null;
  const baseName = parsed.name || "Workflow";
  const unprivName = baseName + " (unprivileged)";
  const unprivileged = [
    "# Generated by Actions Hardener — the unprivileged half of the split pattern.",
    "# Runs on pull_request with a read-only token: safe to execute PR code here.",
    "name: " + unprivName,
    "on: [pull_request]",
    "permissions: {}",
    "jobs:",
    "  build:",
    "    runs-on: ubuntu-latest",
    "    timeout-minutes: 20",
    "    permissions:",
    "      contents: read",
    "    steps:",
    "      - uses: actions/checkout@<paste-sha-here> # TODO pin (see pin plan)",
    "        with:",
    "          persist-credentials: false",
    "      # TODO: paste your build/test steps here. They run PR code with a",
    "      # read-only token and no secrets — that is what makes this safe.",
    "      - name: Save results for the privileged half",
    "        run: |",
    "          mkdir -p results",
    "          echo \"{\\\"pr\\\": ${{ github.event.pull_request.number }}}\" > results/pr.json",
    "          # TODO: write whatever the privileged half needs (test summary,",
    "          # labels to apply, comment body) into results/ as plain data.",
    "      - uses: actions/upload-artifact@<paste-sha-here> # TODO pin (see pin plan)",
    "        with:",
    "          name: pr-results",
    "          path: results/",
    "",
  ].join("\n");
  const privileged = [
    "# Generated by Actions Hardener — the privileged half of the split pattern.",
    "# Runs in the base repo with a write token. It must NEVER check out or",
    "# execute code from the pull request; it only reads the artifact as data.",
    "name: " + baseName + " (privileged)",
    "on:",
    "  workflow_run:",
    "    workflows: [\"" + unprivName + "\"]",
    "    types: [completed]",
    "permissions: {}",
    "jobs:",
    "  act:",
    "    if: github.event.workflow_run.conclusion == 'success'",
    "    runs-on: ubuntu-latest",
    "    timeout-minutes: 10",
    "    permissions:",
    "      pull-requests: write",
    "    steps:",
    "      - uses: actions/download-artifact@<paste-sha-here> # TODO pin (see pin plan)",
    "        with:",
    "          name: pr-results",
    "          run-id: ${{ github.event.workflow_run.id }}",
    "          github-token: ${{ secrets.GITHUB_TOKEN }}",
    "      # TODO: move your original comment/label logic here. Read files",
    "      # from the artifact as data (JSON/text) — do not run anything from it.",
    "      - name: Comment on the pull request",
    "        env:",
    "          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}",
    "        run: |",
    "          pr=$(jq -r .pr pr.json)",
    "          gh pr comment \"$pr\" --repo \"$GITHUB_REPOSITORY\" --body-file comment.md",
    "",
  ].join("\n");
  return {
    ".github/workflows/pr-unprivileged.yml": unprivileged,
    ".github/workflows/pr-privileged.yml": privileged,
  };
}

function buildPreventionPack() {
  const dependabot = [
    "# Generated by Actions Hardener — keeps pinned actions fresh without",
    "# adopting a release the day it ships. The 7-day cooldown means a",
    "# compromised release has a week to be caught before you take it.",
    "# Note: Dependabot updates SHA pins (keeping the version comment) but",
    "# does not raise vulnerability alerts for SHA-pinned actions.",
    "version: 2",
    "updates:",
    "  - package-ecosystem: \"github-actions\"",
    "    directory: \"/\"",
    "    schedule:",
    "      interval: \"weekly\"",
    "    cooldown:",
    "      default-days: 7",
    "",
  ].join("\n");
  const checklist = [
    "# Turn on enforcement (one-time, ~2 minutes)",
    "",
    "Hardening one workflow helps; enforcement stops the next copy-pasted",
    "workflow from undoing it. In your repository on GitHub:",
    "",
    "1. **Settings → Actions → General → Workflow permissions** — choose",
    "   \"Read repository contents permission\" as the default, so a workflow",
    "   with no permissions block starts read-only.",
    "2. **Settings → Actions → General → Actions permissions** — require",
    "   actions to be pinned to a full-length commit SHA (or maintain an",
    "   allow-list). Runs using unpinned actions then fail instead of",
    "   silently executing movable code.",
    "3. **Adopt the lockfile** for covered workflows:",
    "   `gh extension install github/gh-actions-lock`, run it, and commit",
    "   `.github/workflows/actions.lock`. GitHub ranks the lockfile above",
    "   manual SHA pinning because it also covers actions your actions call.",
    "4. **Commit `.github/dependabot.yml`** from this pack (weekly updates,",
    "   7-day cooldown) so pins stay fresh without adopting day-one releases.",
    "5. **For org-wide policy and CI enforcement**, run zizmor or pinact in",
    "   CI — Actions Hardener covers the one-time harden-and-commit pass for",
    "   a solo repo, not continuous enforcement.",
    "",
  ].join("\n");
  return {
    ".github/dependabot.yml": dependabot,
    "HARDENING-CHECKLIST.md": checklist,
  };
}

function hardenWorkflow(text) {
  const audit = auditWorkflow(text);
  const parsed = audit.parsed;
  const lines = parsed.lines;
  const changes = [];
  const pinPlan = buildPinPlan(parsed);
  const splitFiles = buildSplitFiles(parsed, audit);

  if (audit.reviewManually) {
    const banner = [
      "# Actions Hardener: this workflow uses " + audit.reviewReasons.join(" and ") + ",",
      "# which the line-based hardener cannot rewrite safely. The audit findings",
      "# still apply; apply the fixes by hand and re-run to verify.",
      "",
    ];
    return {
      hardened: banner.join("\n") + text,
      changes: ["Left untouched for manual review (" + audit.reviewReasons.join(", ") + ")."],
      pinPlan, splitFiles, audit,
    };
  }

  const replacements = new Map(); // lineIdx -> string | null (delete)
  const insertBefore = new Map(); // lineIdx -> [lines]
  const insertAfter = new Map();
  const push = (map, idx, newLines) => {
    if (!map.has(idx)) map.set(idx, []);
    map.get(idx).push(...newLines);
  };
  const pad = (n) => " ".repeat(n);

  // Header + dangerous-trigger banner.
  const header = [
    "# Hardened by Actions Hardener (100% local). Review the inferred",
    "# permissions and pin TODOs before merging.",
  ];
  if (audit.prtHeadCheckout) {
    header.push(
      "#",
      "# WARNING: this workflow still uses pull_request_target with a PR-head",
      "# checkout. Permissions below shrink the blast radius, but the safe fix",
      "# is the split pattern — commit the generated pr-unprivileged.yml and",
      "# pr-privileged.yml instead of this file.");
  }
  push(insertBefore, 0, header);

  // Top-level permissions.
  const top = parsed.topPermissions;
  const needsConcurrency = parsed.jobs.some((j) => jobIsDeploy(j)) && !parsed.topConcurrency &&
    !parsed.jobs.some((j) => j.concurrency);
  const concurrencyLines = needsConcurrency ? [
    "# Queue deploys instead of letting two runs race.",
    "concurrency:",
    "  group: ${{ github.workflow }}-${{ github.ref }}",
    "  cancel-in-progress: false",
  ] : [];
  if (!top) {
    push(insertBefore, parsed.jobsLineIdx, [
      "# Start from no permissions; each job below gets only what its steps need.",
      "permissions: {}",
      ...concurrencyLines,
      "",
    ]);
    changes.push("Added top-level `permissions: {}` (was: permissive default).");
  } else if (top.kind === "write-all" || top.kind === "read-all" ||
             (top.kind === "block" && Object.values(top.grants).includes("write"))) {
    replacements.set(top.lineIdx, [
      "# Was: " + (top.kind === "block" ? "top-level write grants for every job" : "permissions: " + top.kind) +
        " — moved to per-job grants below.",
      "permissions: {}",
      ...concurrencyLines,
    ].join("\n"));
    for (let i = top.lineIdx + 1; i <= top.endIdx; i++) replacements.set(i, null);
    changes.push("Replaced top-level " + top.kind + " permissions with `permissions: {}` + per-job grants.");
  } else if (needsConcurrency) {
    push(insertAfter, top.endIdx, concurrencyLines);
  }
  if (needsConcurrency) changes.push("Added a concurrency group so deploys queue instead of racing.");

  // Per-job transforms.
  for (const job of parsed.jobs) {
    const inferred = inferJobPermissions(job);
    const grantLines = Object.entries(inferred.grants).map(([k, v]) => pad(job.keyIndent + 2) + k + ": " + v);
    const anchor = job.runsOnLineIdx !== null ? job.runsOnLineIdx : job.lineIdx;
    if (!job.permissions) {
      push(insertAfter, anchor, [
        pad(job.keyIndent) + "# Inferred from this job's steps — review before merging.",
        pad(job.keyIndent) + "permissions:",
        ...grantLines,
      ]);
      changes.push("Job \"" + job.id + "\": added inferred permissions (" +
        Object.entries(inferred.grants).map(([k, v]) => k + ": " + v).join(", ") + ").");
    } else if (job.permissions.kind === "write-all") {
      replacements.set(job.permissions.lineIdx, [
        pad(job.keyIndent) + "# Was: write-all — narrowed to what this job's steps use.",
        pad(job.keyIndent) + "permissions:",
        ...grantLines,
      ].join("\n"));
      changes.push("Job \"" + job.id + "\": replaced write-all with inferred grants.");
    } else if (job.permissions.kind === "block") {
      const excessive = Object.entries(job.permissions.grants)
        .filter(([scope, level]) => level === "write" && inferred.grants[scope] !== "write")
        .map(([scope]) => scope);
      if (excessive.length) {
        replacements.set(job.permissions.lineIdx, [
          pad(job.keyIndent) + "# Removed unused write: " + excessive.join(", ") + " (no step needs it; re-add if a step 403s).",
          pad(job.keyIndent) + "permissions:",
          ...grantLines,
        ].join("\n"));
        for (let i = job.permissions.lineIdx + 1; i <= job.permissions.endIdx; i++) replacements.set(i, null);
        changes.push("Job \"" + job.id + "\": dropped unused write grants (" + excessive.join(", ") + ").");
      }
    }
    if (!job.timeout && !job.reusableUses) {
      push(insertAfter, anchor, [pad(job.keyIndent) + "timeout-minutes: 20"]);
      changes.push("Job \"" + job.id + "\": added timeout-minutes: 20.");
    }
    if (job.reusableUses) {
      const c = classifyUses(job.reusableUses.value);
      if (!c.pinned && c.kind !== "local") {
        push(insertBefore, job.reusableUses.lineIdx, [
          pad(job.keyIndent) + "# TODO pin: gh api repos/" + (c.ownerRepo || "") + "/commits/" + (c.ref || "<tag>") + " --jq .sha",
        ]);
      }
    }

    const pushes = jobPushes(job);
    for (const s of job.steps) {
      // Pin TODOs.
      if (s.uses) {
        const c = classifyUses(s.uses);
        if (!c.pinned && c.kind !== "local" && c.kind !== "docker") {
          push(insertBefore, s.usesLineIdx, [
            pad(s.indent) + "# TODO pin: gh api repos/" + (c.ownerRepo || "") + "/commits/" + (c.ref || "<tag>") +
              " --jq .sha  →  uses: " + (c.ownerRepo || "") + "@<paste-sha-here> # " + (c.ref || ""),
          ]);
        } else if (c.kind === "docker" && !c.pinned) {
          push(insertBefore, s.usesLineIdx, [
            pad(s.indent) + "# TODO pin by digest: docker buildx imagetools inspect " + c.ref,
          ]);
        }
        // persist-credentials.
        if ((s.uses || "").toLowerCase().startsWith("actions/checkout") && !pushes) {
          const pc = s.withKeys["persist-credentials"];
          if (!pc) {
            if (s.withLineIdx !== null) {
              push(insertAfter, s.withLineIdx, [pad(s.keyIndent + 2) + "persist-credentials: false"]);
            } else {
              push(insertAfter, s.usesLineIdx, [
                pad(s.keyIndent) + "with:",
                pad(s.keyIndent + 2) + "persist-credentials: false",
              ]);
            }
            changes.push("Job \"" + job.id + "\": checkout now uses persist-credentials: false.");
          } else if (pc.value === "true") {
            replacements.set(pc.lineIdx, pad(s.keyIndent + 2) + "persist-credentials: false # was true; this job never pushes");
            changes.push("Job \"" + job.id + "\": flipped persist-credentials to false.");
          }
        }
      }
      // Script injection → env:.
      const envAdds = new Map(); // varName -> expr
      for (const li of s.runLines) {
        const original = lines[li];
        INJECTION_RE.lastIndex = 0;
        if (!INJECTION_RE.test(original)) continue;
        INJECTION_RE.lastIndex = 0;
        let replaced = original.replace(INJECTION_RE, (whole, expr) => {
          const name = envVarName(expr);
          envAdds.set(name, expr);
          return "$" + name;
        });
        // An inline `run: echo "PR: $TITLE"` is invalid YAML — a plain
        // scalar cannot contain ": ". Quote the value when the rewrite
        // would introduce that (the ${{ }} flow mapping masked it before).
        if (li === s.runKeyLineIdx) {
          const m = replaced.match(/^(\s*(?:-\s*)?run:\s+)(.+)$/);
          if (m && /: | #/.test(m[2]) && !/^["']/.test(m[2])) {
            replaced = m[1] + "'" + m[2].replace(/'/g, "''") + "'";
          }
        }
        replacements.set(li, replaced);
      }
      if (envAdds.size) {
        const envLines = [...envAdds.entries()].map(([name, expr]) =>
          pad(s.keyIndent + 2) + name + ": ${{ " + expr + " }}");
        if (s.envLineIdx !== null) {
          push(insertAfter, s.envLineIdx, envLines);
        } else {
          const afterIdx = s.runLines.length ? s.runLines[s.runLines.length - 1] : s.runKeyLineIdx;
          push(insertAfter, afterIdx, [pad(s.keyIndent) + "env:", ...envLines]);
        }
        changes.push("Job \"" + job.id + "\": moved " + [...envAdds.keys()].join(", ") + " from run: into env: (script-injection fix).");
      }
      // curl | sh → download-then-verify.
      for (const li of s.runLines) {
        const text = lines[li];
        if (text.trim().startsWith("#")) continue;
        if (replacements.has(li)) continue;
        const m = text.match(/(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba)?sh\b/);
        if (!m) continue;
        const urlM = text.match(/https?:\/\/[^\s"']+/);
        if (urlM) {
          const tool = m[1];
          const fetch = tool === "curl" ? "curl -fsSL " + urlM[0] + " -o /tmp/install.sh" : "wget -qO /tmp/install.sh " + urlM[0];
          const shellLines = [
            "# Was: " + tool + " | sh — download, verify, then run. Pin the real checksum:",
            fetch,
            "echo \"<paste-sha256-here>  /tmp/install.sh\" | sha256sum -c -",
            "sh /tmp/install.sh",
          ];
          if (li === s.runKeyLineIdx) {
            // Inline `- run: curl … | sh` becomes a block scalar so the
            // multi-line replacement stays inside the step.
            const prefix = text.match(/^(\s*(?:-\s*)?run:)/)[1];
            const ind = pad(s.keyIndent + 2);
            replacements.set(li, [prefix + " |", ...shellLines.map((l) => ind + l)].join("\n"));
          } else {
            const ind = pad(indentOf(text));
            replacements.set(li, shellLines.map((l) => ind + l).join("\n"));
          }
          changes.push("Job \"" + job.id + "\": rewrote " + tool + " | sh into download-then-verify.");
        } else {
          push(insertBefore, li, [pad(indentOf(text)) + "# TODO: replace this pipe-to-shell with download + checksum verify (URL not auto-detected)."]);
        }
      }
    }
  }

  if (pinPlan.length) {
    changes.push("Left " + pinPlan.length + " unpinned action(s) as-is with TODO pin comments — Actions Hardener never invents a SHA; run the commands in the pin plan (or adopt the lockfile) to finish pinning.");
  }
  if (splitFiles) changes.push("Generated the split-pattern replacement (pr-unprivileged.yml + pr-privileged.yml) for the pull_request_target pattern.");

  const out = [];
  for (let i = 0; i < lines.length; i++) {
    if (insertBefore.has(i)) out.push(...insertBefore.get(i));
    if (replacements.has(i)) {
      const r = replacements.get(i);
      if (r !== null) out.push(r);
    } else {
      out.push(lines[i]);
    }
    if (insertAfter.has(i)) out.push(...insertAfter.get(i));
  }
  return { hardened: out.join("\n"), changes, pinPlan, splitFiles, audit };
}

const ActionsHardenerCore = {
  auditWorkflow,
  hardenWorkflow,
  buildPinPlan,
  buildPreventionPack,
  buildSplitFiles,
  inferJobPermissions,
  classifyUses,
  parseWorkflow,
  LOCKFILE_ROUTE,
  SEVERITY_ORDER,
};
// === ACTIONS HARDENER CORE END ===

export { ActionsHardenerCore };

// ---------------- CLI (Node only; not embedded in the browser demo) ----------------
import { readFileSync, writeFileSync, mkdirSync, statSync, readdirSync } from "node:fs";
import { join, basename, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

function collectWorkflows(path, acc) {
  const st = statSync(path);
  if (st.isDirectory()) {
    for (const name of readdirSync(path).sort()) {
      if (name === "node_modules" || name === ".git") continue;
      collectWorkflows(join(path, name), acc);
    }
  } else if (/\.ya?ml$/i.test(path)) {
    acc.push(path);
  }
}

function printReport(file, audit, hardened) {
  const c = audit.counts;
  console.log("\n=== " + file + " ===");
  console.log("Triggers: " + (audit.triggers.join(", ") || "(none parsed)") +
    " · Jobs: " + audit.jobs.map((j) => j.id).join(", "));
  console.log("Findings: " + c.critical + " critical, " + c.high + " high, " + c.medium + " medium, " + c.low + " low.");
  audit.findings.forEach((f, i) => {
    console.log("\n" + (i + 1) + ". [" + f.severity.toUpperCase() + "] " + f.title + "  (line " + f.line + ")");
    console.log("   What an attacker gets: " + f.attackerGets);
    console.log("   Fix: " + f.fix);
  });
  if (audit.fine.length) {
    console.log("\nChecked and fine (" + audit.fine.length + "):");
    for (const f of audit.fine) console.log("  - line " + f.line + ": " + f.note);
  }
  if (hardened.changes.length) {
    console.log("\nHardened copy changes:");
    for (const ch of hardened.changes) console.log("  - " + ch);
  }
  if (hardened.pinPlan.length) {
    console.log("\nPin plan (Actions Hardener never invents a SHA — run these):");
    for (const p of hardened.pinPlan) {
      console.log("  - " + p.uses + " (line " + p.line + ")");
      console.log("      " + p.resolveCommand);
      console.log("      " + p.pinnedLine);
    }
    console.log("\n" + LOCKFILE_ROUTE);
  }
}

function main(argv) {
  const paths = [];
  let json = false;
  let write = false;
  let outDir = null;
  let packDir = null;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--json") json = true;
    else if (a === "--write") write = true;
    else if (a === "--out") { outDir = argv[++i]; write = true; }
    else if (a === "--pack") packDir = argv[++i];
    else if (a === "--help" || a === "-h") {
      console.log("Usage: node actions-hardener.mjs <workflow.yml|dir...> [--json] [--write] [--out <dir>] [--pack <dir>]");
      console.log("Audits GitHub Actions workflows and writes hardened copies. Exit 1 when a critical/high finding exists.");
      return 0;
    } else if (a.startsWith("--")) {
      console.error("Unknown option: " + a);
      return 2;
    } else paths.push(a);
  }
  if (!paths.length) {
    console.error("Usage: node actions-hardener.mjs <workflow.yml|dir...> [--json] [--write] [--out <dir>] [--pack <dir>]");
    return 2;
  }
  const files = [];
  for (const p of paths) {
    try { collectWorkflows(resolve(p), files); }
    catch { console.error("Cannot read: " + p); return 2; }
  }
  if (!files.length) { console.error("No .yml/.yaml workflow files found."); return 2; }

  const results = [];
  let worst = 0;
  for (const file of files) {
    const text = readFileSync(file, "utf8");
    const hardened = hardenWorkflow(text);
    const audit = hardened.audit;
    results.push({ file, audit, hardened });
    if (audit.counts.critical + audit.counts.high > 0) worst = 1;
    if (write) {
      const dir = outDir ? resolve(outDir) : dirname(file);
      mkdirSync(dir, { recursive: true });
      const name = basename(file).replace(/\.ya?ml$/i, "") + ".hardened.yml";
      writeFileSync(join(dir, name), hardened.hardened.endsWith("\n") ? hardened.hardened : hardened.hardened + "\n");
      if (hardened.splitFiles) {
        for (const [rel, content] of Object.entries(hardened.splitFiles)) {
          const dest = join(dir, basename(rel));
          writeFileSync(dest, content);
        }
      }
      if (!json) console.log("Wrote hardened copy: " + join(dir, name));
    }
  }
  if (packDir) {
    const pack = buildPreventionPack();
    for (const [rel, content] of Object.entries(pack)) {
      const dest = join(resolve(packDir), rel);
      mkdirSync(dirname(dest), { recursive: true });
      writeFileSync(dest, content);
    }
    if (!json) console.log("Wrote prevention pack to " + resolve(packDir));
  }
  if (json) {
    console.log(JSON.stringify(results.map(({ file, audit, hardened }) => ({
      file,
      counts: audit.counts,
      findings: audit.findings,
      fine: audit.fine,
      changes: hardened.changes,
      pinPlan: hardened.pinPlan,
      splitFiles: hardened.splitFiles ? Object.keys(hardened.splitFiles) : null,
      reviewManually: audit.reviewManually,
    })), null, 2));
  } else {
    for (const { file, audit, hardened } of results) printReport(file, audit, hardened);
    console.log("\n100% local: nothing was uploaded, and no SHA was invented — pin commands resolve the real commits.");
  }
  return worst;
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) process.exit(main(process.argv.slice(2)));
