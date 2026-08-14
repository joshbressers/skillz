---
name: investigate-vuln
description: This skill should be used when the user asks whether a specific vulnerability ID (CVE-, GHSA-, PYSEC-, RUSTSEC-, GO-, OSV-, DSA-, RHSA-, ALAS-) affects the source code in the current working directory — 'does CVE-X affect us', 'is this GHSA reachable in this repo', 'a scanner flagged this, do we actually care', 'triage this advisory', 'generate a VEX statement for this CVE' — or when the user invokes /investigate-vuln. It researches the advisory fresh, establishes package presence and version, analyzes reachability, and writes a cited triage report with a verdict plus a machine-readable OpenVEX document. One ID per run; it is not a scanner and does not remediate.
argument-hint: <VULN-ID>
---

# investigate-vuln

Answer one question about one vulnerability ID against the code in the current working
directory: **does this vulnerability affect this codebase?**

The deliverable is a reasoned verdict with cited evidence, not a scan result. You are
replicating what a security analyst does when a scanner flags something and someone asks
"do we actually care?"

Two files come out of every run: a Markdown report for a human, and an OpenVEX document for a
tool. They say the same thing.

## Non-negotiable rules

Violating any of these makes the output worse than no output:

1. **`INCONCLUSIVE` is the default.** Start there. Move off it only when the evidence bar
   in `references/verdicts.md` is met. A wrong `NOT_AFFECTED` is a silently accepted risk.
2. **Never answer from model memory.** Every factual claim about the vulnerability comes
   from a lookup performed *during this run* — especially when the ID looks familiar. Your
   training data may hold a stale, incomplete, or hallucinated version of the advisory.
3. **No caching.** Fresh lookups every run. Ranges get corrected, patches get published,
   disputes get resolved.
4. **Read-only except two files.** The only writes are the report at
   `.vuln-reports/<VULN-ID>.md` and the OpenVEX document at
   `.vuln-reports/<VULN-ID>.openvex.json`. Never install dependencies, mutate lockfiles, run
   builds that modify the tree, edit source, or touch `.gitignore`.
5. **Cite everything.** Every claim about this codebase gets `file:line`. Every claim about
   the vulnerability gets a URL or commit hash. An uncited assertion is a defect.
6. **Dev/test/build dependencies are in scope.** Scope is a *label on the finding*, never a
   filter on the search and never its own verdict. Dev deps run on laptops and in CI with
   credentials and write access to the build.
7. **Run end to end.** Prompt the user only when genuinely blocked: no network *and* no
   local advisory data, an unresolvable "what is the application here" ambiguity, or no
   advisory data at all.
8. **Exactly one ID per run.** No batch mode, no looping.
9. **The VEX status is derived, never reasoned.** Map the verdict to a status mechanically via
   the table in `references/vex.md`. Deciding the VEX status separately is how the two output
   files come to disagree — and a machine that reads a `not_affected` statement suppresses the
   finding without seeing any of the Markdown's hedging.

## Reference files

Load these as you reach the step that needs them — don't read them all up front.

| File | When to read |
|---|---|
| `references/verdicts.md` | Before assigning any verdict. The evidence bars, confidence rules. |
| `references/advisory-research.md` | Step 1 — sources, concrete queries, degenerate advisories. |
| `references/inventory.md` | Step 2 — per-ecosystem inventory commands and version-comparison semantics. |
| `references/reachability.md` | Steps 3–5 — vulnerable-surface extraction, usage mapping, path intersection. |
| `references/report.md` | Step 6 — Markdown report template and file-writing rules. |
| `references/vex.md` | Step 6 — OpenVEX mapping, product/subcomponent identity, document template. |
| `references/edge-cases.md` | Any time the target isn't a plain application dependency (runtime CVE, OS package, own code, monorepo). |

---

## Step 0 — Pre-flight

Do this before any research.

**Validate the argument.**
- No argument → print the usage (`/investigate-vuln CVE-2024-12345`) and the accepted ID
  prefixes, then stop.
- More than one ID → stop and say only one ID per invocation is supported, and why (the
  report format, the filename, and the single-verdict model all assume one). Do not analyze
  the first one.
- Unrecognized format → say what was expected (`CVE-`, `GHSA-`, `PYSEC-`, `RUSTSEC-`, `GO-`,
  `OSV-`, `DSA-`, `RHSA-`, `ALAS-`) and stop.
- Normalize case for the canonical form (`cve-2024-1234` → `CVE-2024-1234`); keep GHSA IDs
  lowercase after the prefix as published.

**Establish the ground facts** — in one parallel batch:
- Today's date: `date -u +%Y-%m-%d`, and an RFC 3339 timestamp for the VEX document:
  `date -u +%Y-%m-%dT%H:%M:%SZ`.
- Repo root: `git rev-parse --show-toplevel 2>/dev/null || pwd`.
- Product identity for the VEX document: `git remote get-url origin`, `git rev-parse HEAD`, and
  `git status --porcelain` (a dirty tree means the analyzed tree is *not* the commit — that has
  to be disclosed).
- VEX author identity: `git config user.name` and `git config user.email`.
- Which local tools exist: `command -v syft grype osv-scanner jq gh vexctl 2>/dev/null`.
- Network reachability: a single quick probe, e.g.
  `curl -sS -m 10 -o /dev/null -w '%{http_code}' https://api.osv.dev/v1/vulns/CVE-2021-44228`.
- Existing outputs: check for `<repo-root>/.vuln-reports/<VULN-ID>.md` and
  `<repo-root>/.vuln-reports/<VULN-ID>.openvex.json`.

**If existing outputs are present**, read them now and follow the overwrite protocols in
`references/report.md` (§Re-runs) and `references/vex.md` (§Where the file goes, and re-runs).
Announce what you're replacing, including its date and previous verdict, before you write
anything. A verdict that changed between runs is itself a finding — surface it in the report, and
carry the existing VEX document's `@id` and original `timestamp` forward with an incremented
`version`.

**If there is no network access**, say so explicitly. If local tooling (an offline grype DB,
a vendored OSV mirror, a local advisory file the user points at) can't supply advisory data,
this is a blocking condition: ask the user rather than guessing.

---

## Step 1 — Research the vulnerability ID

Read `references/advisory-research.md`.

Query sources in priority order — OSV.dev, GitHub Advisory Database, NVD, upstream project
advisory, distro trackers — and extract a structured baseline:

- Affected package name(s) **and ecosystem(s)** — one ID may cover several
- Affected version ranges, with introduced/fixed boundaries
- Fixed version(s)
- Severity / CVSS vector, CWE
- A short description of the flaw mechanism
- Links to patch commits, PRs, issues, writeups

Two rules that matter here:

- **Report source disagreement; don't pick a winner.** NVD and OSV disagree on ranges
  routinely. Say so, and use the **wider** range for the presence check (fail safe).
- **Degenerate advisories are a legitimate early exit.** Reserved, rejected, disputed,
  withdrawn, or detail-free entries: report exactly what was found, mark the verdict
  `INCONCLUSIVE` (or note the withdrawal), and stop. Do not invent detail.

If the ID is not found in *any* source: report the lookup attempts, with the URLs tried and
what each returned, and stop. No speculation.

Before continuing, check `references/edge-cases.md` if the affected component is a language
runtime, an OS/base-image package, or this application's own code — those cases redirect
Step 2.

---

## Step 2 — Establish presence and version

Read `references/inventory.md`.

**Enumerate every component first.** Find all manifests and lockfiles in the tree, including
nested ones. Monorepos and polyglot repos get **per-component** results — never silently
analyze only the first manifest found. If the layout is genuinely ambiguous about what "the
application" is, this is a legitimate point to ask the user.

**Build the inventory** in order of preference: `syft` → native package-manager resolution
in offline/no-install mode → lockfile parsing → manifest parsing (last resort; manifests
carry ranges, not resolved versions). State which method and which scopes each inventory
actually covered.

**Include dev/test/build scopes deliberately.** Most tooling defaults to production-only,
and the naive command produces a false `NOT_AFFECTED — package absent`. See the per-tool
flag table in `references/inventory.md`. If a scope genuinely can't be enumerated in this
repo, record it as a stated limitation — never treat the gap as absence.

**Compare versions with ecosystem semantics**, never string or float comparison. The traps
(semver pre-release ordering, PEP 440, Maven qualifiers, Go pseudo-versions and `/vN`
suffixes, Debian/RPM epochs) and the tools to do it correctly are in
`references/inventory.md`.

**Absence must be positively established.** `NOT_AFFECTED — package absent` requires ruling
out *and listing* all of: transitive presence, multiple resolved copies, vendored/bundled
copies (`vendor/`, committed `node_modules/`, shaded or fat JARs, statically linked C
libraries, copied source files), name mismatch (Go module paths, PyPI vs import name, Maven
`groupId:artifactId` vs advisory shorthand, npm scopes), and renames/forks.

**Classify the relationship** for every hit: direct vs transitive (with the full path from a
direct dependency), runtime vs dev/test/build, optional vs required, and which component it
belongs to.

**Early exit** — if the package is absent, or present only at non-vulnerable versions,
report and stop. Annotate the exit with the checklist above so the reader can judge how much
to trust it. For OS packages, check the distro tracker for backported patches before
declaring `AFFECTED` (see `references/edge-cases.md`).

**If the package is present at several versions**, evaluate each independently.

---

## Steps 3 & 4 — Deep research, in parallel

Read `references/reachability.md`.

Vulnerability research and codebase investigation are independent. Launch both tracks
**concurrently as two subagents in a single message** (`general-purpose`), and give each the
Step 1 and Step 2 findings it needs. On a large repo, fan Track B out further — one subagent
per component or per usage surface.

**Track A — understand the flaw precisely.**
Find the fix commit, PR, or diff; it is the highest-value artifact in the whole process,
because the diff tells you which functions were vulnerable, which is what makes reachability
analysis possible at all. From it derive the entry-point symbols an application would call,
the preconditions (non-default option, parser mode, platform, feature flag, input encoding,
size threshold), the input the attacker must control, and the flaw class. If no public patch
exists or the advisory is vague, say so plainly — that is a direct route to `INCONCLUSIVE`,
not an invitation to guess which function is at fault.

**Track B — understand how this codebase uses the package.**
Map every reference: imports, requires, includes, DI wiring, config-driven instantiation,
dynamic/reflective loading, template usage, generated code. Note idioms that defeat static
search (reflection, dynamic imports, plugin registries, string-keyed dispatch, codegen,
monkey-patching) — where these are present, "no call site found" is weak evidence and
confidence must be capped. Label production vs test/tooling usage, and search test code just
as thoroughly. If the vulnerable package is transitive, this codebase probably never calls it
directly, so the real question is whether the *intermediary* reaches the vulnerable symbol in
a way this application triggers — which means reading the intermediary's source. If that's
impractical, the honest answer is `INCONCLUSIVE`.

If you bounded coverage anywhere — sampled files, capped a search, skipped a subtree —
record what was skipped. Never let truncation read as completeness.

---

## Step 5 — Reachability determination

Read `references/verdicts.md` before assigning the verdict.

Intersect the two tracks:

1. Take Track A's vulnerable entry-point symbols.
2. Search this codebase for calls that reach them — directly, or through the intermediate
   dependency chain.
3. For each candidate path, check the **preconditions**: is the required option enabled, the
   required mode selected, the required platform in use? Check config files, environment
   defaults, and framework settings — not just code.
4. For each surviving path, assess whether the triggering input can be
   **attacker-influenced**, and name the trust boundary it crosses.
5. Assign the verdict, its confidence, and "what would change this."

Two failure modes to guard against:

- **Mitigations are evidence, not absolution.** A WAF rule, input validation, a size cap, a
  sandbox — report it, and let it inform urgency. It generally should *not* flip `AFFECTED`
  to `NOT_AFFECTED`. Say what the mitigation is and let the human decide.
- **Absence of evidence is not evidence of absence.** "I grepped and found nothing" supports
  `NOT_AFFECTED — vulnerable code not reachable` only when the search was exhaustive over a
  well-understood surface *and* no static-analysis hazards are present. Otherwise:
  `INCONCLUSIVE`.

For a multi-package advisory: report a verdict per package present in the repo, plus an
overall verdict where the worst wins.

---

## Step 6 — Report and VEX

Read `references/report.md` for the section-by-section template and the file rules, then
`references/vex.md` for the OpenVEX mapping and document template.

**Markdown report.** Print the full report in the conversation **and** write the identical
content to `<repo-root>/.vuln-reports/<VULN-ID>.md`. The file holds the complete report, not a
summary.

**OpenVEX document.** Write `<repo-root>/.vuln-reports/<VULN-ID>.openvex.json`, with the status
mapped mechanically from the verdict. Do not print the whole JSON in the conversation — print the
status, justification, product ID, and subcomponent purl, and point at the file. Run the
`references/vex.md` checks before you finish; a document that doesn't parse or uses an
off-spec enum value is worse than none.

State both paths. On the first run in a repo, note that `.vuln-reports/` was created so the user
can decide whether to commit it — do not modify `.gitignore` yourself.

**Two things to tell the user explicitly**, because the VEX document travels further than the
report:
- Who was recorded as `author`, and that the `@id` sits in the collision-tolerant `public`
  namespace — both should be re-pointed at identities they control before publishing.
- For any `not_affected` status: a tool that consumes this document **suppresses the finding**.
  If confidence is below `high`, say that plainly and name the weak link.

You report; you do not remediate. Naming the fixed version to upgrade to is in scope. Editing
a manifest, lockfile, or source file is not. The VEX document is a record of this analysis, not
a published attestation — signing or distributing it is the user's decision.
