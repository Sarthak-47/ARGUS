<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Sarthak-47/ARGUS/main/docs/assets/banner-dark.jpg">
  <img src="https://raw.githubusercontent.com/Sarthak-47/ARGUS/main/docs/assets/banner-light.jpg" alt="Argus. See how far an attack gets." width="100%">
</picture>

[![CI](https://github.com/Sarthak-47/ARGUS/actions/workflows/ci.yml/badge.svg)](https://github.com/Sarthak-47/ARGUS/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/Sarthak-47/ARGUS?label=release&color=FF4A1C)](https://github.com/Sarthak-47/ARGUS/releases/latest)
[![PyPI](https://img.shields.io/pypi/v/argus-panoptes?color=FF4A1C)](https://pypi.org/project/argus-panoptes/)
[![License: MIT](https://img.shields.io/badge/License-MIT-FF4A1C.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-FF4A1C.svg)](https://www.python.org)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-FF4A1C.svg)](CONTRIBUTING.md)

**[View the website →](https://sarthak-47.github.io/ARGUS/)**

</div>

---

**Argus** is an AI-powered security audit agent for developers. Named after **Argus Panoptes** —
the hundred-eyed giant of Greek myth who never slept and saw everything.

Static scanners tell you what *looks* wrong. Argus **proves** it: it reads your code, then spins
your app up and actually attacks it — dumping data via SQLi, forging admin JWTs, reaching cloud
metadata via SSRF — and explains every finding in plain English, tailored to your codebase.

**Built for the AI-agent era, not just the AI-code era:** shipping an MCP server or an in-app
chatbot? Argus tests those too — `MCPSecurityAgent` catches tool poisoning and dangerous
unauthenticated capabilities in exposed MCP servers, and `PromptInjectionAgent` fires a canary
token at your app's own AI features to prove whether untrusted input can override system
instructions. Same swarm, same PoC-or-it-didn't-happen standard.

<details>
<summary><b>Table of contents</b></summary>

- [See it in 30 seconds](#-see-it-in-30-seconds)
- [How it works](#how-it-works--two-phases)
- [Install & use](#install--use)
- [Works on any machine — local or BYOK](#works-on-any-machine--local-or-byok)
- [Put it in CI](#put-it-in-ci)
- [Send findings to DefectDojo or Jira](#send-findings-to-defectdojo-or-jira)
- [Attack behind a login](#attack-behind-a-login-authenticated-scanning)
- [Show it off — the badge](#show-it-off--the-scanned-by-argus-badge)
- [Run it from your editor (MCP)](#run-it-from-your-editor-mcp-server)
- [Catch it before it commits](#catch-it-before-it-commits-pre-commit-hook)
- [Auto-fix pull requests](#auto-fix-pull-requests)
- [Desktop GUI](#desktop-gui)
- [Why Argus](#why-argus)
- [Status](#status)
- [Proof, not vibes — the benchmark suite](#proof-not-vibes--the-benchmark-suite)
- [Roadmap](#roadmap)
- [Contributing](#contributing)

</details>

## ⚡ See it in 30 seconds

```bash
pip install argus-panoptes        # or: pipx install argus-panoptes
argus demo
```

`argus demo` scans and attacks a **bundled, intentionally-vulnerable app** (nothing external is
touched) so you can watch the full flow immediately:

```
◈ ARGUS — STATIC SCAN
Risk Score 98/100  [CRITICAL]
  ■ HIGH   SQL injection · command injection · unsafe yaml.load

◈ ARGUS — ATTACK AGENT
  [INJECTOR:SQLI-ERROR]         ✓ SQL injection (error-based)
  [AUTHBREAKER:JWT-WEAK-SECRET] ✓ JWT signed with a weak secret
  [XSSHUNTER:REFLECTED]         ✓ Reflected XSS
  [SSRFPROBER:CALLBACK]         ✓ Server-Side Request Forgery (blind)
  [IDORHUNTER]                  ✓ Insecure Direct Object Reference
  [FILEATTACKER:TRAVERSAL]      ✓ Path traversal (arbitrary file read)
```

## How it works — two phases

| Phase | What it does |
|---|---|
| **1 · Static Analysis** | Reads the codebase without running it: built-in rules, dependency CVEs (`npm/pip audit`), known-malware packages and names missing from the registry, GitHub Actions workflows, Supabase and Firebase access rules, API routes with no login or ownership check, editor and AI-assistant config that runs code on open, pickled model files, license policy, secret detection (regex + Shannon entropy + git history), then an LLM layer that validates, explains and re-rates each finding for *your* code. |
| **2 · Attack Agent** | Points a swarm of **21 specialised agents** at the running app — orchestrated in a loop, with an out-of-band callback server to confirm *blind* vulnerabilities, and every confirmed finding carries a runnable proof-of-concept (curl command + real request/response), not just a description. |

### The attack swarm

`ReconBot` · `CrawlerBot` · `Injector` (SQLi/NoSQL/command) · `SSTIProber` (server-side template
injection) · `AuthBreaker` (JWT/session/MFA) ·
`IDORHunter` · `XSSHunter` · `SSRFProber` · `HeaderPoker` (CORS) · `CSRFHunter` · `FileAttacker`
(upload/traversal) · `DataExposure` (excessive data / secrets & PII in API responses) · `Fuzzer` ·
`RaceCondition` · `GraphQLAgent` · `WebSocketAgent` ·
`MCPSecurityAgent` (exposed MCP servers & AI-infra leaks — incl. tool poisoning,
dangerous-capability tools, and resource/prompt disclosure) · `PromptInjectionAgent` (probes the
app's own chatbot/AI features for prompt injection — sends a unique canary token wrapped in an
instruction-override payload and only reports a finding if that exact token comes back verbatim,
proving untrusted input reached the model without isolation from system instructions) ·
**`BusinessLogicAgent`** — reasons
over the discovered endpoints with an LLM to propose coupon-stacking/negative-quantity/workflow-
bypass abuse, then *executes* it and confirms behaviorally. This targets the gap the rest of the
industry hasn't solved: ~70% of critical web vulnerabilities are business logic flaws, and no
autonomous agent reliably detects them. Auto-enables the moment an LLM provider is configured —
no flag needed — and stays silent otherwise.

Opt-in: **`DomXSSHunter`** — a real headless-browser agent (`--agents domxss`) that catches DOM
XSS in React/Vue/Next apps the HTTP-only agents can't see. Needs `pip install
'argus-panoptes[browser]' && playwright install chromium`.

The same browser dependency also upgrades ReconBot itself: when installed, ReconBot renders the
root page in a real headless browser (no flag needed) and mines both the post-JS DOM and every
XHR/fetch call it fires — the endpoints an Angular/React/Vue SPA's client-side router and API
calls hide from a regex-over-server-HTML crawl. Silently skipped, zero cost, when the `browser`
extra isn't installed.

## Install & use

```bash
pip install argus-panoptes

argus demo                                # zero-setup showcase — see it work in 30s
argus setup                               # first-time wizard (detects GPU, picks an LLM)
argus scan <repo-url|path>                # Phase 1 — static analysis
argus scan <path> --deep                  # + full LLM free-form review of high-risk files
argus scan <path> --taint                 # + LLM taint-tracing: only complete source-to-sink flows
argus scan --targets-file repos.txt       # scan every target in a file, one aggregate summary
argus attack --url http://localhost:3000  # Phase 2 — attack a running app
argus audit <repo-url>                    # Phase 1 + Phase 2 (starts the app in Docker)
argus audit . --url http://localhost:3000 # Phase 1 + Phase 2 against an app you already have running
argus fix <path>                          # generate patches for fixable findings (dry-run)
argus fix <path> --apply                  # write the patches to disk
argus fix <path> --apply --pr             # + commit to a branch, push, and open a GitHub PR
argus fix <path> --finding <id>           # rewrite the lines behind one finding (add --apply to save, --undo to put it back)
argus fix --finding <id> --test           # once it's closed: a test for your project that fails if it comes back (--apply to save)
argus report --format html                # export the last scan (html|json|markdown|sarif|sbom|vex|jira|pdf)
argus history                             # risk-score trend across past scans
argus compare                             # what's new/fixed since the last scan
argus suppress "<finding title>"          # mark a finding ignored — stops it recurring
argus suppressions                        # list what's currently suppressed/under review
argus surface                             # endpoints remembered across attack runs
argus status                              # resolved LLM provider, detected GPU, configured defaults
argus config --ai-limit 2                 # most a paid AI model may cost per run, in dollars (or none)
argus config --show
```

Phase 2 (`attack`/`audit`) asks you to confirm authorization interactively before it sends a single
request — type `yes` to proceed. Scripting it (CI, a non-interactive shell)? Pass
`--yes-i-am-authorized` explicitly; every confirmation, interactive or flagged, is appended to a local
audit log (`~/.argus/authorizations.jsonl`) with who/what target/when. `--max-requests <n>` and
`--rate-limit <req/s>` cap total volume and burst rate respectively — independent safety backstops
against a runaway agent or an overly deep scan hammering a fragile target.

### Run in Docker (bundles Semgrep + auditors)

```bash
docker build -t argus .
docker run --rm -v "$PWD:/src" argus scan /src --no-llm
```

## Works on any machine — local or BYOK

Argus needs no hosted service. Pick a **local model** (Ollama — private, offline) or **bring your
own key** for Groq / Gemini / Claude / OpenRouter. On `argus setup` it detects your GPU and
recommends a model that fits your VRAM. **With no LLM configured it still runs the full
deterministic scan** (rules + dependency audit + secret detection).

## Put it in CI

Add Argus to any repo and publish findings to GitHub's **Security tab**:

```yaml
jobs:
  argus:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # lets the SARIF upload reach the Security tab
    steps:
      - uses: actions/checkout@v4
      - uses: Sarthak-47/ARGUS@main
        id: argus
        with:
          target: "."
          fail-on: "critical"      # fail the build on critical findings
      - uses: github/codeql-action/upload-sarif@v4
        if: always()               # upload even when fail-on failed the job
        with:
          sarif_file: ${{ steps.argus.outputs.sarif-file }}
```

`argus scan --format sarif` and `argus scan --fail-on high` also work standalone in any pipeline.
For finer control than a single severity threshold, drop a `.argus-policy.toml` at your repo root
(or pass `--policy <file>`) to fail/warn/ignore per category, detector, or confirmed status — e.g.
fail on any confirmed SQLi but only warn on missing headers. See
[`.argus-policy.example.toml`](.argus-policy.example.toml). And `argus scan --diff-base main` (or
the Action's `diff-base` input) reports only findings in files the PR changed, so a pre-existing
backlog doesn't fail the build.

Adopting Argus on a repo that already has a backlog? Snapshot it once with `argus scan --write-baseline
.argus-baseline.json`, commit that file, then scan with `--baseline .argus-baseline.json` — every
finding that existed at adoption is treated as accepted and only genuinely new ones are reported and
gated on (survives line-number shifts, needs no git — unlike `--diff-base`).

Want findings inline on the PR itself, not just in the Security tab? Add `pr-comments: "true"` (needs
`permissions: pull-requests: write` on the job) and Argus posts each new finding as a review comment
right on the changed line — idempotent, so re-runs on the same commit don't double-post. A no-op
outside a `pull_request` event, so it's safe to leave on unconditionally.

## Send findings to DefectDojo or Jira

- **DefectDojo**: no new format needed — `argus scan --format sarif` (already
  built for GitHub code scanning) is DefectDojo-compatible as-is via its
  built-in **SARIF** import type.
- **Jira**: `argus report --format jira` writes `jira-import.csv`, ready for
  Jira's built-in CSV importer (*Project settings → External System Import →
  CSV*) — one issue per finding (Summary, Description with evidence/fix/CWE/
  compliance, Priority mapped from severity, Labels). No Jira API or
  credentials needed; it's a manual upload.
- **VEX**: `argus report --format vex` writes `vex.cdx.json`, a CycloneDX 1.5
  VEX document — a per-CVE exploitability statement (`exploitable` /
  `not_affected`) for every dependency finding, driven by the same
  reachability analysis that already downgrades unimported packages: a
  vulnerable package never imported in your first-party code is
  `not_affected` (`code_not_reachable`), consumable by any VEX-aware scanner
  or supply-chain dashboard alongside the plain SBOM (`--format sbom`).

## Attack behind a login (authenticated scanning)

Most real apps hide their interesting surface behind a login, so an
unauthenticated scan only sees the doormat. Give Argus a session and the whole
21-agent swarm — including ReconBot's crawl — acts as the logged-in user:

```bash
argus attack --url http://localhost:3000 --auth .argus-auth.toml
```

A `.argus-auth.toml` (auto-discovered in the working directory, or passed with
`--auth`) supports a **bearer token**, arbitrary **headers**, session
**cookies**, **HTTP basic**, a **form login** (reuses the session cookie it sets,
or extracts a token from the JSON response), and **OAuth2 client-credentials**.
The form login is **CSRF-aware** too — many real login forms (DVWA's included)
embed a rotating hidden token that must be echoed back; set `csrf_field` and
Argus scrapes it from the login page first. See
[`.argus-auth.example.toml`](.argus-auth.example.toml). Credentials are never
echoed into a captured proof-of-concept. (Keep `.argus-auth.toml` out of git.)

Add a **second identity** with `--auth-b <file>` (ideally a low-privilege account)
and Argus tests **broken object- and function-level authorization** (BOLA/BFLA —
the #1 API risk): it flags any endpoint that rejects anonymous access but that a
*different* authenticated user, or an ordinary user hitting an admin route, can
still reach. Only that "protected-from-anonymous yet reachable-cross-user"
pattern is reported, so public endpoints don't cause false positives.

### Feed it your API spec

Modern APIs are stateful and spec-defined — a link-following crawler misses most
of the surface. Hand Argus the spec and it seeds every declared endpoint directly:

```bash
argus attack --url http://localhost:3000 --api-spec openapi.yaml
```

Accepts **OpenAPI 3.x**, **Swagger 2.0**, **Postman v2** collections, and a
**GraphQL introspection** dump — as a file or URL. Spec paths are resolved against
your target's URL, so a spec written for production still points at localhost.

No flag? ReconBot also **auto-discovers** a spec on its own — it probes the usual
paths (`/openapi.json`, `/swagger.json`, `/.well-known/openapi.json`, …) and
seeds anything it finds, so an API-only target with no crawlable HTML still gets
its full surface tested.

## Show it off — the "Scanned by Argus" badge

Running Argus on your repo? Let people know — drop this in your own README:

```markdown
[![Scanned by Argus](https://img.shields.io/badge/security-scanned%20by%20Argus-FF4A1C)](https://github.com/Sarthak-47/ARGUS)
```

[![Scanned by Argus](https://img.shields.io/badge/security-scanned%20by%20Argus-FF4A1C)](https://github.com/Sarthak-47/ARGUS)

It's a static badge (Argus has no hosted backend to poll for live status), so it
signals "we run Argus here," not a real-time pass/fail — pair it with the
[GitHub Action](#put-it-in-ci) or the [pre-commit hook](#catch-it-before-it-commits-pre-commit-hook)
below if you want the claim to actually be enforced.

## Run it from your editor (MCP server)

```bash
pip install 'argus-panoptes[mcp]'
argus mcp-server
```

Exposes `argus_scan`, `argus_attack`, `argus_fix` and `argus_check_package` as
MCP tools, so Copilot, Cursor, or Claude Code can run a real security
scan/attack/fix directly instead of you shelling out and pasting results back
in, and can check a package before suggesting or installing it.
`argus_attack` only attacks hosts you list under `[attack] authorized_hosts` in
`~/.argus/config.toml` (your own machine is always allowed). Point your MCP client's config
at the `argus mcp-server` command (stdio transport) the same way you'd add any
other MCP server.

## Check a package before you install it

```bash
argus check flatmap-stream          # npm (default)
argus check requests==2.32.0 -e pypi
```

Reports known malware (OpenSSF's malicious-packages list, via OSV), whether the
name exists on the registry at all (AI assistants sometimes suggest packages
that don't, and attackers register those names), whether it was first published
in the last 30 days, and whether the name is one letter away from a popular
package. Exits 1 for malware or a missing name. Only the name and version are
sent. `ARGUS_OFFLINE=1` turns off every network lookup Argus makes on its own.

## Catch it before it commits (pre-commit hook)

The cheapest way to use Argus is on every commit — block a hardcoded secret or
an obvious vulnerable pattern *before* it ever lands in git history. Add to your
`.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/Sarthak-47/ARGUS
    rev: v1.15.0
    hooks:
      - id: argus            # blocks on HIGH+ findings (use `argus-strict` for MEDIUM+)
```

Then `pre-commit install`. It runs the deterministic passes only (secrets +
built-in rules) — no LLM, no network — so it's fast enough for every commit.
Standalone: `argus precommit` scans your currently-staged files.

## A test that keeps a hole closed

Once a finding is fixed, Argus can add a test to your own suite that fails if the
hole ever comes back. In the app it's **Add a test** on the Code screen, or:

```bash
argus fix --finding <id> --test           # show the test
argus fix --finding <id> --test --apply   # save exactly that test
```

It's written for what your project already uses (pytest, unittest, Vitest, Jest,
Mocha, Node, PHPUnit, JUnit, RSpec or Minitest) and only offered when it would have
failed on the old code and passes on the new. The test runs `argus recheck`, which
repeats one check on one file: it reads the code and attacks nothing. So it needs
Argus installed where your tests run (`pip install argus-panoptes`), and is skipped
where it isn't. A hole that can't be seen by reading the code gets no test.

## Auto-fix pull requests

`argus fix --apply` already writes safe, reverified patches to disk. Add `--pr`
and it goes one step further: commits them to a new branch, pushes it, and opens
a real GitHub pull request with each finding's explanation in the description —
so remediation lands where developers actually work, not in a local diff nobody
sees.

```bash
argus fix <path> --apply --pr
```

This touches real, shared state (a branch and a PR), so it's opt-in and requires
you to already have GitHub authentication set up — Argus never tries to obtain
credentials on your behalf. Either works:

- **`gh` CLI** (recommended): `gh auth login`, then just run the command above.
- **A token**: set `GH_TOKEN` or `GITHUB_TOKEN` in your environment. Create one at
  [github.com/settings/tokens](https://github.com/settings/tokens) → *Generate new
  token (classic)* → scope **`repo`** (or, for a fine-grained token, **Contents:
  Read & write** + **Pull requests: Read & write** on the target repo) → copy it
  once, then `export GH_TOKEN=ghp_...` (or set it in CI as a secret).

Your working tree must be clean before running `--pr` — a pre-existing dirty
state would otherwise get swept into the fix commit, so Argus refuses rather
than guess what's yours and what's the patch.

## Desktop GUI

Your project is drawn as one solid core, cut into the layers it really has: running app, source
code, dependencies, AI models, container, pipeline, and editor and AI setup. Every attack that got
in is a hole drilled through them, as deep as Argus could prove it went.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Sarthak-47/ARGUS/main/docs/assets/app-attack-dark.jpg">
  <img src="https://raw.githubusercontent.com/Sarthak-47/ARGUS/main/docs/assets/app-attack-light.jpg" alt="Live attack: 21 agents boring into the running app, one through to the source code" width="100%">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Sarthak-47/ARGUS/main/docs/assets/app-findings-dark.jpg">
  <img src="https://raw.githubusercontent.com/Sarthak-47/ARGUS/main/docs/assets/app-findings-light.jpg" alt="Findings: one hole opened up, with the request, the reply and the line that let it in" width="100%">
</picture>

- **Overview**: the whole core, with every hole and every problem found by reading.
- **Live attack**: each agent boring in as it runs, and where it was stopped.
- **Findings**: one hole, layer by layer. What was sent, what came back, and the line behind it.
- **Code**: has your model write a change, shows it to you, saves it when you say so, and can undo it.
- **New scan** and **Settings**.

There are two themes, Vermilion and Night. Both screenshots are real runs against a small broken test
app. Argus ships with no sample data: every screen shows what the engine found, or says there is
nothing yet. Inside the native app it **runs the Python engine directly**; the browser dev build shows
an `argus scan --format json` result placed at `gui/public/report.json`.

```bash
cd gui
npm install
npm run dev              # browser dev server, http://localhost:5173
npm run tauri dev        # native window (needs Rust: https://rustup.rs)
npm run tauri build      # produces a real .exe/.dmg/.AppImage in src-tauri/target/release
```

The native shell is ~9MB and starts in well under a second — a fraction of an Electron equivalent.

## Why Argus

| Tool | Static analysis | Active attack | AI triage | Works with no AI or account | Open source |
|---|---|---|---|---|---|
| Snyk | ✓ | Paid | ✓ | ✗ | ✗ |
| SonarQube | ✓ | ✗ | ✓ | ✓ | Partial |
| Semgrep CE | ✓ | ✗ | ✗ | ✓ | ✓ |
| OWASP ZAP | ✗ | ✓ | Add-on | ✓ | ✓ |
| Strix · Shannon | AI-only | ✓ | ✓ | ✗ | ✓ |
| **Argus** | **✓** | **✓** | **✓** | **✓** | **✓** |

Newer open-source AI pentesters such as Strix and Shannon also pair code reading with live attacks,
and are worth a look. Argus's difference: the fixed checks (rules, secrets, dependencies, SBOM,
Docker config) run with no AI and no account, and when you do want AI it can run on your own
machine through Ollama.

## Status

- ✅ **Phase 1 — Static analysis** (`argus scan`): rules, dependency audit, behavioral supply-chain
  manifest analysis (typosquats, unpinned versions, download-then-execute and obfuscated install
  scripts, env-secret exfiltration, sensitive-path writes), known-malware packages (OSV `MAL-`
  advisories, transitive packages included) and dependency-confusion / made-up names, GitHub
  Actions analysis (template injection, `pull_request_target` + PR checkout, `toJSON(secrets)`,
  unpinned actions), Supabase and Firebase access rules (row security, open policies, exposed
  service key; read from files, never from your database), PHP, Java and Ruby (visitor input followed
  to queries, commands, files and pages), logins and ownership (Express, Next.js, NestJS, tRPC,
  FastAPI, Flask, Django, Laravel, Spring and Rails: read from the code, nothing is attacked), records
  opened without checking they belong to the organisation that was checked (tRPC, Next.js, Express, NestJS, FastAPI, Flask, Django), known
  holes in Composer, Bundler, Maven and Gradle packages, editor and AI-assistant config (folder-open tasks, MCP servers, Claude Code
  hooks and permissions, dev containers), pickled model files scanned without unpickling,
  license allow/deny policy, secret detection, LLM reasoning
  (`--deep` free-form review, `--taint` source-to-sink taint tracing), reports (HTML/JSON/
  Markdown/SARIF/PDF/Jira CSV), CycloneDX SBOM + VEX export, and OWASP ASVS / PCI-DSS tags per
  finding.
- ✅ **Phase 2 — Attack swarm** (`argus attack`): **21 agents** (13 original + MCPSecurityAgent,
  PromptInjectionAgent, BusinessLogicAgent, AuthzTester, SSTIProber, CSRFHunter, DataExposure, and
  the opt-in DomXSSHunter),
  orchestration loop,
  Docker auto-sandboxing when no `--url` is given (Django, Flask, FastAPI, Rails, Node/Express/
  Next/Vite, or a `docker-compose.yml` with a published port — falls back to `--url` otherwise),
  callback server for blind detection,
  **exploit chaining** (compounds confirmed findings into attack paths — e.g. XSS + a
  script-readable session cookie → account takeover, or clickjacking + a missing CSRF token →
  forced state change), deduplicated findings, a persistent
  attack-surface inventory that grows across runs, and a
  reproducible proof-of-concept per confirmed exploit.
- ✅ **`argus fix`**: LLM-generated patches for fixable findings — dry-run preview or `--apply`,
  with a trial run on a private copy first ("Closes the hole", "Still open" or "Not proven") and
  fix-and-reverify (re-scans afterward to confirm each patch actually closed the finding)
  and an AI-assistant regenerate-prompt alongside every diff. Then, if you want it, a test for your
  own suite that fails if the hole comes back (`--test`).
- ✅ **Workflow**: scan history + trend (`argus history`), scan-to-scan diff (`argus compare`),
  finding lifecycle/suppression (`argus suppress`), Slack/Discord webhook notifications.
- ✅ **`argus demo`**: zero-setup showcase against a bundled vulnerable app.
- ✅ **GUI**: six screens (Overview, New scan, Live attack, Findings, Code, Settings) rendering real
  engine data, including captured PoCs and one-finding fixes you can undo.
- ✅ **Desktop shell**: Tauri 2.0 wraps the GUI as a real native app that invokes the Python engine
  directly (real scans, not just dropped-in JSON). `desktop-release.yml` builds Windows/macOS
  (Apple Silicon)/Linux installers on tag; v0.1.0–v1.15.0 published. Ships with no demo
  data — every screen shows real engine output or an honest empty/first-run state.
- ✅ **CI-ready**: SARIF output, `--fail-on`, per-rule policy gating (`.argus-policy.toml`),
  GitHub Action, Docker image, green test suite (730+ tests).
- ✅ **Package verified**: `python -m build` + `twine check` pass; the built wheel installs into
  a clean venv and runs. `release.yml` publishes to PyPI on tag via trusted publishing.

*Semgrep is optional and layered in when available — it has no native Windows build, so Argus's
own rules carry the scan there (use the Docker image for full Semgrep).*

## Proof, not vibes — the benchmark suite

Every scanner claims to catch things. Argus measures it: `argus benchmark` runs
the full attack swarm against known-vulnerable apps — OWASP Juice Shop, DVWA,
VAmPI, plus Argus's own bundled demo target — and reports a real detection rate
against a hand-curated ground truth of each app's documented vulnerabilities
(scoped to what Argus's detectors actually target, not a full CVE dump). It also
reads the code of nine broken projects, three clean ones and one real app with published
security reports, without running them.

```bash
argus benchmark --case argus_demo   # runs locally, no Docker needed
argus benchmark                     # the full suite (juice_shop/dvwa/vampi need Docker, the *_code cases need git)
```

The [`benchmark.yml`](.github/workflows/benchmark.yml) GitHub Action runs the
full suite (Docker cases included) on every release and publishes the results
as a job summary + artifact — building this suite already caught and fixed two
real bugs: `argus demo`'s advertised `INJECTOR:SQLI-ERROR` output wasn't
actually firing until the ground truth exposed it, and a category mismatch was
silently hiding a real detection.

The attack scores are from v1.9.0, on GitHub's own runners. **Attacked while running:**

| App | Found | Missed |
|---|---|---|
| `argus_demo` (bundled) | **14 of 14** | |
| `dvwa` | **4 of 6** | Command injection, forged requests (CSRF) |
| `juice_shop` | **3 of 6** | Cross-site scripting, other people's baskets (IDOR), weak tokens |
| `vampi` | **1 of 5** | SQL injection, other people's books (BOLA), weak tokens, no rate limiting |
| `clean_spa` (nothing wrong with it) | **0 false alarms** | |

**Only read, nothing run or attacked,** scored against every hole each project's own documentation lists:

| Project | Found | |
|---|---|---|
| `dvws_code` (DVWS-Node) | **5 of 55** | Argus was never tuned on this one |
| `xvwa_code` (XVWA, PHP) | **12 of 19** | Never tuned on: first scanned after the checks were finished |
| `verademo_code` (VeraDemo, Java) | **7 of 14** | The same |
| `railsgoat_code` (RailsGoat, Ruby) | **7 of 13** | The same |
| `djangoat_code` (DjanGoat, Django) | **5 of 12** | The same |
| `brokencrystals_code` (Broken Crystals, NestJS) | **8 of 48** | The same |
| `dokploy_code` (Dokploy 0.29.8, tRPC) | **0 of 20** | The same. A real app, see below |
| `nodegoat_code` | **7 of 12** | New checks were written after reading this project |
| `dvna_code` | **8 of 15** | New checks were written after reading this project |
| `vampi_code` | **2 of 9** | New checks were written after reading this project |
| `clean_express_code` (nothing wrong with it) | **0 false alarms** | 1 thing marked "worth checking" |
| `clean_spring_code` (nothing wrong with it) | **0 false alarms** | 1 thing marked "worth checking" |
| `clean_rails_code` (nothing wrong with it) | **0 false alarms** | |

**The login and ownership checks for Django, NestJS and tRPC earned none of those points.** The 13 points come
from older checks, such as SQL injection. What went wrong on the first scan, with v1.13.0:

- **tRPC:** no practice app exists, so we took a real one, at an older version, with the 20 holes in its public
  security reports about who may do what. Six of them are in procedures Argus never saw, because they are built with
  a helper like `withPermission(...)`: that's 139 of the app's 551 procedures. In 13 others, Argus saw the signed-in
  user being used and accepted that, but the check was wrong or didn't cover everything. It also often didn't see
  that data changes, because that happens in another package of the project. The last one gives out keys by id, and
  Argus didn't recognise those as private.
- **NestJS:** Argus read the addresses, but it says nothing about open ones that only read data. It also took a
  marker that only picks the kind of login token for a permission check.
- **Django:** Argus lost the first part of nested addresses, so it didn't see that the page takes someone's id.
  It also doesn't know which pages are only for admins.

v1.14.0 fixes three of these: it reads 137 of those 139 procedures, keeps nested Django addresses whole, and no
longer takes the login marker for a permission check. **The scores stayed the same**, because what's left is mostly
harder: telling whether a check is good enough. We learned of the gaps from these three apps, so later scores on them no longer
count as a first look.

The checks do find real problems in other projects, but don't read their silence as "this app is safe".

The attack scores are lower than the ones published before v1.9.0 because **some of our questions were wrong**, and
most of the mistakes flattered Argus. DVWA's CSRF point went to a clickjacking finding, its command injection
point to a second SQL finding, and one of VAmPI's to a finding on the wrong address. Juice Shop was asked about
GraphQL, which it doesn't have. Every point now needs the right kind of hole in the right place, and the report
says which finding earned it. Attack results can also differ a little from run to run.

That's the point of a benchmark: it tells you what's actually true, not what
sounds good, and the full run-by-run history of what changed and why is in
[ROADMAP.md](ROADMAP.md#milestone-v10--prove-it-then-ship-it).

## Roadmap

Where Argus is headed next — the path from v0.2.0 to a benchmark-proven 1.0
(authenticated scanning, API-schema awareness, reachability-filtered SCA,
auto-fix PRs) is laid out in [ROADMAP.md](ROADMAP.md).

## Responsible use

Argus is an **offensive** tool. **Only run it against systems you own or are authorized to
test.** See [SECURITY.md](SECURITY.md). `argus demo` gives you a safe, bundled target to explore.

## Contributing

New attack agents, rules and payloads are very welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT © Sarthak-47 · see [LICENSE](LICENSE)
