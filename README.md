<p align="center">
  <img src="assets/logo-animated.svg" alt="TollWire: the agent-control emblem cycling through its three states — agent control active (cyan), human approval required (amber), execution blocked (red) — beside the TollWire wordmark." width="820">
</p>

# TollWire

[![npm: @tollwire/guardrail-plugin](https://img.shields.io/npm/v/@tollwire/guardrail-plugin?label=%40tollwire%2Fguardrail-plugin)](https://www.npmjs.com/package/@tollwire/guardrail-plugin)
[![npm: @tollwire/evidence-mcp](https://img.shields.io/npm/v/@tollwire/evidence-mcp?label=%40tollwire%2Fevidence-mcp)](https://www.npmjs.com/package/@tollwire/evidence-mcp)

TollWire adds a policy enforcement layer to AI coding agents: it checks file writes, shell commands and new dependencies before they run, blocks detected violations, and keeps a tamper-evident log of reported changes, scans and approvals that you can use as evidence in audits. The code runs locally.



Free for non-commercial use — see [LICENSE](LICENSE). Everything runs on your machine — the community plugins make no network requests of their own.

**Linux · Windows · macOS** — the community plugins and the PreToolUse hook run on all three; see [Platforms](#platforms) for what's available where today.

[Quick start](#quick-start) · [What you get](#what-you-get) · [Community edition](#community-edition) · [Enterprise edition](#enterprise-edition) · [Verify your download](#verify-your-download) · [Design principles and limits](#design-principles-and-limits) · [FAQ](#faq) · [German version](README.de.md)

**Status legend used throughout:** `[Available]` shipped and evidenced · `[Available, acceptance pending]` implemented and tested, target-system acceptance still running · `[Available, limited]` implemented, with a stated limit · `[In repository, off by default]` implemented, disabled in the shipped state · `[Planned]` design only, not implemented yet.

---

## Quick start

```text
/plugin marketplace add TollWire/tollwire
/plugin install tollwire-guardrail@tollwire
/plugin install tollwire-evidence@tollwire
```

Each plugin installs on its own and bundles its own MCP server code — no separate npm package needed for the plugin path.

![Hook output: write to .git/hooks/pre-commit blocked as a protected path](assets/screenshots/01-hook-protected-path.png)

*(Demo project with neutral demo data. More screenshots: [dependency blocking](assets/screenshots/02-hook-dependency-not-allowed.png), [outside-project blocking](assets/screenshots/03-hook-outside-project.png), [evidence log](assets/screenshots/05-evidence-log-and-report.png), [monitor view](assets/screenshots/06-monitor-user-view.png).)*

Standalone evidence server (outside Claude Code's plugin system):

```bash
claude mcp add --scope user --transport stdio tollwire-evidence -- npx -y @tollwire/evidence-mcp
```

> This standalone path needs the `@tollwire/evidence-mcp` npm package published. Check the badge at the top of this page first — if it shows no version, the package isn't published yet and this command will 404. The plugin install above has no such dependency.

Requirements: Node.js ≥22.12.0, npm on `PATH`. Tested with Claude Code 2.1.302 (2026-10-30). Windows: the hook runs through a `cmd` launcher that blocks the call if it can't start.

---

## What you get

- **Checks before a tool runs.** A PreToolUse hook checks file writes, shell commands and new dependencies in Claude Code. `[Available, limited — heuristic, see Limits]`
- **Evidence you can hand over.** A hash-chained log records changes, scans, reviews, approvals, deployments and incidents; verify the chain, store an external anchor, export a Markdown report. `[Available]`
- **One decision engine for several coding agents.** Hook adapters for OpenAI Codex CLI, GitHub Copilot CLI, xAI Grok Build and Cursor Agent pass their pre-execution calls to the same policy. `[Available, experimental]`
- **A deterministic decision engine beyond the hook.** The Execution Security Engine (ESE) is a second, independent decision layer — same action, evaluated again, fail-closed — built for the cases a single hook check can't fully cover. See [Execution Security Engine (ESE)](#execution-security-engine-ese) for what it does today and what's still ahead. `[In repository, off by default]`
- **Enterprise edition for managed machines.** Root-owned policy, Linux sandbox, locks and emergency stop, SIEM forwarding, admin monitor, fleet distribution — see below for the exact status of each.

| Agent | Adapter | Status | On hook failure/timeout |
|---|---|---|---|
| Claude Code | native plugin hook | `[Available]`, tested w/ 2.1.302 | fail-closed for checked tools |
| GitHub Copilot CLI | `tollgate-guard-copilot` | `[Available, experimental]` | adapter error → deny; timeout → allowed |
| xAI Grok Build | `tollgate-guard-grok` | `[Available, experimental]` | adapter error → deny; crash → allowed |
| Cursor Agent | `tollgate-guard-cursor` | `[Available, experimental]` | allowed unless `"failClosed": true` set |
| OpenAI Codex CLI | `tollgate-guard-codex` | `[Available, experimental]` | not verified |

---

## Community edition

Free for non-commercial use — see [LICENSE](LICENSE). Two Claude Code plugins, installable from the plugin marketplace or from npm:

| Plugin | What it does | Status |
|---|---|---|
| `tollwire-guardrail` | Blocks recognized writes to protected paths, dangerous shell commands and dependencies not on the allowlist, before the tool call runs. Same checks as MCP tools: `check_command`, `check_path`, `check_dependencies`, `describe_policy`. | `[Available]` |
| `tollwire-evidence` | MCP server for the evidence log: `record_event`, `list_events`, `verify_log`, `create_anchor`, `map_controls`, `export_report`. | `[Available]` |

- Blocking protected paths (e.g. `.git/hooks/`, `.claude/`) — `[Available]`
- Blocking dependencies outside the allowlist (e.g. `npm install`) — `[Available, limited — install commands only partially covered]`
- Fail-closed on hook errors, for checked tools — `[Available]`
- Decision log: hash-chained, redacted, switchable off — `[Available]`
- Session taint (marks a session after an external/untrusted source) — `[Available, enforcement depends on policy]`
- External anchor (`create_anchor`) — `[Available, anchor is manual — the tools don't sign it]`
- Control mapping to ISO/IEC 27001:2022 Annex A and NIS2 Art. 21(2) — **draft, not audited, no conformity claim**

Other coding agents: adapters since version 0.1.6 (`tollgate-guard-codex`, `-copilot`, `-grok`, `-cursor`) — experimental, tested against documented hook formats, not every agent version. Since 0.1.7, `tollgate-guard-status` reports per agent whether the hook is registered and how it behaves when it fails.

### Uninstall

```bash
claude plugin uninstall tollwire-guardrail@tollwire --scope user
claude plugin uninstall tollwire-evidence@tollwire --scope user
claude plugin marketplace remove tollwire
```

Uninstalling does not delete your evidence log (`.tollgate/evidence/`) or local decision log — remove them yourself if you no longer need them.

---

## Enterprise edition

Commercial, license-protected package for administrators managing machines — delivered as a built and signed package, not source code. **Access is by request:** open an issue titled "Commercial license request" in [TollWire/tollwire](https://github.com/TollWire/tollwire) (see [LEGAL.md](LEGAL.md)) — describe your intended use in general terms, no confidential information; a license exists only once granted in writing.

| Component | What it does | Status |
|---|---|---|
| Root-owned policy, managed mode, fail-closed | Users and agents cannot change it | `[Available, Linux]` |
| Signed policy bundles (`tollgate-policy keygen/sign/verify`) | Ed25519-signed policy distribution | `[Available, Linux]` |
| Signed, expiring license (Ed25519 anchor in the package) | On expiry, SIEM forwarding switches off today; more license gates planned | `[Available, Linux]` |
| **Sandbox** (rootless Podman, egress-allowlist proxy, attestation) | Agent runs with no outside route except an allowlisted HTTPS proxy | `[Available, Linux]` — **17/17 live checks passed**, Ubuntu + Podman 4.9.3 (2026-11-26) |
| OS-native "lite" sandbox (no container daemon) | Linux: bubblewrap. macOS: sandbox-exec/Seatbelt. Windows: Windows Sandbox (`.wsb`). Offline-first by design. | `[Available, acceptance pending]` — builder and launcher (writes to an operator-owned path, starts the process via a fixed absolute binary path, mocked-spawn tested) implemented for all three platforms; **real-hardware acceptance outstanding on all three** |
| Sandbox Option A (attach an existing execution sandbox via an open interface) | `tollgate-sandbox attach` | `[Planned]` — concept only, not implemented |
| **Locks & emergency stop** (user, session, tool/MCP-server, kill-switch) | Acts at the hook level, not on already-running processes | `[Available, Linux]`, target-system acceptance pending. **Windows/macOS: design decided, no code yet.** |
| **Central (fleet/MDM) emergency stop** | Signed, pull-based remote trigger (license feature `fleet_kill_switch`); can only tighten an existing lock, never lift one remotely — enforced structurally: the command parser has no unlock/resume branch at all, by construction | `[Planned, core verification logic implemented]` — transport choice and installer/CLI wiring are open decisions |
| Agent identity & roles | Each agent account gets a centrally assigned role (allowed action classes); write/execute actions require per-action approval by default; a compromised or poisoned session has its effective role automatically narrowed to read-only, regardless of its assigned role | `[Planned]` — design under active review, not yet implemented |
| **Monitor** | Local, read-only decision-log view on loopback; user vs. admin view (admin access logged) | `[Available]`, scope not fully cross-checked between sources |
| **SIEM forwarding** | Relay + sender to one allowlisted HTTPS target, TLS, license-gated | `[Available, Linux]`, **live acceptance against a real SIEM pending** (#238) |
| Output formats `tollgate.siem.v1`, ECS, OCSF 1.3.0, CEF | | `[Available, in code]`, SIEM-side acceptance pending, OCSF class choice provisional |
| Splunk HTTP Event Collector transport | | `[In repository, off by default]`, live acceptance pending (#238) |
| Microsoft Sentinel / Elastic / pull-API transports | | `[Planned]` |
| **Fleet** | Signed policy bundles + MDM rollout docs for macOS (Jamf/Intune/Kandji) | `[Available, partial]` — host-side `apply`/`sync`/`status`/`rollback` and rollout rings `[Planned]` |
| License gates for `admin_locks`, `monitor`, `fleet`, `execution_security_engine`, `fleet_kill_switch` | | `[Planned]` for all five — the license schema already accepts these feature names (so a license can be issued carrying them), but only `siem_forwarding` has an actual `featureGate()` call site today; none of the other seven defined features (this row's five, plus `relay` and `sandbox_remote`) gate any behavior yet |
| **Execution Security Engine (ESE)** | Deterministic, fail-closed decision layer beyond the PreToolUse hook (phase 1: `decide()`; phase 2: enforcement modes `off`/`observe`/`enforce`; phase 3: an escalation *request*, not yet wired to anything) | `[In repository, off by default]` — packaged into the signed enterprise tarball; installer activation on a customer's machine still outstanding |

### Execution Security Engine (ESE)

A second, independent decision layer, built on top of the hook rather than inside it. Where the PreToolUse hook makes one deterministic allow/deny call per tool invocation, the ESE re-evaluates the same action through its own classifier and policy merge — global rules deny first, a project can only tighten them further, never loosen them — and comes to a separate, equally deterministic, fail-closed verdict. It never replaces the guardrail hook and never depends on it being present; the two are architecturally independent by design, so a failure or gap in one cannot silently disable the other.

- **Phase 1 — `decide()`.** A pure, synchronous decision function: `ALLOW | DENY | REQUIRE_APPROVAL | RESTRICT | INDETERMINATE | ERROR`, with a fixed, versioned reason-code catalog and a policy merge rule (global deny always wins, a project policy can only restrict further). Missing or untrusted context is never treated as safe.
- **Phase 2 — enforcement modes.** `off` (default, no behavior change) → `observe` (shadow mode: records exactly one evidence event per decision, never blocks) → `enforce` (translates a block or hold-for-approval into a hard stop). Rollout is strictly staged in that order; `enforce` is never the starting mode.
- **Phase 3 — escalation request (minimal).** On an `enforce`+block decision, an optional, additive callback can receive a structured session-lock *request* (`{kind: "session", session_id, reason}`). ESE never writes an admin lock itself — that stays a separate, human-reviewed change — so this is the request side only, with no receiver wired up yet.
- **Where it stands today.** Wired as an additive hook in this project's own development environment since December 2026, running in `observe`-capable form but currently set to `off`. **Packaging into the customer-shipped enterprise package is done**: the built hook (`ese/ese-hook.mjs`) ships inside the signed tarball, and the policy template carries a safe `"ese": {"mode": "observe"}` default. **Not yet done:** the installer step that actually registers and activates the hook on a customer's machine (setting `TOLLGATE_ESE_MODE` from that policy field) — until that lands, the shipped hook is inert on a real install.

**Live proof.** Built and run against commit `e1a9100` of the development repository (`npm run build && npm run smoke` in `product/ese`) — not a simulated transcript, the actual bundled hook executed with real tool-call input:

```
$ npm run smoke
PASS  exit=0 (want 0)  off + dangerous write never blocks
PASS  exit=0 (want 0)  observe + dangerous write never blocks (evidence only)
PASS  exit=2 (want 2)  enforce with defaults fails closed (untrusted context)
PASS  exit=0 (want 0)  enforce + trusted + guardrail policy permits a benign read
PASS  exit=2 (want 2)  enforce + trusted + guardrail policy blocks a rejected write
smoke: all 5 cases passed.
```

Four direct invocations of the built `dist/ese-hook.mjs`, same binary, each piped a real tool call on stdin:

```
$ enforce mode, no trust context → fails closed
TollGate ESE: blocked (INDETERMINATE_UNTRUSTED_CONTEXT; policy ese-default@1; action 582d3359-...).
exit code: 2

$ enforce mode, trusted + guardrail policy, benign read → ALLOW
exit code: 0

$ enforce mode, trusted, write to /etc/hosts → DENY
TollGate ESE: blocked (DENY_GUARDRAIL_OUTSIDE_PROJECT; policy ese-default@1; action b03d05b9-...).
exit code: 2

$ observe mode, the same dangerous write → never blocks (shadow only)
exit code: 0
```

This is reproducible by anyone with the repository: `cd product/ese && npm ci && npm run build && npm run smoke`.

### Platforms

| Platform | Status |
|---|---|
| **Linux** | `[Available]` — most complete platform; sandbox, locks, SIEM, monitor all tested here first |
| **Windows** | Policy enforcement, event writer, service hosting implemented (`[Available, acceptance pending]`); non-blocking CI test run exists (`windows.yml`); full real-hardware acceptance outstanding. Locks/emergency stop: not yet implemented on this platform. |
| **macOS** | Policy enforcement and service building blocks implemented (`[Available, acceptance pending]`); enterprise mode is switched **off** in the shipped plugin (`MACOS_ENTERPRISE_ACCEPTED = false`) until hardware acceptance completes. Locks/emergency stop: not yet implemented on this platform. |

For a request, see [LEGAL.md](LEGAL.md).

---

## Verify your download

```bash
sha256sum --check --strict SHA256SUMS
npm view @tollwire/<package>@<version> dist.integrity
```

The first command checks the file against the GitHub release's `SHA256SUMS`. The second must equal the `sha512-` value of your `.tgz`. For the enterprise package, check the Ed25519 signature and checksum before installing.

Release-signing tooling for community artifacts exists (`pack-community.mjs`, `verify-artifact.mjs`) `[Available, tooling]`, but **the published signing key and fingerprint are not yet published** — until then, no community artifact carries a verifiable signature in practice.

Pin the version you reviewed. Keep marketplace auto-update off unless you've reviewed the release.

---

## Design principles and limits

- **Defense in depth, not a sandbox replacement.** On Linux, the enterprise sandbox adds real containment; everywhere else, TollWire is a policy + evidence layer on top of your existing controls.
- **Shell checks are heuristic, by intent.** Script files (`bash x.sh`, `./x.sh`, `source x.sh`), modules (`python -m`), `make`, `npm run`, and self-writing programs are not analyzed — such calls are allowed.
- **Inline interpreter code is checked against known APIs, not fully understood.** `python -c`, `node -e`, `perl`/`ruby -e`, `php -r` are scanned for known write/process APIs (list-based heuristic); unknown libraries or obfuscated constructs are not recognized.
- **No kernel-level runtime containment outside the Linux sandbox.** Without it, there's no eBPF/seccomp- or Endpoint-Security-level control over what a started process does — true for every intent-based hook, not just TollWire, and documented as a permanent architectural limit (not a bug to be closed at the hook level).
- **Running processes are unaffected.** Long shell commands, background jobs and already-started MCP servers keep running — including under locks and the enterprise emergency stop.
- **The evidence log detects changes, it doesn't prevent them.** Protection holds up to the last external anchor; the `actor` field and anchor events are self-declared, never independently verified.
- **Control mapping (ISO/IEC 27001:2022 Annex A, NIS2 Art. 21(2)) is a draft**, not audited, no conformity claim. No mapping exists yet for other regulatory frameworks such as BSI C5 or NIST AI RMF.
- **macOS.** The enterprise mode for macOS is off in the shipped plugin (`MACOS_ENTERPRISE_ACCEPTED = false`).
- **Interfaces may change incompatibly before 1.0.**

## FAQ

**Does TollWire send my code anywhere?** No. The community plugins make no network requests of their own. The enterprise edition's only network traffic is to the one allowlisted SIEM target you configure.

**Does TollWire replace a sandbox?** No — on Linux the enterprise sandbox adds real containment; everywhere else TollWire is a policy and evidence layer on top of your existing controls, not a sandbox replacement.

**Can I use this commercially?** The community edition is free for non-commercial use only — see [LICENSE](LICENSE). For commercial use, request the enterprise license — see [Enterprise edition](#enterprise-edition).

**What's the difference between the plugin and the standalone MCP server?** The plugin install bundles its own code and has no npm dependency. The standalone `npx` path needs `@tollwire/evidence-mcp` published to npm — check the badge at the top before relying on it.

## Naming

Visible messages use the name TollWire (`TollWire guardrail: …`). Some technical identifiers still carry the former name TollGate: env vars (`TOLLGATE_*`), directories (`.tollgate/`, `/etc/tollgate/`), the event schema `tollgate.event.v1`, and the MCP server names inside the plugins (`tollgate-guardrail`, `tollgate-evidence`). They keep working as documented.

## Contributing and security

- [CONTRIBUTING.md](CONTRIBUTING.md) — issues and bug reports welcome; third-party pull requests are not accepted.
- [SECURITY.md](SECURITY.md) — report vulnerabilities privately, not as public issues.

## License

[LICENSE](LICENSE) and [LEGAL.md](LEGAL.md); the license-required notice is in [NOTICE](NOTICE).

## Documentation

- [Releases](https://github.com/TollWire/tollwire/releases) — packages and `SHA256SUMS` per version.
- [npm: @tollwire/guardrail-plugin](https://www.npmjs.com/package/@tollwire/guardrail-plugin) · [npm: @tollwire/evidence-mcp](https://www.npmjs.com/package/@tollwire/evidence-mcp)
- [Claude Code plugin security](https://code.claude.com/docs/en/plugins/security) — what an installed plugin can execute.
- [Architecture (interactive)](https://tollwire.github.io/tollwire/architecture.html)
- [German version](README.de.md)
