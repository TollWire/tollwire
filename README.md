# TollWire

[![npm: @tollwire/guardrail-plugin](https://img.shields.io/npm/v/@tollwire/guardrail-plugin?label=%40tollwire%2Fguardrail-plugin)](https://www.npmjs.com/package/@tollwire/guardrail-plugin)
[![npm: @tollwire/evidence-mcp](https://img.shields.io/npm/v/@tollwire/evidence-mcp?label=%40tollwire%2Fevidence-mcp)](https://www.npmjs.com/package/@tollwire/evidence-mcp)

TollWire adds a policy enforcement layer to AI coding agents: it checks file writes, shell commands and new dependencies before they run, blocks detected violations, and keeps a tamper-evident log of reported changes, scans and approvals that you can use as evidence in audits. The code runs locally.

German version: [README.de.md](README.de.md)

[What you get](#what-you-get) · [Community edition](#community-edition) · [Enterprise edition](#enterprise-edition) · [Quick start](#quick-start) · [Verify your download](#verify-your-download) · [Design principles and scope](#design-principles-and-scope)

## What you get

- **Checks before a tool runs.** A PreToolUse hook checks file writes, shell commands and new dependencies in Claude Code. Recognized violations are blocked before they run.
- **Evidence you can hand over.** A hash-chained log records changes, scans, reviews, approvals, deployments and incidents. You can verify the chain, store an external anchor and export a Markdown report.
- **One decision engine for several agents.** Hook adapters for OpenAI Codex CLI, GitHub Copilot CLI, xAI Grok Build and Cursor Agent pass their pre-execution calls to the same policy (experimental).
- **Enterprise edition for managed machines.** A root-owned policy that users and agents cannot change, a sandbox for agents on Linux, locks and an emergency stop, forwarding of decision events to your SIEM, and a monitor for administrators.

Everything runs on your machine. The community plugins make no network requests of their own.

## Community edition

Two plugins for Claude Code, installable from the Claude Code plugin marketplace or from npm:

| Plugin | What it does |
|---|---|
| `tollwire-guardrail` | Blocks recognized writes to protected paths, dangerous shell commands and dependencies that are not on the allowlist, before the tool call runs. The same checks are available as MCP tools: `check_command`, `check_path`, `check_dependencies`, `describe_policy`. |
| `tollwire-evidence` | MCP server for the evidence log: `record_event`, `list_events`, `verify_log`, `create_anchor`, `map_controls`, `export_report`. |

![Hook output: write to .git/hooks/pre-commit blocked as a protected path](assets/screenshots/01-hook-protected-path.png)
![Hook output: npm install left-pad blocked, dependency not on the allowlist](assets/screenshots/02-hook-dependency-not-allowed.png)
![Hook output: write to /etc/demo-outside.txt blocked as outside the project directory](assets/screenshots/03-hook-outside-project.png)

The screenshots show a temporary demo project with neutral demo data.

![MCP session with the evidence server: three recorded events, chain check and the start of the German report](assets/screenshots/05-evidence-log-and-report.png)
![Monitor user view: valid chain, two demo sessions and their allow and deny decisions](assets/screenshots/06-monitor-user-view.png)

## Quick start

Guardrail and evidence log as Claude Code plugins, three commands in Claude Code:

```text
/plugin marketplace add TollWire/tollwire
/plugin install tollwire-guardrail@tollwire
/plugin install tollwire-evidence@tollwire
```

Each plugin installs on its own. To use only the evidence server, add it with one command in a shell:

```bash
claude mcp add --scope user --transport stdio tollwire-evidence -- npx -y @tollwire/evidence-mcp
```

To pin a release, use `/plugin marketplace add TollWire/tollwire#<tag>` or an exact version for `npx`, for example `npx -y @tollwire/evidence-mcp@<exact-version>`.

Requirements: Node.js 22.12.0 or later and npm on your `PATH`. Tested with Claude Code 2.1.302 (guardrail plugin, 2026-10-30).

Windows: the hook runs natively through a `cmd` launcher (`hooks.windows.json`) that does not search the current directory for programs and blocks the call if the launcher cannot start.

Other coding agents: hook adapters since version 0.1.6 (`tollgate-guard-codex`, `tollgate-guard-copilot`, `tollgate-guard-grok`, `tollgate-guard-cursor`). Since version 0.1.7, `tollgate-guard-status` reports per agent whether the hook is registered and how it behaves when it fails.

## Enterprise edition

The enterprise edition is a commercial package for administrators who manage machines. It is delivered as a built and signed package, not as source code.

- **Signed package.** Each release contains the package, a SHA-256 checksum file (`.sha256`) and an Ed25519 signature (`.sig`). The package contains compiled files, the installer, policy templates, services and documentation. Version 1.0.0.
- **Root-owned policy.** Users and agents cannot change the enterprise policy. The enterprise mode fails closed: if a check cannot be made, the call is blocked.
- **Sandbox (Linux).** The agent runs in a rootless Podman container. The agent container has no route to the outside; its only way out is an egress proxy. The proxy passes HTTPS connections only to hostnames on an allowlist and refuses all other requests. Two networks, one internal and one external, separate the agent from the proxy. A signed attestation tells the hook that it runs inside the sandbox. In sandbox-required mode, the hook blocks every call that runs outside it. Credentials are passed as a Podman secret for one session; containers, networks and the secret are removed when the session ends.
- **Live test.** 17 of 17 checks passed on Ubuntu with Podman 4.9.3 (test record of 2026-11-26).
- **Locks and emergency stop.** Administrators can lock a user or a tool and stop agent activity on the machine.
- **Monitor.** A local, read-only view of the decision log on the loopback interface. Users see their own events; administrators use an admin view with its access logged.
- **SIEM forwarding.** Decision events are forwarded to a SIEM, with an integration for Wazuh and forwarding to Splunk HTTP Event Collector.
- **Fleet.** The installer prepares a managed Linux host and runs a system check. For macOS, a rollout through MDM (Jamf, Intune, Kandji) is documented.

Platforms: the Linux package includes the installer, sandbox, locks, emergency stop and monitor. The Windows and macOS packages provide the installer, the policy and the service building blocks for their platform. The macOS enterprise mode is switched off in the shipped plugin and is activated by a separate step (see [Design principles and scope](#design-principles-and-scope)).

For a request, see [LEGAL.md](LEGAL.md).

## Verify your download

Before you install, check the file you downloaded:

```bash
sha256sum --check --strict SHA256SUMS
npm view @tollwire/<package>@<version> dist.integrity
```

The first command checks the file against the `SHA256SUMS` of the GitHub release. The second shows the integrity value npm serves; it must equal the `sha512-` value of your `.tgz` file. For the enterprise package, check the signature and the checksum before you install.

Pin the version you reviewed. Auto-update of third-party marketplaces is off by default; keep it off unless you have reviewed the release.

## Design principles and scope

- **Defense in depth.** TollWire adds a policy layer and an evidence trail on top of your existing controls. On Linux, the sandbox adds containment for agents. TollWire is one layer of a broader setup.
- **Shell commands are checked heuristically.** Script files (`bash x.sh`, `./x.sh`, `source x.sh`), Python modules (`python -m`), `make`, `npm run` and programs that write files themselves are not analyzed; such calls are allowed.
- **The hook needs Claude Code to load it.** The plugin or the project settings must be active in the directory from which Claude Code starts.
- **The evidence log detects changes.** It does not prevent them. External anchors protect the log up to the last anchor; entries after it are not covered. The `actor` value and `anchor` events are self-declared.
- **Control mapping is a draft.** The mapping to ISO/IEC 27001:2022 Annex A and NIS2 Article 21(2) has not been audited and is not evidence of conformity with either standard.
- **Versions.** Before 1.0, the interfaces of the community plugins may change incompatibly.
- **macOS.** The enterprise mode for macOS is off in the shipped plugin (`MACOS_ENTERPRISE_ACCEPTED = false`).
- **Not in the shipped package.** The ESE decision layer and support for external sandbox providers (beyond the rootless Podman sandbox) are not part of the shipped enterprise package.
- **Logs.** The community plugins write their decision log locally and can be switched off in your user configuration. Hook messages go to stderr.

## Uninstall

```bash
claude plugin uninstall tollwire-guardrail@tollwire --scope user
claude plugin uninstall tollwire-evidence@tollwire --scope user
claude plugin marketplace remove tollwire
```

Use the scope you installed with. Uninstalling does not delete your evidence log (`.tollgate/evidence/` in the project) or your decision log in the user directories. Delete them yourself if you no longer need them.

## Naming

Messages shown to you use the name TollWire (`TollWire guardrail: …`). Some technical identifiers still carry the former name TollGate: environment variables (`TOLLGATE_*`), directories (`.tollgate/`, `/etc/tollgate/`), the event schema `tollgate.event.v1` and the MCP server names inside the plugins (`tollgate-guardrail`, `tollgate-evidence`). They keep working as documented.

## Contributing and security

- [CONTRIBUTING.md](CONTRIBUTING.md): issues and bug reports are welcome; pull requests from third parties are not accepted.
- [SECURITY.md](SECURITY.md): report vulnerabilities privately, not as public issues.

## License

See [LICENSE](LICENSE) and [LEGAL.md](LEGAL.md). The notice required by the license is in [NOTICE](NOTICE).

## Documentation

- [Releases](https://github.com/TollWire/tollwire/releases): packages and `SHA256SUMS` for each version.
- [npm: @tollwire/guardrail-plugin](https://www.npmjs.com/package/@tollwire/guardrail-plugin) and [npm: @tollwire/evidence-mcp](https://www.npmjs.com/package/@tollwire/evidence-mcp).
- [Claude Code plugin security](https://code.claude.com/docs/en/plugins/security): what an installed plugin can execute.
- [Architecture (interactive)](https://tollwire.github.io/tollwire/architecture.html).
- [German version](README.de.md)
