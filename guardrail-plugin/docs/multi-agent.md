# Using the TollWire guardrail with other agents (Codex, Copilot)

The deterministic decision engine is agent-agnostic. The Claude Code integration is one adapter around it;
the same engine now has adapters for **OpenAI Codex CLI** and **GitHub Copilot CLI**. Both agents expose a
pre-execution hook (`PreToolUse`) that can deterministically deny a tool call before it runs, so TollWire makes
the *same* allow/deny decision there as in Claude Code.

> **Defense in depth, not a sandbox.** Every one of these hooks is, in each vendor's own words, a guardrail and
> not a complete enforcement boundary. Code run *indirectly* (a script written, then executed by an interpreter)
> is outside what any pre-execution hook sees. Pair the guardrail with OS-level isolation — see `SECURITY.md`.

## Executables

The package ships these binaries alongside `tollgate-guard` (Claude Code):

| Agent                | Binary                    | Entry                    |
| -------------------- | ------------------------- | ------------------------ |
| OpenAI Codex CLI     | `tollgate-guard-codex`    | `dist/codexHookCli.js`   |
| GitHub Copilot CLI   | `tollgate-guard-copilot`  | `dist/copilotHookCli.js` |
| xAI Grok Build (CLI) | `tollgate-guard-grok`     | `dist/grokHookCli.js`    |
| Cursor Agent         | `tollgate-guard-cursor`   | `dist/cursorHookCli.js`  |
| Status check (all)   | `tollgate-guard-status`   | `dist/statusCli.js`      |

Each reads the agent's `PreToolUse` payload on stdin and reuses the full engine (policy, protected paths,
blocked commands, dependency allowlist, credential-read lock, admin locks, session taint) with the same
fail-closed behaviour as the Claude Code hook.

## GitHub Copilot CLI

Register the hook with a **PascalCase `PreToolUse` matcher**. Copilot then delivers Claude-format input
(`tool_name` = `Bash`/`Write`/…, `tool_input` as an object), which is what the adapter needs to check **writes**
(the camelCase `preToolUse` form does not publish file-tool argument field names, so it can only check the shell
reliably — the adapter fails closed on anything it cannot map).

Repository hooks live in `.github/hooks/*.json`; personal hooks in `~/.copilot/hooks/*.json`. Example
(`examples/copilot/github-hooks.json` in this package):

```json
{
  "version": 1,
  "hooks": {
    "PreToolUse": [
      { "type": "command", "bash": "node /absolute/path/to/guardrail-plugin/dist/copilotHookCli.js", "timeoutSec": 10 }
    ]
  }
}
```

Deny contract honoured by the adapter (from GitHub's official hooks reference):

- deny → exit code `2` **and** a single stdout JSON object `{"permissionDecision":"deny","permissionDecisionReason":"…"}`;
- allow → exit `0` with `{"permissionDecision":"allow"}`;
- a hook **timeout is fail-open** (the tool proceeds), so keep the hook fast — the engine is synchronous and returns in milliseconds;
- any other non-zero exit is treated by Copilot as a deny ("hook errored"), which keeps the fail-closed posture.

## OpenAI Codex CLI

Codex delivers Claude-compatible `PreToolUse` input. Register the adapter for `PreToolUse`; non-managed hooks
must be **reviewed and trusted** (`/hooks` in the CLI) before they run, and the trust is tied to the hook's hash.

Hook config locations (official docs): user `~/.codex/hooks.json` (or `$CODEX_HOME/hooks.json`), project
`.codex/hooks.json` (trusted project), system `/etc/codex/hooks.json`, or managed via `requirements.toml`
(`allow_managed_hooks_only = true` enforces managed-only). The adapter points at `tollgate-guard-codex`
(`dist/codexHookCli.js`). Example (`examples/codex/hooks.json` in this package):

```json
{
  "hooks": {
    "PreToolUse": [
      { "hooks": [ { "type": "command", "command": "node \"/absolute/path/to/guardrail-plugin/dist/codexHookCli.js\"", "timeout": 10, "statusMessage": "TollWire guardrail" } ] }
    ]
  }
}
```

Omitting `matcher` (or `"*"`/`""`) matches every tool, so Bash, `apply_patch`, reads and MCP calls are all checked;
the adapter passes non-write tools through. Keep the hook **synchronous** (do not set `async: true`): the Codex docs
say only synchronous hooks can make permission decisions.

Deny contract honoured by the adapter:

- deny → the preferred stdout JSON
  `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"…"}}`
  **and** exit code `2` with the reason on stderr (both channels say deny);
- allow → exit `0` with no output.

**apply_patch.** Codex reports `tool_name: "apply_patch"` for file edits. That name is not one of the engine's
checked write tools, so the adapter parses the patch envelope for its `*** Add/Update/Delete File:` and
`*** Move to:` target paths and evaluates **each as a write** — otherwise the write path would fail open. A patch
that touches a protected path or writes outside the project is denied; an unparseable patch fails closed.

> The `hooks.json` structure, the matcher semantics, the stdin fields and the deny contract above are taken
> **verbatim** from the official Codex hooks documentation (learn.chatgpt.com/docs/hooks) and are matched by the
> adapter's unit and smoke tests. What still requires a **live run** on an installed Codex CLI (the repo's
> bug-fix/validation rule) is only the end-to-end behaviour: that a trusted hook actually fires and that a real
> `apply_patch`/`Bash` deny is honoured on that machine.

## xAI Grok Build (Grok CLI)

Grok delivers a camelCase `PreToolUse` envelope (`toolName`, `toolInput`, `cwd`, `sessionId`) with its own runtime
tool names (`run_terminal_command`, `search_replace`, `read_file`, ...). The adapter maps them to Claude tool names
via Grok's documented alias table and checks each call; a write whose file path cannot be resolved is denied (fail
closed). Hook config lives in `~/.grok/hooks/*.json` (always trusted) or `<project>/.grok/hooks/*.json` (needs
`/hooks-trust`); Grok also reads a shared `~/.claude/settings.json`. Example (`examples/grok/hooks.json`):

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "run_terminal_command|search_replace|read_file|grep|Bash|Write|Edit|Read|Grep",
        "hooks": [ { "type": "command", "command": "node \"/absolute/path/to/guardrail-plugin/dist/grokHookCli.js\"", "timeout": 10 } ] }
    ]
  }
}
```

Deny contract honoured by the adapter: a `{"decision":"deny","reason":"…"}` object on stdout (honoured regardless of
exit) **and** exit code `2`; allow exits `0` with no output. **Important:** Grok is **fail-open** on crashes, timeouts
and malformed output — only an explicit `deny` blocks — so the adapter emits an explicit deny on any catchable error
and must stay fast; register the hook globally (`~/.grok/hooks/`, always trusted) or trust the project.

## Cursor Agent

Cursor delivers a snake_case `preToolUse` envelope (`tool_name`, `tool_input`, `cwd`) with its own tool names
(`Shell`, `Write`, `Read`, `Grep`, `Delete`, `MCP:<tool>`). The adapter maps them to Claude tool names; a `Delete` is
checked as a write to its target (deleting a protected path is denied). Hook config lives in `.cursor/hooks.json`
(project, trusted workspace) or `~/.cursor/hooks.json`. Example (`examples/cursor/hooks.json`):

```json
{
  "version": 1,
  "hooks": {
    "preToolUse": [
      { "command": "node \"/absolute/path/to/guardrail-plugin/dist/cursorHookCli.js\"", "matcher": "Shell|Write|Read|Grep|Delete", "failClosed": true, "timeout": 10 }
    ]
  }
}
```

Deny contract honoured by the adapter: a single stdout object `{"permission":"deny","agent_message":"…","user_message":"…"}`
**and** exit code `2`; allow emits `{"permission":"allow"}` and exit `0`. **Important:** Cursor is **fail-open** by
default, so the hook **must** be registered with `"failClosed": true` (a crash, timeout or no output then blocks) and
with a `matcher` scoped to the checked tools. The scoping keeps the explicit allow limited to tools the engine
actually evaluated, so the guardrail decides allow/deny for `Shell|Write|Read|Grep|Delete` and never auto-approves a
tool it did not check. (If you prefer Cursor's own permission prompt to remain for allowed calls, drop `failClosed`
and accept that a hook crash then fails open.)

## Unknown tools

A tool name an adapter cannot map to a checked tool is classified by one shared name heuristic used by all four
adapters. The name is split into words at snake_case, kebab-case and camelCase boundaries; it is **write-class** when a
word is one of `write`, `edit`, `create`, `patch`, `replace`, `insert`, `delete`, `remove`, `rename`, `move`, `mv`,
`copy`, `cp`, `append`, `save`, `put`, `store`, `overwrite`, `truncate`, `upload`, `dump`, `export`, `sync`, `output`,
`apply`, `modify`, `update`, `set`, `mkdir`, `rm`, `touch`, `chmod`, `chown`, `link`, `unlink` (keywords of four or
more letters also match inside compounds such as `applypatch`). Read names such as `view`, `read_file`, `grep`,
`list_dir`, `search` or `fetch` are not write-class.

- A write-class unknown tool is **denied** (fail closed) by every adapter: Grok, Cursor (deny, not `ask`), Copilot and
  Codex. Codex and Copilot first normalize a case variant of a Claude tool name (Codex: `WRITE` → `Write`, `bash` →
  `Bash`; Copilot: the shell only), so the engine checks it instead of treating it as unknown.
- Claude-native coordination tools (`TodoWrite`, `TaskCreate`, `TaskUpdate`, ...), Codex `update_plan` and MCP tools
  named `mcp__*` (Codex, Copilot) are passed to the engine as before, where the unchecked-tool policy applies.
- Any other unknown tool is passed to the engine under its own name (unchecked; allowed in a standalone install).

**Limit:** this is a name heuristic. A write tool with a completely neutral name (no keyword) is not recognized and
is treated as unchecked. In enterprise mode keep `tools.unchecked` at `deny` (the default) so every unknown tool needs an
explicit allowlist entry. Keep the hook matchers in the examples above narrow; they are a second line, not a replacement.

## Gemini CLI — not shipped (deprecated)

No Gemini CLI adapter is shipped. Google's own docs state the Gemini CLI was **replaced by the Antigravity CLI on
2026-06-18**, and its edit/write tool argument field names are not documented, so a write-blocking adapter could not
be built safely. Targeting Antigravity instead is a separate decision (its hook contract needs its own research).

## Which agent is protected? `tollgate-guard-status`

Every event carries `agent.name` (see `events-v1.md`), so the log, the monitor and a SIEM can tell the agents apart. To see which
agents are actually guarded on a host, run:

```
tollgate-guard-status [--json] [--record] [--project /abs/path/to/repo]
```

It reads the hook configuration at the locations documented above (Claude Code plugin or settings, `~/.codex/hooks.json`,
`~/.copilot/hooks/*.json`, `~/.grok/hooks/*.json`, `~/.cursor/hooks.json`; with `--project` also the project locations), checks that
the registered hook points to an existing target, that Cursor has `failClosed: true`, and runs a known deny case through the
adapter in-process. Result per agent: `ENFORCED`, `DEGRADED`, `UNPROTECTED` or `NOT_INSTALLED`.

- Copilot and Grok are fail-open on a hook timeout or crash, so they stay `DEGRADED` even when everything is configured correctly.
  Cursor is `DEGRADED` without `failClosed: true`.
- `--record` writes one `enforcement_status` event per agent into the decision log (run it periodically, for example daily).
- The status is the host's statement about itself, not proof: it cannot detect an attacker with root rights. The self-test shows
  that the engine in this package denies through the adapter; it does not start the registered target. The matcher of a hook
  entry and the precedence between configuration scopes are not evaluated.

## Fail-closed/Fail-open-Matrix je Agent

Die folgende Tabelle bündelt das Verhalten, das der Text oben je Agent beschreibt, in prüfbarer Form. Jede Zelle ist
aus Repo-Material belegt (Fundstellen unter der Tabelle); wo das Repo nichts belegt, steht „Quelle: offizielle Doku
<Agent> (noch einzutragen)", und ein nicht durch einen Test abgedecktes Verhalten steht als „offen". Die Spalte
„geprüft" wird aus der Test-Suite aus Issue #213 gefüllt; bis dahin nennt sie nur bereits vorhandene Tests.
„Adapter" meint den Code dieses Pakets (Fehler, die er abfangen kann); „Agent" meint das Verhalten des Agenten selbst,
wenn der Hook-Prozess nicht antwortet.

| Agent | Deny (Policy-Verstoß) → blockiert? | Timeout des Hooks | Absturz/Crash des Hooks | ungültige Hook-Ausgabe | fehlende Laufzeitabhängigkeit (zod/SDK) | Quelle | geprüft |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Claude Code | Ja: Exit 2 mit Text auf stderr | Fail-closed: Manifest-Timeout 30 s über dem inneren `timeout 25`; Exit 124 wird vom Wrapper zu Exit 2 | Fail-closed: jeder Exit-Code außer 0 und 2 sowie jede Exception wird vom Wrapper zu Exit 2; `runMain` fängt Fehler im Hook selbst als Exit 2 | Quelle: offizielle Doku Claude Code (noch einzutragen); laut README: Exit-Code außer 0/2, Startfehler, Timeout oder ungültiges JSON blockiert in Claude Code von sich aus nicht, der Wrapper bildet nur die Exit-Codes ab. Der Hook schreibt kein JSON, sondern Text auf stderr | Fail-closed: ein Ladefehler des Moduls endet mit Exit ≠ 0 und wird vom Wrapper zu Exit 2 | `hooks/hooks.json`; `src/hookCli.ts`; `src/hook.ts`; `README.md` | Deny: `test/hook.test.ts` „blocks with exit code 2 and a message". Timeout: `test/hookManifest.test.ts` „maps a timeout (exit 124 from timeout) to a block", „declares a Claude Code timeout above the inner timeout". Crash: `test/hookManifest.test.ts` „fails closed on %s" (uncaught exception, unexpected exit code), `test/hookIntegrity.test.ts` „the fail-closed entry maps everything except 0 and 2 to 2". Ladefehler: dieselben Tests, Fälle „module load error" bzw. `import './missing.js'`. Ungültige Ausgabe: offen |
| OpenAI Codex | Ja: Exit 2, `hookSpecificOutput`-Deny-JSON auf stdout, Grund auf stderr | Quelle: offizielle Doku Codex (noch einzutragen); im Repo ist nur `timeout: 10` in der Beispielkonfiguration belegt, kein Verhalten bei Überschreitung | Adapter fängt Fehler und gibt Deny (Exit 2) aus; Verhalten des Agenten bei hartem Absturz: Quelle: offizielle Doku Codex (noch einzutragen) | Quelle: offizielle Doku Codex (noch einzutragen); Eingabe, die kein gültiges JSON ist, verweigert der Adapter (Exit 2) | nicht belegt (Ladefehler endet vor dem Adapter mit Exit ≠ 0; Reaktion des Agenten: Quelle: offizielle Doku Codex, noch einzutragen) | `docs/multi-agent.md` (Abschnitt OpenAI Codex CLI); `src/adapters/codex.ts`; `src/codexHookCli.ts`; `src/hook.ts` (importiert zod) | Deny: `test/codexAdapter.test.ts` „denies a force push (exit 2 + hookSpecificOutput deny + stderr)". Abfangbarer Fehler: „runCodexMain fails closed (exit 2) when stdin cannot be read". Ungültige Eingabe: „denies invalid JSON". Timeout, harter Crash, ungültige Ausgabe, fehlende Abhängigkeit: offen |
| GitHub Copilot | Ja: Exit 2 und genau ein stdout-JSON-Objekt `permissionDecision: deny` | Fail-open: der Timeout lässt das Tool laufen | Adapter fängt Fehler und gibt Deny (Exit 2) aus; jeder andere Exit ≠ 0 behandelt Copilot laut Doku als Deny („hook errored") | Quelle: offizielle Doku Copilot (noch einzutragen); nicht im Repo belegt | nicht belegt (Ladefehler endet mit Exit ≠ 0, der laut `multi-agent.md` von Copilot als Deny behandelt wird; nicht getestet) | `docs/multi-agent.md` (Abschnitt GitHub Copilot CLI, „a hook timeout is fail-open"); `src/adapters/copilot.ts`, `src/adapters/copilot.ts`; `src/status.ts` | Deny: `test/copilotAdapter.test.ts` „denies a force push with a reason". Abfangbarer Fehler: „runCopilotMain fails closed (exit 2) when stdin cannot be read". Ungültige Eingabe: „denies invalid JSON". Status DEGRADED wegen Timeout: `test/status.test.ts` „DEGRADED even with a correct configuration (timeout is fail-open)" (prüft nur die Statusklassifizierung, nicht das Verhalten von Copilot). Timeout-Verhalten selbst, ungültige Ausgabe, fehlende Abhängigkeit: offen |
| Grok | Ja: stdout `decision: deny` (gilt unabhängig vom Exit) und Exit 2 | Fail-open (nur ein explizites `deny` blockiert) | Fail-open beim Agenten; der Adapter gibt bei jedem abfangbaren Fehler ein explizites Deny aus | Fail-open (malformed output) | nicht belegt (Ladefehler ist ein Crash des Prozesses, also laut `multi-agent.md` fail-open; nicht getestet) | `docs/multi-agent.md` (Abschnitt xAI Grok Build, „fail-open on crashes, timeouts and malformed output"); `src/adapters/grok.ts`, `src/adapters/grok.ts`; `src/status.ts` | Deny: `test/grokAdapter.test.ts` „denies a force push via the shell". Abfangbarer Fehler: „runGrokMain fails closed (explicit deny, exit 2) when stdin cannot be read". Ungültige Eingabe: „denies invalid JSON". Status DEGRADED: `test/status.test.ts` „DEGRADED (fail-open on crash and timeout)" (nur Statusklassifizierung). Timeout, harter Crash, ungültige Ausgabe, fehlende Abhängigkeit: offen |
| Cursor | Ja: stdout `permission: deny` und Exit 2 | Nur mit `failClosed: true` fail-closed; Cursor ist standardmäßig fail-open | Nur mit `failClosed: true` fail-closed; der Adapter gibt bei abfangbarem Fehler Deny (Exit 2) aus | Nur mit `failClosed: true` fail-closed für „no output" (blockiert); andere Formen ungültiger Ausgabe: Quelle: offizielle Doku Cursor (noch einzutragen) | nicht belegt (mit `failClosed: true` blockiert laut `multi-agent.md` ein Crash; nicht getestet) | `docs/multi-agent.md` (Abschnitt Cursor Agent, „Cursor is fail-open by default"); `src/adapters/cursor.ts`, `src/adapters/cursor.ts`; `src/status.ts` | Deny: `test/cursorAdapter.test.ts` „denies a force push". Abfangbarer Fehler: „runCursorMain fails closed (exit 2) when stdin cannot be read". Ungültige Eingabe: „denies invalid JSON". Status: `test/status.test.ts` „ENFORCED with failClosed true", „DEGRADED without failClosed, and with failClosed false" (nur Statusklassifizierung). Timeout, harter Crash, ungültige Ausgabe, fehlende Abhängigkeit: offen |

Fundstellen je Zeile (Pfade relativ zu `product/guardrail-plugin/`):

- **Claude Code:** Wrapper-Logik `hooks/hooks.json` (Zweig `rc` ≠ 0 und ≠ 2 → Exit 2, `timeout 25`); `src/hookCli.ts`; `src/hook.ts` (`runMain`); `README.md`; Tests `test/hook.test.ts` (Deny), `test/hookManifest.test.ts` (Timeout 124), `test/hookManifest.test.ts` (Timeout 30 s), `test/hookManifest.test.ts` (Ladefehler, Crash, Exit-Code), `test/hookIntegrity.test.ts`.
- **OpenAI Codex:** `src/adapters/codex.ts` (`runCodexMain`); Tests `test/codexAdapter.test.ts` (Deny), `:104-106` (ungültiges JSON), `:107-113` (stdin nicht lesbar).
- **GitHub Copilot:** `src/adapters/copilot.ts` (Deny-Vertrag, Timeout fail-open), `:97-117`; `src/status.ts`; Tests `test/copilotAdapter.test.ts`, `:72-76`, `:85-90`; `test/status.test.ts`.
- **Grok:** `src/adapters/grok.ts`, `:288-314`; `src/status.ts`; Tests `test/grokAdapter.test.ts`, `:62-64`, `:68-74`; `test/status.test.ts`.
- **Cursor:** `src/adapters/cursor.ts`, `:197-217`; `src/status.ts`; Tests `test/cursorAdapter.test.ts`, `:68-70`, `:74-79`; `test/status.test.ts`.
- **Fehlende Abhängigkeit (alle Adapter):** `src/hook.ts` importiert `zod`, und jeder Adapter importiert `../hook.js`; ein fehlendes Paket verhindert daher das Laden jedes Adapters. Ein Test existiert nur für den Claude-Code-Wrapper (`import './missing.js'`), nicht für die vier anderen Adapter.

## Validation status

The adapters' decision logic is proven by unit tests (`test/codexAdapter.test.ts`, `test/copilotAdapter.test.ts`,
`test/grokAdapter.test.ts`, `test/cursorAdapter.test.ts`, `test/translate.test.ts`, `test/writeClassTools.test.ts`): safe calls allowed; force-push,
protected-path writes (PascalCase, apply_patch, and the runtime-named `search_replace`/`Write`/`Delete` tools) and
out-of-project writes denied; unverifiable writes and malformed input fail closed. The **built binaries** are
additionally exercised end-to-end by the package smoke test (`scripts/smoke.mjs`), which feeds each vendor's exact
`PreToolUse` payload to the real executable and asserts the exit code and the stdout decision JSON.

The one remaining step for each agent is a **live run on the installed CLI** (the repo's bug-fix/validation rule):
install the hook config, trust it where required, and confirm a real deny/allow on that machine. For Grok and Cursor
this also confirms the exact `tool_input` field names of their edit/write tools (the adapter already falls back across
the common field names and fails closed when a write path cannot be resolved). Gemini CLI is intentionally not
covered (see above).
