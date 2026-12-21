# TollWire

[![npm: @tollwire/guardrail-plugin](https://img.shields.io/npm/v/@tollwire/guardrail-plugin?label=%40tollwire%2Fguardrail-plugin)](https://www.npmjs.com/package/@tollwire/guardrail-plugin)
[![npm: @tollwire/evidence-mcp](https://img.shields.io/npm/v/@tollwire/evidence-mcp?label=%40tollwire%2Fevidence-mcp)](https://www.npmjs.com/package/@tollwire/evidence-mcp)

TollWire ergänzt KI-Coding-Agenten um eine Kontrollschicht: Es prüft Schreibzugriffe, Shell-Befehle und neue Abhängigkeiten vor der Ausführung, blockiert erkannte Verstöße und führt ein manipulationserkennendes Protokoll über gemeldete Änderungen, Scans und Freigaben, das Sie als Nachweis in Audits verwenden können. Der Code läuft lokal.

<p align="center">
  <img src="assets/logo-animated.svg" alt="TollWire: das Agenten-Kontroll-Emblem im automatischen Wechsel durch seine drei Zustände — Kontrolle aktiv (cyan), Freigabe erforderlich (amber), Aktion blockiert (rot) — neben dem Schriftzug TollWire." width="520">
</p>

Frei für nicht-kommerzielle Nutzung — siehe [LICENSE](LICENSE). Alles läuft auf Ihrem Rechner — die Community-Plugins senden selbst keine Netzwerkanfragen.

**Linux · Windows · macOS** — die Community-Plugins und der PreToolUse-Hook laufen auf allen drei Plattformen; siehe [Plattformen](#plattformen) für den genauen Stand je Plattform.

[Schnellstart](#schnellstart) · [Was Sie erhalten](#was-sie-erhalten) · [Community-Edition](#community-edition) · [Enterprise-Edition](#enterprise-edition) · [Download prüfen](#download-prüfen) · [Grundsätze und Grenzen](#grundsätze-und-grenzen) · [FAQ](#faq) · [English version](README.md)

**Status-Legende:** `[Verfügbar]` ausgeliefert und belegt · `[Verfügbar, Abnahme steht aus]` umgesetzt und getestet, Abnahme auf dem Zielsystem läuft noch · `[Verfügbar, eingeschränkt]` umgesetzt, mit benannter Grenze · `[Im Repository, Standard aus]` umgesetzt, im Auslieferungszustand deaktiviert · `[In Planung]` nur Entwurf, nicht umgesetzt.

---

## Schnellstart

```text
/plugin marketplace add TollWire/tollwire
/plugin install tollwire-guardrail@tollwire
/plugin install tollwire-evidence@tollwire
```

Jedes Plugin installiert sich einzeln und bringt seinen eigenen MCP-Server-Code mit — keine separate npm-Abhängigkeit für den Plugin-Weg.

![Hook-Ausgabe: Schreibzugriff auf .git/hooks/pre-commit als geschützter Pfad blockiert](assets/screenshots/01-hook-protected-path.png)

*(Demo-Projekt mit neutralen Demodaten. Weitere Screenshots: [Abhängigkeits-Blockierung](assets/screenshots/02-hook-dependency-not-allowed.png), [Blockierung außerhalb des Projekts](assets/screenshots/03-hook-outside-project.png), [Nachweisprotokoll](assets/screenshots/05-evidence-log-and-report.png), [Monitor-Ansicht](assets/screenshots/06-monitor-user-view.png).)*

Eigenständiger Nachweis-Server (außerhalb des Claude-Code-Plugin-Systems):

```bash
claude mcp add --scope user --transport stdio tollwire-evidence -- npx -y @tollwire/evidence-mcp
```

> Dieser eigenständige Weg braucht das veröffentlichte npm-Paket `@tollwire/evidence-mcp`. Prüfen Sie zuerst das Badge oben — zeigt es keine Version, ist das Paket noch nicht veröffentlicht und dieser Befehl schlägt mit 404 fehl. Die Plugin-Installation oben hat diese Abhängigkeit nicht.

Voraussetzungen: Node.js ≥22.12.0, npm im `PATH`. Getestet mit Claude Code 2.1.302 (2026-10-30). Windows: Der Hook läuft über einen `cmd`-Starter, der den Aufruf blockiert, wenn er nicht starten kann.

---

## Was Sie erhalten

- **Prüfung, bevor ein Werkzeug läuft.** Ein PreToolUse-Hook prüft Schreibzugriffe, Shell-Befehle und neue Abhängigkeiten in Claude Code. `[Verfügbar, eingeschränkt — heuristisch, siehe Grenzen]`
- **Nachweise, die Sie weitergeben können.** Ein hash-verkettetes Protokoll erfasst Änderungen, Scans, Reviews, Freigaben, Deployments und Vorfälle. `[Verfügbar]`
- **Eine Entscheidungslogik für mehrere Agenten.** Hook-Adapter für OpenAI Codex CLI, GitHub Copilot CLI, xAI Grok Build und Cursor Agent. `[Verfügbar, experimentell]`
- **Eine deterministische Entscheidungsschicht jenseits des Hooks.** Die Execution Security Engine (ESE) ist eine zweite, unabhängige Entscheidungsschicht — dieselbe Aktion, erneut bewertet, fail-closed — für Fälle, die eine einzelne Hook-Prüfung allein nicht vollständig abdeckt. Siehe [Execution Security Engine (ESE)](#execution-security-engine-ese) für den aktuellen Stand. `[Im Repository, Standard aus]`
- **Enterprise-Edition für verwaltete Geräte.** Policy im Besitz von root, Linux-Sandbox, Sperren und Not-Aus, SIEM-Weiterleitung, Admin-Monitor, Flottenverteilung — genauer Stand jedes Bausteins weiter unten.

| Agent | Adapter | Stand | Bei Hook-Fehler/Timeout |
|---|---|---|---|
| Claude Code | natives Plugin | `[Verfügbar]`, getestet mit 2.1.302 | fail-closed für geprüfte Werkzeuge |
| GitHub Copilot CLI | `tollgate-guard-copilot` | `[Verfügbar, experimentell]` | Adapter-Fehler → deny; Timeout → erlaubt |
| xAI Grok Build | `tollgate-guard-grok` | `[Verfügbar, experimentell]` | Adapter-Fehler → deny; Absturz → erlaubt |
| Cursor Agent | `tollgate-guard-cursor` | `[Verfügbar, experimentell]` | erlaubt außer bei `"failClosed": true` |
| OpenAI Codex CLI | `tollgate-guard-codex` | `[Verfügbar, experimentell]` | nicht geprüft |

---

## Community-Edition

Frei für nicht-kommerzielle Nutzung — siehe [LICENSE](LICENSE). Zwei Claude-Code-Plugins, installierbar über den Plugin-Marktplatz oder npm:

| Plugin | Was es tut | Stand |
|---|---|---|
| `tollwire-guardrail` | Blockiert erkannte Schreibzugriffe auf geschützte Pfade, gefährliche Shell-Befehle und Abhängigkeiten außerhalb der Allowlist, vor der Ausführung. Dieselben Prüfungen als MCP-Werkzeuge: `check_command`, `check_path`, `check_dependencies`, `describe_policy`. | `[Verfügbar]` |
| `tollwire-evidence` | MCP-Server für das Nachweisprotokoll: `record_event`, `list_events`, `verify_log`, `create_anchor`, `map_controls`, `export_report`. | `[Verfügbar]` |

- Blockieren geschützter Pfade (z. B. `.git/hooks/`, `.claude/`) — `[Verfügbar]`
- Blockieren von Abhängigkeiten außerhalb der Allowlist (z. B. `npm install`) — `[Verfügbar, eingeschränkt — Installbefehle nur teilweise erfasst]`
- Fail-closed bei Hook-Fehlern, für geprüfte Werkzeuge — `[Verfügbar]`
- Entscheidungsprotokoll: hash-verkettet, redigiert, abschaltbar — `[Verfügbar]`
- Session-Taint (Markierung nach externer/nicht vertrauenswürdiger Quelle) — `[Verfügbar, Durchsetzung je Policy]`
- Externer Anker (`create_anchor`) — `[Verfügbar, Anker ist manuell — die Werkzeuge signieren nicht]`
- Kontrollzuordnung zu ISO/IEC 27001:2022 Anhang A und NIS2 Art. 21 Abs. 2 — **Entwurf, nicht auditiert, keine Konformitätsaussage**

Weitere Coding-Agenten: Adapter seit Version 0.1.6 (`tollgate-guard-codex`, `-copilot`, `-grok`, `-cursor`) — experimentell, gegen dokumentierte Hook-Formate getestet, nicht gegen jede Agenten-Version. Seit 0.1.7 zeigt `tollgate-guard-status` je Agent, ob der Hook eingetragen ist und wie er bei einem Fehler reagiert.

### Deinstallation

```bash
claude plugin uninstall tollwire-guardrail@tollwire --scope user
claude plugin uninstall tollwire-evidence@tollwire --scope user
claude plugin marketplace remove tollwire
```

Die Deinstallation löscht weder Ihr Nachweisprotokoll (`.tollgate/evidence/`) noch Ihr lokales Entscheidungsprotokoll — löschen Sie beides selbst, wenn Sie es nicht mehr brauchen.

---

## Enterprise-Edition

Kommerzielles, lizenzgeschütztes Paket für Administratoren, die Geräte verwalten — ausgeliefert als gebautes, signiertes Paket, nicht als Quellcode. **Zugang nur auf Anfrage:** Öffnen Sie ein Issue mit dem Titel "Commercial license request" in [TollWire/tollwire](https://github.com/TollWire/tollwire) (siehe [LEGAL.md](LEGAL.md)) — beschreiben Sie Ihren Einsatzzweck nur allgemein, keine vertraulichen Angaben; eine kommerzielle Lizenz besteht erst nach schriftlicher Zusage.

| Baustein | Was es tut | Stand |
|---|---|---|
| Policy im Besitz von root, Managed-Mode, fail-closed | Nutzer und Agenten können sie nicht ändern | `[Verfügbar, Linux]` |
| Signierte Policy-Bundles (`tollgate-policy keygen/sign/verify`) | Ed25519-signierte Policy-Verteilung | `[Verfügbar, Linux]` |
| Signierte, ablaufende Lizenz (Ed25519-Anker im Paket) | Bei Ablauf schaltet heute die SIEM-Weiterleitung ab; weitere Lizenzgates geplant | `[Verfügbar, Linux]` |
| **Sandbox** (rootloses Podman, Egress-Allowlist-Proxy, Attest) | Agent hat keine Route nach außen außer über einen allowlisteten HTTPS-Proxy | `[Verfügbar, Linux]` — **17/17 Live-Prüfungen bestanden**, Ubuntu + Podman 4.9.3 (2026-11-26) |
| OS-native "Lite"-Sandbox (kein Container-Daemon) | Linux: bubblewrap. macOS: sandbox-exec/Seatbelt. Windows: Windows Sandbox (`.wsb`). Offline-first per Design. | `[Verfügbar, Abnahme steht aus]` — Builder und Starter (schreibt auf operator-eigenen Pfad, startet den Prozess über einen festen absoluten Binärpfad, mit simuliertem Start getestet) für alle drei Plattformen umgesetzt; **echte Hardware-Abnahme steht auf allen dreien noch aus** |
| Sandbox Option A (Anbindung einer vorhandenen Ausführungs-Sandbox) | `tollgate-sandbox attach` | `[In Planung]` — nur Konzept, nicht umgesetzt |
| **Sperren & Not-Aus** (Benutzer, Sitzung, Werkzeug/MCP-Server, Not-Aus) | Wirkt auf Hook-Ebene, nicht auf bereits laufende Prozesse | `[Verfügbar, Linux]`, Abnahme auf Testsystem steht aus. **Windows/macOS: Design entschieden, noch kein Code.** |
| **Zentraler Not-Aus über Fleet/MDM** | Signierter, Pull-basierter Fernauslöser (Lizenz-Feature `fleet_kill_switch`); kann eine bestehende Sperre nur verschärfen, nie remote aufheben — strukturell erzwungen: der Befehls-Parser kennt gar keinen Entsperren-Zweig | `[In Planung, Kern-Verifikationslogik umgesetzt]` — Transport-Wahl ist offene Entscheidung |
| Agenten-Identität und -Rollen | Jedes Agentenkonto bekommt eine zentral zugewiesene Rolle (erlaubte Aktionsklassen); Verändern/Ausführen braucht standardmäßig eine Freigabe je Aktion; eine kompromittierte oder manipulierte Sitzung wird automatisch auf eine reine Leserolle eingeschränkt, unabhängig von der zugewiesenen Rolle | `[In Planung]` — Entwurf in aktiver Prüfung, noch nicht umgesetzt |
| **Monitor** | Lokale, nur lesende Protokoll-Ansicht auf Loopback; Nutzer- vs. Admin-Ansicht (Admin-Zugriff protokolliert) | `[Verfügbar]`, Umfang zwischen Quellen nicht vollständig gegengeprüft |
| **SIEM-Weiterleitung** | Relay + Sender an ein allowlistetes HTTPS-Ziel, TLS, lizenzgebunden | `[Verfügbar, Linux]`, **Live-Abnahme gegen ein reales SIEM steht aus** (#238) |
| Ausgabeformate `tollgate.siem.v1`, ECS, OCSF 1.3.0, CEF | | `[Verfügbar, im Code]`, SIEM-seitige Abnahme steht aus, OCSF-Klassenwahl vorläufig |
| Transport Splunk HTTP Event Collector | | `[Im Repository, Standard aus]`, Live-Abnahme steht aus (#238) |
| Transporte Microsoft Sentinel / Elastic / Pull-API | | `[In Planung]` |
| **Flotte** | Signierte Policy-Bundles + MDM-Rollout-Doku für macOS (Jamf/Intune/Kandji) | `[Verfügbar, Teilumfang]` — Host-seitiges `apply`/`sync`/`status`/`rollback` und Rollout-Ringe `[In Planung]` |
| Lizenzgates für `admin_locks`, `monitor`, `fleet`, `execution_security_engine`, `fleet_kill_switch` | | `[In Planung]` für alle fünf — das Lizenzschema kennt diese Feature-Namen bereits (eine Lizenz kann sie tragen), aber nur `siem_forwarding` hat heute eine echte `featureGate()`-Prüfstelle; keines der übrigen sieben definierten Features (diese fünf plus `relay` und `sandbox_remote`) schaltet bisher irgendein Verhalten |
| **Execution Security Engine (ESE)** | Deterministische, fail-closed Entscheidungsschicht jenseits des PreToolUse-Hooks (Phase 1: `decide()`; Phase 2: Modi `off`/`observe`/`enforce`; Phase 3: eine Eskalations-*Anfrage*, noch an nichts angeschlossen) | `[Im Repository, Standard aus]` — ins signierte Enterprise-Paket aufgenommen; Installer-Aktivierung auf dem Kundensystem steht noch aus |

### Execution Security Engine (ESE)

Eine zweite, unabhängige Entscheidungsschicht, aufgesetzt auf den Hook statt in ihn eingebaut. Wo der PreToolUse-Hook eine deterministische Allow/Deny-Entscheidung je Werkzeugaufruf trifft, bewertet die ESE dieselbe Aktion erneut über einen eigenen Klassifizierer und eine eigene Policy-Zusammenführung — globale Regeln sperren zuerst, ein Projekt kann nur zusätzlich verschärfen, nie lockern — und kommt zu einem eigenen, ebenso deterministischen, fail-closed Urteil. Sie ersetzt den Guardrail-Hook nie und hängt nie von dessen Vorhandensein ab; beide sind architektonisch unabhängig, damit ein Ausfall oder eine Lücke in einer Schicht die andere nicht stillschweigend deaktiviert.

- **Phase 1 — `decide()`.** Eine reine, synchrone Entscheidungsfunktion: `ALLOW | DENY | REQUIRE_APPROVAL | RESTRICT | INDETERMINATE | ERROR`, mit einem festen, versionierten Reason-Code-Katalog und einer Policy-Zusammenführung (globale Sperre gewinnt immer, eine Projekt-Policy kann nur weiter einschränken). Fehlender oder nicht vertrauenswürdiger Kontext gilt nie als sicher.
- **Phase 2 — Durchsetzungsmodi.** `off` (Standard, kein Verhaltensunterschied) → `observe` (Schattenmodus: genau ein Evidenz-Ereignis je Entscheidung, blockiert nie) → `enforce` (übersetzt eine Sperre/Freigabe-Anforderung in einen harten Stopp). Der Rollout folgt strikt dieser Reihenfolge; `enforce` ist nie der Startmodus.
- **Phase 3 — Eskalations-Anfrage (minimal).** Bei einer `enforce`+Sperr-Entscheidung kann ein optionaler, additiver Callback eine strukturierte Sitzungs-Sperr-*Anfrage* erhalten (`{kind: "session", session_id, reason}`). Die ESE schreibt nie selbst eine Admin-Sperre — das bleibt eine eigene, vom Menschen geprüfte Änderung — hier existiert also nur die Anfrage-Seite, noch ohne angeschlossenen Empfänger.
- **Aktueller Stand.** Seit Dezember 2026 additiv in der eigenen Entwicklungsumgebung dieses Projekts verdrahtet, lauffähig im `observe`-Modus, aber derzeit auf `off` gesetzt. **Die Paketierung ins kundenseitig ausgelieferte Enterprise-Paket ist fertig**: der gebaute Hook (`ese/ese-hook.mjs`) liegt im signierten Tarball, und die Policy-Vorlage trägt einen sicheren Default `"ese": {"mode": "observe"}`. **Noch offen:** der Installer-Schritt, der den Hook auf einem Kundensystem tatsächlich registriert und aktiviert (setzt `TOLLGATE_ESE_MODE` aus diesem Policy-Feld) — bis dahin bleibt der ausgelieferte Hook bei einer echten Installation inaktiv.

**Praxisbeleg.** Gebaut und ausgeführt gegen Commit `e1a9100` des Entwicklungs-Repositories (`npm run build && npm run smoke` in `product/ese`) — kein simuliertes Transkript, der tatsächlich gebaute Hook mit echter Werkzeugaufruf-Eingabe:

```
$ npm run smoke
PASS  exit=0 (want 0)  off + dangerous write never blocks
PASS  exit=0 (want 0)  observe + dangerous write never blocks (evidence only)
PASS  exit=2 (want 2)  enforce with defaults fails closed (untrusted context)
PASS  exit=0 (want 0)  enforce + trusted + guardrail policy permits a benign read
PASS  exit=2 (want 2)  enforce + trusted + guardrail policy blocks a rejected write
smoke: all 5 cases passed.
```

Vier direkte Aufrufe des gebauten `dist/ese-hook.mjs`, dieselbe Binärdatei, jeweils ein echter Werkzeugaufruf über stdin:

```
$ enforce-Modus, kein Trust-Kontext → fail-closed
TollGate ESE: blocked (INDETERMINATE_UNTRUSTED_CONTEXT; policy ese-default@1; action 582d3359-...).
Exit-Code: 2

$ enforce-Modus, trusted + Guardrail-Policy, harmloser Read → ALLOW
Exit-Code: 0

$ enforce-Modus, trusted, Schreibzugriff auf /etc/hosts → DENY
TollGate ESE: blocked (DENY_GUARDRAIL_OUTSIDE_PROJECT; policy ese-default@1; action b03d05b9-...).
Exit-Code: 2

$ observe-Modus, derselbe gefährliche Schreibzugriff → nie blockierend (Schatten)
Exit-Code: 0
```

Reproduzierbar mit jedem Checkout des Repositories: `cd product/ese && npm ci && npm run build && npm run smoke`.

### Plattformen

| Plattform | Stand |
|---|---|
| **Linux** | `[Verfügbar]` — vollständigste Plattform; Sandbox, Sperren, SIEM, Monitor zuerst hier getestet |
| **Windows** | Policy-Durchsetzung, Ereignisschreiber, Dienst-Hosting umgesetzt (`[Verfügbar, Abnahme steht aus]`); nicht-blockierender CI-Testlauf existiert (`windows.yml`); vollständige Hardware-Abnahme offen. Sperren/Not-Aus: auf dieser Plattform noch nicht umgesetzt. |
| **macOS** | Policy-Durchsetzung und Dienst-Bausteine umgesetzt (`[Verfügbar, Abnahme steht aus]`); Unternehmensmodus im ausgelieferten Plugin **ausgeschaltet** (`MACOS_ENTERPRISE_ACCEPTED = false`) bis zur Hardware-Abnahme. Sperren/Not-Aus: auf dieser Plattform noch nicht umgesetzt. |

Anfragen zur Enterprise-Edition: siehe [LEGAL.md](LEGAL.md).

---

## Download prüfen

```bash
sha256sum --check --strict SHA256SUMS
npm view @tollwire/<package>@<version> dist.integrity
```

Der erste Befehl prüft die Datei gegen die `SHA256SUMS` des GitHub-Releases. Der zweite muss dem `sha512-`-Wert Ihrer `.tgz`-Datei entsprechen. Für das Enterprise-Paket prüfen Sie vor der Installation Signatur und Prüfsumme.

Signier-Werkzeuge für Community-Artefakte existieren (`pack-community.mjs`, `verify-artifact.mjs`) `[Verfügbar, Werkzeuge]`, aber **der veröffentlichte Signier-Schlüssel und Fingerabdruck liegen noch nicht vor** — bis dahin trägt kein Community-Artefakt praktisch eine prüfbare Signatur.

Legen Sie die geprüfte Version fest. Lassen Sie die automatische Marktplatz-Aktualisierung aus, solange Sie das Release nicht geprüft haben.

---

## Grundsätze und Grenzen

- **Defense in Depth, kein Sandbox-Ersatz.** Unter Linux ergänzt die Enterprise-Sandbox echte Abschottung; überall sonst ist TollWire eine Policy- und Nachweisschicht über Ihren bestehenden Kontrollen.
- **Shell-Prüfung ist bewusst heuristisch.** Skriptdateien (`bash x.sh`, `./x.sh`, `source x.sh`), Module (`python -m`), `make`, `npm run` und selbstschreibende Programme werden nicht analysiert — solche Aufrufe sind erlaubt.
- **Inline-Interpreter-Code wird gegen bekannte APIs geprüft, nicht vollständig verstanden.** `python -c`, `node -e`, `perl`/`ruby -e`, `php -r` werden auf bekannte Schreib-/Prozess-APIs durchsucht (listenbasierte Heuristik); unbekannte Bibliotheken oder verschleierter Code werden nicht erkannt.
- **Keine Laufzeit-Kontrolle auf Kernel-Ebene außerhalb der Linux-Sandbox.** Ohne sie gibt es keine eBPF-/Seccomp- oder Endpoint-Security-Kontrolle darüber, was ein gestarteter Prozess tut — das gilt für jeden intent-basierten Hook, nicht nur TollWire, und ist als dauerhafte Architekturgrenze dokumentiert.
- **Laufende Prozesse sind unberührt.** Lange Shell-Befehle, Hintergrundjobs und bereits gestartete MCP-Server laufen weiter — auch unter Sperren und dem Enterprise-Not-Aus.
- **Das Nachweisprotokoll erkennt Änderungen, verhindert sie nicht.** Schutz gilt bis zum letzten externen Anker; `actor` und `anchor`-Ereignisse sind selbst angegeben, nie unabhängig geprüft.
- **Kontrollzuordnung (ISO/IEC 27001:2022 Anhang A, NIS2 Art. 21 Abs. 2) ist ein Entwurf**, nicht auditiert, keine Konformitätsaussage. Für andere Regularien wie BSI C5 oder NIST AI RMF existiert noch keine Zuordnung.
- **macOS.** Der Unternehmensmodus für macOS ist im ausgelieferten Plugin ausgeschaltet (`MACOS_ENTERPRISE_ACCEPTED = false`).
- **Vor Version 1.0** können sich Schnittstellen der Community-Plugins inkompatibel ändern.

## FAQ

**Sendet TollWire meinen Code irgendwohin?** Nein. Die Community-Plugins senden selbst keine Netzwerkanfragen. Die Enterprise-Edition kommuniziert nur mit dem einen allowlisteten SIEM-Ziel, das Sie konfigurieren.

**Ersetzt TollWire eine Sandbox?** Nein — unter Linux ergänzt die Enterprise-Sandbox echte Abschottung; überall sonst ist TollWire eine Policy- und Nachweisschicht, kein Sandbox-Ersatz.

**Kann ich das kommerziell nutzen?** Die Community-Edition ist nur für nicht-kommerzielle Nutzung frei — siehe [LICENSE](LICENSE). Für kommerzielle Nutzung fragen Sie die Enterprise-Lizenz an — siehe [Enterprise-Edition](#enterprise-edition).

**Was unterscheidet die Plugin- von der eigenständigen MCP-Installation?** Die Plugin-Installation bringt ihren Code mit, keine npm-Abhängigkeit. Der eigenständige `npx`-Weg braucht das veröffentlichte Paket `@tollwire/evidence-mcp` — prüfen Sie vorher das Badge oben.

## Namen

Meldungen an Sie verwenden den Namen TollWire (`TollWire guardrail: …`). Einige technische Kennungen tragen noch den früheren Namen TollGate: Umgebungsvariablen (`TOLLGATE_*`), Verzeichnisse (`.tollgate/`, `/etc/tollgate/`), das Ereignisschema `tollgate.event.v1` und die MCP-Servernamen in den Plugins (`tollgate-guardrail`, `tollgate-evidence`). Sie funktionieren wie dokumentiert weiter.

## Beiträge und Sicherheit

- [CONTRIBUTING.md](CONTRIBUTING.md): Issues und Fehlermeldungen sind willkommen; Pull Requests von Dritten werden nicht angenommen.
- [SECURITY.md](SECURITY.md): Sicherheitslücken bitte vertraulich melden, nicht als öffentliches Issue.

## Lizenz

Siehe [LICENSE](LICENSE) und [LEGAL.md](LEGAL.md). Den von der Lizenz verlangten Hinweis finden Sie in [NOTICE](NOTICE).

## Dokumentation

- [Releases](https://github.com/TollWire/tollwire/releases): Pakete und `SHA256SUMS` je Version.
- [npm: @tollwire/guardrail-plugin](https://www.npmjs.com/package/@tollwire/guardrail-plugin) und [npm: @tollwire/evidence-mcp](https://www.npmjs.com/package/@tollwire/evidence-mcp).
- [Claude Code Plugin-Sicherheit](https://code.claude.com/docs/en/plugins/security): was ein installiertes Plugin ausführen kann.
- [Architektur (interaktiv)](https://tollwire.github.io/tollwire/architecture.html).
- [English version](README.md)
