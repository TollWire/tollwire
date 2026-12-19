# TollWire

[![npm: @tollwire/guardrail-plugin](https://img.shields.io/npm/v/@tollwire/guardrail-plugin?label=%40tollwire%2Fguardrail-plugin)](https://www.npmjs.com/package/@tollwire/guardrail-plugin)
[![npm: @tollwire/evidence-mcp](https://img.shields.io/npm/v/@tollwire/evidence-mcp?label=%40tollwire%2Fevidence-mcp)](https://www.npmjs.com/package/@tollwire/evidence-mcp)

TollWire ergänzt KI-Coding-Agenten um eine Kontrollschicht: Es prüft Schreibzugriffe, Shell-Befehle und neue Abhängigkeiten vor der Ausführung, blockiert erkannte Verstöße und führt ein manipulationserkennendes Protokoll über gemeldete Änderungen, Scans und Freigaben, das Sie als Nachweis in Audits verwenden können. Der Code läuft lokal.

English version: [README.md](README.md)

[Was Sie erhalten](#was-sie-erhalten) · [Community-Edition](#community-edition) · [Enterprise-Edition](#enterprise-edition) · [Schnellstart](#schnellstart) · [Download prüfen](#download-prüfen) · [Grundsätze und Umfang](#grundsätze-und-umfang)

## Was Sie erhalten

- **Prüfung, bevor ein Werkzeug läuft.** Ein PreToolUse-Hook prüft in Claude Code Schreibzugriffe, Shell-Befehle und neue Abhängigkeiten. Erkannte Verstöße werden blockiert, bevor sie ausgeführt werden.
- **Nachweise, die Sie weitergeben können.** Ein hash-verkettetes Protokoll erfasst Änderungen, Scans, Reviews, Freigaben, Deployments und Vorfälle. Sie können die Kette prüfen, einen externen Anker speichern und einen Markdown-Bericht exportieren.
- **Eine Entscheidungslogik für mehrere Agenten.** Hook-Adapter für OpenAI Codex CLI, GitHub Copilot CLI, xAI Grok Build und Cursor Agent übergeben ihre Aufrufe vor der Ausführung an dieselbe Policy (experimentell).
- **Enterprise-Edition für verwaltete Geräte.** Eine Policy im Besitz von root, die Benutzer und Agenten nicht ändern können, eine Sandbox für Agenten unter Linux, Sperren und Not-Aus, die Weiterleitung der Entscheidungsereignisse an Ihr SIEM sowie eine Monitor-Ansicht für Administratoren.

Alles läuft auf Ihrem Rechner. Die Community-Plugins senden selbst keine Netzwerkanfragen.

## Community-Edition

Zwei Plugins für Claude Code, installierbar über den Claude-Code-Plugin-Marktplatz oder über npm:

| Plugin | Was es tut |
|---|---|
| `tollwire-guardrail` | Blockiert erkannte Schreibzugriffe auf geschützte Pfade, gefährliche Shell-Befehle und Abhängigkeiten, die nicht auf der Allowlist stehen, bevor der Werkzeugaufruf läuft. Dieselben Prüfungen stehen als MCP-Werkzeuge bereit: `check_command`, `check_path`, `check_dependencies`, `describe_policy`. |
| `tollwire-evidence` | MCP-Server für das Nachweisprotokoll: `record_event`, `list_events`, `verify_log`, `create_anchor`, `map_controls`, `export_report`. |

![Hook-Ausgabe: Schreibzugriff auf .git/hooks/pre-commit als geschützter Pfad blockiert](assets/screenshots/01-hook-protected-path.png)
![Hook-Ausgabe: npm install left-pad blockiert, Abhängigkeit nicht auf der Allowlist](assets/screenshots/02-hook-dependency-not-allowed.png)
![Hook-Ausgabe: Schreibzugriff auf /etc/demo-outside.txt blockiert, außerhalb des Projektverzeichnisses](assets/screenshots/03-hook-outside-project.png)

Die Screenshots zeigen ein temporäres Demo-Projekt mit neutralen Demodaten.

![MCP-Sitzung mit dem Nachweis-Server: drei protokollierte Ereignisse, Kettenprüfung und Beginn des deutschen Berichts](assets/screenshots/05-evidence-log-and-report.png)
![Monitor-Benutzeransicht: gültige Kette, zwei Demo-Sitzungen mit Erlaubt- und Verweigert-Entscheidungen](assets/screenshots/06-monitor-user-view.png)

## Schnellstart

Guardrail und Nachweisprotokoll als Claude-Code-Plugins, drei Befehle in Claude Code:

```text
/plugin marketplace add TollWire/tollwire
/plugin install tollwire-guardrail@tollwire
/plugin install tollwire-evidence@tollwire
```

Jedes Plugin lässt sich einzeln installieren. Wenn Sie nur den Nachweis-Server nutzen möchten, fügen Sie ihn mit einem Befehl in der Shell hinzu:

```bash
claude mcp add --scope user --transport stdio tollwire-evidence -- npx -y @tollwire/evidence-mcp
```

Zum Festlegen auf eine Version nutzen Sie `/plugin marketplace add TollWire/tollwire#<tag>` oder eine genaue Version für `npx`, zum Beispiel `npx -y @tollwire/evidence-mcp@<exact-version>`.

Voraussetzungen: Node.js 22.12.0 oder neuer sowie npm im `PATH`. Getestet mit Claude Code 2.1.302 (Guardrail-Plugin, 2026-10-30).

Windows: Der Hook läuft nativ über einen `cmd`-Starter (`hooks.windows.json`), der das aktuelle Verzeichnis nicht nach Programmen durchsucht und den Aufruf blockiert, wenn der Starter nicht starten kann.

Weitere Coding-Agenten: Hook-Adapter seit Version 0.1.6 (`tollgate-guard-codex`, `tollgate-guard-copilot`, `tollgate-guard-grok`, `tollgate-guard-cursor`). Seit Version 0.1.7 zeigt `tollgate-guard-status` je Agent, ob der Hook eingetragen ist und wie er bei einem Fehler reagiert.

## Enterprise-Edition

Die Enterprise-Edition ist ein kommerzielles Paket für Administratoren, die Geräte verwalten. Sie wird als gebautes, signiertes Paket ausgeliefert, nicht als Quellcode.

- **Signiertes Paket.** Jedes Release enthält das Paket, eine Datei mit SHA-256-Prüfsumme (`.sha256`) und eine Ed25519-Signatur (`.sig`). Das Paket enthält kompilierte Dateien, den Installer, Policy-Vorlagen, Dienste und Dokumentation. Version 1.0.0.
- **Policy im Besitz von root.** Benutzer und Agenten können die Enterprise-Policy nicht ändern. Der Unternehmensmodus arbeitet fail-closed: Kann eine Prüfung nicht erfolgen, wird der Aufruf blockiert.
- **Sandbox (Linux).** Der Agent läuft in einem rootlosen Podman-Container. Der Agent-Container hat keine Route nach außen; der einzige Ausgang ist ein Egress-Proxy. Der Proxy leitet HTTPS-Verbindungen nur zu Hostnamen auf einer Allowlist weiter und lehnt alle anderen Anfragen ab. Zwei Netze, eines intern und eines extern, trennen den Agenten vom Proxy. Eine signierte Bescheinigung (Attest) teilt dem Hook mit, dass er in der Sandbox läuft. Im Modus „Sandbox erforderlich“ blockiert der Hook jeden Aufruf außerhalb der Sandbox. Zugangsdaten werden pro Sitzung als Podman-Secret übergeben; Container, Netze und Secret werden am Sitzungsende entfernt.
- **Live-Test.** 17 von 17 Prüfungen bestanden auf Ubuntu mit Podman 4.9.3 (Testprotokoll vom 2026-11-26).
- **Sperren und Not-Aus.** Administratoren können einen Benutzer oder ein Werkzeug sperren und die Aktivität der Agenten auf dem Gerät sofort anhalten.
- **Monitor.** Eine lokale, nur lesende Ansicht des Entscheidungsprotokolls auf der Loopback-Schnittstelle. Benutzer sehen ihre eigenen Ereignisse; Administratoren nutzen eine Admin-Ansicht, deren Zugriffe protokolliert werden.
- **SIEM-Weiterleitung.** Entscheidungsereignisse werden an ein SIEM weitergeleitet, mit einer Integration für Wazuh und einer Weiterleitung an Splunk HTTP Event Collector.
- **Flotte.** Der Installer richtet einen verwalteten Linux-Host ein und führt eine Systemprüfung aus. Für macOS ist ein Rollout über MDM (Jamf, Intune, Kandji) dokumentiert.

Plattformen: Das Linux-Paket enthält Installer, Sandbox, Sperren, Not-Aus und Monitor. Die Windows- und macOS-Pakete liefern Installer sowie die Bausteine für Policy und Dienste der jeweiligen Plattform. Der Unternehmensmodus für macOS ist im ausgelieferten Plugin ausgeschaltet und wird über einen eigenen Schritt aktiviert (siehe [Grundsätze und Umfang](#grundsätze-und-umfang)).

Anfragen zur Enterprise-Edition: siehe [LEGAL.md](LEGAL.md).

## Download prüfen

Prüfen Sie die heruntergeladene Datei, bevor Sie sie installieren:

```bash
sha256sum --check --strict SHA256SUMS
npm view @tollwire/<package>@<version> dist.integrity
```

Der erste Befehl prüft die Datei gegen die `SHA256SUMS` des GitHub-Releases. Der zweite zeigt den Integritätswert, den npm ausliefert; er muss dem `sha512-`-Wert Ihrer `.tgz`-Datei entsprechen. Für das Enterprise-Paket prüfen Sie vor der Installation Signatur und Prüfsumme.

Legen Sie die Version fest, die Sie geprüft haben. Die automatische Aktualisierung von Marktplätzen Dritter ist standardmäßig aus; lassen Sie sie aus, solange Sie das Release nicht geprüft haben.

## Grundsätze und Umfang

- **Defense in Depth.** TollWire ergänzt Ihre bestehenden Kontrollen um eine Policy-Schicht und ein Nachweisprotokoll. Unter Linux ergänzt die Sandbox die Abschottung der Agenten. TollWire ist eine Schicht in einem größeren Aufbau.
- **Shell-Befehle werden heuristisch geprüft.** Skriptdateien (`bash x.sh`, `./x.sh`, `source x.sh`), Python-Module (`python -m`), `make`, `npm run` und Programme, die selbst Dateien schreiben, werden nicht analysiert; solche Aufrufe sind erlaubt.
- **Der Hook braucht Claude Code.** Das Plugin oder die Projekteinstellungen müssen in dem Verzeichnis aktiv sein, aus dem Claude Code gestartet wird.
- **Das Nachweisprotokoll erkennt Änderungen.** Es verhindert sie nicht. Externe Anker schützen das Protokoll bis zum letzten Anker; spätere Einträge sind nicht abgedeckt. Die Werte `actor` und die Ereignisse `anchor` sind selbst angegeben.
- **Die Zuordnung zu Kontrollen ist ein Entwurf.** Die Zuordnung zu ISO/IEC 27001:2022 Anhang A und NIS2 Artikel 21 Absatz 2 ist nicht geprüft und kein Nachweis für eine Übereinstimmung mit einem der beiden Standards.
- **Versionen.** Vor Version 1.0 können sich die Schnittstellen der Community-Plugins inkompatibel ändern.
- **macOS.** Der Unternehmensmodus für macOS ist im ausgelieferten Plugin ausgeschaltet (`MACOS_ENTERPRISE_ACCEPTED = false`).
- **Nicht im ausgelieferten Paket.** Die Entscheidungsschicht ESE und die Unterstützung externer Sandbox-Anbieter (über die rootlose Podman-Sandbox hinaus) sind nicht Teil des ausgelieferten Enterprise-Pakets.
- **Protokolle.** Die Community-Plugins schreiben ihr Entscheidungsprotokoll lokal und lassen sich in der Benutzerkonfiguration abschalten. Meldungen des Hooks gehen an stderr.

## Deinstallation

```bash
claude plugin uninstall tollwire-guardrail@tollwire --scope user
claude plugin uninstall tollwire-evidence@tollwire --scope user
claude plugin marketplace remove tollwire
```

Verwenden Sie den Geltungsbereich, mit dem Sie installiert haben. Die Deinstallation löscht weder Ihr Nachweisprotokoll (`.tollgate/evidence/` im Projekt) noch Ihr Entscheidungsprotokoll in den Benutzerverzeichnissen. Löschen Sie beides selbst, wenn Sie es nicht mehr brauchen.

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
