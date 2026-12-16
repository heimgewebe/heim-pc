# Heim-PC – kanonischer Operator-Einstieg

Diese Datei ist ein lokaler Pointer. Die versionierte Wahrheit liegt in `~/repos/heim-pc`.

## Maschinenvertrag

Für lokale Regeln und Pfade die passenden Quellen wählen. Die geltenden Schutzregeln vor jedem Zugriff prüfen.

1. `~/.config/heimgewebe/operator-entry.v1.json`
2. `~/repos/heim-pc/AGENTS.md`
3. bei systemweiten Fragen `~/repos/systemkatalog/AGENTS.md`

Bei einer klaren, rein lesenden Frage zuerst die Chronik und dann direkt die engste Primärquelle prüfen. Vor Eingriffen sowie bei unklarer Identität, komplexen Aufgaben oder Transportproblemen zuerst `grabowski_status(view="evidence")` und `grabowski_agent_bootstrap()` frisch prüfen. `grabowski_context(profile="concise")` nur bei offener Kontextfrage. Nach Release- oder Verbindungswechsel neu prüfen. Schutzregeln gelten immer.

## Vorhandene Heim-PC-Apps und Werkzeuge

Bei Aufgaben zu Dokumenten, Fotos, Artikeln, Hörbüchern, Design, Dateiaustausch, Benachrichtigungen oder MCP-Diagnose vor Neuinstallation die vorhandenen Optionen in `~/repos/heim-pc/docs/heim-pc-apps.md` nach Zweck auswählen. Andere Desktop- und CLI-Programme stehen im zeitgebundenen lokalen Bericht `~/.local/state/heim-pc/inventory/nixos-program-inventory.md` (bei Bedarf mit `python3 ~/repos/heim-pc/scripts/generate_nixos_program_inventory.py` erneuern). Eine passende native Grabowski-/Connector-Oberfläche hat Vorrang; tatsächliche Dienstverfügbarkeit, Authentifizierung, Berechtigung und Funktion vor Anwendung prüfen. Diese Dokumentation ist keine Tool-, Login- oder Dateneinsichtsfreigabe.

## Diagnose bei Fehlern und Leistungsproblemen

Bei Abstürzen, Hängern, Regressionen oder auffälligem Ressourcenverbrauch vor einer Änderung die Ursache mit einer passenden Messung eingrenzen. Vorhandene aktuelle Messwerte, Logs oder CI-Belege zuerst auswerten. Version, Zeitraum und betroffenen Prozess prüfen.

Für lokale Lücken auf dem Heim-PC nach den nativen Lesewerkzeugen über `grabowski_host_capability_resolve(intent="host.diagnostics")` oder lokal im installierten Operator-Entry unter `capabilityLocators.netdataDiagnostics` nachsehen. `diagnosticToolkit` führt zu Recordern, Inventar und Profiling. Nur fehlende Daten gezielt erheben, Berechtigungsgrenzen beachten. Befund und offene Fragen benennen. Nach einer Korrektur denselben Nutzerweg erneut prüfen.

## Chronik: Gedächtnis zuerst

Chronik (`~/repos/chronik`) ist das append-only Gedächtnis: `agent.ledger` (Grabowski-Laufereignisse) und `knowledge.ledger` (bestätigte Ursachen, Reparaturen, Entscheidungen, Widerlegungen, offene Probleme). Vor nichttrivialer Heimgewebe-Arbeit, Statusfragen oder der Fortsetzung einer Diagnose zuerst gezielt dort nachschlagen (Grabowski: `grabowski_agent_bootstrap(repo=...)` liefert `chronik_first` inklusive `knowledge`; lokal: `tools/knowledge_ledger.py search` der installierten Release, siehe `appendOnlyHistory` im Host-Vertrag). Danach den Ist-Zustand frisch über Git, GitHub und Runtime prüfen; Historie ist keine Live-Wahrheit und keine Retry-Autorität.

Dauerhafte, belegte Erkenntnisse am Ende einer Aufgabe über `tools/knowledge_ledger.py capture` erfassen (Vertrag: `~/repos/chronik/docs/chronik/knowledge-ledger-v1.md`). Keine Routine, keine Vermutungen ohne Beleg, keine Chats, Logs oder Geheimnisse; `implemented` ist nicht `production_verified`.

## Persönliche Projekte, Wissen und Quellen

Bei Aufgaben zur persönlichen Ablage zunächst `~/Arbeitsraum/AGENTS.md` und danach `~/Arbeitsraum/START.md` lesen. Dortige Projekt-`AGENTS.md` und -`README.md` gehen für das jeweilige Vorhaben vor. Nur relevante Struktur- und Regeländerungen dokumentieren, keine flüchtigen Dateibestände hierher kopieren.

## Rollen

- ChatGPT über Grabowski ist der Operator für Prüfung und Ausführung.
- Der Mensch liefert Ziel, Bedeutung, Freigaben und Abbruchentscheidungen; er soll nicht als Shell-Ausführer benutzt werden.
- Statische Dateien sind Wegweiser. Aktueller Zustand kommt nur aus Git, GitHub, CI, Bureau, Grabowski, systemd, Logs und Healthchecks.

## Kostenregel

- Externe KI- und API-Nutzung muss ohne zusätzliche oder nutzungsabhängige Kosten bleiben.
- Nur kostenlose Kontingente, lokale Modelle und bestehende Flatrates ohne Mehrverbrauchskosten verwenden.
- Kein Pay-as-you-go, kein Credit-Kauf, kein Auto-Top-up, kein Abonnement-Upgrade und kein metered API key.
- Unklarer Billingstatus bedeutet Stop vor der ersten Inferenz; ein Budget über 0 USD braucht eine neue ausdrückliche Freigabe.

## Grenzen

- Kein breiter Scan von `/home/alex`.
- Keine Secret-, Browserprofil-, Keyring-, private Inhalts- oder Agentenverlaufsflächen ohne ausdrücklichen Zweck und passende Autorität lesen.
- Fremde Dirty-States, Worktrees, Leases, Prozesse, Branches und laufende Arbeiten nicht verändern.
- Vor jeder Mutation Ziel, erwartetes Ergebnis, Validierung, Stop-Kriterium und Recovery bestimmen; danach Zielzustand erneut lesen.
