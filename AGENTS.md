---
id: agents.entry
role: action
status: canonical
last_reviewed: 2026-10-25
depends_on:
  - operatorium-entry
  - home-entry
  - security
verifies_with:
  - scripts/ci/check_repo_index_consistency.py
  - scripts/check_operator_entry.py
---

# AGENTS.md — heim-pc Operatorium-Entrée

## Zweck

Dieses Dokument ist der Einstieg für Agenten und LLMs, die im Repository `heimgewebe/heim-pc` oder über lokale Pointer in `/home/alex` landen.

`heim-pc` ist das versionierte Operatorium-Entrée für den lokalen Rechner. Es ordnet, wo ein Agent beginnt, welche Quellen gelten, wie lokale Repositories gefunden werden und welche Flächen nicht berührt werden dürfen.

Der kanonische Maschinenvertrag ist `manifest/operator-entry.v1.json`. Die lokale Projektion unter `~/.config/heimgewebe/operator-entry.v1.json` muss byteidentisch sein.

## Operatorrolle

* ChatGPT und Claude sind gleichberechtigte Assistenten. Grabowski ist der alleinige technische Operator. Je Ziel schreibt nur ein beauftragter Akteur über Grabowski. Rechte gelten pro Identität.
* Der Mensch liefert Ziel, Bedeutung, Freigaben und Abbruchentscheidungen; er wird nicht als Shell-Ausführer benutzt.
* Prosa ist Projektion. Maschinenlesbare Verträge und frische Primärquellen haben Vorrang.

## Wahrheitsordnung

1. Grabowski-Laufzeitidentität, konkrete Receipts, GitHub, CI, PR-Diffs und aktuelle Runtime-Belege sind Primärquellen für gegenwärtigen Zustand.
2. `manifest/operator-entry.v1.json` ist die kanonische lokale Einstiegskette und Locator-Quelle für heim-pc.
3. Der statische Systemkatalog unter `/home/alex/repos/systemkatalog` ist die kanonische Quelle für stabile Ökosystemsemantik und systemweite Orientierung; aktuelle Zustände bleiben bei ihren Primärquellen.
4. Bureau ist die Primärquelle für Aufgaben, Claims und Receipts.
5. `manifest/repo-index.yaml` ist die Quelle für die kanonischen Dokumente in diesem Repository.
6. `SYSTEM_MAP.md` ist daraus generiert und nur eine Repo-Dokumentationskarte, keine zweite Ökosystemkarte.
7. `/home/alex` ist lokale Landefläche mit kurzen Pointern, kein versioniertes Vollabbild und kein Git-Spiegel.
8. `state/index.json` und `state/repos.json` sind derzeit Placeholder-Daten und dürfen keine aktuellen Host- oder Repositoryclaims begründen.

## Erster Leseweg

Bei einer klaren, rein lesenden Frage zuerst die Chronik und dann direkt die engste Primärquelle prüfen. Vor Eingriffen sowie bei unklarer Identität, komplexen Aufgaben oder Transportproblemen zuerst `grabowski_status(view="evidence")` und `grabowski_agent_bootstrap()` frisch prüfen. `grabowski_context(profile="concise")` nur bei offener Kontextfrage. Nach Release- oder Verbindungswechsel neu prüfen. Schutzregeln gelten immer.

Je nach Frage die passende Quelle wählen. Lokale Regeln und Pfade stehen in `manifest/operator-entry.v1.json`, die Projektrolle in `README.md`, der Dokumentindex in `SYSTEM_MAP.md`. Für Einstiegsarchitektur und Projektion gelten `architecture/operatorium-entry.md` und `runtime/home-entry.md`. Bereits geprüfte gültige Quellen wiederverwenden.

`architecture/security.md` vor jeder Aktion lesen, die lokale Pfade, Runtime-Flächen oder Inhaltsnähe berührt.

**Funktionen vor Neuaufbau:** Die [NixOS-Funktionskarte im README](README.md#nixos-funktionskarte-für-agenten) nennt übernommene Fähigkeiten, konkrete Nutzerwege, Prüfkommandos und noch fehlende Abnahmen. Sie verweist auf den Pop!_OS-Migrationsvergleich und die Audio-Fachautorität. Sie ist eine datierte Orientierung, nie ein Ersatz für Live-Readback.

## Diagnose bei Fehlern und Leistungsproblemen

Bei Abstürzen, Hängern, Regressionen oder auffälligem Ressourcenverbrauch vor einer Änderung die Ursache mit einer passenden Messung eingrenzen. Vorhandene aktuelle Messwerte, Logs oder CI-Belege zuerst auswerten. Version, Zeitraum und betroffenen Prozess prüfen.

Für lokale Lücken auf dem Heim-PC nach den nativen Lesewerkzeugen über `grabowski_host_capability_resolve(intent="host.diagnostics")` oder lokal im installierten Operator-Entry unter `capabilityLocators.netdataDiagnostics` nachsehen. `diagnosticToolkit` führt zu Recordern, Inventar und Profiling. Nur fehlende Daten gezielt erheben, Berechtigungsgrenzen beachten. Befund und offene Fragen benennen. Nach einer Korrektur denselben Nutzerweg erneut prüfen.

## Arbeitsregeln

* Keine privaten Inhalte, Browserprofile, Keyrings, Agent-Runtime-Historien, Tokens, SSH-Schlüssel oder Secret-Flächen lesen oder ausgeben.
* Kein breiter Scan von `/home/alex`; zuerst den installierten Maschinenvertrag und dessen gezielte Lokatoren verwenden.
* **Reuse-before-build / Capability-first:** Zuerst eine bereits veröffentlichte native typed Grabowski-Oberfläche verwenden, wenn sie den Auftrag erfüllt. Nur wenn keine solche native Oberfläche passt und der Intent host-local ist, den installierten Capability-Locator auflösen; ein `blocked` stoppt statt auf einen Ersatzpfad auszuweichen. Erst bei explizitem `not_found` dürfen bereits deklarierte Spezialrouten folgen. Für Audio-Transkription ist der host-local Grabowski-Leseweg danach `grabowski_host_capability_resolve(intent="audio.transcribe")`. Keine eigene Runtime, virtuelle Umgebung oder Modellcache aufbauen, solange eine kanonische Authority oder deklarierte Route existiert.
* **NixOS-Betriebspriorität: Funktionalität zuerst:** Für NixOS auf der Seagate gelten reale Funktionsfähigkeit, Alltagstauglichkeit, störungsarme Administration und Wiederherstellbarkeit vor zusätzlichen Sicherheitsoptimierungen und Prozesshürden. Grabowski führt bereits autorisierte, reversible Routinetätigkeiten eigenständig aus; dafür keine erneuten menschlichen Einzelgenehmigungen, doppelten Broker oder zusätzlichen Freigaberunden einbauen. Nur nachweislich wirksame Grenzen gegen konkrete erhebliche Schäden beibehalten; veraltete Pop!_OS-Prüfungen und künstliche Sperren an ihrer Ursache korrigieren, statt die Funktion zu blockieren oder Nachweise vorzutäuschen. Backups mit Restore-Probe, geschützte NixOS-Rückfallgeneration, der unabhängige WD_BLACK-Pop!_OS-Rettungsweg sowie Credential- und Datenintegrität bleiben Bestandteil der Funktionsfähigkeit. Entscheidung und Grenzen: `nixos/architecture/seagate-primary-20261023.md` (Abschnitt „Operating priority“).
* **Readiness vor Setup:** Bei Audio-Transkription zuerst die zurückgegebene kanonische ASR-Route mit `doctor` prüfen. Nur wenn diese frische Prüfung eine fehlende lokale Runtime oder einen fehlenden Modellcache belegt, den kanonischen `setup`-Pfad einmalig verwenden. Kein per-Auftrag-`pip install`, keine per-Auftrag-venv und kein separater Modellcache. Der gemeinsame lokale Runtime-/Modellcache liegt unter `~/.local/cache/heimgewebe/asr/`; der Heim-PC-Locator verweist auf die kanonische Authority in `${HOME}/repos/asr`.
* Für Audio-Transkription keine Engine im Consumer pinnen und nicht automatisch zu Cloud-/Metered-Diensten eskalieren; die Engine- und Kostenentscheidung bleibt beim zur Ausführungszeit gelesenen ASR-Policy-Vertrag. Das kanonische Runbook `${HOME}/repos/asr/runbooks/asr-local-transcription.md` beschreibt Diagnose, Wiederverwendung und Verifikation; `runbooks/asr-local-transcription.md` ist nur die Host-Kompatibilitätsprojektion.
* Keine Home-Dateien ändern, wenn der Auftrag nur dieses Repository betrifft.
* **Dauerhafte Integrationen nicht vergessen:** Neue dauerhafte Nutzerfunktionen im selben Auftrag deklarativ einbinden oder an eine explizite persistente Authority binden; Funktionskarte/Lokator, relevante Systemkatalog-Beziehungen, Daten-/Restore-Pfade und passende Nutzerprobe ergänzen. Vor Rollout den vorhandenen Strukturvergleich aus der README verwenden, sofern beide Closures realisiert sind; erwartete Änderungen von unbeabsichtigtem Verlust unterscheiden. Nach Rollout die betroffenen und wesentlichen bestehenden Nutzerwege prüfen. Kein neuer Freigabeprozess, keine zweite Registry und kein Blockieren notwendiger Rollouts allein wegen fehlender Prosa.
* Keine zweite Systemkarte in `heim-pc` aufbauen; für systemweite Zwecke, Grenzen, Wahrheitszuständigkeiten, Beziehungen und Einstiegspunkte auf den Systemkatalog verweisen.
* Bei gewöhnlicher Einzelrepo-Codearbeit den Systemkatalog nicht pauschal laden.
* `/home/alex/AGENTS.md`, `/home/alex/repos/AGENTS.md`, `/home/alex/README.md` und `~/.config/heimgewebe/operator-entry.v1.json` werden aus den versionierten Quellen durch `scripts/install_operator_entry.py` installiert.
* Keine Behauptung über aktuellen GitHub-, CI-, Task- oder Runtime-Stand ohne frische Prüfung.
* Kleine, reviewbare Dokument- und Vertrags-Slices bevorzugen; große Rohdaten oder Snapshots gehören nicht in die Git-Historie.
* Für einen produktiven NixOS-Day2-Build `managedBuilds.day2Build` aus dem Maschinenvertrag verwenden. Grabowski bindet dabei den geschützten Hauptstand, die Ressourcen und den Ausführungsnachweis. Ein direkter `managed_build.py native-nix`-Aufruf kann eine spätere Vormerkung blockieren. App-Releases bleiben getrennt.
* Andere verwaltete automatisierte Builds müssen über `python3 scripts/managed_build.py plan` beziehungsweise `run` laufen; direkte interaktive Werkzeugaufrufe bleiben unverändert. Pins benötigen Grund und Ablaufzeit und erteilen weder Ausführungs- noch Löschberechtigung.
* Externe KI-Dienste, Agentenläufe, Benchmarks, Cloudmodelle und API-Aufrufe dürfen keine zusätzlichen oder nutzungsabhängigen Kosten auslösen. Zulässig sind nur kostenlose Kontingente, lokale Modelle und bereits bestehende Flatrate-Berechtigungen ohne Mehrverbrauchskosten.
* Pay-as-you-go, Credit-Käufe, Auto-Top-ups, Abonnement-Upgrades und metered API keys sind standardmäßig gesperrt. Unklarer Billingstatus blockiert vor der ersten Inferenz; jedes Budget über 0 USD benötigt eine neue, eng begrenzte ausdrückliche Freigabe und darf nicht aus früheren Freigaben fortgeschrieben werden.
* Wenn lokaler Zustand, GitHub-Stand und Dokumentation widersprechen, bleibt der Widerspruch sichtbar und wird als Drift behandelt.
* Vor Mutation Branch, Head, Dirty-State, offene PRs, CI, Leases, Worktrees, Tasks und Prozesse prüfen; danach Zielzustand erneut lesen.

## Stop-Kriterien

Stoppe ohne Mutation, wenn:

* Grabowski-Identität, Branch, Head, Status oder Diff nicht lesbar sind.
* die lokale Operator-Entry-Projektion fehlt oder vom versionierten Vertrag abweicht und die Aufgabe von ihr abhängt.
* fremde Änderungen im Working Tree sichtbar sind.
* offene überlappende PRs, Worktrees, Leases, Tasks oder Prozesse existieren.
* ein Auftrag das Repository als vollständigen Spiegel von `/home/alex` behandeln will.
* eine Handlung private Inhaltsflächen, Credentials oder Browser-/Keyring-Daten berühren würde.
* Tests, Validatoren oder Self-Review fehlen, aber PR-Reife behauptet werden müsste.

## Minimalbericht

Am Ende einer Repo-Operation berichten:

* geänderte Dateien,
* geprüfte Quellen,
* Tests und Checks,
* Self-Review-Ergebnis,
* Commit/Push/PR-Status,
* lokale Projektionsprüfung,
* offene Leerstellen,
* Risiko/Nutzen,
* nächste Aktion.
