# heim-pc

**Versioniertes Operatorium-Entrée für den lokalen Rechner – maschinenlesbar, mit Kartografie, Weltmodell und Drift-Orientierung.**

## Mission

`heim-pc` ist die versionierte Empfangshalle für Agenten und Menschen, die am lokalen Rechner-Kontext starten. Es beantwortet zuerst:

* Wo beginnt ein Maschinenoperator deterministisch?
* Welche lokalen Repositories und Primärquellen gelten?
* Welche lokalen Flächen bleiben tabu?
* Wo liegt die kanonische Ökosystemkarte?

Die bisherige Kartografie-Rolle bleibt erhalten, wird aber unter diese Entrée-Rolle eingeordnet. Der zusätzliche Host-Sollvertrag (`system-constitution`) bleibt auf genau diesen Rechner begrenzt und ersetzt weder Systemkatalog noch Live-Primärquellen.

## These / Antithese / Synthese

**These:** Dieses Repository ist der richtige Ort für ein Operatorium-Entrée, weil es bereits das lokale Weltmodell für heim-pc, Repositories, Zonen und Drift beschreibt.

**Antithese:** Es darf nicht zu einer zweiten Ökosystemkarte, einem Home-Spiegel, einem stillen Inhaltsdump oder einem zweiten Runtime-Statusspeicher werden.

**Synthese:** `heim-pc` pflegt kleine, reviewbare Einstiegs-, Locator- und Orientierungsartefakte. Der Systemkatalog bleibt der kanonische Ort stabiler Ökosystemsemantik. Live-Zustand bleibt bei Grabowski, Bureau, GitHub, CI, systemd, Logs und Healthchecks. Das Home-Verzeichnis bekommt nur kurze lokale Projektionen.

## Operator- und Menschenrolle

* ChatGPT und Claude sind gleichberechtigte Assistenten. Grabowski ist der alleinige technische Operator. Je Ziel schreibt nur ein beauftragter Akteur über Grabowski. Rechte gelten pro Identität.
* Der Mensch liefert Ziel, Bedeutung, Freigaben und Abbruchentscheidungen; er soll nicht als Shell-Ausführer dienen.
* Maschinenlesbare Verträge und frische Primärquellen haben Vorrang vor Prosa.

## Wahrheitsordnung

1. Grabowski-Laufzeitidentität, konkrete Receipts, GitHub, CI, PR-Diffs und aktuelle Runtime-Belege sind Primärquellen für gegenwärtigen Zustand.
2. `manifest/operator-entry.v1.json` ist die kanonische lokale Einstiegskette und Locator-Quelle für heim-pc.
3. Der statische Systemkatalog ist die kanonische Quelle für Systemzwecke, Grenzen, Wahrheitsbesitz, stabile Beziehungen und systemweite Einstiegspunkte.
4. Bureau ist die Primärquelle für Aufgaben, Claims und Receipts.
5. `manifest/repo-index.yaml` ist die Quelle für kanonische Dokumente in diesem Repository.
6. `SYSTEM_MAP.md` wird daraus generiert und ist nur die Repo-Dokumentationskarte.
7. Lokale Pointer im Home-Verzeichnis sind Wegweiser, keine versionierte Wahrheit.
8. `state/index.json` und `state/repos.json` enthalten Placeholder-Daten und sind im Maschinenvertrag ausdrücklich als aktuelle Wahrheit ausgeschlossen.

## Erster Einstieg

* [Maschinenvertrag](manifest/operator-entry.v1.json) – kanonische lokale Einstiegskette, Primärquellen und Checkout-Lokatoren
* [.ai-context.yml](.ai-context.yml) – kompakte maschinenlesbare Rollen- und Einstiegsklassifikation
* [AGENTS.md](AGENTS.md) – Agenten-/LLM-Einstieg mit Arbeitsregeln und Stop-Kriterien
* [Operatorium-Entrée](architecture/operatorium-entry.md) – normative Rolle dieses Repositories
* [Home-Entry Runtime Note](runtime/home-entry.md) – lokale Projektion, Pointer-Logik und Grenzen
* NixOS-Programminventar: `python3 scripts/generate_nixos_program_inventory.py` erzeugt einen lokalen zeitgebundenen Report unter `~/.local/state/heim-pc/inventory/`; [App-Rollen und Restore-Quellen](docs/heim-pc-apps.md)
* [Software-Inventar](runtime/software-inventory.md) und [Programminventar](runtime/program-inventory-summary.md) – HISTORISCHE Pop!_OS-Snapshots vom 9. Juli 2026; keine aktuelle NixOS-Liste
* [SYSTEM_MAP.md](SYSTEM_MAP.md) – generierte Karte der kanonischen heim-pc-Dokumentation
* [Sicherheit](architecture/security.md) – Datenpolitik und Tabuflächen
* [Systemverfassung](architecture/system-constitution.md) – dauerhafte host-lokale Soll-, Trust-, Daten- und Recovery-Invarianten
* [NixOS Executor-Profil 2026](architecture/nixos-executor-2026.md) – austauschbare konkrete Ausprägung der Systemverfassung

## NixOS-Funktionskarte für Agenten

[Recovery-/Boot-/26.11-Umsetzungsplan](nixos/RECOVERY-AND-2611-EXECUTION-PLAN-20261109.md) (kein Live-Nachweis).

Die folgende Karte zeigt **vorhandene Nutzerwege und ihre Prüfstellen**, nicht einen dauerhaften Live-Gesundheitsstatus. Beobachtungsstand: **8. November 2026**, punktuell aktualisiert mit bestätigten Funktionsbelegen vom **9. November 2026**. Vor Nutzung oder Änderung die aktive NixOS-Generation, die konkrete Anwendung und ihren tatsächlichen Client erneut prüfen. Der [Pop!_OS-Migrationsentscheid](nixos/architecture/popos-functional-migration-20261107.md) enthält die Alternativen und bewusst nicht übernommenen Alt-Dienste; das Repository [audio](https://github.com/heimgewebe/audio) besitzt die Audio-Fachverträge. Die ältere [Softwareinventur](runtime/software-inventory.md) beschreibt ausdrücklich einen **Pop!_OS-Snapshot vom Juli 2026**, keine aktuelle NixOS-Paketliste.

| Funktion | Bereits vorhandener Einstieg / Prüfweg | Abnahmegrenze beim letzten Readback |
|---|---|---|
| Startdiagnose am physischen Heim-PC | [Netzwerk und Dienstreihenfolge](nixos/system/modules/diagnostic-boot.nix), [Routerprüfung](scripts/nixos_router_boot_check.py). Nach natürlichem Start `journalctl --user -b -u heim-pc-router-boot-check.service` und `systemctl --user cat bureau-status-capsule.timer` prüfen. | Eigener lesender App-Zugang und lokal geprüfter Netzabgleich unter `~/.config/grabowski/router-link.sha256` bleiben außerhalb von Git und Nix. Nur aus vertrauenswürdiger Sicherung wiederherstellen. Der Netzabgleich schützt vor Verwechslung und ersetzt keine Authentifizierung. Lokale gleichnamige Regeln bleiben vorrangig. Auch den vorigen Start auf Stop-Timeouts prüfen. |
| NixOS und [rotierende Recovery](nixos/system/README.md#rotierende-recovery-im-day2-ablauf) | `nixos-version --json`, `readlink -f /run/current-system` und `/nix/var/nix/profiles/system`; GitHub `heimgewebe/heim-pc` | Aktive `configurationRevision` entsprach am 8.11. `origin/main` (`66cfeb5b…`) und enthält PR #334. Kein erneuter Switch nur aufgrund älterer Übergabeberichte. Reboot- und Rollbackprobe für diese Migration gesondert belegen. |
| Fernzugriff | SSH, Tailscale, KDE/KRDP und RustDesk; Livezustand über systemd und echten Client | SSH und Tailscale waren aktiv. KRDP, RustDesk, iPad-Trackpad und virtueller Bildschirm haben **eigene** Arbeitsbereiche/PRs; deren physische iPad-Abnahme nicht durch Serverstatus ersetzen. |
| Taildrop (Ferntransfer) | `systemctl --user status heim-taildrop-inbox.service`; Empfang `~/Incoming/Taildrop` | Dienst aktiv; echter eingehender SHA-256-bestätigter Transfer historisch am 7.11. nachgewiesen. Konflikte werden umbenannt statt überschrieben. |
| LocalSend (lokales Netz) | NixOS `programs.localsend` mit Firewallöffnung; Desktop `LocalSend.desktop`, Programm **`localsend_app`** (nicht `localsend`) | Im aktiven NixOS-Systemprofil vorhanden; iPad ↔ Heim-PC, Großdatei und Dateinamenkonflikt **noch nicht** als Benutzerweg abgenommen. Kein Ersatz für Taildrop über das Tailnet. |
| iPhone-Foto-/Videoimport (USB) | Nativ `nixos/system/modules/desktop.nix`, `systemctl is-active usbmuxd.service`, `idevice_id -l`, `idevicepair validate`; lesender AFC-Mount mit `ifuse -o ro <leeres-lokales-Mountverzeichnis>`, Quelle `DCIM`, Ziel `~/Bilder/iPhone-Import/` | Physische Abnahme offen (Issue #614): iPhone entsperren, bei Bedarf ausdrücklich am Gerät vertrauen und koppeln. Originale einschließlich Live-Photo-Komponenten und Sidecars vollständig kopieren; relative Pfade, Größen und SHA-256 von Quelle und Ziel vergleichen. Nicht lokal verfügbare iCloud-Originale gesondert kennzeichnen. |
| OCR und PDF | `ocrmypdf`, `tesseract`, `qpdf`, `pdfarranger`; Scannerbestand `~/CZURScannerDoc` und Digitalisierer | Programme in aktiver NixOS-Generation vorhanden. Echte zweitseitige deutsch/englische OCR-Probe historisch bestanden; aktuellen Dokumentenworkflow bei Bedarf frisch testen. |
| Espanso-Textbausteine | `systemctl --user status espanso.service`, Konfiguration `~/.config/espanso/config` und `match`; deklaratives NixOS-Modul `nixos/system/modules/development.nix` (`espanso-wayland`) | **9.11.:** Vorhandene native Unit war installiert, nach regulärem Stopp wieder gestartet, `active/running`, `NRestarts=0`; Version 2.3.0 liest vorhandene Matches über EVDEV. **Echte KDE-Wayland-Textersetzung noch nicht abgenommen**; Layout-/`kdotool`-Hinweise allein beweisen keinen Ausfall. Keine zweite Engine oder doppelte NixOS-Deklaration. |
| Audio-Ausgabe | `wpctl status`, `pactl info`; PipeWire + WirePlumber | Audio-Clients antworteten am 8.11.; zwei Ausgabegeräte erkannt. Das ausgeschaltete MOTU M2 ist **kein** Softwarefehler und seine physische Abnahme bleibt offen. |
| Audiozentrale lokal | `http://127.0.0.1:8765/`, `/api/v1/health`, `/api/v1/snapshot`; `audio-control-ui-v1.service`, `audio-control-deploy.service` und `.timer`; Fachquelle `heimgewebe/audio` | **9.11.:** PR #168 (SSH unter NixOS-User-Sandbox) und #170 (Profil-Python mit `jsonschema`) über Captain integriert; laufender Backend-HEAD `94b4df9e56767182f2a9bb590ada03db2aec6a4a` entspricht GitHub-main. Kanonische Deploy-Unit ist releaseidentisch; temporäres Drop-in revisionsgebunden archiviert, `DropInPaths` leer; anschließender Dienstlauf unter `/usr/bin/env` + Profil-Python erfolgreich. Lokale Browserdarstellung wurde beim Vorgängerrelease geprüft; echte Audiogeräte bleiben gesondert. |
| Audiozentrale vom iPad | Privat über den bereits eingerichteten Tailscale-HTTPS-Serve-Port **9443**, zur Bridge auf `127.0.0.1:8766`; `audio-remote-bridge-v1.service` | Bridge läuft und liefert Health. Historischer Tailnet-HTTPS-Test über Heimberry erfolgreich, echte Safari-/PWA-Abnahme offen. Bridge erlaubt nur ausdrücklich autorisierte Fernaktionen; Geräte-, Profil- und Lautstärkemutationen bleiben remote gesperrt. Kein Funnel. |
| Qobuz, Audioaufnahme, MIDI | `audio`-Repo: Audiozentrale und definierte Recovery-/Recorder-/Profilverträge | Vorhandene Komponenten wiederverwenden. Qobuz-Wiedergabe, MOTU-Pegel, Aufnahme, Roland und Exklusivmodus **nicht** ohne echten Ton-/Hardwaretest als produktiv behaupten. |
| Gemeinsame Chrome-Version | `/nix/var/nix/profiles/heim-pc-browser`; Desktop-Launcher für Alex und ander, `GRABOWSKI_BROWSER_EXECUTABLES`; `heim-pc-browser-bootstrap.service`, `heim-pc-browser-refresh.service` und `.timer` | Sollweg: Root-publiziertes natives Nix-Profil mit nativen Rollback-Generationen; täglicher fester Chrome-Zielmodus im vorhandenen Managed-Build-Lifecycle des Benutzers Alex. Kein Systemwechsel für spätere Chrome-Versionen. Nach erstmaliger Day2-Übernahme die tatsächlichen drei Starter, den aufgelösten Store-Pfad, die Browser-Version und reale Fenster bzw. CDP-Funktion prüfen; erst dann überschattende Einzelinstallationen entfernen. Persönliche Browserdaten und Anmeldungen bleiben in ihren bisherigen Datenprofilen; Paket-Rollback über das native Root-Profil, keine Datenprofil-Migration. |
| NABU Sprachassistent | Fachquelle [heimgewebe/nabu](https://github.com/heimgewebe/nabu); gepinnter Release-Deskriptor `/etc/heim-pc/nabu-release.json`, unveränderliche Fachquelle `/etc/heim-pc/nabu-source`, Benutzerprofil: `nabu-deploy --check-all` und `nabu-install-sender`; generationgebundener Rückfall: `nabu-deploy-recovery --check` und `nabu-install-sender-recovery` | Hostintegration hält die gepinnte Rückfallquelle bereit, ohne die regulären Anwendungsprogramme im Benutzerprofil zu verdrängen. Assist-Profil und Browser-Proxy sind unter `nixos/system/nabu` der gepinnten Quelle verfügbar. Der Sender-Installer aktualisiert nur auf expliziten Aufruf die vorhandene lokale Erweiterung; danach Chrome-Erweiterung neu laden und Versand prüfen. Merge oder NixOS-Aktivierung allein belegt keine Übernahme persistenter HA-Dateien, Assist-Grammatik, Browser-Erweiterung oder hörbare Ausgabe. Alte Generationen halten ihre Quelle für gezielte Wiederherstellung. |
| Offline-Notfalltresor | KeePassXC im persönlichen Desktop-Profil über `nixos/system/modules/desktop.nix`. Version mit `keepassxc-cli --version` prüfen. | Nach Aktivierung die separate KDBX auf einem freigegebenen Offline-Medium öffnen, sperren und über eine unabhängig verwahrte Kopie auf dem Ersatzgerät wieder öffnen. Die Paketinstallation erzeugt weder Datenbank noch Zugangsdaten. |
| KeePass-Alltagstresor | Drive-Arbeitsdatei und verschlüsselte Commonserver-Versionen über `keepass-drive-guard.timer`. [Bindung, Prüfbefehle, Restore und Autofill](docs/keepass-drive.md). | Nach Übernahme der Generation Zeitmarke und Sicherung prüfen, synthetische Änderungen nacheinander auf allen drei Geräten lesen und eine ältere Sicherung separat öffnen. |
| Sicherung und Restore | `restic-backups-heim-pc.timer` auf externer Backup-Platte, `journalctl -u restic-backups-heim-pc.service`; Recovery-Probe `heim-pc-restic-recovery-probe.service` | **9.11.:** Regulärer Snapshot `81afdf3e` um 07:48 gespeichert (5,65 Mio. Dateien / 512,696 GiB). Fünf produktive Espanso-Dateien in isolierten Restore mit `--verify` tatsächlich wiederhergestellt; unabhängige Restic-Dump-SHA-256 stimmten für **alle 5/5** exakt mit den aktiven Originaldateien überein, ohne sensible Match-Inhalte auszugeben. **Offen:** Root-Recovery-Probe scheiterte am 9.11. durch verlorene `systemctl show`-Last-Invocation-Metadaten; kein frischer `proof.json`-Beleg trotz nachgewiesenem Backup/Teilrestore. Befund in PR #311 dokumentiert. Keine Retention-Änderung oder zweite Backupstrecke. |
| iPad-Agent | Vorhandene Grabowski/Juno-Verbindung und native Capability-Manifeste | Juno war am 8.11. gepaart. Ein erneuter Juno-Statuscheck am 9.11. lieferte `Connection refused` (Agent damals nicht erreichbar); daraus folgt **nicht**, dass Safari/PWA oder LocalSend auf dem iPad defekt sind. Native Safari-, Touch-, PWA- und App-Transfers bleiben echte Client-Abnahmen. |
| Netdata – technische Zeitreihen und MCP | Deklarativ `nixos/system/modules/netdata.nix`; `netdata.service`; lokal `http://127.0.0.1:19999/api/v1/charts` und `/mcp`. Ergänzt das Heim-PC Dashboard, das Bureau/Git/Grabowski-Kontext verantwortet. | PR #447 integriert; kein Live-Status aus Git ableitbar. Nach Aktivierung API/MCP und echte Zeitreihen prüfen; nach regulärem Folge-Rollout erneut. DB-Engine-Historie am persistenten Dienstspeicher prüfen; kein zusätzlicher Backup-Zwang für rekonstruierbare Telemetrie. |
| Diagnose und agentische Werkzeuge | Grabowski, Nixer (nur Nix), Heim-PC Dashboard, RepoGround, Chronik; `AGENTS.md`, `manifest/operator-entry.v1.json` und [Diagnose-Toolkit](runbooks/diagnostic-toolkit.md) | Native typed Operatorwerkzeuge und vorhandene Diagnostik verwenden. Die Werkzeug-Grundausstattung ist deklarativ für das persistente Btrfs-Profil vorgesehen; Kandidatenbuild und aktiven Operator-PATH separat prüfen, Live-Abnahme nach Rollout und Neustart erforderlich. Keine zweite Monitoring- oder Agentenruntime nur zum Selbstzweck. |

### Nativer iPhone-Medienimport und Restore

- Gerät eindeutig auswählen (bei mehreren Geräten UDID lokal verwenden), bei Bedarf mit `idevicepair pair` und Zustimmung am entsperrten Gerät koppeln, `ifuse -o ro` verwenden und den lesenden Mount mit `findmnt` prüfen. Keine Root-/App-Container-Mounts. In einen neuen, leeren Unterordner von `~/Bilder/iPhone-Import/` kopieren, z. B. `rsync -rt --ignore-existing` aus dem AFC-DCIM-Verzeichnis. Keine Konvertierung, Löschung oder Überschreibung; keine private Dateiliste im PR oder in externen Logs.
- Vor und nach der Kopie den zugänglichen Quellenbestand inventarisieren; relative Pfade und Größen z. B. mit `find -type f -printf '%P\t%s\0' | LC_ALL=C sort -z`, Hashmanifest im jeweiligen Verzeichnis mit `find . -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum --zero`. Alle Lese-, Kopier- und Vergleichsschritte müssen erfolgreich enden (bei Pipelines auch Zwischenfehler berücksichtigen); Quelle und Ziel müssen bei unveränderter Quelle exakt übereinstimmen. Manifeste geschützt lokal außerhalb des verglichenen Verzeichnisbaums aufbewahren. Nicht zugängliche oder während des Imports veränderte Dateien separat ausweisen; danach den Mount regulär aushängen.
- Der Zielpfad liegt im deklarierten `/home/alex`-Baum des vorhandenen Restic-Backups (`nixos/system/modules/restic-seagate-backup.nix`, `restic-backups-heim-pc.timer`). Tatsächliche Aufnahme in einen Snapshot unter Beachtung privater Excludes sowie SHA-256-geprüfter Restore in einen getrennten lokalen Pfad bleiben gesonderte Abnahme. Keine zweite Backupstrecke; nach Systemwiederherstellung bei Bedarf iOS-Kopplung regulär erneuern.

**Bewusst nicht automatisch übernehmen:** Pop!_OS-Container/Mopidy/qbzd, alter iCloud-`rclone`-Remote (nie erfolgreich eingerichtet), zweite Stirling-PDF-/Beszel-Instanzen, Paperless-ngx ohne Klärung der alten Postgres-Datenbank, Dauer-Ollama ohne belegten Nutzen, Sunshine/Moonlight ohne Vorteil gegenüber vorhandenen Remotewegen. Die WD-Black-Altinstallation bleibt schreibgeschützt; selektiv übernommene Nutzdaten und bestehende Restic-Sicherungen haben Vorrang.

**Abnahmesprache für Agenten:** `im Repo` ≠ `gemergt` ≠ `aktiv installiert` ≠ `laufender Dienst` ≠ `echter Benutzerweg` ≠ `nach Neustart wiederhergestellt`. Berichte je Fähigkeit die höchste **frisch belegte** Stufe und benenne fehlende iPad-/Hardware-/Restore-Gegenproben offen.

### Dauerhafte Integrationen und Rollout-Vergleich

Neue dauerhafte Nutzerfunktionen erhalten im selben Arbeitsauftrag eine deklarative Einbindung (oder explizite persistente externe Authority), einen auffindbaren Funktionsverweis, erforderliche Daten-/Restore-Pfade und eine angemessene Nutzungsprobe. Systemweite Zwecke und Beziehungen gehören in den Systemkatalog; interne Hilfsunits brauchen keinen eigenen Knoten. Vor Aktivierung einer bereits gebauten Closure ist der vorhandene Inventar-Generator auch als lesender Strukturvergleich nutzbar:

```bash
python3 scripts/generate_nixos_program_inventory.py --compare-closure /nix/store/<realisierte-ziel-closure>
```

Standard-Baseline ist die aktive Closure; `--baseline-closure` erlaubt einen expliziten Vergleich mit einer früheren Closure. JSON meldet hinzugekommene/entfernte deklarierte System-/User-Units, Masks, Abhängigkeitslinks, Desktopstarter, Kommandoeinträge unter `sw/bin` und deklarative Pfadnamen unter `etc`. Neue Units ohne literalen Backtick-Verweis in dieser README sind **Prüfhinweise**, keine Feststellung fehlender Dokumentation. Nicht darstellbare Namen werden als stabile, opake SHA-256-Identitäten verglichen statt ausgelassen; tatsächliche Auslassungen sind separat gezählt. Der Vergleich liest keine Konfigurationsinhalte oder Symlink-Ziele der neuen Metadatenflächen und verfolgt keine verschachtelten Symlinks; geänderte Inhalte bei gleichbleibenden Namen, manuelle Home-Installationen, Datenintegrität und tatsächliche Dienstfunktion sind nicht geprüft. Fehlende Beobachtungsflächen werden als Fehler gemeldet, nicht als leere Installation. Er ist keine neue Aktivierungssperre. Bewusste Ablösungen dokumentieren; unerwartete Verluste klären; nach Aktivierung und bei nachfolgenden Rollouts die betroffenen Nutzerwege frisch prüfen. Fehlende nichtkritische Dokumentation blockiert keinen notwendigen Rollout.

### Muse am Heim-PC

Die erste Kopplung erfordert Bluetooth LE mit Advertising. Danach verbindet sich das Gerät über das Netzwerk. Der Host übernimmt die BlueZ-Einstellungen des SDK-Installers für Android und iOS. Die GATT-MTU beträgt 256. Das BlueZ-Batterieplugin bleibt für den gesamten Rechner abgeschaltet, wodurch Akkustände anderer Bluetooth-Geräte fehlen können.

Das [Linux Device SDK](https://github.com/facebookincubator/muse-gadget-sdk/tree/5e011153dca517d7f75ac530ab868f083f38880d/linux) verbindet das gekoppelte Gerät ausgehend mit Muse. Der [Dienst](nixos/system/modules/muse-linux.nix) läuft unter einem eigenen Systemkonto. Der [Adapter](nixos/system/modules/muse-grabowski.py) bietet nur Status, Friction-Zusammenfassung und das Melden einer konkreten Connector-Störung über das bestehende Muse-Gateway auf Loopback an. Keine allgemeine Shell, keine Dateibefehle, kein Funnel. Die Geräteverbindung und die Web-Connector-Karte sind getrennt.

- Voraussetzungen sind ein BLE-Controller mit Advertising, das private Muse-Gateway und ein gültiges SDK-Token im rootgeschützten `/var/lib/muse-gadget-secrets/sdk_token` (0700 für das Verzeichnis, 0600 für die Datei). Schlüssel gehören weder ins Repository noch in die Nix-Auswertung.
- Im vertrauten Netz `muse-grabowski-pair.service` einmalig starten. Innerhalb von zehn Minuten das angezeigte Gerät in der Muse-App unter Geräte mit aktiviertem Community-Modus koppeln. Erst danach `muse-grabowski.service` starten. Ohne Kopplung bleibt der Dienst inaktiv.
- Über die persönliche Muse-App `grabowski.status` und `grabowski.friction_summary` aufrufen. Nur reale Störungen einmalig melden und die zurückgegebene Ereignis-ID bei Grabowski nachprüfen. Bei unklarem Ausgang vor weiteren Schreibversuchen das Register lesen.
- Nach Schlüsselwechsel den Dienst für neue systemd-Credentials neu starten. Zum Widerruf Dienst stoppen und Gerät in Muse entfernen. Bei Bedarf die eigene Gateway-Berechtigung über Grabowski widerrufen. Den privaten Zustand unter `/var/lib/muse-grabowski` keinem anderen Gerät zuweisen. Das lokale Restic-Backup erfasst beide privaten Verzeichnisse. Bei Wiederherstellung auf demselben Heim-PC beide Dienste stoppen und beide Verzeichnisse aus demselben Snapshot mit den ursprünglichen Besitzern und Rechten wiederherstellen. Bei Widerruf oder ungültiger Sitzung neu koppeln.

## Kanonischer Maschinenstart

Die versionierte Quelle ist `manifest/operator-entry.v1.json`. Öffentliche Pfade sind als `${HOME}`-Templates formuliert und müssen vor einem Dateizugriff gegen das absolute Home des Operatorprozesses aufgelöst werden. Der Vertrag wird byteidentisch nach `~/.config/heimgewebe/operator-entry.v1.json` projiziert. Zusätzlich werden kurze lokale Pointer als `~/AGENTS.md`, `~/repos/AGENTS.md` und `~/README.md` installiert.

```bash
python3 scripts/install_operator_entry.py                              # nur Plan, keine Mutation
python3 scripts/install_operator_entry.py --apply                      # nur ohne abweichende bestehende Pointer
python3 scripts/install_operator_entry.py --apply --replace-existing   # nach Prüfung des Plans
python3 scripts/check_operator_entry.py --require-installed
```

Der Vertrag enthält absichtlich keine Live-Gesundheit, Taskpriorität, Branchstände oder Merge-Reife. Er nennt nur die Startsequenz, lokale Lokatoren, Primärquellen, ausgeschlossene Scheinquellen und Sicherheitsgrenzen.

Der Installer arbeitet fail-closed: Er sperrt parallele Installationen, bindet Writes an den gelesenen Vorzustand, öffnet die jeweilige letzte Pfadkomponente mit `O_NOFOLLOW`, lehnt erkannte Symlink-Ziele und -Eltern ab und ersetzt abweichende bestehende Pointer nur mit `--replace-existing`. Ein absichtlicher paralleler Austausch eines übergeordneten Verzeichnisses ist damit nicht vollständig ausgeschlossen. Vor dem atomaren Ersetzen werden Backups unter `~/.local/state/heim-pc/operator-entry-backups/` angelegt. Der maschinenlesbare Installationsbeleg liegt unter `~/.local/state/heim-pc/operator-entry-install-receipt.v1.json`. Die vier Dateien werden einzeln atomar geschrieben; eine atomare Gesamttransaktion über alle Dateien wird ausdrücklich nicht behauptet.

Für ChatGPT und Claude gelten je nach Aufgabe folgende Schritte. Bei rein lesenden Fragen zuerst die Chronik und dann direkt die engste Primärquelle prüfen. Bei unbekannter Identität, komplexer Arbeit, Transportproblemen und vor Eingriffen die ersten beiden Schritte frisch ausführen. Nach Release- oder Verbindungswechsel erneut prüfen.

1. `grabowski_status(view="evidence")` für Runtime-Identität, Integrität und Connector-Warnungen;
2. `grabowski_agent_bootstrap()` für den gebundenen Ausführungsvertrag;
3. `grabowski_context(profile="concise")` nur bei offener Kontextfrage heranziehen. Prosa belegt keinen Livezustand.
4. Den installierten JSON-Vertrag bei Bedarf an lokalen Pfaden oder Regeln lesen. Bereits validierte Angaben nur bei unveränderter Bindung wiederverwenden.
5. Auflösen von `${HOME}` gegen das absolute Operator-Home; unaufgelöste Variablen blockieren Dateizugriffe;
6. Klassifikation als Einzelrepo-, systemweiter, Host-, Task- oder Historienfall;
7. zuerst eine bereits veröffentlichte native typed Grabowski-Oberfläche verwenden, wenn sie den Auftrag erfüllt;
8. nur bei einem host-local Intent ohne passende native Oberfläche `grabowski_host_capability_resolve` verwenden; `blocked` stoppt, nur explizites `not_found` darf zu einer bereits deklarierten Spezialroute weiterführen, und non-host Intents hängen nicht vom Host-Vertrag ab;
9. gezielt die im Vertrag referenzierten Primärquellen der ausgewählten Route lesen;
10. danach die gewählte Authority sowie ihre Live-Policy, Readiness und den zielbezogenen Livezustand unmittelbar vor Ausführung erneut lesen; not-ready ist nicht not-found und rechtfertigt keinen parallelen Ersatz.

## Tunnel-Client-Profilprüfung

`scripts/tunnel_profile_diagnostics.py` prüft ausschließlich die YAML-Profile im
angegebenen `tunnel-client`-Profilverzeichnis. Ausgegeben werden nur Profilnamen
und lokale Health-Listener; API-Schlüssel, Header und MCP-Konfiguration bleiben
außerhalb der Ausgabe. Die kanonischen lokalen Zuweisungen sind `grabowski` auf
`127.0.0.1:18080`, `heim-pc-dashboard` auf `127.0.0.1:18081` und
`grabowski-johannes` auf `127.0.0.1:18083`. Doppelte Listener oder Abweichungen
führen zu einem Nichtnullstatus. Diese loopback-only Zuordnung ist die in
`architecture/security.md` ausdrücklich reviewte öffentliche Diagnosekonstante;
sie ist keine Authentisierungs- oder Vertrauensgrenze.

```bash
python3 scripts/tunnel_profile_diagnostics.py
python3 scripts/tunnel_profile_diagnostics.py \
  --repair-profile grabowski-johannes \
  --expected-current 127.0.0.1:18081 \
  --listen-addr 127.0.0.1:18083
```

Die Reparatur ist vorzustandsgebunden, lehnt Symlinks und bereits belegte Ziele
ab, ersetzt nur die vorhandene `health.listen_addr`-Zeile atomar und liest den
Zielwert anschließend zurück. Sie startet keinen Dienst; `tunnel-client doctor`
und die systemd-Laufzeitprüfung bleiben getrennte Abschlussbelege.

## Schutz vor globaler Speichererschöpfung

Der belegte globale OOM vom 25.09.2026 wird durch einen unabhängigen
systemweiten Guard abgesichert:

* `heim-pc-grabowski-memory-guard.service` läuft außerhalb der
  `grabowski-operator.service`-Cgroup und bewertet alle 15 Sekunden den
  `RssAnon`-Wert des exakten Grabowski-`MainPID` plus `MemAvailable` des
  Hosts.
* Ab 24 GiB `RssAnon` in zwei aufeinanderfolgenden Messungen wird der ganze
  Operator kontrolliert neu gestartet. Bei höchstens 8 GiB `MemAvailable`
  und mindestens 12 GiB Grabowski-`RssAnon` greift der Notfallpfad sofort.
  Alternativ greift er bei demselben Hostdruck ab 24 GiB `RssAnon + VmSwap`;
  die Swap-Schwelle ist separat gegen historische Healthy-Samples plausibilisiert.
* 18 GiB sind nur Warnschwelle. Ein 10-Minuten-Cooldown und maximal drei
  Restarts pro Stunde verhindern Restart-Schleifen; danach stoppt ein
  Circuit Breaker nur den Operator. Der Rechner wird niemals automatisch
  rebootet.

Jeder Live-`--apply` verlangt zwingend `--expected-head`. Bevor eine
bereits aktivierte **oder nur manuell aktive** Guard-Unit ersetzt, enabled oder
gestartet werden darf, führt der **neue commitgebundene Guard selbst**
`--preflight-only` aus. Dieser Pfad liest den echten persistenten State und den
realen Operator read-only; der StateDirectory-Pfad bleibt dabei lexikalisch
erhalten und jeder bereits existierende Pfadbestandteil muss ein echtes
Verzeichnis statt eines Symlinks sein. Nach erfolgreichem Öffnen bleiben Lock,
State-Read, atomare State-Replaces und Event-Appends an denselben verifizierten
Directory-FD gebunden; ein späterer Rename oder Austausch des sichtbaren Pfads
kann einen laufenden Tick daher nicht umlenken. Ein ungültiger State, offener Circuit,
`pending_action` oder eine aktuelle Restart-/Stop-Entscheidung blockiert
fail-closed.

Nach erfolgreicher Precondition und vor jeder Guard-Mutation wird `pending_action`
samt Restart-Budget und offenem Circuit atomar persistiert und der Directory-Eintrag
gefsync't. Vor
einem Operator-Restart wird der zuvor gemessene MainPID zusätzlich über
ControlGroup, Prozess-Cgroup und `/proc/<pid>/stat`-Startzeit erneut gebunden.
Hat sich die Prozessidentität seit dem Memory-Sample geändert, wird der Restart
ohne Budgetverbrauch abgebrochen und erst der nächste Tick darf neu entscheiden.
Daemon-Tick, Preflight und Circuit-Reset serialisieren sich über denselben State-
Directory-`flock`. `systemctl`-Reads und -Mutationen sind zeitbegrenzt; nonzero
Returncodes zählen niemals als Erfolg. Bei `--start` wird eine bereits laufende
Guard-Instanz ausdrücklich neu gestartet und anschließend über
`/proc/<pid>/cmdline` an den exakten inhaltsadressierten Release-Pfad gebunden.
Der Installer belegt zunächst nur den beobachteten Release-Prozess. Stabile
Gesundheit verlangt danach den verbindlichen Gate über mehr als zwei Ticks aus
`architecture/runaway-guard.md`.
Der Guard selbst hat `MemoryMax=128M`, `MemorySwapMax=0` und
`OOMScoreAdjust=-900`.

Auf dem Host läuft zusätzlich bereits
`heim-pc-memory-pressure-snapshot.timer` als unabhängige passive
Root-Telemetrie für RAM, Swap, PSI, Top-Prozesse und Cgroups. Diese vorhandene
Wache wird von diesem Änderungspaket bewusst nicht dupliziert oder verändert.

Ein `MemoryMax` von ungefähr 32 GiB plus `MemoryOOMGroup=yes` bleibt ein
möglicher späterer Kernel-Airbag und wird in dieser ersten Aktivierung nicht
gesetzt.

Installation:

```bash
sudo python3 scripts/install_memory_pressure_guard.py \
  --apply --enable --start --expected-head <commit>
```

Der Installer installiert keine zusätzliche OOM-Killer-Software. Details,
Schwellen und Circuit-Breaker-Regeln stehen in
`architecture/runaway-guard.md`.

## Host-Health- und Log-Remediation

`config/host-health-remediation.v1.json` bindet die schmale persistente
Hostkonfiguration an überprüfbare Grenzwerte und Firmware-Identitäten.
`scripts/install_host_health_remediation.py` zeigt standardmäßig nur den Plan. Ein
späterer, eigens autorisierter Lauf mit einem vollständigen
`--apply --expected-head <commit>` liest alle Quelldaten ausschließlich aus dem
erwarteten Git-Commitbaum. Jeder gelesene Blob wird zusätzlich gegen seine exakte
Git-Objekt-ID aus diesem Baum verifiziert. Nach der einmaligen HEAD- und
Clean-Prüfung werden keine Quelldaten mehr aus veränderlichen Worktree-Pfaden
gelesen. Der Apply-Lauf hält
exklusiv `/var/lib/heim-pc/host-health/install.lock`, prüft alle Ziele und
inhaltsadressierten Backups vorab, öffnet Zielkomponenten descriptor-relativ mit
`O_NOFOLLOW`, staged und `fsync`-t Writes sowie Rollback-Abbilder und committet erst
danach. Der explizite Commit-Punkt ist erst erreicht, wenn alle Zieloperationen
`fsync`-t, exakt zurückgelesen und die effektive systemd-Komposition verifiziert
sind. Jeder Fehler davor löst den fail-closed Rückbau aller bereits ausgeführten
Zieloperationen aus; Rückbaufehler und verbleibende Recovery-Abbilder werden exakt
benannt.

Nach dem Commit-Punkt werden nicht mehr benötigte Staging- und Rollbackdateien
begrenzt und best-effort entfernt. Ein Cleanup-Fehler rollt den bereits
verifizierten Zielzustand nicht zurück und wird niemals als fehlgeschlagene
Zieltransaktion ausgegeben. Der Beleg hält stattdessen
`transaction.cleanup_complete=false`, die exakten Restpfade und Warnungen fest.
Ein späterer, erneut commitgebundener und gesperrter Apply-Lauf entfernt nur diese
zuvor receiptierten Restpfade idempotent, bevor er neue Zieloperationen beginnt.

Der v3-Beleg wird erst nach dem Commit-Punkt atomar publiziert, `fsync`-t und exakt
zurückgelesen. Scheitert seine Publikation, bleibt der Zielzustand ausdrücklich als
`apply=true`, `transaction.committed=true` und verifiziert ausgewiesen; der
CLI-Lauf endet dann mit einem eigenen Nichtnullstatus für die unvollständige
Belegpublikation, nicht mit einer behaupteten Transaktionsfehlermeldung. Der
verifizierte Beleg liegt mit Modus `0600` unter
`/var/lib/heim-pc/host-health/install-receipt.v3.json`; alle installierten regulären
Dateien sind `root:root` und haben exakt die im Vertrag angegebenen Modi.

Der Planlauf ist commitgebunden, gültig und vollständig read-only. Auch beim Plan
für `/` öffnet oder erzeugt er weder den privilegierten Lock noch den Receipt zum
Schreiben und traversiert `/var/lib/heim-pc` nicht für Apply-only
Backupmetadaten. Solche Metadaten werden sichtbar als nicht verfügbar markiert.
Der Planlauf legt weder Lock noch Verzeichnisse, Backups, Stagingdateien oder Beleg an.
Keine Unit wird aktiviert, gestartet, neu geladen oder neu gestartet. Dieser PR
selbst deployt nichts und ändert weder `/etc` noch Root-Zustand.

Die installierbaren Teile haben folgende Grenzen:

* Der spät sortierende systemweite User-Unit-Drop-in setzt die zuvor komponierte
  `ConditionUser`-Liste zuerst leer und danach ausschließlich auf
  `ConditionUser=alex`. Das bewahrt bewusst den kleinsten beobachteten
  Hostvertrag: Die globale Distribution-Unit bleibt vorhanden, ausgeführt wird sie
  aber nur für den primären interaktiven Benutzer `alex`; GDM und andere Benutzer
  bleiben ausgeschlossen. Die Migration sichert und entfernt die bekannten alten
  `10-interactive-user.conf`, `50-heim-pc-gdm-guard.conf` und
  `zz-heim-pc-gdm-guard.conf`. Vor dem Commit der Transaktion muss die aus allen
  relevanten systemd-Suchpfaden berechnete effektive Bedingung exakt `alex` sein;
  andere Drop-ins mit `ConditionUser` blockieren den Apply-Lauf, auch wenn sie
  zufällig denselben Endwert erzeugen. Der Suchpfadvertrag umfasst auch Alex'
  höher priorisierte `~/.config/systemd/user.control`-,
  `~/.config/systemd/user`- und `/run/user/1000`-Flächen sowie die aktuellen
  XDG-, Generator- und Distributionspfade. Gegen das Live-Root muss
  `systemd-analyze --user unit-paths` vor jeder Zielmutation exakt diesen
  versionierten Vertrag liefern; nach den Zielwrites wird er vor dem
  Transaktionscommit erneut geprüft. Abweichungen oder ein nicht ausführbarer
  Probe blockieren fail-closed. Ein alternatives `--target-root` kann nur gegen
  den versionierten Hostvertrag geprüft werden und attestiert deshalb ausdrücklich
  keinen Live-User-Manager-Suchpfad. Der Drop-in erhält außerdem den
  shell-freie argv-Struktur, die Distribution-Argumente, `Type=notify`,
  `NotifyAccess=main` und die Journalrate-Limits, deaktiviert aber mit
  `SDL_NO_SIGNAL_HANDLERS=1` gezielt die SDL-Signalübernahme. Die Variable wird
  direkt durch `/usr/bin/env` vor dem FluidSynth-Exec gesetzt, damit die von der
  Paket-Unit zuvor geladenen, unveränderten `EnvironmentFile`-Werte sie nicht
  übersteuern können. Beim isolierten, gerätelosen FluidSynth-2.2.5-Beleg wurden
  SIGTERM und SIGINT von SDL registriert, ohne dass der Serverpfad das erzeugte
  Quit-Ereignis abholte; beide Signale ließen den Prozess hängen. Mit deaktivierter
  SDL-Signalübernahme beendete derselbe Prozess beide Signalpfade unmittelbar.
  Der interaktive `quit`-Pfad beendete FluidSynth zwar regulär, ein `quit` über den
  TCP-Shellserver aber nur die jeweilige Client-Verbindung. Deshalb fügt der
  Vertrag weder Shell noch Steuerport hinzu: `ExecStop=` leert frühere
  Stop-Kommandos, systemd sendet für Stop und Restart SIGTERM an die Control Group
  und wartet höchstens `TimeoutStopSec=15s`. Nur ein absichtlich nicht reagierender
  Prozess erreicht danach den ausdrücklich aktivierten SIGKILL-Fallback; systemd
  macht diesen Timeout als Fehler sichtbar. Spätere fremde Drop-ins, die einen
  dieser Shutdownwerte oder `SDL_NO_SIGNAL_HANDLERS` setzen, blockieren den
  Installer fail-closed. Audio-, MIDI- und Routingoptionen sowie der
  Autostartvertrag bleiben unverändert. Eine Laufzeitprüfung ist erst nach einem
  separat autorisierten Installationslauf, User-Manager-Reload und kontrollierten
  Restart aussagekräftig.
* `cpu-governor.service` nutzt einen Wrapper, der
  `system76-power profile performance` ausführt. Nur ein Fehler mit allen Merkmalen
  „SCSI host profiles“, fehlendes Power-Policy-Ziel und `ENOENT` wird als harmlos
  eingeordnet. Auch dann muss die unabhängige Abschlussabfrage exakt
  `Power Profile: Performance` melden; andere Fehler bleiben Fehler. Die Migration
  sichert und entfernt
  `/etc/systemd/system/cpu-governor.service.d/10-verified-profile.conf` sowie das
  unsichere Legacy-Skript
  `/usr/local/sbin/heim-pc-set-performance-profile`. Ein spät sortierendes
  committed Drop-in leert zusätzlich alle früheren `ExecStart`-Werte und setzt
  exakt den strikten Wrapper. Die effektive Komposition muss vor und nach dem
  Transaktionscommit genau diesen einen `ExecStart` ergeben; fremde Drop-ins mit
  `ExecStart` blockieren auch bei zufällig gleichem Endwert.
* Migrationen entfernen ausschließlich vollständig bekannte obsolete Preimages.
  Inhalt und Modus müssen dem versionierten Vertrag entsprechen. Beim beobachteten
  Legacy-Profilskript werden zusätzlich Eigentümer `root:root`, Modus `0755`
  und SHA-256
  `d23c8794153b45e402b979727bf6d544dd2fbc889946062a35a69edbbb5ed6cd`
  verlangt. Jede Abweichung blockiert vor dem Staging, statt eine möglicherweise
  fremde Datei unter einem bekannten Pfad zu löschen. Akzeptierte Preimages werden
  mit Inhalt, Modus und Eigentümer exakt gesichert und durch denselben
  Transaktionsrollback geschützt.
* `heim-pc-mce-edac-monitor.timer` betrachtet höchstens 2.000 Kernel-Journaleinträge
  aus 24 Stunden über Boot-Grenzen hinweg, läuft höchstens 30 Sekunden alle sechs
  Stunden und ist auf 10 Prozent CPU sowie 64 MiB RAM begrenzt. Der Installer
  liefert dazu `zz-heim-pc-retention.conf`; der Name sortiert hinter dem
  Pop!_OS-Drop-in `pop.conf`, damit dessen `SystemMaxUse=1000M` die lokale
  Retention nicht zurücksetzt. Beim Apply entfernt der Installer zuvor vorhandene
  `50-heim-pc-retention.conf` und `99-heim-pc-retention.conf` mit Backup und
  installiert anschließend das neue journald-Drop-in mit `Storage=persistent`,
  `SystemMaxUse=2G`, `SystemKeepFree=20G` und `MaxRetentionSec=14day`. Das zuvor
  vorgesehene 512-MiB-Limit lag unter dem beobachteten Live-Journal-Footprint von
  rund 1019 MiB, der nur drei Boots enthielt, und hätte deshalb das Ziel
  brauchbarer Boot-übergreifender Evidenz konterkariert. 2 GiB entsprechen auf
  dem 2-TB-Systemdatenträger ungefähr 0,1 Prozent und bleiben eine explizite
  Obergrenze; die Keep-free-Schranke schützt bei weniger als 20 GiB freiem Platz
  zusätzlich vor Datenträgerdruck. Das 14-Tage-Alterslimit begrenzt die Evidenz
  außerdem zeitlich. Der Monitor erzeugt nur einen deduplizierten, knappen
  Rekurrenzbericht unter
  `/var/lib/heim-pc/host-health/mce-edac-report.v1.json`. Er führt keinen
  Belastungstest durch und diagnostiziert keine Hardwareursache automatisch.
  Der Zustandsvertrag v2 persistiert begrenzte Journal-Konstituenten-IDs sowie
  Boot-, Anfangs- und Endzeit-Evidenz je Vorkommnis. Überlappende gleitende Fenster
  verwenden dadurch dieselbe kanonische Vorkommnis-ID weiter, auch wenn die erste
  oder letzte Zeile einer Ereignisgruppe an der 2.000-Zeilen-Grenze fehlt. Eine
  anschließende, vollständig abgeschnittene Fortsetzung kann innerhalb des
  Fünf-Sekunden-Gruppierungsabstands über die persistierte Randzeit zugeordnet
  werden. Andere Boots und echte Zeitabstände oberhalb dieses Grenzwerts bleiben
  getrennte Vorkommnisse, auch bei identischen Meldungen. Alte v1-Zustände werden
  beim nächsten Lauf übernommen und ohne erneute Zählung sichtbar identischer
  Gruppen in v2-Evidenz überführt. Passen mehrere persistierte Vorkommnisse zu
  derselben abgeschnittenen Gruppe, wird der Zustand konservativ nicht
  fortgeschrieben und der Lauf meldet die Mehrdeutigkeit. Die gesamte persistierte
  Konstituenten-Evidenz bleibt auf die maximale Journalabfrage begrenzt.
* `heim-pc-host-health tmpfiles-boot` schreibt einen rein lesenden, hart
  begrenzten Bericht nach `/var/lib/heim-pc/host-health/tmpfiles-boot-report.v1.json`.
  Er korreliert die persistente `systemd-tmpfiles-setup.service`-Historie mit
  dem hart begrenzten Inhalt von `/tmp` sowie den explizit bootseitig entfernten
  `systemd-private-*`-/Flatpak-Resten unter `/var/tmp`. Das breite `/tmp`-Inventar
  ist absichtlich an die lokale systemd-Regel `D /tmp` gebunden: `--remove`
  entfernt deren gesamten Inhalt. Der Monitor folgt keinen Symlinks, überschreitet
  keine Mountgrenzen und löscht selbst nichts. `heim-pc-tmpfiles-boot-monitor.timer` startet den
  Check erst fünf Minuten nach dem Boot und danach sechsstündlich; der Monitor
  liegt damit nicht im Boot-Critical-Path. Warnungen zeigen wachsenden
  `systemd-private-*`-/Flatpak-Temp-Ballast früh, ohne systemd-tmpfiles-Regeln
  zu überschreiben oder zu duplizieren.
* `/etc/environment.d/60-heim-pc-pytest-temp-hygiene.conf` setzt für neue
  User-/Operator-Prozesse `PYTEST_ADDOPTS` auf
  `tmp_path_retention_count=1` und `tmp_path_retention_policy=failed`. Erfolgreiche
  `tmp_path`-Sitzungen werden damit von Pytest selbst beim Session-Ende entfernt;
  bei Fehlern bleibt höchstens eine Sitzung für die Diagnose erhalten. Es gibt bewusst
  keinen `TMPDIR`-/`--basetemp`-Redirect und keinen fremden `rm -rf`-Cleanup. Explizite
  `-o`-Optionen auf der Pytest-Kommandozeile können die Baseline für einen gezielten
  Debug-Lauf übersteuern.
* `heim-pc-pytest-temp-gc.timer` schließt Pytests verbleibende Crash-Lücke:
  Der Cleaner liegt bewusst unter `/usr/local/bin/heim-pc-pytest-temp-gc`, damit der
  unprivilegierte Service ihn aus einem für `alex` traversierbaren Pfad starten kann;
  das root-exklusive `/usr/local/libexec/heim-pc` bleibt unverändert geschützt.
  Alle zehn Minuten prüft ein als `alex` laufender, gehärteter Service ausschließlich
  direkte `garbage-<uuid>`-Reste unter `/tmp/pytest-of-alex`. Entfernt wird erst nach
  mindestens zehn Minuten und nur wenn ein vorhandener Pytest-Lock eine tote PID nennt,
  kein gleichberechtigter Prozess den Baum als CWD/offene Datei verwendet, keine Mounts,
  fremden Eigentümer oder Spezialdateien darin liegen. `pytest-N` und `pytest-current`
  sind ausdrücklich außerhalb des Auswahlraums. Damit wird Pytests dreitägige
  Crash-Retention für verwaiste Löschreste verkürzt, ohne aktive Tests anzutasten.

* `heim-pc-host-health kvm-svm` trennt die Ebenen: Fehlt bei AMD das CPU-Flag
  `svm`, liegt der Befund vor der KVM-Modulladephase und weist auf in UEFI
  deaktivierte oder anderweitig verborgene Virtualisierung. Ist `svm` vorhanden,
  aber `kvm_amd`, das generische `kvm`-Modul oder `/dev/kvm` fehlt, wird dies
  stattdessen als Kernel-/Modul-/Device-Problem berichtet. Das Werkzeug ändert
  keine BIOS-Einstellung.

### Offline-sicherer FAT-Check

Die laufende EFI- oder Recovery-Partition darf nicht repariert werden. Der Operator
bootet dafür ein separates Recovery-/Live-System, löst das exakte Blockgerät über
`lsblk` und `findmnt` auf und stellt sicher, dass es nicht gemountet ist. Das
Werkzeug prüft diese Bedingung direkt vor `fsck.fat` zweimal, unmountet nie
automatisch und verweigert andere Dateisystemtypen:

```bash
heim-pc-host-health fat /dev/<exakte-fat-partition>
heim-pc-host-health fat /dev/<exakte-fat-partition> --repair --confirm-offline-repair
```

Der erste Aufruf verwendet ausschließlich `fsck.fat -n`: Returncode 0 bedeutet
sauber, Returncode 1 meldet gefundene Inkonsistenzen und ist kein Erfolg,
Returncodes ab 2 bleiben Fehler. Der zweite verwendet `fsck.fat -a` nur nach der
expliziten Offline-Bestätigung. Liefert der Reparaturpass 0 oder 1, folgt zwingend
ein zweiter, read-only `fsck.fat -n`-Pass; nur dessen Returncode 0 gilt als
verifizierter Erfolg. Der JSON-Bericht bewahrt beide Returncodes sowie pro Pass
auf 4.096 Byte je stdout/stderr begrenzte Ausgabe. Ein gleichzeitig durch einen
anderen privilegierten Prozess ausgeführter Mount kann nicht rennfrei
ausgeschlossen werden; deshalb bleibt das separate Recovery-System Teil der
Sicherheitsgrenze. Eine online unter `/boot/efi` eingehängte Partition ist
ausdrücklich kein zulässiges Reparaturziel.

### BIOS-Vorbereitung ohne Flash

Der Verifier akzeptiert ausschließlich das Board `ROG STRIX B550-F GAMING` und
bindet die Vorbereitung an die beobachtete Ausgangsversion `3202`. Der
Standardkanal ist das stabile Ziel `3636` mit SHA-256
`BCB430187AD366238908C6EC6E7715C9EB056E77A620333CCBCCEDA42FB25082`.
Das Beta-Ziel `3641` muss ausdrücklich gewählt werden und hat SHA-256
`FBA248F9F6099E55D4F194376D34C652F2971A44875BDA73ED8FEF34418C317B`.

```bash
heim-pc-host-health bios --target stable --package /pfad/zum/ASUS-3636.zip
heim-pc-host-health bios --target beta --package /pfad/zum/ASUS-3641.zip
```

Die von ASUS veröffentlichten SHA-256-Werte binden die vollständigen ZIP-Pakete,
nicht die darin enthaltenen CAP-Dateien. Das Werkzeug liest Board und laufende
BIOS-Version, verlangt das lokale ZIP-Paket und prüft zuerst dessen Paketdigest.
Danach inspiziert es das Archiv ohne Extraktion: Für das gewählte Ziel müssen
exakt die erwartete versionsgebundene CAP-Datei und `BIOSRenamer.exe` enthalten
sein. Traversal-Namen, Symlinks, Duplikate, verschlüsselte oder unerwartete
Mitglieder werden abgelehnt. Der CAP-SHA-256 wird beim Lesen aus dem verifizierten
Paket lokal abgeleitet und als solcher berichtet; er ist kein separat von ASUS
veröffentlichter Digest. Das Werkzeug lädt nichts herunter, extrahiert nichts,
schreibt keine EFI-Variable und flasht nicht. Ein Paket-Hash-Treffer belegt nur
die Bindung an den festgelegten Digest, nicht den Erfolg oder die Freigabe eines
Firmware-Updates.

Firmware-Flash und SVM-Aktivierung bleiben absichtlich Reboot-/UEFI-Operationen:
Die Firmware muss das Board außerhalb des laufenden Betriebssystems neu
initialisieren, und das CPU-Flag `svm` wird erst beim nächsten Boot exponiert.
Ein laufender Kernel kann eine im UEFI deaktivierte SVM-Funktion weder verlässlich
noch portabel einschalten. Automatisches Flashen oder ein behaupteter
„BIOS-Fix“ aus dem Betriebssystem würde deshalb die Recovery-, Stromversorgungs-
und physische Bestätigungsgrenze umgehen und ist nicht Bestandteil dieser
Remediation.

## Grok Build: subscription-only Launcher

`~/.local/bin/grok` ist die stabile lokale Schutzschicht vor dem global über npm
installierten Grok-Build-Entrypoint. Der Wrapper entfernt beide bekannten
API-Key-Environment-Flächen und setzt zusätzlich Groks eigenen
`disable_api_key_auth`-Schalter. Damit bleibt der grok.com-OAuth-/Device-Auth-Pfad
verfügbar, während der Grok.com-API-Key-Fallback fail-closed ist. Danach führt er
`~/.npm-global/bin/grok` **direkt** aus. Er unterstellt absichtlich keinen
Node-Launcher: Der Paket-Entrypoint darf Script,
Symlink oder natives ELF-Binary sein. Damit überlebt der lokale Vertrag auch den
Wechsel von Grok 1.0.30 auf einen nativen Entrypoint.

```bash
python3 scripts/install_grok_subscription_wrapper.py                         # Plan
python3 scripts/install_grok_subscription_wrapper.py --apply                 # nur bei neu/identisch
python3 scripts/install_grok_subscription_wrapper.py --apply --replace-existing
```

Der Installer verweigert Symlink-Ziele, ersetzt abweichende bestehende Launcher
nur explizit und installiert nichts, wenn der offizielle npm-Entrypoint nicht
ausführbar ist. Das schützt vor einem unbeabsichtigten API-PAYG-Fallback, belegt
aber weder Login, Restquote noch den Billing-Zustand des SuperGrok-Kontos.

## Direkter Systemkatalog-Pointer

Die systemweite stabile Semantik liegt nicht in diesem Repository, sondern im Systemkatalog:

* Agenteneinstieg: `~/repos/systemkatalog/AGENTS.md`
* Lesbare Katalogansicht: `~/repos/systemkatalog/rendered/system-catalog.md`
* Generierte Registry-Karte: `~/repos/systemkatalog/rendered/ecosystem-registry-map.mmd`
* Commit- und hashgebundener Verbraucher-Lieferschein: `~/repos/systemkatalog/rendered/ecosystem-map-artifact-manifest.json`
* Deterministische Abfrage: `python3 ~/repos/systemkatalog/scripts/systemkatalog_query.py system <name>`

Leitstand zeigt die Karte read-only an. Für aktuelle Aufgaben, PRs, CI oder Runtime-Gesundheit gelten weiterhin Bureau, GitHub, CI, Grabowski, systemd, Logs und Healthchecks.

## Gemeinsamer Agenteneinstieg und Drift-Watchdog

`config/agents/repos-root-AGENTS.md` ist die versionierte Vorlage für `~/repos/AGENTS.md`. Sie beginnt beim Host-Maschinenvertrag und verweist nur bei repositoryübergreifenden Systemfragen auf den Systemkatalog. Dadurch wird bei gewöhnlicher Einzelrepo-Arbeit kein unnötiger Gesamtkontext geladen.

Der native stündliche `systemkatalog-drift-watch.timer` des produktiven NixOS-Profils übernimmt den bereits erzeugten Driftbericht aus dem zentralen Systemkatalog-Workflow `ecosystem-map.yml`. Er liest genau den letzten abgeschlossenen Main-Lauf, verifiziert Run-/Artefaktidentität, ZIP-SHA-256, Berichtsform und Frische (maximal 48 Stunden) und führt **keinen zweiten Organisationsscan** aus. Fehlende, beschädigte oder veraltete Berichte sind Fehler, keine Driftfreiheit. Bei materieller Drift wird über den kanonischen Bureau-Pfad der bestehende Kandidat aktualisiert; ein stabiler Digest der tatsächlichen Abweichungen ignoriert reine Beobachtungszeit und irrelevante Commitwechsel bei unverändertem Inhalt. Lokale Belege liegen unter `~/.local/state/heim-pc/systemkatalog-drift-watch/`. Der Bericht ist proposal-only, keine Merge- oder Health-Autorität.

Prüfung ohne Bureau- oder lokale Zustandsänderung: `python3 scripts/systemkatalog_drift_watch.py --check-only`. Auf dem produktiven NixOS ist keine manuelle Unit-Installation erforderlich. Der alte Installer bleibt nur für nicht deklarativ verwaltete Umgebungen erhalten.

## Goldene Regel

> **Klein committen, groß auslagern. Privatflächen nicht zur Orientierung opfern.**

* Rohdaten → lokal, CI-Artefakte oder Releases, nicht in Git-Historie
* Nur kleine, reviewbare, kanonische Artefakte im Repository
* Keine Secrets, Browserprofile, Keyrings oder privaten Inhaltsflächen lesen oder ausgeben
* Keine zweite Systemkarte neben dem Systemkatalog pflegen
* Keine Live-Zustände in den statischen Operator-Entry-Vertrag kopieren
* Placeholder-Dateien nicht als Wahrheit behandeln

## Struktur

```text
heim-pc/
├─ .ai-context.yml                    # Maschinenlesbare Rollen- und Einstiegsklassifikation
├─ AGENTS.md                          # Agenten-/LLM-Entrée
├─ architecture/                      # Normatives Wissen (Konzepte, Policies, Security)
├─ runtime/                           # Reality/Observations und lokale Betriebsnotizen
├─ manifest/operator-entry.v1.json    # Kanonischer lokaler Maschinenstart
├─ manifest/repo-index.yaml           # Kanonische Dokumente und Checks
├─ config/agents/                     # Installierbare lokale Pointer
├─ state/                             # Legacy-Fixtures und nur quellengebundene Beobachtungen
├─ timeline/                          # Chronologische Historie (komprimierbar)
├─ snapshots/                         # Aggregationen & Pointer auf große Daten
├─ contracts/                         # Verweis auf zentrale Metarepo-Verträge
└─ .wgx/                              # WGX-Integration (Fleet-konform)
```

## Kartografie-Rolle

Heim-PC bleibt die Verbindung zwischen lokalem Dateisystem und Heimgewebe-System. Es dient weiterhin als:

* Kartografie des Rechners: Dateisystem, Repositories, Zonen, Drift,
* Heimgewebe-taugliche Orientierung durch Zonen, Lokatoren und quellengebundene Inventare,
* Historie und Drift-Tracking durch Timeline-Daten,
* strukturiertes Wissensmodell statt Dump-Repo.

Diese Rolle ist aber operativ begrenzt: Kartografie bedeutet Metadaten, Struktur und Pointer, nicht private Inhalte. Atlas unterscheidet dabei logische Dateilänge von tatsächlich belegten Dateisystemblöcken; keine der beiden Größen ist ein Backup- oder Wiederherstellungsbeleg. Konventionelle Core-Dump-Namen bleiben aus Standardkartierungen ausgeschlossen. Atlas löscht sie nicht und ist keine Speicherbereinigung.

## Zustandsartefakte erzeugen

GitHub Actions kann den lokalen Rechner nicht als Primärquelle beobachten. Volatile Inventare und Driftberichte werden deshalb lokal außerhalb Git erzeugt. Ein Ergebnis darf erst versioniert oder als Operatorwahrheit genutzt werden, wenn Generatorversion, UTC-Zeitpunkt, erlaubte Quellen, Hashbindung, Frischegrenze und ausgeschlossene Behauptungen maschinenlesbar enthalten und getestet sind.

`state/index.json` und `state/repos.json` erfüllen diesen Vertrag derzeit nicht. Sie bleiben Legacy-Fixtures und werden weder durch CI-Frischechecks noch durch die aktive Contract-Validierung als aktuelle Wahrheit behandelt.

## Validierung

Der `heim-pc-validate` Workflow prüft automatisch:

* JSON/YAML-Struktur,
* Unit Tests,
* Syntax- und Contract-Smokes,
* Repo-Index-Konsistenz,
* Dokument-Review-Alter,
* Struktur und statische Grenzen des Operator-Entry-Vertrags,
* Übereinstimmung der kompakten `.ai-context.yml`-Klassifikation,
* `${HOME}`-Resolververtrag und Ausschluss aufgelöster privater Hostpfade aus der öffentlichen Vorlage,
* ob `SYSTEM_MAP.md` aus `manifest/repo-index.yaml` regenerierbar und aktuell ist.

`python3 scripts/check_operator_entry.py --require-installed` prüft zusätzlich lokal, ob der Maschinenvertrag und alle drei Pointer installiert und bytegleich sind. Der persistente Installationsbeleg muss an den aktuellen Vertrags-Hash gebunden sein und die attestierten Zieldateien müssen weiterhin exakt übereinstimmen.

Ein grüner Lauf belegt Struktur- und Projektionskonsistenz. Er belegt nicht automatisch Runtime-Korrektheit, fachliche Vollständigkeit, Connector-Frische oder Merge-Reife.

## Documentation Zones

The documentation follows a strict zone model governed by `manifest/repo-index.yaml`:

* **`entry`**: top-level agent entry documents.
* **`norm`**: normative knowledge — how things should be.
* **`reality`**: observational knowledge — how things are currently described or observed.

For a complete overview of all canonical documents, their review status, and dependencies, see the auto-generated [SYSTEM_MAP.md](SYSTEM_MAP.md).

## Mehr erfahren

* [Weltmodell-Konzept](architecture/model.md) – Was ist das Weltmodell?
* [Systemverfassung](architecture/system-constitution.md) – Welche langfristigen Invarianten gelten für den Rechner?
* [NixOS Executor-Profil 2026](architecture/nixos-executor-2026.md) – Wie setzt NixOS diese Invarianten 2026 konkret um?
* [Operatorium-Entrée](architecture/operatorium-entry.md) – Wie heim-pc als lokale Empfangshalle funktioniert
* [Zonen & Bedeutungen](architecture/zones.md) – Semantische Bereiche
* [Drift-Definition](architecture/drift-policy.md) – Was bedeutet Drift und wie wird er erkannt?
* [Sicherheit](architecture/security.md) – Datenpolitik, Tabuflächen und Pfadgrenzen
* [Contracts](contracts/README.md) – zentrale Data-Schemas und Versionierung

## WGX-Integration

Dieses Repo ist Fleet-konform und nutzt WGX reusable workflows:

* **Guard**: Lint-Checks via `heimgewebe/wgx`
* **Smoke**: Konsistenz-Tests über Index, Pfade und Struktur
* **Validate**: Struktur-Validierung und Placeholder-Warnung

Workflows referenzieren zentrale WGX-Templates, um Fleet-Drift zu vermeiden.

## Lizenz

Siehe LICENSE-Datei im Repository.
