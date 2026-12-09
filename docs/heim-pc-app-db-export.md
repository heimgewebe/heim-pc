# Heim-PC: reproduzierbarer App-Datenbankexport

Die bereits produktive Sicherung verwendet genau einen bestehenden User-
Dienst und Timer. Die drei folgenden Git-Dateien sind die Quellen für die
bisher nur lokal installierten Dateien. Der Timer bleibt vor den regulären
Restic-Läufen bei 06:00/18:45; weder ein weiterer Timer noch ein neuer
Backupdienst sind nötig.

| Quelle im Repository | Installiertes Ziel auf Heim-PC | Modus |
| --- | --- | --- |
| `scripts/heimgewebe_app_db_export.py` | `~/.local/bin/heimgewebe-app-db-export` | 0700 |
| `systemd/user/heimgewebe-app-db-export.service` | `~/.config/systemd/user/heimgewebe-app-db-export.service` | 0644 |
| `systemd/user/heimgewebe-app-db-export.timer` | `~/.config/systemd/user/heimgewebe-app-db-export.timer` | 0644 |

Die Unit ist absichtlich die bestehende Heim-PC-Unit für Benutzer alex.
Keine Zugangsdaten, Anwendungsdaten oder private Konfiguration gehören
in diese Quellen.

## Wiederaufbau aus einem integrierten Commit

Als Benutzer alex auf Heim-PC, mit einem geprüften Checkout des gewünschten
integrierten Commits und ruhendem Exportdienst: die drei Dateien mit den
oben genannten Modi installieren, danach `systemctl --user daemon-reload`
und bei fehlendem Timer `systemctl --user enable --now heimgewebe-app-db-export.timer`.
Bei einer vorhandenen Installation zunächst die Dateien byteweise vergleichen.
Übereinstimmende Dateien müssen nicht neu installiert und der Timer muss nicht
neu gestartet werden. Abweichungen vor einer atomaren, rückrollbaren Installation
prüfen; niemals das laufende Skript während eines Exports überschreiben.
Der vorhandene Timer ist die Ausführungsautorität.

## Wiederherstellung und Abnahme

Unter `~/.local/share/heimgewebe/app-backups` liegen getrennte
manifestgebundene Generationen:

- `current/` und `previous/`: sieben bestehende App-Datenbanken und Penpot-Assets.
- `music-assistant/current/` und `previous/`: zwei Music-Assistant-Datenbanken.
- `nabu-memory/current/` und `previous/`: konsistente SQLite-Onlinekopie
  von `home-assistant/.storage/nabu_memory/turns.sqlite3`, einschließlich
  Fremdschlüsselprüfung. Bei nicht eingerichtetem Nabu-Gedächtnis kann der
  dritte Export ausbleiben. Ein Fehler dort entwertet nicht die zuvor
  veröffentlichten Sicherungen; alte erfolgreiche Exporte bleiben erhalten.

Die drei Dateien wurden am 9. Dezember 2026 aus dem erfolgreich ausgeführten
lokalen Export übernommen. Ein weiterer Produktivexport nur wegen
Versionierung ist nicht erforderlich.

Die separate Datei `nabu-memory.sqlite3` ist **privat**. Nur innerhalb des
bestehenden verschlüsselten Restic-Backups sichern und wiederherstellen.
Kein Gesprächsinhalt, kein SQLite-Dump und kein Schlüssel in Git, CI oder
Chronik. Der autorisierte Restore stellt Datenbank und Manifest aus einem
konkreten Snapshot in ein privates isoliertes Verzeichnis wieder her, prüft
Dateigröße, SHA-256, `PRAGMA quick_check`, `PRAGMA foreign_key_check` und
beide Tabellen. Die kompatible Nabu-Version muss die Kopie öffnen können.
Erst danach ist eine gezielte Wiederherstellung in den ruhenden Dienst
vertretbar. Das direkte Überschreiben des produktiven Speichers ist keine
Restore-Probe. HA-Konfiguration und weitere App-Daten bleiben Bestandteil
des regulären Host-Backups. Die extern gesicherte Version kann älter sein
als eine inzwischen gelöschte Erinnerung; eine Löschung im aktiven Speicher
ist keine Löschung aller Backups.

Der lokale Export und das erneute Öffnen einer isolierten Kopie sind belegt.
Die Aufnahme der neuen Nabu-Datei in einen externen Restic-Snapshot und deren
Restore sind separat nachzuweisen. Sie werden nicht durch diese
Dokumentation oder durch grüne CI behauptet.
