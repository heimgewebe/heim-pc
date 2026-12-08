# NixOS Day-1 Workload Parity 2026 — historische Migrationsplanung

**Status: abgelöst (08.12.2026), keine aktive Freigabeautorität.**

Der einmalige Vorabvertrag zur Rollenübernahme von Pop!_OS durch NixOS
hatte keinen implementierten produktiven Consumer. Seine authentifizierte
Inventarbindung blieb leer. NixOS ist inzwischen das tatsächlich genutzte
Primärsystem auf der Seagate; Pop!_OS bleibt auf der separaten WD als
unabhängiger Rückfallweg erhalten. Die native produktive Übernahme ist
unter anderem in [PR #298](https://github.com/heimgewebe/heim-pc/pull/298)
und [PR #340](https://github.com/heimgewebe/heim-pc/pull/340) dokumentiert.
Das ist keine pauschale Behauptung vollständiger Workload-Parität.

Der ursprüngliche [Migrationsvertrag](https://github.com/heimgewebe/heim-pc/blob/dc2a3faa37e1863c33f987d6dd96c761e7fa97b9/nixos/production/day1-workload-parity-contract-v1.json)
und die [damalige normative Planung](https://github.com/heimgewebe/heim-pc/blob/dc2a3faa37e1863c33f987d6dd96c761e7fa97b9/architecture/nixos-day1-workload-parity-2026.md)
bleiben vollständig in der Git-Historie erhalten. Ihre einmalige
Readiness-Bindung und die daran gebundene Test-Ratchet werden nicht
weiterentwickelt (#198, #199).

Maßgeblich sind die bestehende
[Primärsystem-Entscheidung](../nixos/architecture/seagate-primary-20261023.md),
die [NixOS-Funktionskarte](../README.md#nixos-funktionskarte-für-agenten)
und die realen Abnahmen der jeweils benötigten Funktionen. Die vorhandenen
Software- und Programminventare bleiben Beobachtungen, keine
Installations- oder Freigabeautorität. Tatsächliche Funktionslücken werden
gezielt bearbeitet, nicht durch eine globale historische Inventarratchet.

Unverändert gelten die eigenständigen Regeln für sichere physische
Installation, geschützte Datenträger, signierte Bootketten, Backup,
kritische Daten, Restore, Rückfallgenerationen und autorisierte native
Aktivierung. Dieser Statuswechsel erlaubt weder Storage-/Boot-Eingriffe
noch die Abschaltung des Pop!_OS-Fallbacks.
