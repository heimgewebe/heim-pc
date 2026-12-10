---
id: nixos-executor-2026
role: norm
status: canonical
last_reviewed: 2026-09-02
depends_on:
  - system-constitution
  - model
  - security
  - storage-lifecycle
  - managed-builds
  - network-identity
verifies_with:
  - scripts/ci/check_repo_index_consistency.py
  - scripts/generate-system-map.py
---

# NixOS Executor-Profil 2026

## Status und Grenze

Dieses Dokument konkretisiert die `system-constitution` für den bevorzugten Executor 2026.

**Ziel-Executor:** NixOS Stable 26.05.

Das Profil beschreibt den Sollschnitt für eine spätere NixOS-Migration. Es autorisiert keine Installation, keine Partitionierung, kein Firmware-Update und keinen Eingriff in den produktiven Datenträger.

Das Profil wird mindestens bei jedem NixOS-Stable-Wechsel sowie bei einem materiellen Wechsel von Nix-/Nixpkgs-, Home-Manager-, Storage-, Secret- oder Trust-Bausteinen neu geprüft. Sein Datum ist keine Dauerfreigabe.

Die Systemverfassung bleibt höher priorisiert. Wird ein Detail dieses Profils unzweckmäßig, darf das Profil geändert werden, ohne die Verfassung umzuschreiben.

## 1. Control Release Set

Die Control Plane wird als gemeinsam getestetes Release-Set geführt. Mindestens gebunden werden:

- Nix-Implementierung und deren relevante Feature-Flags;
- Nixpkgs-Revision;
- NixOS-Release;
- Home-Manager-Revision;
- Disko-Revision;
- verwendete Systemmodule;
- freigegebene Binär-Caches und deren Vertrauensschlüssel;
- weitere sicherheits- oder bootrelevante Inputs.

Host und Home Manager referenzieren dieselbe freigegebene Nixpkgs-Basis. Sie werden dennoch getrennt evaluiert und aktiviert.

Ein Projekt darf davon unabhängig eine eigene Nixpkgs-Revision, Toolchain oder einen eigenen OCI-Digest besitzen.

## 2. Entrypoints und Module

Kanonisch ist die Modulstruktur, nicht der Entrypoint.

`flake.nix`, `system.nix` oder zukünftige Einstiegspunkte dürfen nur Adapter auf dieselben Host-/User-Module sein. Sie dürfen keine zweite fachliche Konfiguration entwickeln.

Für 2026 ist ein dünner Flake-Adapter zulässig und praktisch, weil das Nix-Ökosystem vielfach flake-first ist. Der Kern darf jedoch nicht von Determinate-spezifischen Schemas, Lix-Plugin-Semantik oder anderen Implementierungsdetails abhängen, die einen späteren Adapterwechsel unnötig erschweren.

## 3. Host- und User-Domäne

### Host

Der NixOS-Host verwaltet nur systemfundamentale Funktionen:

- UEFI/Boot;
- Kernel und Initrd;
- Storage- und Entschlüsselungsbasis;
- CPU-, Mainboard- und Geräteunterstützung;
- NVIDIA-Treiber und grafische Basis;
- Netzwerk;
- PipeWire/ALSA/BlueZ-Basis;
- Security und lokale Trust-Konfiguration;
- Podman beziehungsweise die freigegebene OCI-Runtime;
- fundamentale systemweite Dienste;
- Generatoren/Installer für Declared Facts und notwendige Runtime-Checks.

Der Kernel- und NVIDIA-Zweig werden explizit gepinnt beziehungsweise freigegeben. Sie werden nur gemeinsam mit den Hardware-Gates fortgeschrieben. Ein Kernel-Bump ist keine beiläufige Paketaktualisierung.

### User

Home Manager wird als eigenständige Aktivierungsdomäne geführt. Typische Zuständigkeiten:

- Shell und Terminal;
- Editor und Git-Userkonfiguration;
- Desktop-Dotfiles und userseitige XDG-Konfiguration;
- userseitige Werkzeuge;
- `direnv`-Integration für projektlokale Umgebungen.

Host und User teilen das Control Release Set, aber ein kaputter Dotfile-/Editor-Stand darf keinen Host-Deploy erzwingen.

Grenzfälle wie Portals, DConf, Fonts, PipeWire-User-Units oder Desktop-Integration werden explizit einer Seite zugeordnet und getestet; sie dürfen nicht durch zufällige Doppelverwaltung entstehen.

## 4. Project Plane und Workloads

### Nix-Devshells

Strukturierte Entwicklungsprojekte verwenden projektgebundene Devshells, vorzugsweise mit `direnv`, wenn dies den Workflow vereinfacht.

Geeignet sind unter anderem:

- Rust-Toolchains;
- Node/SvelteKit;
- reproduzierbare Compiler-/Buildumgebungen;
- projektlokale CLI-Abhängigkeiten.

Projektpins gehören in die jeweiligen Projekte, nicht in das Host-Release-Set.

### OCI / Podman

OCI ist die bevorzugte Isolationsschicht für Workloads mit eigenem Release-Takt oder fremder Abhängigkeitswelt, insbesondere:

- opake Vendor-Images;
- stark wechselnde Python-/ML-Stacks;
- geeignete lokale KI-Experimente;
- Dienste, deren Containervertrag stabiler ist als ihre Nix-Verpackung.

Nicht jeder Dienst muss containerisiert werden. Die Entscheidung folgt Fehlerdomäne, Wartbarkeit und Schnittstellenklarheit, nicht Container-Purismus.

### Unabhängige Lebenszyklen im installierten NixOS-Betrieb

Die Host-Generation bleibt die Autorität für Kernel, Treiber, Boot, systemweite
Units und die privilegierte Vertrauensgrenze. Ein bereits installierter Host
nutzt dafür den nativen Day2-Pfad: geschützter Main und Lock, geprüfte
System-Closure, OneShot-Staging, Beobachtung und persistente Promotion.
Approved- und Recovery-Generation bleiben Rückfallpfade. Ein Build oder
ein Merge ist keine Aktivierung und keine funktionale Abnahme.

Grabowski als Anwendung besitzt davon getrennt ein natives Nix-Profil.
Der vorhandene `native-nix-app-release`-Pfad baut den gebundenen
Anwendungsstand und verwendet die feste, bereits autorisierte
`grabowski-operator-release@.service` für Aktivierung und Rollback.
Die [Release-Implementierung](../nixos/system/modules/grabowski-operator-release.py)
bindet das tatsächlich laufende Release an das ausgewählte Profil; abhängige
Jobs benutzen das bestätigte Paket und nicht einen unbestätigten Trial.
Ein reguläres Anwendungsrelease benötigt weder einen Systemwechsel noch
einen Neustart des Rechners. Das gilt auch auf einem nachweislich nativ
gestagten und tatsächlich gestarteten Testboot vor dessen persistenter
Promotion: Die vorhandene root-eigene Boot-Beobachtung bestätigt das
verzehrte OneShot, den aktuellen Boot und die unveränderten Approved-/
Recovery-Rückfallpfade. Das App-Profil muss zum laufenden System und zur
nächsten Boot-Generation kompatibel sein (beim Testboot weiterhin
Approved). App-Trial, Health, Nix-Profil-Rollback und gemeinsame
Aktivierungssperre bleiben maßgeblich; die App-Operation verändert
keinen Bootdefault und erteilt keine Promotionsautorität. Nicht
reconciliierte Boot-/Profilzustände bleiben blockiert. Automatische
Auslösung darf nur dieselbe Konvergenzfunktion verwenden; sie erzeugt
keine zweite Release-Autorität.

Der Rootbroker bleibt Bestandteil der System-Generation, nicht des
Anwendungsprofils. Sein [unveränderlich gepinntes Paket](../nixos/system/modules/grabowski-broker-package.nix),
die root-eigene Aktionskonfiguration und die feste Socket-/Service-Bindung
im [Produktionsmodul](../nixos/system/modules/grabowski-production.nix)
begrenzen die privilegierte Wirkung auch nach einem Anwendungsupdate.
Kompatibilität und wirkliche Prozessidentität sind zu prüfen; der
App-Updatepfad darf weder den Broker ersetzen noch dessen Rechte erweitern.
Bei inkompatiblen Änderungen ist der gemeinsame System-Releasepfad zuständig.

Rootless Podman (Quadlet und Compose) und bestehende systemd-User-Units
verantworten den Start, die Health-Prüfung und den jeweiligen
Anwendungslebenszyklus. Image-/Paketaktualisierungen bleiben dienstbezogen;
sie rechtfertigen keinen pauschalen Host-Rollout oder Neustart aller
Container. Eine Änderung der Host-Runtime, ihrer Netzwerkbereitschaft oder
der deklarativen Systemintegration gehört dagegen in die System-Generation.
Die konkreten Start- und Datenpfade stehen in der bestehenden
[Anwendungsübersicht](../docs/heim-pc-apps.md). Persistente Volumes,
Datenbankexporte und Restic-Restore bleiben getrennt von ersetzbaren
Images und Nix-Closures; Authentifizierungszustand wird nicht zum
Release-Artefakt. System- und Anwendungsrollback ersetzen keinen Datenrestore.

**Beobachtung vom 8. Dezember 2026:** Approved 45 (NixOS 26.11,
Quellrevision `72bdfc5f`) überstand reguläre Starts; das native
Grabowski-Profil wurde separat bis `cd8bd6d8` aktualisiert, der
Rootbroker blieb auf seinem Systempin `75883380`. Die neue
automatische App-Release-Auslösung (#601) ist zu diesem Zeitpunkt noch
nicht produktiv abgenommen. Zwei reguläre Boots belegen die reparierte
Podman-Startsignalisierung und IPv4-Bereitschaft (#484/#493); sie beweisen
nicht jede einzelne Anwendungsfunktion. Der ausgelagerte Closure-Import
ist geprüft, die physisch unabhängige Boot-/Datenwiederherstellung bleibt
separat offen. Keine zusätzliche Orchestrierungs-, Receipt- oder
Freigabeschicht ist für diese Trennung erforderlich.

### Untrusted Build- und Install-Hooks

`build.rs`, `npm`-/`pnpm`-Lifecycle-Skripte, Python-Buildbackends und vergleichbare fremde Projekt-Hooks gelten als ausführbarer Workload-Code. Sie erhalten **keine implizite Secret- oder Host-Administrationsautorität** nur weil sie in einer Devshell laufen.

Für nicht ausreichend vertraute Hooks wird eine isolierte Ausführung vorgesehen, beispielsweise über Container, gehärtete systemd-Einheiten oder eine getrennte Ausführungsidentität. Insbesondere dürfen solche Workloads keinen blanket-Zugriff auf SSH-/GPG-/Password-Store-/Secret-Material und keine pauschale `wheel`-, `NOPASSWD`- oder Nix-`trusted-users`-Berechtigung erhalten.

## 5. NVIDIA, CUDA und CDI

Für das 2026-Profil ist die RTX 4070 Ti SUPER der erwartete GPU-Acceptance-Anker. Diese Modellbezeichnung ist **kein Liveinventar**; vor einem Cutover wird sie durch einen frischen quellengebundenen Hardware-Receipt bestätigt oder das Profil vor der Freigabe angepasst. Der bestätigte Host besitzt Treiber und Gerätelayer; experimentelle CUDA-/Python-/ML-Stacks gehören nicht global in den Host.

GPU-fähige OCI-Workloads verwenden CDI als Host/Container-Schnittstelle. Das Profil bindet **keinen konkreten CDI-Dateinamen**. Acceptance prüft die veröffentlichte CDI-Geräteidentität über die Runtime selbst.

Für NixOS 2026 ist `hardware.nvidia-container-toolkit` der bevorzugte Integrationspfad, sofern der gewählte Nixpkgs-Pin und die reale Hardwareprüfung ihn bestätigen.

CUDA-Toolchains werden bevorzugt projektgebunden oder workloadgebunden bereitgestellt. Eine globale Aktivierung von CUDA in beliebigen Host-Ableitungen ist zu vermeiden.

## 6. Storage-Profil

### Zielaufbau

Bevorzugtes 2026-Profil:

```text
GPT
├── EFI System Partition
├── Recovery-Oberfläche
└── LUKS2
    └── Btrfs
        ├── @root
        ├── @nix
        ├── @persist
        ├── @home
        ├── @data
        └── @containers
```

Disko beschreibt die produktive Zieltopologie deklarativ.

Für die Heim-PC-Migration gilt ab dem Zwei-NVMe-Cutover eine **isolierte Parallel-Migration**: Die neue 4-TB-Seagate ist ausschließliches NixOS-Ziel mit eigener ESP und eigenem Bootloader; die bestehende WD SN850X mit Pop!_OS bleibt als unabhängig bootfähiger Rückfallpfad unangetastet. Die Firmware wählt zwischen beiden Platten. Ein gemeinsamer Bootloader oder eine gemeinsam genutzte ESP ist während der Migration ausdrücklich nicht Teil des Zielbilds.

Öffentliche `HEIMPC_NIXOS_*`-PARTLABELs beschreiben ausschließlich Topologie und dienen nach der Partitionierung als zusätzliche Bindungsbeweise; sie sind **keine Runtime-Boot- oder Mount-Autorität**. Exakte GPT-PARTUUIDs sowie die Ziel-/Fallback-Identitäten liegen ausschließlich im lokalen, revisions- und Public-Contract-Digest-gebundenen Private-Identity-Contract. Beim Apply erhält der LUKS2-Header lokal dieselbe private UUID wie die verschlüsselte Zielpartition. Die lokale Installation schreibt die drei privaten PARTUUIDs create-only und mode 0600 nach verschlüsseltem `/persist`; systemd-boot erhält ausschließlich lokal die Kernelparameter `rd.luks.name=<private-uuid>=heimpc-nixos-crypt` und `rd.luks.options=<private-uuid>=tpm2-device=auto,headless=yes`. Der Installer enrollt den TPM2-Unlock ausschließlich gegen PCR 7, deaktiviert pcrlock- und Signed-PCR/Public-Key-Autodiscovery explizit und verwendet keine TPM-PIN. Ein kryptographisch zufälliger Bootstrap-Key existiert nur in einem sealed/unlinked memfd und zunächst exakt in LUKS-Slot 0; nach TPM2- und Recovery-Enrolment wird Slot 0 entfernt. Der Recovery-Key wird create-only in einem root-privaten lokalen Ziel persistiert und nie als Boot-Passphrase verwendet. Ein generischer, reproduzierbarer NixOS-Dienst liest nach dem Root-Unlock die private `/persist`-Identität und mountet ESP sowie Recovery über `/dev/disk/by-partuuid/...`; sein Bootloader-Hook bindet auch spätere neu erzeugte NixOS-Einträge erneut an dieselbe private LUKS-Identität. Konkrete private UUIDs gelangen damit weder in den öffentlichen Contract noch in das unabhängig nachgebaute Nix-Closure. Destruktive Operationen wählen das Ziel weiterhin ausschließlich über die dort gebundene exakte `/dev/disk/by-id/...`-Identität plus Modell, Seriennummer, Größe und WWN. Kernel-Namen wie `/dev/nvme0n1` oder `/dev/nvme1n1` sind niemals Autorität.

Die WD-Rückfallplatte wird separat über ihre stabile NVMe-by-id-, Seriennummer- und WWN-Identität geschützt. Vor und nach jeder produktiven Storage-Mutation müssen mindestens Identität und Partitionstabelle der WD übereinstimmen; ihre ESP und Dateisystemsignaturen sind Nicht-Ziele.

Die genaue Größe und Position der Partitionen ist keine Verfassungsinvariante und wird erst aus einem frischen Datenträgerinventar und einem gesonderten Migrationsplan festgelegt.

### Root

`@root` wird so vorbereitet, dass ein späterer deterministischer Reset beziehungsweise Impermanence-Light möglich ist.

Ein tmpfs-Root ist **kein** Startziel. Die erste produktive Stufe darf ein persistentes beziehungsweise Btrfs-basiert zurücksetzbares Root verwenden.

Vollständige Impermanence wird erst aktiviert, nachdem die tatsächlich nötigen persistenten Systempfade beobachtet, begründet und getestet sind.

### Nix Store

`@nix` ist persistent und getrennt vom zurücksetzbaren Root. `/nix/store`, GC-Roots und Generationen werden vor dem produktiven Cutover als **eigene verwaltete Speicherproduzenten** in die bestehende Storage-Lifecycle-/Budgetlogik aufgenommen. Nix-GC darf nicht als ungebundener zweiter Cleanup-Kanal neben `storage-lifecycle` entstehen.

Generationen und Store-Garbage-Collection erhalten eigene Retention-/Budgetregeln. Mindestens die aktuell laufende, die konfigurierte Boot-Default- und eine nach Hardware-Gates bekannte funktionierende Recovery-Generation bleiben geschützt. Ein `--delete-older-than`-ähnlicher Automatismus darf diese Schutzmenge nicht implizit zerstören.

Freier Speicher oder ein Pressure-Signal allein ist keine Löschfreigabe. Vor und nach GC werden Schutzmenge, GC-Roots, Wirkung und tatsächlich gewonnener Speicher quellengebunden zurückgelesen und receipted.

### Persist

`@persist` ist eine Whitelist für **Systemzustand**. Typische Kandidaten können Machine-ID, Hostkeys, notwendige Netzwerkidentitäten und ausdrücklich genehmigte Systemzustände sein.

`@persist` ist ausdrücklich **nicht** die Daten-Domäne: Datenbanken, zustandsbehaftete Service-Volumes und andere nicht reproduzierbare Workload-Daten gehören nach `@data`, nicht nach `@persist` oder `@containers`.

Die Aufnahme eines Pfads ist eine reviewbare Graphänderung. Nach einem Fehler wird nicht reflexartig ein Verzeichnis persistiert.

### Home, zustandsbehaftete Daten und Container-Cache

`@home` bleibt persistenter Nutzdatenraum und ist kein Nix-Systemgraph.

`@data` ist die bevorzugte eigene **Daten-Domäne** für zustandsbehaftete Service- und Workload-Daten, insbesondere Datenbanken oder Container-Volumes, deren Verlust nicht durch einen Rebuild behoben werden kann. Das Subvolume auf derselben SSD ist ausdrücklich **kein Backup**. Solche Daten werden klassifiziert und in den Off-host-Restore-Vertrag aufgenommen.

`@containers` enthält nur regenerierbare OCI-Images/-Layer, Build-Cache und ausdrücklich als entbehrlich klassifizierte Volumes. Zustandsbehaftete Daten dürfen nicht still in diese Lifecycle-Domäne geraten. CoW bleibt Standard. `nodatacow` wird nicht pauschal auf das Subvolume gesetzt. NOCOW/+C wird nur für gemessene konkrete Write-heavy-Verzeichnisse nach dokumentiertem Trade-off eingesetzt.

### Btrfs- und Lifecycle-Kompatibilität

Bestehende Cleanup-Verträge, die einen Tree vor dem Löschen per `rename(2)` atomar in Quarantäne verschieben, dürfen durch das neue Subvolume-Layout nicht gebrochen werden. Für jeden solchen Pfad wird vor Cutover belegt, dass Quelle und Quarantäne **rename-kompatibel** sind; ein `EXDEV`-Pfad blockiert die Migration dieses Producers, bis Layout oder Lifecycle-Implementierung angepasst und getestet sind.

Btrfs-Kompression, Reflinks und Snapshots trennen logische Größe, belegte Blöcke und tatsächlich rückgewinnbaren Speicher. Inventarwerte wie `st_blocks` oder apparent size dürfen deshalb nicht als garantierter Reclaim ausgegeben werden. Cleanup-/GC-Receipts vergleichen den realen Dateisystem-Freiplatz beziehungsweise eine Btrfs-spezifisch geeignete Belegungsmetrik vor und nach Wirkung.

Snapshots von regenerierbaren Cache-/Buildflächen werden nur eingeführt, wenn ihr Retention- und Reclaim-Effekt explizit im Storage-Lifecycle berücksichtigt ist.

## 7. Recovery und Backup

Die produktive Migration darf den bisherigen Recovery-Wert nicht verschlechtern.

Das Zielprofil verlangt zwei verschiedene Recovery-Ebenen:

1. **Host-unabhängiger Boot-/Recovery-Pfad:** nutzbar bei defekter NixOS-Generation oder beschädigtem Root; nicht abhängig von Grabowski, Bureau oder Netzwerk.
2. **Off-host-Datenrestore:** migriert wird ausschließlich ein expliziter Positiv-Scope, aber Quellpfad und NixOS-Zielordnung sind strikt getrennt. Credentials und Identity dürfen nach verifiziertem Restore nur an technisch erforderliche aktive Zielpfade materialisiert werden. Grabowski-/Bureau-/Chronik-/Adler-Authority-State wird zunächst privat unter `/var/lib/heim-pc-data/import/legacy-2026/authority/` gestaged und darf ausschließlich über die jeweiligen Restore-/Recovery-/Reconcile-Verfahren aktiv werden; ein bloßes Zurückkopieren an alte `$HOME`-Pfade ist verboten. `/home/alex/collections/bibliothek`, `schotter` und `fotoatelier` sind ausschließlich Cold-Preservation-Quellen. Nicht gelistete Daten sind keine Migrationsdaten; Scanner-Arbeitsflächen, Paperless, Browser-/Agent-Historien, Remote-Repos, Worktrees, Caches, Legacy-Docker-Volumes und root-owned Grabowski-Laufzeitstate unter `/var/lib/grabowski` werden nicht übernommen. Die neue verifizierte Grabowski-Runtime erzeugt ihre Rootbroker-/Authority-/Replay-Generation frisch.

Der Off-host-Restore-Test stellt den ausgewählten Quellscope zunächst in einem entbehrlichen, quelläquivalenten Layout wieder her und verlangt denselben Aggregate-Inventory-Digest. Erst danach wird für NixOS materialisiert. Cold Preservation liegt in der `@data`-Domäne unter `/var/lib/heim-pc-data/import/legacy-2026/`: die Bibliothek als unveränderte Tree-Snapshot-Kapsel plus Manifest, `schotter` und `fotoatelier` als `git bundle --all` plus Manifest und Working-Tree-Overlay für zum Sicherungszeitpunkt vorhandene dirty/untracked Bytes. Aus diesen Kapseln wird **kein** Checkout automatisch aktiviert. Die Bibliothek wird später durch einen eigenen Importer validiert, gehasht, dedupliziert, metadatiert und in eine neu entworfene kanonische Ordnung überführt. Der erste produktive Boot hängt weder von diesem Bibliotheksimport noch von einem Repo-Checkout ab. NixOS, Pakete, Dienste und `/nix` entstehen ausschließlich aus der deklarativen Konfiguration; die WD bleibt unverändert bootfähiger Fallback.

### Offline-Systemrekonstruktionssatz

Zusätzlich wird off-host ein verifizierter, **netzunabhängiger Rekonstruktionssatz** gehalten. Er muss zwei Ebenen abdecken: einen kleinen Recovery-Bootpfad für Diagnose/Restore und mindestens **eine vollständige bekannte funktionierende Host-/Control-System-Closure**, mit der der deklarierte Host-Basiszustand ohne produktive System-SSD und ohne Netzwerk wieder bootfähig hergestellt werden kann.

Der Satz enthält mindestens ein bootfähiges Recovery-/Installationsmedium, die gepinnte Host-Konfiguration beziehungsweise einen hashgebundenen Source-Snapshot, das zugehörige Control-Release-Set/Lock, die notwendigen Trust-Roots, die für Storage-/LUKS-/Restore-/Nix-Recovery nötigen Werkzeuge sowie die verifizierte bekannte Host-/Control-Closure einschließlich ihrer zum Booten und Aktivieren benötigten Store-Pfade. **Projekt-, Devshell-, Modell-, Container-Image- und sonstige Workload-Closures gehören nicht zu diesem Offline-Minimum** und dürfen nach Wiederherstellung eines vertrauenswürdigen Netzpfads reproduzierbar nachgezogen werden.

Der Satz wird nach materiellen Control-Release-Änderungen erneuert und regelmäßig auf einem entbehrlichen Ziel oder einer gleichwertig isolierten Recovery-Fläche mit **Netzwerk aus und produktiver System-SSD nicht verfügbar** restore-getestet. Das Offline-Gate ist erst bestanden, wenn aus dem Recovery-Medium die gespeicherte bekannte Host-/Control-Closure auf ein Ersatz-/Testziel übertragen, als freigegebene Systemgeneration aktiviert und erfolgreich gebootet wurde; der Readback bindet die gebootete Closure an die gespeicherte freigegebene Closure-Identität. Ein bloßes Erreichen einer Recovery-Shell genügt nicht.

Eine Recovery-Partition auf demselben Datenträger kann die erste Ebene unterstützen, ersetzt aber keinen Off-host-Backup-Pfad gegen Datenträgerausfall.

Vor jeder destruktiven Neuaufteilung des einzigen produktiven Datenträgers müssen mindestens erfüllt sein:

- frisches Blockgeräte-/Mount-Readback;
- exakte Bindung des Zielgeräts;
- verifizierter Off-host-Backup- und Restore-Test für kritische Nutzdaten;
- unabhängiges bootbares Recovery-Medium;
- dokumentierter Rückweg beziehungsweise akzeptierter Point of No Return;
- eigener, explizit autorisierter Storage-Migrationsplan.

Ein separater Testdatenträger bleibt der bevorzugte Falsifikationspfad, ist aber keine ewige Verfassungsinvariante.

## 8. Secrets

Die bestehende `security`-Policy bleibt verbindlich: Credentials, Tokens, private Schlüssel und Secret-Plaintext gehören nicht in dieses Repository. Das gilt auch für offline angreifbare Passwort-/Credential-Repräsentationen oder Konfigurationsfelder wie `initialPassword`, `initialHashedPassword`, ungeschützte `hashedPassword`-Werte, Access-Tokens, Netrc-Inhalte, WLAN-PSKs oder LUKS-Keymaterial.

`sops-nix` plus age ist ein bevorzugter 2026-Kandidat für die Aktivierung von Secrets, **aber nicht automatisch für deren Ablage in diesem Repository**.

Bevor `sops-nix` produktiv aktiviert wird, muss der Secret-Quellpfad so festgelegt werden, dass er `security` erfüllt. Bis eine gesonderte Security-Änderung etwas anderes erlaubt, darf dieses Profil keine verschlüsselten Credentials still in `heim-pc` einführen.

Die Recovery-Strategie besitzt mindestens:

- normale Host-/Provisionierungsidentität;
- getrennte hardware-unabhängige Recovery-Identität;
- Offline-Sicherung der Recovery-Identität;
- dokumentierten Rotations- und Wiederherstellungstest.

TPM/FIDO2 darf später als zusätzliche Schutz- oder Komfortschicht hinzukommen, nie als einzige Wiederherstellungsmöglichkeit.

## 9. Supply-Chain-Trust

Vor einem produktiven Executor-Deploy wird ein maschinenlesbarer Trust-Vertrag benötigt.

Er bindet mindestens:

- freigegebene Nixpkgs-/Modulquellen;
- verwendete Binär-Caches;
- Cache-Signaturschlüssel beziehungsweise äquivalente Vertrauensanker;
- Regeln für zusätzliche Substituter;
- OCI-Images über unveränderliche Digests oder gleichwertige verifizierte Identitäten;
- Herkunft eigener Builds/CI-Artefakte.

`latest`, ungebundene Branch-Tarballs oder ungeprüfte Fremdcaches sind keine Produktionsidentität. Impure Evaluation und unhashed Remote-Fetches sind für produktive Control-Plane-Builds nicht zulässig.

Nix-`trusted-users` und vergleichbare Root-äquivalente Vertrauensflächen bleiben minimal; insbesondere wird nicht pauschal `@wheel`, der interaktive Benutzer oder eine Agentenidentität als vertrauenswürdig freigegeben. Änderungen an Substituters, Trust-Keys und Lock-/Release-Set-Identitäten sind reviewpflichtige Supply-Chain-Änderungen.

## 10. Facts-Vertrag

Der NixOS-Build erzeugt eine kleine JSON-kompatible Sollprojektion. Sie enthält mindestens:

- `apiVersion`;
- Host-/Profilidentität;
- gebundene Control-Release-Identität;
- relevante deklarierte Boot-/Kernel-/GPU-/Storage-/Audio-/Runtime-Fähigkeiten;
- Bindung an den gebauten Systemzustand.

Git versioniert den Sollgraphen und die Definition dieser Projektion. `declared-facts` selbst sind daraus abgeleiteter Build-Output beziehungsweise Teil der gebauten Generation und werden **nicht als separat gepflegte aktuelle Soll-/Live-Datei in Git** geführt; Fixtures müssen ausdrücklich als solche markiert sein.

Runtime-Fakten werden separat quellengebunden erhoben. Volatile Runtime-Artefakte folgen dem bestehenden `model` und liegen außerhalb Git mit Quelle, Zeitpunkt, Hashbindung und Frischegrenze.

Agenten vergleichen Soll und Ist. Sie schreiben Runtime-Beobachtungen niemals als neue Konfigurationswahrheit zurück.

## 11. NixOS-Deployment-Pfade

### Automatisierungs-Gate: Managed Nix Builds

Die folgenden `nixos-rebuild`-Schritte beschreiben den **semantischen Executor-Pfad**, erteilen aber noch keine eigenständige Ausführungsautorität für Agenten. Der kanonische Vertrag `managed-builds` besitzt jetzt eine eng typisierte Nix-Profilklasse für den Produktions-Prepare-Worker. Sie akzeptiert nicht beliebige Python-Kommandos, sondern nur den gebundenen `nixos_production_prepare.py --managed-worker`-Pfad.

Der Nix-Pfad bindet Repository/Revision/Lock-/Produktionsvertrag an die Managed-Build-Identität, legt den revision-bound `/nix`-Store unter einen Managed-Cache-Pfad und schützt den Lauf mit exklusivem Lifecycle-Lock plus persistentem Active-Fence. Der Store wird während des Builds gegen eine konservative Stop-Schwelle unterhalb des Hard-Limits überwacht; unvollständige Store-Scans sind selbst ein fail-closed Fehler. Budget-, Scan- oder Runtime-Abbruch beendet die gesamte Worker-Prozessgruppe und lässt den Lauf erst nach verifiziertem Gruppenstillstand und verifizierter Entfernung aller exakt per Run gelabelten Docker-Container konvergieren. Nur ein erfolgreicher Lauf publiziert neben dem Artifact ein create-only Success-Receipt. Dieses lokale Receipt bleibt Integritäts- und Lifecycle-Evidence, ist allein aber keine Produktionsautorität. Nach Merge erzeugt Heim-PC den verwendbaren `merged-main`-Kandidaten weiterhin lokal, damit die attestierte System-Closure im lokalen revision-bound Docker-Volume für Install und Apply vorhanden bleibt. Der GitHub-hosted Workflow `.github/workflows/nixos-production-build-attest.yml` erhält anschließend die exakten Kandidatenbytes, baut denselben finalen Main-Commit unabhängig über denselben Managed-Nix-Pfad nach, validiert das unabhängige Success-Receipt und fordert Gleichheit der sicherheitsrelevanten Build-Identität einschließlich Source-Revision, System-Closure, Closure-Manifest, Image und Profil. Lediglich `source_bundle_sha256` ist von der Cross-Host-Gleichheit ausgenommen, weil Git-Bundle-Packing nicht byte-deterministisch sein muss und dieser Digest keine Apply-Autorität besitzt. Erst nach erfolgreichem unabhängigen Match attestiert GitHub Artifact Attestations/Sigstore die exakten lokalen Kandidatenbytes zusammen mit einem signierten Custom-Predicate, das den unabhängigen Artifact-Digest, unabhängigen Success-Receipt-/Managed-Receipt-Digest, Managed-Policy-Digest und den Closure-Semantik-Digest bindet. Plan und Apply verifizieren diese Attestation mit `gh attestation verify` gegen `heimgewebe/heim-pc`, den exakten Signer-Workflow, denselben Workflow- und Source-Commit, `refs/heads/main` und `--deny-self-hosted-runners`. Das lokale Success-Receipt bindet zusätzlich den exakten kanonischen Managed-Store-Root. Die unabhängige Remote-Closure wird weder übertragen noch als Install-Store verwendet. Unmittelbar vor einem produktiven Apply verlangt Root ein freies `/nix` und friert zunächst das bereits auf Image-ID, Tag und Repo-Digest geprüfte Nix-Verifier-Image als root-owned, mode-0400 und immutable markiertes Docker-Archiv unter `/var/lib/heim-pc/nixos-production-verifiers/` ein. Die Config-Datei im Archiv muss selbst auf die gepinnte Image-ID hashen; Manifest-, Tag- und Layerstruktur werden ohne Extraktion geprüft. Danach speichert Root den Docker-Service-/Socket-Zustand sowie die exakten vollständigen IDs aller vor Apply laufenden Container, stoppt Docker und beweist zusätzlich die Abwesenheit sämtlicher Moby-`containerd-shim-runc-v2`-Prozesse. Das Verifier-Archiv wird nach diesem Quiesce erneut gegen denselben Digest geprüft. Erst dann wird der komplette lokale Managed-Nix-Root (`store` plus Nix-State) in ein separates root-privates, mode-0400 und immutable markiertes SquashFS unter `/var/lib/heim-pc/nixos-production-seals/` überführt und per read-only Loop an `/nix` gemountet. Für die kryptografische Closure-Prüfung wird das eingefrorene Verifier-Archiv in einen frischen, plan-gebundenen Namespace des hostseitigen Containerd über dessen `root:root`-Socket importiert; der Verifier läuft mit read-only Rootfs, erhält `/nix` ausschließlich als `/subject/nix` via `rbind:ro`, nutzt weder CNI noch Host-Network und führt `path-info` plus `nix store verify` gegen den versiegelten Subject-Store aus. Namespace und Archiv müssen vor der ersten Storage-Mutation vollständig entfernt sein. `mkfs.btrfs`, `btrfs` und `nixos-install` laufen anschließend im kritischen Abschnitt direkt per exaktem absolutem Pfad aus der versiegelten Closure; Docker bleibt bis nach der letzten Storage-Operation quieszent. Damit ist das benutzerkontrollierte Managed-Store-Verzeichnis nur Quelle für die Seal-Erzeugung, nicht mehr Ausführungsautorität. Unsicherer Seal-Teardown oder unsichere Docker-Wiederherstellung bleiben fail-closed; nach dem Seal-Teardown wird neben Service/Socket jede zuvor laufende Container-ID explizit wieder als laufend verlangt und bei Bedarf gezielt gestartet, statt Restart-Policies als Wiederherstellungsautorität zu behandeln. Nach Mutationsbeginn lösen Fehler dabei eigene Post-Mutation-Alarme aus. Branch-/Proof-Artefakte benötigen diese Produktionsattestation nicht, können aber weiterhin niemals Apply autorisieren. `managed_nix.py` bleibt validation-only.

Andere autonome `nix build`, `nixos-rebuild build`, `build-vm`, `test`, `boot` oder `switch`-Aufrufe bleiben fail-closed, solange sie nicht durch eine gleichwertig eng typisierte Managed-Build-Profilklasse gedeckt sind.

Für den bereits installierten NixOS-Host existiert daneben das feste native Managed-Build-Profil `native-nix` (siehe [Managed Builds](managed-builds.md)). Es nutzt den Systemdaemon und einen externen GC-Root, bindet den exakten beobachteten Source-Ref, Lock und realisierten Closure-Readback; der gemeinsame Store wird über freien Platz und beobachteten Nettoverbrauch überwacht, nicht als isolierter Docker-Store behauptet. Fehlerhafte oder nicht abschließend beobachtbare Daemon-Ausführung lässt einen persistenten Fence zurück. Der native Build erzeugt ausschließlich Build-Evidenz, niemals einen Offline-Installations-Artifact oder Day2-Aktivierungsautorität.

Die Day2-Zielkonfiguration projiziert unter `etc/heim-pc/nixos-day2-build-metadata.json` die deklarierten Build-Metadaten aus der evaluierten Konfiguration. Der Control-Release-Set-Digest bindet die Quellrevision (und damit die Module und zusätzlichen Pins), den kanonischen Flake-Lock, den öffentlichen Trust-Vertrag, das ausgewählte Nix-Paket, die effektiven Experimental-Features, Plattform und NixOS-Version. Die Capability-Projektion verwendet die tatsächlichen NixOS-Optionsnamen; sie ist weder Hardware-Acceptance noch eine volatile Runtime-Beobachtung. Der Metadatenexport ist Bestandteil der unveränderlichen Zielclosure, nicht eine neue manuell gepflegte Registry. Er erteilt keine Aktivierungsautorität.

Der native Build-Producer bindet diese Metadaten bei einem regulären, revisionsgebundenen Build aus der realisierten Closure an sein natives Receipt v2. Der bestehende Day2-Vertrag definiert daneben die kanonische native Profilvariante des `heim_pc.nixos_build_receipt` (Schema 2). `managed_nix.py compile-native-build-receipt` kompiliert den unveränderten nativen Receipt, den vorhandenen terminalen Grabowski-Task-Lifecycle-Receipt und die tatsächlich beobachtete verwaltete Task-Ausgabe. Der Compiler verifiziert die exakte native und äußere Task-argv-Bindung, beobachtetes Main, Source-/Lock-/Release-Digests, die tatsächlichen Shared-Store-Budgetfelder sowie die vollständigen vor Freigabe erfassten Task-Lease-Snapshots und deren zeitliche Abdeckung des Builds. Die vorhandenen Originalobjekte bleiben im kanonischen Receipt gebunden; es werden keine fiktiven v1-Request-Digests und keine isolierten Store-/Cache-Quoten erzeugt. `validate-build-receipt` berechnet die Projektion erneut und lehnt Drift ab. Proof-only, unvollständige Legacy-Receipts, fehlende oder verspätete Lease-Snapshots, falsche Task-Identität und Replay-Ausgaben anstelle eines frischen Builds sind nicht zulässig. Die bestehende v1-Build-Request-/Receipt-Semantik bleibt strikt unverändert.

Der native Day2-Receipt bleibt konservativ bootkritisch und `activation_authorized=false`. Sein Validator beweist Form und interne Konsistenz, keine unabhängige kryptografische Produzentenauthentizität: die tatsächlichen Eingaben muss der vertrauenswürdige Nachfolger aus der zuständigen Task- und Build-Ausgabe gewinnen. Die CLI ist validation-only; sie liest übergebene Beobachtungsdateien, startet keine Builds und erteilt keine Aktivierungsautorität. Die Facts-Projektion validiert den nativen Receipt vor Ableitung der deklarierten Fakten. Der externe, exakt receipt-gebundene Aktivierungs-/Recovery-Vertrag bleibt maßgeblich; ein erfolgreicher Compilerlauf allein ist kein Rolloutnachweis.

Der Build-Receipt bindet zusätzlich die **exakte gebaute System-Closure** (`/nix/store/...-nixos-system-*` oder gleichwertige unveränderliche Identität) und den Control-Release-Set-Digest. Jede privilegierte Aktivierungsstufe nimmt ausschließlich diese vorab geprüfte Closure entgegen. Sie darf weder den Git-Checkout neu auswerten noch einen Branch, Lock oder Input erneut auflösen. Eine Source-/Lock-/Release-Set-Abweichung nach dem Build blockiert die Aktivierung statt still eine andere Closure zu erzeugen.

### Wirkungsklassen-Classifier

Die Klasse folgt der **möglichen Wirkung**, nicht Dateiname, Paketname oder behaupteter Absicht. Kann ein Agent die niedrigere Klasse nicht belegen, wird fail-closed in die strengere Klasse eskaliert.

- **Destruktiv:** Änderungen an Partitionstabellen, Dateisystemanlage/-zerstörung, LUKS-Container-/Metadaten-/Keyslot-Wirkung, EFI-/Secure-Boot-Keymaterial oder Firmware-Flash. Diese laufen ausschließlich über den separaten destruktiven Plan.
- **Bootkritisch:** jede nicht-destruktive Änderung, die Kernel, Initrd, Bootloader, frühe Userspace-Pfade, Root-/LUKS-Unlock, frühe Mountabhängigkeiten oder Treiber/Module beeinflussen kann, die vor Erreichen des normalen Userspace benötigt werden. Auch unklare Grenzfälle werden bootkritisch behandelt.
- **Normal:** nur Änderungen, deren Wirkung nachweislich weder destruktiv noch bootkritisch ist.

Eine Änderung an LUKS-/Storage-Konfiguration kann daher bootkritisch sein, während eine tatsächliche Mutation von Container, Partition oder Keyslot destruktiv ist.

### Normale Hoständerung

```text
Entrypoint-spezifische Evaluation/Checks
  (z. B. `nix flake check` und gezieltes `nix eval` beim Flake-Adapter)
-> verwalteter Control-Build
-> Receipt: exakte System-Closure + Control-Release-Set-Digest
-> isolierter/virtueller Test, soweit aussagekräftig
-> closure-gebundene Dry-/Test-Aktivierung ohne Re-Evaluation
-> Runtime-/Hardware-Gates
-> closure-gebundene persistente Aktivierung ohne Re-Evaluation
-> Readback: laufende Closure == freigegebene Closure
```

Es gibt bewusst keinen Pseudobefehl `nix evaluate/check`: Der freigegebene Entrypoint muss die tatsächlich verwendeten `nix eval`-/`nix flake check`-Ziele beziehungsweise einen äquivalenten nicht-Flake-Prüfpfad explizit definieren.

Ein autonomer Agent darf nicht direkt von Quelländerung zu `switch` springen. Die dafür notwendige Root-Wirkung wird über eine enge, allowlist- und receipt-gebundene Aktivierungsschnittstelle vermittelt; ein allgemeiner `sudo`-/Root-Shell-Vertrag oder blanket `NOPASSWD` ist dafür nicht zulässig.

### Bootkritische Änderung

Für Kernel, Initrd, Bootloader, frühe Storage-/LUKS-Pfade oder vergleichbare Änderungen:

```text
Entrypoint-spezifische Evaluation/Checks
-> verwalteter Control-Build
-> Receipt: exakte System-Closure + Control-Release-Set-Digest
-> geeignete isolierte Tests
-> closure-gebundene Next-Boot-Aktivierung ohne Re-Evaluation
-> kontrollierter Reboot
-> Boot-/Hardware-/Runtime-Gates
-> Readback: gebootete Closure == freigegebene Closure
-> bei Fehler: bekannte Generation / Break-glass / Rollback
```

Next-Boot- und persistente Aktivierung werden bewusst nicht als Synonyme behandelt. Beide nehmen ausschließlich die bereits geprüfte, receipte Closure entgegen; ein erneutes `nixos-rebuild boot` oder eine andere Source-/Lock-Re-Evaluation zwischen Build und Bootfreigabe ist für den autonomen Pfad unzulässig.

### Destruktiver Storage-/Firmware-Pfad

Partitionierung, Formatierung, LUKS-Neuanlage, EFI-/Secure-Boot-Key-Änderung und Firmware-Flash laufen **nie** über den normalen Rebuild-Pfad.

Sie benötigen jeweils einen separaten, vorzustandsgebundenen Plan mit Backup-/Recovery-Evidenz, expliziter Zielidentität und Post-Effect-Readback.

## 12. Hardware Acceptance Gates

Buildbarkeit ist nicht Hardwarefunktion. Die nachfolgenden Produktbezeichnungen sind **2026-Acceptance-Anker**, keine Behauptung über das aktuell angeschlossene Inventar. Vor Cutover werden sie aus frischer quellengebundener Runtime-/Hardware-Evidenz bestätigt; Abweichungen erzwingen Profilreview statt stiller Anpassung.

### Gate A — Grafik, GPU, CUDA, CDI

Auf der realen Zielmaschine müssen mindestens funktionieren:

- RTX 4070 Ti SUPER über den freigegebenen NVIDIA-Zweig;
- gewünschte Wayland-Desktop-Session;
- normaler Multi-Monitor-Betrieb;
- CUDA-Compute;
- OCI-GPU-Zugriff über CDI;
- Suspend/Resume mit anschließendem GPU-/Display-/Compute-Readback;
- Rückkehr zu einer bekannten funktionierenden Generation.

Grafischer Vulkan-/GUI-Passthrough ist ein eigenes Gate und nicht automatisch durch einen CUDA-Test bewiesen.

### Gate B — Audio und MIDI

Mit real angeschlossener Hardware:

- PipeWire/WirePlumber stabil;
- MOTU M2 Playback und Capture;
- Browser-/Kommunikations-Playback/Capture;
- Roland FP-30X als tatsächlich nutzbarer MIDI-Pfad;
- erforderliche JACK-Kompatibilität;
- realistische gleichzeitige CPU-/GPU-/Audio-Last ohne unakzeptable Regression;
- Suspend/Resume mit wiederhergestellten Geräten und Routen.

Bluetooth-MIDI ist erst nach realem Test freigegeben. USB-MIDI bleibt ein zulässiger Fallback.

### Gate C — Virtualisierung

KVM-basierte Build-/Integrationstests müssen auf dem Host ausführbar bleiben. Virtuelle Tests ersetzen keine physische GPU-/Audio-/Boot-Prüfung.

### Gate D — Boot, LUKS und Recovery

Auf physischer Hardware müssen mindestens belegt sein:

- UEFI-Boot;
- Initrd und Entschlüsselung;
- korrektes Mounten aller benötigten Zustandsdomänen; im 2026-Btrfs-Profil insbesondere `@data` als eigene Daten-Domäne getrennt von `@persist` und `@containers`;
- manuelle Recovery mit unabhängig verwahrtem Material;
- Boot einer bekannten vorherigen Generation;
- unabhängiger Recovery-Bootpfad;
- Wiederherstellung ohne Grabowski/Bureau/Netzwerk;
- verifizierter Off-host-Restore mindestens eines repräsentativen kritischen Datensatzes;
- Recovery der für das gewählte Verschlüsselungsdesign notwendigen Offline-Metadaten beziehungsweise Header-Sicherung.

### Gate E — Netzwerkidentität und Konnektivität

Die Migration muss den bestehenden `network-identity`-Vertrag ausdrücklich erhalten oder bewusst durch einen gleichwertigen neuen Vertrag ersetzen. Vor permanenter Aktivierung werden mindestens geprüft:

- der erwartete statische Hostname und dessen lokale Auflösung ohne unnötigen DNS-Zugriff;
- die freigegebene Default-Route beziehungsweise bewusst migrierte Schnittstellenidentität;
- mindestens die vertraglich geforderte Ethernet-Linkgeschwindigkeit oder eine explizit akzeptierte neue Netzwerktopologie;
- DNS-Auflösung über den vorgesehenen Heimnetzpfad;
- lokale und externe Konnektivität der für Betrieb und Recovery erforderlichen Ziele;
- kein unbeabsichtigter Verlust der bestehenden fail-closed Netzwerkdiagnostik.

Ein grüner GPU-/Audio-/Boot-Test kompensiert kein degradiertes oder falsch geroutetes Netzwerk.

### Gate F — Datenträger-, Dateisystem- und Stabilitätsbasis

Vor permanentem Cutover werden mindestens dokumentiert und geprüft:

- aktueller NVMe-/SMART-Health-Readback und ein geeigneter Selbsttest, soweit das Gerät ihn unterstützt;
- nach Anlage des Btrfs-Zieldateisystems ein erfolgreicher Scrub beziehungsweise ein gleichwertiger Integritätsreadback ohne unkorrektierbare Fehler;
- eine zur Hardwareänderung passende Speicher-/Systemstabilitätsprüfung, insbesondere wenn UEFI-, RAM-, Kernel- oder Energieeinstellungen geändert wurden;
- der gewählte LUKS-/TPM-/FIDO2-Entsperrpfad gegen ein explizites Threat Model: Komfort-Unlock darf nicht still als Schutz gegen physischen Zugriff ausgegeben werden.

Diese Gates diagnostizieren keine perfekte Hardware; sie verhindern nur, dass eine bereits sichtbare Baseline-Regressionslage als erfolgreiche OS-Migration abgenommen wird.

### Gate G — Lokale Workload-Isolation

Vor Freigabe automatisierter Projekt-/Build-Hooks wird mit einem repräsentativen nicht vertrauenswürdigen Testprozess belegt:

- kein Zugriff auf Secret-Verzeichnisse oder Host-Administrationspfade;
- kein unautorisierter Zugriff auf operatorfähige Loopback-/Unix-Socket-Endpunkte;
- read-only Health-Endpunkte geben nur die ausdrücklich minimierte Information preis;
- Container-/Namespace-Isolation oder Endpoint-Authentisierung bleibt nach Suspend/Restart beziehungsweise Service-Neustart wirksam.

Loopback-Erreichbarkeit allein gilt ausdrücklich nicht als bestandenes Authentisierungs-Gate.

## 13. Desktop und Update-Takt

Der Desktop ist bewusst nur ein Profilparameter. Für 2026 soll genau **eine** primäre Wayland-Desktoplinie stabilisiert werden, statt mehrere Sessions und experimentelle Rices gleichzeitig in den Host aufzunehmen.

NixOS Stable ist die Hostbasis. Einzelne Projekt- oder Userpakete können nur über klar abgegrenzte, bewusst freigegebene Quellen abweichen. Ein kompletter Desktop auf ungebundenem `nixos-unstable` widerspricht dem Ziel eines langweiligen Hosts.

`system.stateVersion` wird bei Installation festgelegt und nicht bei jedem Releaseupgrade reflexartig angehoben.

## 14. Migration bleibt ein separater Vertrag

Dieses Profil legt die Zielarchitektur fest. Es ist **kein Migrationsplan**.

Vor der Migration werden aus frischer Livewahrheit gesondert erstellt:

1. Hardware-/Capability-Inventar;
2. Datenklassifikation und Backup-/Restore-Beleg;
3. Secret-/Recovery-Provisionierung;
4. Storage-Migrationsplan;
5. Hardware-Gate-Plan;
6. Cutover- und Rollbackplan.

Die Architektur wird nicht rückwirkend an eine bequemere Migration angepasst. Umgekehrt darf die Migration keine Invariante umgehen, nur weil der aktuelle Host historisch anders aufgebaut ist.

## Exit-Kriterium dieses Profils

NixOS bleibt Executor, solange es die `system-constitution` insgesamt am besten erfüllt.

Ein Wechsel wird neu bewertet, wenn ein anderer Host nachweislich bessere Gesamtwerte bei Reproduzierbarkeit, Recovery, Hardwarezuverlässigkeit, Trust, Wartbarkeit und Fehlerdomänentrennung bietet. Die Bewertung erfolgt gegen beobachtbare Verträge und Acceptance Gates, nicht gegen NixOS-spezifische Syntaxtreue.


## Produktions-Installer: physisch gebundene Seagate

Der nach dem Umbau gelesene Ist-Zustand ist Vertragsbestandteil: M.2_1/PCIe-4.0-x4 enthält die 4-TB-Seagate `ZP4000GP304001`, M.2_2/PCIe-3.0-x4 die WD SN850X mit Pop!_OS. Exakte Seriennummern, WWNs und by-id-Pfade stehen ausschließlich im lokalen privaten Identity-Contract; `nvme0n1` beziehungsweise `nvme1n1` bleiben reine Beobachtungsnamen und sind keine Mutationsautorität.

Der produktive Pfad hat drei getrennte Stufen. Erstens routet `scripts/nixos_production_prepare.py` den automatisierten Build über `scripts/managed_build.py plan` und `run`, baut aus einem **cleanen exakten Git-Commit** im gepinnten Nix-Docker-Image den exakten `heim-pc-storage-target`-Closure in einem revisionsgebundenen `/nix`-Volume und publiziert dessen privates, crash-sicher create-only Install-Artefakt. Diese Stufe kennt keine Blockgeräte. Ein Artefakt eines PR-/Branch-Heads trägt technisch die Authority `proof-only`; `merged-main` darf nur nach frischem Fetch erzeugt werden, wenn der exakte Source-Commit dem beobachteten `origin/main` entspricht. Apply lehnt `proof-only` immer ab. Zweitens liest `scripts/nixos_production_install.py` Hardware und Artefakt effect-frei ein und kompiliert einen plan-hash-gebundenen Plan; stdout enthält standardmäßig nur eine redigierte Plan-Zusammenfassung, ein vollständiger Plan wird nur explizit create-only mit Mode 0600 geschrieben. Drittens darf Apply erst nach exakter Bestätigung, erneutem Live-Gate und interaktiver Secret-Zufuhr mutieren.

Pop!_OS benötigt dafür kein vorinstalliertes hostseitiges Nix. Der vorbereitete Store wird zunächst mit dem Nix-Binary aus dem gepinnten Image als separater read-only Local Store geprüft. Im produktiven Apply wird zunächst das gepinnte Nix-Image in ein root-owned unveränderliches Verifier-Archiv überführt. Danach wird Docker vollständig quiesziert, der komplette Managed-Nix-Root als root-owned SquashFS an das zuvor nicht vorhandene kanonische `/nix` versiegelt und von einem separaten Root-only-Containerd-Verifier aus dem eingefrorenen gepinnten Image geprüft. Der Seal verifiziert sich also nicht selbst. Nach erfolgreichem Verify werden Containerd-Namespace und Archiv entfernt; anschließend laufen `nixos-install`, `mkfs.btrfs` und `btrfs` offline per exaktem absolutem Pfad direkt aus dieser unveränderlichen Closure. Kein Docker-Container und kein Containerd-Verifier liegt mehr im mutierenden Executor-Pfad. Schreibende Storage-Befehle adressieren ausschließlich die exakte private Seagate-by-id beziehungsweise daraus abgeleitete stabile by-id-Partitionaliases; private PARTUUID- und öffentliche PARTLABEL-Aliase dienen nur als zusätzliche Bindungsbeweise nach der Partitionierung. Vor der ersten Mutation und nach dem Lauf muss der WD-Fingerprint inklusive Root/ESP-Zuordnung, PARTUUIDs sowie Filesystem-Typen/-UUIDs identisch sein. Die Seagate erhält ihre eigene GPT, ESP, Recovery-Fläche, LUKS2- und Btrfs-Struktur sowie systemd-boot; der EFI/NVRAM-Digest muss unverändert bleiben. Vor dem ersten Boot werden die source- und Hash-gebundenen Firstboot-Credentials ausschließlich in das verifizierte verschlüsselte `@persist` gestaged; nach Teardown muss der Mapper geschlossen sein.

## 15. Dual-OS-Installationsmodus ab 2026-10-02

Der operative Restpfad ist in `architecture/nixos-dual-os-restplan-2026.md` festgezurrt. Pop!_OS auf der WD wird nicht migriert oder ersetzt, sondern bleibt als geschütztes, unabhängig bootbares Zweit-/Fallback-System bestehen. Deshalb entfällt für den aktuellen `isolated-parallel-disk-dual-os`-Produktionsvertrag die Source-Preservation-/Restore-Readiness als Installationsvoraussetzung. Der Recovery-Vertrag bleibt fail-closed für einen destruktiven Source-Cutover, beansprucht aber keine Autorität über diese isolierte Replacement-Installation auf einer getrennten Platte. Die stärkeren Hardwaregrenzen bleiben unverändert: exakte private by-id-Zielbindung, unveränderter WD-Pre/Post-Fingerprint, eigene Seagate-ESP, kein Shared ESP und keine EFI/NVRAM-Mutation. Die bereits vorhandene Seagate-Testtopologie wird nicht in einem separaten Vor-Wipe zerstört: ihr exakter privater GPT-/Partitions-/Signatur-Preimage ist Planvoraussetzung, und der bestehende `sgdisk --zap-all` bleibt die erste Storage-Wirkung des einzigen Produktions-Apply-Pfads.
