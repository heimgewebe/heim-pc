# NABU: Host-Integration und Audio-Recovery

Die fachlichen Quellen, Tests und Dokumentation von NABU werden ausschließlich in
[heimgewebe/nabu](https://github.com/heimgewebe/nabu) gepflegt. Siehe dort
[Musik, Browser, ChatGPT, Radio und Werkzeugpfade](https://github.com/heimgewebe/nabu/blob/main/docs/nabu-music.md),
[Assist-Profil](https://github.com/heimgewebe/nabu/blob/main/nixos/system/nabu/assist_profile/README.md)
und [Gesprächsgedächtnis](https://github.com/heimgewebe/nabu/blob/main/docs/nabu-conversation-memory.md).
Die frühere Fachkopie dieses Repositories ist in Git-Historie bis zum
Commit `1fca2b62f3c4c46953c469d9646f3d20d00be350` erhalten und wird nicht mehr betrieben.

## Release und persistente Daten

Die NixOS-Generation stellt `/etc/heim-pc/nabu-release.json` und
`/etc/heim-pc/nabu-source` als gepinnte, unveränderliche Fachquelle bereit.
Die installierten HA-Dateien liegen unter
`~/.local/share/heimgewebe/home-assistant/custom_components/nabu_web/`.
Home Assistant bindet sein persistentes Verzeichnis als `/config` ein,
Music Assistant sein Verzeichnis `~/.local/share/heimgewebe/music-assistant`
als `/data`. Ein gewöhnlicher Generationswechsel löscht sie nicht.

- Reguläre Anwendung: Das native Nix-Benutzerprofil enthält `nabu-deploy`
  und `nabu-install-sender`. Maßgeblich für die ausgewählte Revision ist
  `~/.nix-profile/share/nabu/release.json`. Die Systemgeneration überschreibt
  diese Kommandonamen nicht.
- Paketvergleich: `nabu-deploy --check-all`. Die transaktionale Anwendung
  verwendet `nabu-deploy --apply --expect-drift <fingerprint>` nach Prüfung
  des ausgewählten Releases und seines Component-Fingerprints.
- Gezielter generationgebundener Rückfall: `nabu-deploy-recovery --check`
  und gegebenenfalls `nabu-deploy-recovery --apply --expect-drift <fingerprint>`
  mit dem Fingerprint genau dieses Recovery-Checks. `nabu-install-sender-recovery`
  verwendet ausschließlich den Installer der Systemgeneration. Die Recovery-Namen
  sind keine regulären Update-Kommandos; keine alte Hostkopie manuell installieren.
- Native Assist-Grammatik, Inline-Handler, private Prompts und Modellkonfiguration
  anhand der ausgewählten Assist-Profilquelle selektiv abgleichen.
- Senderinstallation: `nabu-install-sender`. Der bestehende Schlüssel,
  die Erweiterungsidentität und der Receipt-Speicher bleiben erhalten.
  Chrome-Erweiterung anschließend im normalen Profil neu laden und tatsächlichen
  Versand prüfen. Ein Git-Merge oder die Installation auf Disk belegt keinen Versand.
- Browser-Recovery: den Launcher aus
  `/etc/heim-pc/nabu-source/nixos/system/nabu/browser_proxy.py` verwenden,
  bei einer vorhandenen Unit die bisherigen privaten Chrome-Parameter erhalten.
  Chrome nicht ohne den Launcher starten; der bestehende öffentliche
  Proxy-Zielschutz muss erhalten bleiben.

Private `.storage`-Dateien, Zugangsdaten, Modellartefakte, Geräte-Seriennummern
und Browserprofile gehören nicht in Git. Konfigurations- und Nutzerdaten
bleiben Gegenstand des bestehenden Restic-Recovery-Pfads.

## Sendspin und Nix-Garbage-Collection

Die Sendspin-User-Unit liegt unter
`~/.config/systemd/user/heimgewebe-music-sendspin.service`, ihr optionaler
MOTU-Hotplug-Starter unter `~/.config/systemd/user/heimgewebe-music-sendspin.path`.
Die wiederherstellbaren Host-Vorlagen liegen unter `nixos/system/nabu/`.
Die öffentlichen Vorlagen verwenden Platzhalter für den lokal ausgewählten
MOTU-Gerätepfad und die dazugehörige systemd-Geräteunit; sie enthalten keine
eindeutige Geräte-Seriennummer. Lokale Seriennummern gehören nur in
private Hostdaten. Den Host-Vertrag prüft `python3 nixos/system/tests/test_nabu_audio_hotplug.py`.

Die Unit verwendet **keinen absoluten Nix-Store-Hash** mehr. Ihre PortAudio-Suche
läuft über den stabilen user-eigenen GC-Root
`~/.local/state/heim-pc/nabu-portaudio-gcroot/lib`.
Dessen Symlink wurde am 20. November 2026 durch `nix-store --realise
--add-root` angelegt; `nix-store --query --roots` bestätigte die direkte
GC-Verwurzelung. Er bleibt bei gewöhnlichem Rebuild/Generationswechsel erhalten,
solange die User-Daten erhalten bleiben und der Symlink nicht gelöscht wird.

**Wiederherstellung nach einem vollständigen Geräte- oder Store-Verlust:**
PortAudio aus der passenden Nixpkgs-Version installieren bzw. realisieren;
anschließend den GC-Root auf die neu vorhandene PortAudio-Store-Closure
setzen. Ein bloß zurückkopierter Symlink auf einen *fehlenden* Nix-Store-Pfad
ist kein Recovery-Nachweis. Die vorliegende Unit benötigt eine existierende
PortAudio-Library unter `nabu-portaudio-gcroot/lib`.


## MOTU: pegelbasierter Sprach- und Musikstart

Beide Path-Units starten den jeweiligen langlebigen Audiodienst direkt,
sobald der ausgewählte MOTU-Gerätepfad existiert. Der frühere
`PathChanged=/dev/snd/by-id`-Oneshot konnte verspätete USB-Ereignisse
beim Booten verpassen. Die Mikrofon-Quadlet-Datei hat kein
`WantedBy=default.target`: Ohne MOTU gibt es keinen wartenden Startjob.
`BindsTo=` und `After=` binden beide Dienste an dieselbe konkrete systemd-Geräteunit.

Die vier Quellvorlagen unter `nixos/system/nabu/` entsprechen der aktiven
Hostkonfiguration bis auf die privaten Geräteplatzhalter:

- `heimgewebe-assist-microphone.container.in` →
  `~/.config/containers/systemd/heimgewebe-assist-microphone.container`
- `heimgewebe-assist-motu-hotplug.path`, `heimgewebe-music-sendspin.path`
  und `heimgewebe-music-sendspin.service` → `~/.config/systemd/user/`

Bei Wiederherstellung genau einen vorhandenen `/dev/snd/by-id/usb-MOTU_M2_*`-
Pfad auswählen; bei Mehrdeutigkeit nicht automatisch irgendein Gerät wählen.
In allen vier Dateien `@MOTU_DEVICE@` durch dessen Basename und
`@MOTU_DEVICE_UNIT@` durch die Ausgabe von
`systemd-escape --path --suffix=device "$pfad"` ersetzen. Lokale Seriennummern
bleiben in Hostdaten. Dateien nicht ungerendert installieren; vorhandene private
Audioauswahl und Änderungen vorher prüfen. Der alte Hotplug-Oneshot entfällt.

Nach `systemctl --user daemon-reload` beide Path-Units aktivieren.
Mit `systemctl --user show heimgewebe-assist-microphone.service -p BindsTo -p After -p WantedBy`
die exakte Gerätebindung und die fehlende unbedingte default.target-Aktivierung
prüfen; Sendspin muss an dieselbe Geräteunit gebunden sein. Beim nächsten echten
Ab-/Anschalten Stopp und Wiederanlauf prüfen. Kein zusätzlicher Timer oder
Dauerdienst; die bestehende begrenzte PipeWire-Startprüfung bleibt erhalten.
Ton und Sprachdialog sind separat abzunehmen.

## Radio und kontrollierte Wiederherstellung

RadioBrowser nutzt SRV-DNS. Die historische Beobachtung am Heim-PC war,
dass die FritzBox `_api._tcp.radio-browser.info` nicht auflöste und der
Music-Assistant-Quadlet zusätzlich `DNS=9.9.9.9` benötigte. Vor Änderung
der vorhandenen privaten Netzkonfiguration den tatsächlichen DNS-Pfad prüfen.

1. Bei Verlust des HA-Bestands zuerst die vorhandene private Konfiguration
   und persistenten Daten aus einer verifizierten Sicherung wiederherstellen.
   Die fachliche Installation gegen den gewünschten gepinnten NABU-Release
   prüfen und regulär ausrollen. Kein manuelles Teilpaket aus alten Quellen.
2. Fehlende Audio-Units aus den vier Host-Vorlagen wie oben beschrieben
   wiederherstellen; vorher die PortAudio-GC-Verwurzelung prüfen.
3. Home Assistant, Music Assistant, die beiden Path-Units und den
   tatsächlichen PipeWire-MOTU-Pfad prüfen. Modell- und Sprachprofil
   aus der gepinnten Quelle prüfen; private Einstellungen beibehalten.
4. Eine authentifizierte Sprachinteraktion und die beabsichtigte
   Gerätewirkung separat abnehmen: Queue/Playerzustand, Audiostream und
   hörbare Ausgabe sind unterschiedliche Nachweise.

Die vollständige Nutzerumgebung wird durch den bestehenden
`restic-backups-heim-pc`-Plan grundsätzlich unter `/home/alex` erfasst.
Private Ausschlusslisten und frische Restore-Proben sind gesondert zu prüfen;
die Git-Dateien allein ersetzen kein Backup.
