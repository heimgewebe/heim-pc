# NABU: Modell-Evaluation

Die Fachquelle und die Modell-Evaluation liegen in
[heimgewebe/nabu](https://github.com/heimgewebe/nabu).
Der [historische Fine-Tuning-Plan](https://github.com/heimgewebe/nabu/blob/main/docs/nabu-qwen-finetuning-plan.md)
vom 22.11.2026 ist kein aktueller Trainingsauftrag; der damalige Pilot wurde
im Bureau superseded. Maßgeblich sind das versionierte
[Assist-Profil](https://github.com/heimgewebe/nabu/blob/main/nixos/system/nabu/assist_profile/README.md)
und der tatsächlich aktive Modellstand.

Für die zur NixOS-Generation gepinnte Fachquelle:

```sh
python3 /etc/heim-pc/nabu-source/scripts/nabu_qwen_eval.py --check
```

Der direkte synthetische Routing-Eval verwendet `--smoke` bzw. `--run`
nach dem Vertrag der jeweiligen gepinnten Version. Keine Werkzeuge werden
dadurch ausgeführt; ein Ergebnis ersetzt keine authentifizierte Assist-,
Audio- oder Geräteabnahme. Die Fachtests und das Eval-Skript werden nur
noch im NABU-Repository weiterentwickelt. Kein zweiter Modelltrainer,
keine neue Host-Quellkopie.
