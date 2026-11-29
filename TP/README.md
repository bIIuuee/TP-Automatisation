# TP Wazuh - Automatisation et enrichissement des alertes

Pipeline Python qui lit des alertes Wazuh (JSON / NDJSON), les déduplique, les regroupe par
**IP source + fenêtre de temps**, les enrichit (score de réputation), génère un rapport
**CSV + JSON** et notifie (**console + webhook**).

```
alerts.json -> parse -> dédoublonnage -> agrégation -> enrichissement -> rapports -> notification
```

## Structure

| Fichier | Rôle |
|---|---|
| `main.py` | Point d'entrée (CLI) |
| `alert_parser.py` | Chargement JSON/NDJSON, timestamps robustes, extraction des champs |
| `aggregator.py` | Déduplication + regroupement par IP et fenêtre |
| `enricher.py` | Enrichissement : mock (défaut) ou AbuseIPDB (optionnel, avec cache et fallback) |
| `reporter.py` | Export `reports/alert_summary_<UTC>.json` et `.csv` |
| `notifier.py` | Console + webhook, avec anti-doublon (`.notified.json`) |
| `alerts_sample.json` | Alertes réelles du lab (83 lignes copiées du manager) |
| `tests/test_pipeline.py` | Tests unitaires |

## Installation

```bash
cd tp_alertes_wazuh
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```
Python 3.8+ (le code utilise `typing`, pas la syntaxe 3.10).

## Utilisation

```bash
python3 main.py -i alerts_sample.json -w 60 -t 5
python3 main.py -i alerts_sample.json -w 60 -t 5 --webhook https://webhook.site/<uuid>
python3 main.py -i alerts_sample.json --webhook https://webhook.site/<uuid> --dry-run
```

| Option | Description |
|---|---|
| `-i, --input` | Fichier d'alertes (obligatoire) |
| `-w, --window` | Fenêtre en minutes (défaut 60, toute valeur >= 1) |
| `-t, --threshold` | Seuil d'**échecs** pour notifier (défaut 5) |
| `--enrich` | `none`, `mock` (défaut) ou `abuseipdb` |
| `--no-dedup` | Désactive la déduplication (pour comparer) |
| `--webhook` / `--dry-run` | URL de test / n'envoie pas |
| `--no-state` | Désactive l'anti-doublon de notification |

## Récupérer de vraies alertes

Sur le manager :
```bash
sudo grep '"srcip"' /var/ossec/logs/alerts/alerts.json | tail -200 > ~/alerts_ssh.json
```
puis `scp` vers la machine qui exécute le script.

## Choix de conception

- **Déduplication** : Wazuh lit le même événement SSH via `journald` et `/var/log/auth.log`
  (deux alertes, même message `sshd[PID]: ...`). Sans dédoublonnage, les compteurs sont gonflés (~2x).
- **Seuil sur les échecs** : les connexions réussies (règle 5715, ex. un `scp` légitime) sont
  comptées à part (`success_count`) et ne déclenchent pas la notification.
- **Fenêtres** : alignées sur l'epoch, donc valables au-delà de 60 min.
- **Timestamps** : format Wazuh `2026-11-24T09:26:58.105+0000` géré (en plus du `Z`).
- **Robustesse** : champs manquants (`.get()` partout), lignes NDJSON invalides ignorées,
  alertes sans IP source (ex. Windows) comptées puis écartées.
- **Enrichissement** : score explicable (volume d'échecs, règle 5712, énumération d'utilisateurs,
  succès après échecs). `requires_human_review` marque les cas à valider par un analyste.
  Avec `--enrich abuseipdb` : clé dans `.env` (voir `.env.example`), cache `.cache/`, et repli
  sur le mock si l'API est indisponible. Les IP privées ne sont jamais envoyées à l'API.
- **Aucun blocage automatique** : le script notifie, la décision reste humaine.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Limites connues

- Détection par simple compteur : faux positifs possibles (scan de vulnérabilités légitime,
  NAT partagé, tests internes).
- Conçu pour les alertes SSH (`data.srcip`) ; les alertes Windows utilisent d'autres champs
  (`data.win.eventdata.ipAddress`) et ne sont pas agrégées.
- Enrichissement mock : scores fictifs, utiles pour la démonstration uniquement.
