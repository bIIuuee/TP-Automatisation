# Devoir 1 - Analyse d'alertes Wazuh

Analyse d'un fichier de 1000 alertes (`alerts_devoir1.json`, NDJSON, 21 au 23 novembre 2026) :
exploration manuelle avec `jq`, puis automatisation avec les scripts du TP adaptés à ce jeu de données.

## Utilisation

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python3 -m unittest discover -s tests -v
python3 main.py -i alerts_devoir1.json -w 60 -t 5       # paramètres du TP : aucune IP au-dessus du seuil
python3 main.py -i alerts_devoir1.json -w 1440 -t 10    # fenêtre 24 h, seuil 10 : 9 groupes (6 IP)
```
Les rapports sont écrits dans `reports/` (CSV + JSON horodatés).

## Scripts

| Fichier | Rôle |
|---|---|
| `main.py` | Point d'entrée : charge, extrait, déduplique, agrège, enrichit, exporte, notifie |
| `alert_parser.py` | Lecture NDJSON, dates, extraction des champs (IP Windows incluse) |
| `aggregator.py` | Déduplication et regroupement par (IP, fenêtre de temps) |
| `enricher.py` | Score 0-100 et tags (mock ; AbuseIPDB optionnel) |
| `reporter.py` | Export CSV et JSON |
| `notifier.py` | Notification console et webhook avec anti-doublon |
| `tests/` | Tests unitaires |

## Adaptations pour ce jeu de données

- IP des événements Windows lue dans `data.win.eventdata.ipAddress`.
- Connexion pare-feu « allowed » classée à part (`allowed_count`), ni échec ni succès.
- Plages de documentation (198.51.100.0/24...) taguées `documentation_ip`.

## Constats principaux

- 14 alertes critiques (reverse shells, téléchargement de payload, PowerShell encodé) sur 7 machines.
- Deux IP (`198.51.100.23`, `185.220.101.45`) à la fois en tête des échecs SSH et dans les commandes critiques.
- 6 IP distinctes dépassent le seuil avec la fenêtre de 24 h.
