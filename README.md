# TP-Automatisation

Automatisation et enrichissement des alertes Wazuh (cours Logs / SOC, EST Tétouan) :
le TP et les deux devoirs associés.

| Dossier | Contenu | Commande principale |
|---|---|---|
| [`TP/`](TP) | Pipeline Python : lecture des alertes, déduplication, regroupement par IP et fenêtre de temps, enrichissement, rapports CSV/JSON, notification console et webhook. Données : alertes SSH générées dans mon laboratoire. | `python3 main.py -i alerts_sample.json -w 60 -t 5` |
| [`D1/`](D1) | Devoir 1 : analyse d'un fichier de 1000 alertes, avec les scripts du TP adaptés au jeu de données. | `python3 main.py -i alerts_devoir1.json -w 1440 -t 10` |
| [`D2/`](D2) | Devoir 2 (CTF) : retrouver le flag `Wazuh{...}` caché dans une chaîne d'attaque et reconstituer cette chaîne. | `python3 flag_hunter.py -i wazuh_alerts_advanced_ctf.json` |

## Prérequis

- Python 3.8 ou plus récent.
- `TP/` et `D1/` : `pip install -r requirements.txt` (dépendances : `requests`, `python-dotenv`).
- `D2/` : bibliothèque standard uniquement.

Chaque dossier contient son propre `README.md` avec les détails.

## Remarques

- Les scripts ont été réalisés avec l'aide d'une IA, puis relus, exécutés et expliqués dans les comptes rendus remis séparément.
- Les rapports générés (CSV et JSON) sont dans le dossier `reports/` de chaque projet.
