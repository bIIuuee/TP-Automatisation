# D2 - Wazuh Advanced Analysis & Enrichment CTF

Objectif : retrouver le flag `Wazuh{...}` caché dans une chaîne d'attaque (fichier NDJSON de 1117 alertes).

## Scripts

| Fichier | Rôle |
|---|---|
| `alert_parser.py` | Chargement NDJSON et parsing des timestamps (repris du TP) |
| `flag_hunter.py` | Triage, détection des leurres, extraction des fragments base64, assemblage, décodage, vérification du format |
| `chain_timeline.py` | Reconstruction de la chaîne d'attaque (timeline + tactiques MITRE ATT&CK) |

## Utilisation

```bash
python3 flag_hunter.py -i wazuh_alerts_advanced_ctf.json
python3 chain_timeline.py -i wazuh_alerts_advanced_ctf.json
```
Résultats : `reports/flag_result.json` et `reports/chain_timeline.json`.

## Principe

1. **Triage** : le flag n'est pas dans le bruit (firewall, scans web...) mais dans les alertes de niveau >= 10.
2. **Leurres** : `ZmFrZV9mbGFn` (= `fake_flag`) est répété dans 25 alertes sur 11 hôtes : écarté.
3. **Fragments** : 5 morceaux de base64 cachés dans une chaîne sur `web-prod-01` : nom du fichier
   téléchargé (`.cache_...`), argument `--stage`, argument `--beacon` du cron, données du beacon C2
   (alerte du firewall) et nom d'un fichier caché `.systemd-...`.
4. **Assemblage** : concaténation dans l'ordre chronologique, puis un seul décodage base64.
5. **Vérification** : le résultat doit respecter `Wazuh\{[^}]+\}`.
