#!/usr/bin/env python3
"""
TP Wazuh - Automatisation et enrichissement des alertes
Pipeline : chargement -> extraction -> déduplication -> agrégation
           -> enrichissement -> rapport CSV/JSON -> notification

Exemples :
  python3 main.py -i alerts_sample.json -w 60 -t 5
  python3 main.py -i alerts_sample.json --webhook https://webhook.site/<uuid>
  python3 main.py -i alerts_sample.json --webhook https://webhook.site/<uuid> --dry-run
"""
import argparse

from aggregator import deduplicate, group_by_ip_and_period
from alert_parser import extract_fields, load_alerts
from enricher import enrich
from notifier import STATE_FILE, notify_console, notify_webhook
from reporter import export_report


def main() -> None:
    ap = argparse.ArgumentParser(description="TP Wazuh - parsing, agrégation, enrichissement, notification")
    ap.add_argument("-i", "--input", required=True, help="Fichier d'alertes Wazuh (JSON / NDJSON)")
    ap.add_argument("-w", "--window", type=int, default=60, help="Fenêtre en minutes (défaut 60)")
    ap.add_argument("-t", "--threshold", type=int, default=5, help="Seuil d'échecs pour notifier (défaut 5)")
    ap.add_argument("--enrich", choices=["none", "mock", "abuseipdb"], default="mock",
                    help="Mode d'enrichissement (défaut mock)")
    ap.add_argument("--no-dedup", action="store_true", help="Désactive la déduplication")
    ap.add_argument("--webhook", default=None, help="URL du webhook de test")
    ap.add_argument("--dry-run", action="store_true", help="N'envoie pas le webhook")
    ap.add_argument("--no-state", action="store_true", help="Ignore l'anti-doublon de notification")
    ap.add_argument("--state-file", default=STATE_FILE, help="Fichier d'état des notifications")
    ap.add_argument("--out-dir", default="reports", help="Dossier des rapports (défaut reports)")
    args = ap.parse_args()

    # 1. Chargement
    raw = load_alerts(args.input)
    print(f"[+] {len(raw)} alertes chargées depuis {args.input}")

    # 2. Extraction (les alertes sans IP source - ex. Windows, FIM - sont écartées)
    parsed = [extract_fields(a) for a in raw]
    with_ip = [p for p in parsed if p.get("src_ip")]
    print(f"[+] {len(with_ip)} alertes avec IP source ({len(parsed) - len(with_ip)} sans IP ignorées)")
    if not with_ip:
        print("[!] Aucune alerte exploitable. Vérifiez le fichier d'entrée.")
        return

    # 3. Déduplication
    if args.no_dedup:
        events = with_ip
    else:
        events, removed = deduplicate(with_ip)
        print(f"[+] {removed} doublon(s) supprimé(s) -> {len(events)} événements uniques")

    # 4. Agrégation
    summary = group_by_ip_and_period(events, window_minutes=args.window)
    print(f"[+] {len(summary)} groupes (IP x fenêtre de {args.window} min)")

    # 5. Enrichissement
    summary = enrich(summary, mode=args.enrich)
    if args.enrich != "none":
        print(f"[+] Enrichissement : {args.enrich}")

    # 6. Rapports
    json_path, csv_path = export_report(summary, out_dir=args.out_dir)
    print(f"[+] Rapport JSON -> {json_path}")
    print(f"[+] Rapport CSV  -> {csv_path}")

    # 7. Notification
    notify_console(summary, threshold=args.threshold)
    if args.webhook and args.dry_run:
        print(f"[DRY-RUN] Webhook non envoyé (URL : {args.webhook})")
    elif args.webhook:
        notify_webhook(summary, args.webhook, threshold=args.threshold,
                       state_file=args.state_file, use_state=not args.no_state)


if __name__ == "__main__":
    main()
