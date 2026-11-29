"""
notifier.py - Notifications console et webhook (avec anti-doublon).

Seuil : on compare le seuil au nombre d'événements NON réussis (fail_count) :
les connexions réussies (ex. nos propres scp) ne doivent pas déclencher d'alerte.
Idempotence : un groupe déjà notifié (IP + période + fail_count) n'est pas renvoyé.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Set

import requests

STATE_FILE = ".notified.json"


def _fails(item: Dict[str, Any]) -> int:
    return item.get("fail_count", item.get("count", 0))


def _hosts_label(hosts, shown: int = 2) -> str:
    """'a, b (+3)' pour garder le tableau console lisible."""
    hosts = hosts or []
    if not hosts:
        return "-"
    extra = f" (+{len(hosts) - shown})" if len(hosts) > shown else ""
    return ", ".join(hosts[:shown]) + extra


def _critical(summary: List[Dict[str, Any]], threshold: int) -> List[Dict[str, Any]]:
    return [s for s in summary if _fails(s) >= threshold]


def notify_console(summary: List[Dict[str, Any]], threshold: int = 5) -> None:
    """Affiche les IP dont le nombre d'échecs atteint le seuil."""
    critical = _critical(summary, threshold)
    if not critical:
        print(f"\n[INFO] Aucune IP au-dessus du seuil ({threshold}).")
        return

    print(f"\n=== {len(critical)} groupe(s) suspect(s) - seuil >= {threshold} échecs ===")
    print(f"{'IP source':<16} {'Échecs':>6} {'Total':>5} {'Sév':>4} {'Score':>5}  {'Hôtes':<32} Tags")
    print("-" * 110)
    for it in critical:
        print(
            f"{it.get('src_ip', '?'):<16} {_fails(it):>6} {it.get('count', 0):>5} "
            f"{it.get('max_severity', 0):>4} {str(it.get('score', '-')):>5}  "
            f"{_hosts_label(it.get('hosts')):<32} {','.join(it.get('tags') or [])}"
        )
    review = [it["src_ip"] for it in critical if it.get("requires_human_review")]
    if review:
        print(f"\n[!] Validation humaine requise avant toute action de blocage : {', '.join(review)}")
    print()


def _load_state(path: str) -> Set[str]:
    try:
        return set(json.loads(Path(path).read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError):
        return set()


def _save_state(path: str, keys: Set[str]) -> None:
    try:
        Path(path).write_text(json.dumps(sorted(keys), indent=2), encoding="utf-8")
    except OSError as exc:
        print(f"[WARN] État de notification non sauvegardé : {exc}")


def notify_webhook(
    summary: List[Dict[str, Any]],
    webhook_url: str,
    threshold: int = 5,
    state_file: str = STATE_FILE,
    use_state: bool = True,
) -> bool:
    """POST JSON vers webhook.site (ou autre). Ne plante jamais : retourne True si envoyé."""
    critical = _critical(summary, threshold)
    if not critical:
        print("[INFO] Rien à envoyer au webhook.")
        return False

    sent = _load_state(state_file) if use_state else set()
    key = lambda s: f"{s['src_ip']}|{s['period']}|{_fails(s)}"
    new = [s for s in critical if key(s) not in sent]
    if not new:
        print("[INFO] Webhook : ces groupes ont déjà été notifiés (anti-doublon).")
        return False

    payload = {
        "source": "tp-wazuh-automatisation",
        "threshold": threshold,
        "count_ips": len(new),
        "ips": [
            {
                "ip": i.get("src_ip"), "period": i.get("period"),
                "fail_count": _fails(i), "count": i.get("count"),
                "max_severity": i.get("max_severity"), "hosts": i.get("hosts"),
                "rules": i.get("rules"), "users": i.get("users"),
                "score": i.get("score"), "tags": i.get("tags"),
                "requires_human_review": i.get("requires_human_review"),
            }
            for i in new[:25]
        ],
    }
    try:
        resp = requests.post(webhook_url, json=payload, timeout=12)
        resp.raise_for_status()
    except requests.RequestException as exc:
        print(f"[ERREUR] Échec envoi webhook : {exc}")
        return False

    print(f"[OK] Webhook envoyé -> status {resp.status_code} ({len(new)} groupe(s))")
    if use_state:
        _save_state(state_file, sent | {key(s) for s in new})
    return True
