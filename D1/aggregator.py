"""
aggregator.py - Déduplication et regroupement des événements.

    deduplicate(events)                       -> (uniques, nb_doublons)
    group_by_ip_and_period(events, window)    -> list[dict] trié par gravité
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

from alert_parser import parse_timestamp


def deduplicate(events: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], int]:
    """
    Supprime les doublons (même événement lu par deux sources de logs).
    Garde la première occurrence. Retourne (liste_unique, nombre_supprimé).
    """
    seen = set()
    unique: List[Dict[str, Any]] = []
    for ev in events:
        key = ev.get("dedup_key")
        if key is not None:
            if key in seen:
                continue
            seen.add(key)
        unique.append(ev)
    return unique, len(events) - len(unique)


def _bucket_start(ts: datetime, window_minutes: int) -> datetime:
    """Début de la fenêtre (alignée sur l'epoch), valable pour toute taille de fenêtre."""
    size = window_minutes * 60
    epoch = int(ts.timestamp())
    return datetime.fromtimestamp(epoch - epoch % size, tz=timezone.utc)


def group_by_ip_and_period(
    events: List[Dict[str, Any]], window_minutes: int = 60
) -> List[Dict[str, Any]]:
    """
    Regroupe les événements par (IP source, fenêtre temporelle).

    Pour chaque groupe :
      count          nombre total d'événements
      fail_count     échecs, blocages et attaques (tout sauf succès et connexions autorisées)
      success_count  authentifications réussies (ex. règle 5715)
      allowed_count  connexions autorisées par le pare-feu (neutres)
      max_severity   niveau max (0-15)
      hosts, rules, users   listes uniques triées
      first_seen, last_seen premier / dernier événement du groupe
    """
    if window_minutes < 1:
        raise ValueError("window_minutes doit être >= 1")

    groups: Dict[tuple, List[Dict[str, Any]]] = defaultdict(list)
    for ev in events:
        ts = parse_timestamp(ev.get("timestamp"))
        if not ev.get("src_ip") or ts is None:
            continue  # événement inexploitable : ignoré
        groups[(ev["src_ip"], _bucket_start(ts, window_minutes).isoformat())].append(
            {**ev, "_ts": ts}
        )

    summary: List[Dict[str, Any]] = []
    for (ip, period), items in groups.items():
        success = sum(1 for i in items if i.get("outcome") == "success")
        allowed = sum(1 for i in items if i.get("outcome") == "allowed")
        times = sorted(i["_ts"] for i in items)
        summary.append({
            "src_ip": ip,
            "period": period,
            "count": len(items),
            "fail_count": len(items) - success - allowed,
            "success_count": success,
            "allowed_count": allowed,
            "max_severity": max((i.get("severity") or 0) for i in items),
            "hosts": sorted({i["host"] for i in items if i.get("host")}),
            "rules": sorted({i["rule_id"] for i in items if i.get("rule_id")}),
            "users": sorted({str(i["src_user"]) for i in items if i.get("src_user")}),
            "first_seen": times[0].isoformat(),
            "last_seen": times[-1].isoformat(),
        })

    return sorted(summary, key=lambda s: (-s["fail_count"], -s["count"], s["src_ip"]))
