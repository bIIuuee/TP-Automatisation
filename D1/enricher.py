"""
enricher.py - Enrichissement des groupes IP (Partie D du TP).

    enrich(summary, mode="mock")   mode : "none" | "mock" | "abuseipdb"

- mock       : score + tags calculés localement (toujours disponible).
- abuseipdb  : vraie réputation pour les IP PUBLIQUES (clé dans .env,
               cache local, fallback sur le mock si l'API est indisponible).
"""
from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
from typing import Any, Dict, List

CACHE_FILE = Path(".cache/abuseipdb.json")


# Plages réservées à la documentation (RFC 5737) : Python les classe "privées",
# mais ce ne sont pas des adresses internes d'un réseau d'entreprise.
_DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def ip_scope(ip: str) -> str:
    """'internal' (RFC 1918, loopback...), 'documentation' (TEST-NET) ou 'external'."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "external"
    if any(addr in net for net in _DOC_NETS):
        return "documentation"
    return "internal" if addr.is_private else "external"


def is_private(ip: str) -> bool:
    """True si l'IP n'est pas routable publiquement (interne ou documentation) : inutile pour AbuseIPDB."""
    return ip_scope(ip) != "external"


def enrich_mock(summary: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Score 0-100 fictif mais explicable :
      base      : >=20 échecs -> 90 | >=5 -> 60 | sinon 20
      brute_force_rule        règle 5712 présente            -> score >= 80
      user_enumeration        >= 3 utilisateurs différents   -> +5
      success_after_failures  succès + >=5 échecs (même IP)  -> +10  (compromission possible)
      internal_ip / documentation_ip / external_ip : tag de contexte, sans effet sur le score
    """
    for item in summary:
        fails = item.get("fail_count", item.get("count", 0))
        if fails >= 20:
            score = 90
        elif fails >= 5:
            score = 60
        else:
            score = 20

        tags: List[str] = []
        if "5712" in (item.get("rules") or []):
            tags.append("brute_force_rule")
            score = max(score, 80)
        if len(item.get("users") or []) >= 3:
            tags.append("user_enumeration")
            score += 5
        if item.get("success_count", 0) > 0 and fails >= 5:
            tags.append("success_after_failures")
            score += 10
        tags.append({"internal": "internal_ip", "documentation": "documentation_ip",
                     "external": "external_ip"}[ip_scope(item["src_ip"])])

        score = min(score, 100)
        item["score"] = score
        item["reputation"] = "high_risk" if score >= 80 else "suspicious" if score >= 50 else "low"
        item["tags"] = tags
        item["requires_human_review"] = score >= 60
        item["enrichment_source"] = "mock"
        item["enriched"] = True
    return summary


def _load_cache() -> Dict[str, Any]:
    try:
        return json.loads(CACHE_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def _save_cache(cache: Dict[str, Any]) -> None:
    try:
        CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
        CACHE_FILE.write_text(json.dumps(cache, indent=2), encoding="utf-8")
    except OSError as exc:
        print(f"[WARN] Cache non sauvegardé : {exc}")


def check_abuseipdb(ip: str) -> Dict[str, Any]:
    """Interroge AbuseIPDB ; ne lève jamais d'exception (retourne {'error': ...})."""
    try:
        import requests
        from dotenv import load_dotenv
    except ImportError:
        return {"error": "requests/python-dotenv non installés"}
    load_dotenv()
    key = os.getenv("ABUSEIPDB_KEY")
    if not key:
        return {"error": "no_key"}
    try:
        r = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 90},
            headers={"Key": key, "Accept": "application/json"},
            timeout=8,
        )
    except requests.RequestException as exc:
        return {"error": f"api_indisponible: {exc.__class__.__name__}"}
    if r.status_code != 200:
        return {"error": f"http_{r.status_code}"}
    d = r.json().get("data", {})
    return {
        "abuse_score": d.get("abuseConfidenceScore"),
        "country": d.get("countryCode"),
        "total_reports": d.get("totalReports"),
    }


def enrich_abuseipdb(summary: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Mock d'abord (base), puis réputation réelle pour les IP publiques (avec cache)."""
    enrich_mock(summary)
    cache = _load_cache()
    for item in summary:
        ip = item["src_ip"]
        if is_private(ip):
            continue  # IP de labo : rien à demander à AbuseIPDB
        if ip not in cache:
            result = check_abuseipdb(ip)
            if "error" in result:
                print(f"[WARN] AbuseIPDB indisponible pour {ip} ({result['error']}) -> score mock conservé")
                item["enrichment_source"] = "mock_fallback"
                continue
            cache[ip] = result
        info = cache[ip]
        item.update(info)
        if info.get("abuse_score") is not None:
            item["score"] = max(item["score"], int(info["abuse_score"]))
            item["enrichment_source"] = "abuseipdb"
            item["requires_human_review"] = item["score"] >= 60
    _save_cache(cache)
    return summary


def enrich(summary: List[Dict[str, Any]], mode: str = "mock") -> List[Dict[str, Any]]:
    if mode == "none":
        return summary
    if mode == "abuseipdb":
        return enrich_abuseipdb(summary)
    return enrich_mock(summary)
