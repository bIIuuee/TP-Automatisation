"""
alert_parser.py - Chargement des alertes Wazuh et extraction des champs clés.

Fonctions principales :
    load_alerts(filepath)   -> list[dict]   (JSON array, NDJSON ou objet unique)
    parse_timestamp(ts)     -> datetime|None (gère 'Z', '+0000', millisecondes)
    extract_fields(alert)   -> dict          (champs à plat, tolérant aux manques)
"""
from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

# Format Wazuh réel : 2026-11-24T09:26:58.105+0000  (offset sans ':')
_TZ_COMPACT = re.compile(r"([+-]\d{2})(\d{2})$")
_FRACTION = re.compile(r"^(.*T\d{2}:\d{2}:\d{2})\.(\d+)(.*)$")
# Partie "sshd[1234]: message" commune aux logs journald et auth.log
_SYSLOG_MSG = re.compile(r"\b[\w.-]+\[\d+\]: .*$")


def load_alerts(filepath: str) -> List[Dict[str, Any]]:
    """
    Charge un fichier d'alertes Wazuh.

    Formats supportés :
      - tableau JSON            [ {...}, {...} ]
      - NDJSON (1 alerte/ligne) : format de /var/ossec/logs/alerts/alerts.json
      - objet JSON unique
    Les lignes NDJSON invalides sont ignorées avec un avertissement
    (robustesse face à un JSON partiel, ex. fichier copié en cours d'écriture).
    """
    path = Path(filepath)
    if not path.exists():
        raise FileNotFoundError(f"Fichier introuvable : {filepath}")

    content = path.read_text(encoding="utf-8", errors="replace").strip()
    if not content:
        return []

    try:  # 1) tableau ou objet unique
        data = json.loads(content)
        if isinstance(data, list):
            return [a for a in data if isinstance(a, dict)]
        if isinstance(data, dict):
            return [data]
    except json.JSONDecodeError:
        pass

    alerts: List[Dict[str, Any]] = []  # 2) NDJSON
    for line_no, line in enumerate(content.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            print(f"[WARN] Ligne {line_no} ignorée (JSON invalide) : {exc}")
            continue
        if isinstance(obj, dict):
            alerts.append(obj)
    return alerts


def parse_timestamp(ts: Optional[str]) -> Optional[datetime]:
    """
    Convertit un timestamp Wazuh en datetime UTC (aware).
    Accepte '...Z', '...+0000', '...+00:00', avec ou sans fraction de seconde.
    Retourne None si le format est inexploitable.
    """
    if not ts or not isinstance(ts, str):
        return None
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    s = _TZ_COMPACT.sub(r"\1:\2", s)          # +0000 -> +00:00
    m = _FRACTION.match(s)                     # fraction sur 6 chiffres (Python < 3.11)
    if m:
        s = f"{m.group(1)}.{m.group(2)[:6].ljust(6, '0')}{m.group(3)}"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _to_int(value: Any) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _as_dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _outcome(description: Optional[str]) -> str:
    """
    Classe l'événement en 3 catégories :
      'allowed' : connexion autorisée par le pare-feu (neutre : ni échec ni succès d'authentification)
      'success' : authentification réussie (SSH 5715, logon Windows...)
      'failure' : tout le reste (échecs, blocages, attaques détectées...)
    """
    desc = (description or "").lower()
    if "allowed" in desc:
        return "allowed"
    if "success" in desc or "accepted" in desc:
        return "success"
    return "failure"


def _valid_ip(value: Any) -> Optional[str]:
    """Retourne l'IP si elle est exploitable (ni vide, ni '-', ni loopback, ni 0.0.0.0)."""
    if not value or not isinstance(value, str):
        return None
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if ip.is_loopback or ip.is_unspecified:
        return None
    return str(ip)


def _find_src_ip(alert: dict, data: dict) -> Optional[str]:
    """
    IP source : data.srcip / data.src_ip (SSH, pare-feu, web) puis
    data.win.eventdata.ipAddress (événements Windows) puis srcip à la racine.
    """
    win_event = _as_dict(_as_dict(data.get("win")).get("eventdata"))
    for cand in (data.get("srcip"), data.get("src_ip"), win_event.get("ipAddress"), alert.get("srcip")):
        ip = _valid_ip(cand)
        if ip:
            return ip
    return None


def _dedup_key(alert: dict, host, rule_id, src_ip, ts) -> str:
    """
    Clé de déduplication. Wazuh peut lire le même événement via journald ET
    /var/log/auth.log : deux alertes avec un 'id' différent mais le même message
    syslog (« sshd[PID]: ... »). On compare donc (hôte, règle, message).
    """
    full_log = alert.get("full_log") or ""
    m = _SYSLOG_MSG.search(full_log)
    if m:
        return f"{host}|{rule_id}|{m.group(0)}"
    stamp = ts.strftime("%Y%m%d%H%M%S") if ts else ""
    return f"{host}|{rule_id}|{src_ip}|{stamp}"


def extract_fields(alert: dict) -> Dict[str, Any]:
    """
    Extrait les champs utiles d'une alerte (aucune exception si un champ manque).

    Champs : timestamp, rule_id, severity, description, host, agent_ip,
             src_ip, src_user, src_port, location, outcome, event_id, dedup_key
    """
    rule = _as_dict(alert.get("rule"))
    agent = _as_dict(alert.get("agent"))
    data = _as_dict(alert.get("data"))

    win_event = _as_dict(_as_dict(data.get("win")).get("eventdata"))
    src_ip = _find_src_ip(alert, data)
    src_user = (data.get("srcuser") or data.get("src_user") or data.get("dstuser")
                or win_event.get("targetUserName"))
    rule_id = str(rule["id"]) if rule.get("id") is not None else None
    ts_raw = alert.get("timestamp")
    ts = parse_timestamp(ts_raw)
    host = agent.get("name")

    return {
        "timestamp": ts_raw,
        "rule_id": rule_id,
        "severity": _to_int(rule.get("level")),
        "description": rule.get("description"),
        "host": host,
        "agent_ip": agent.get("ip"),
        "src_ip": src_ip,
        "src_user": src_user,
        "src_port": data.get("srcport"),
        "location": alert.get("location"),
        "outcome": _outcome(rule.get("description")),
        "event_id": alert.get("id"),
        "dedup_key": _dedup_key(alert, host, rule_id, src_ip, ts),
    }
