#!/usr/bin/env python3
"""
D2 - Wazuh Advanced Analysis & Enrichment CTF : trouver le flag Wazuh{...}

Idée : le flag est découpé en fragments encodés en base64, cachés dans les
alertes d'UNE chaîne d'attaque (téléchargement -> exécution -> persistance -> C2
-> fichier caché). Il faut (1) isoler la chaîne, (2) écarter les leurres,
(3) extraire les fragments, (4) les recoller dans l'ordre chronologique,
(5) décoder et vérifier le format Wazuh{...}.

Usage : python3 flag_hunter.py -i wazuh_alerts_advanced_ctf.json
"""
import argparse
import base64
import binascii
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

from alert_parser import load_alerts, parse_timestamp

# Marqueurs derrière lesquels un fragment est caché (une regex par type d'alerte)
FRAGMENT_PATTERNS = [
    ("download (nom du fichier)", re.compile(r"/tmp/\.cache_([A-Za-z0-9+/=]{6,})")),
    ("stage (argument --stage)", re.compile(r"--stage\s+([A-Za-z0-9+/=]{6,})")),
    ("cron (argument --beacon)", re.compile(r"--beacon\s+([A-Za-z0-9+/=]{6,})")),
    ("C2 (beacon data)", re.compile(r"beacon data:\s*([A-Za-z0-9+/=]{6,})")),
    ("fichier caché (.systemd-)", re.compile(r"/var/tmp/\.systemd-([A-Za-z0-9+/=]{6,})")),
]
FLAG_RE = re.compile(r"Wazuh\{[^}]+\}")
B64_TOKEN = re.compile(r"\b[A-Za-z0-9+/]{8,}={0,2}")


def b64decode_safe(text):
    """Décode du base64 même sans padding ; retourne None si invalide / non imprimable."""
    try:
        raw = base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
        s = raw.decode("utf-8")
        return s if s.isprintable() else None
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None


def searchable_text(alert):
    """Tout le texte exploitable d'une alerte (log + commande + chemins)."""
    data = alert.get("data") or {}
    sysc = alert.get("syscheck") or {}
    parts = [alert.get("full_log") or "", str(data.get("command") or ""),
             str(data.get("beacon") or ""), str(sysc.get("path") or "")]
    return " | ".join(parts)


def find_decoys(alerts):
    """
    Leurres : un même jeton base64 répété sur de nombreux hôtes/utilisateurs
    qui se décode en texte du genre 'fake_flag'. Ex : 'ZmFrZV9mbGFn'.
    """
    seen = defaultdict(set)
    for a in alerts:
        for tok in B64_TOKEN.findall((a.get("full_log") or "") + " " + str((a.get("data") or {}).get("command", ""))):
            seen[tok].add(a["agent"]["name"])
    decoys = {}
    for tok, hosts in seen.items():
        txt = b64decode_safe(tok)
        if txt and len(hosts) >= 3 and re.search(r"fake|dummy|test|decoy", txt, re.I):
            decoys[tok] = {"decoded": txt, "hosts": len(hosts)}
    return decoys


def collect_fragments(alerts, decoys):
    """Extrait un fragment par alerte correspondant à un motif, avec rule, hôte et date."""
    found = []
    for a in alerts:
        text = searchable_text(a)
        for label, pattern in FRAGMENT_PATTERNS:
            m = pattern.search(text)
            if m and m.group(1) not in decoys:
                found.append({
                    "time": a["timestamp"], "host": a["agent"]["name"],
                    "rule": a["rule"]["id"], "level": a["rule"]["level"],
                    "desc": a["rule"]["description"], "source": label,
                    "fragment": m.group(1), "alert_id": a.get("id"),
                })
    found.sort(key=lambda f: parse_timestamp(f["time"]))
    # Le même fichier (.cache_XXX) revient dans le téléchargement, l'exécution et le cron :
    # un fragment déjà vu n'est pas une nouvelle donnée -> on garde la 1re occurrence.
    unique, seen = [], set()
    for f in found:
        if f["fragment"] in seen:
            continue
        seen.add(f["fragment"])
        unique.append(f)
    return unique


def main():
    ap = argparse.ArgumentParser(description="D2 - recherche automatique du flag Wazuh{...}")
    ap.add_argument("-i", "--input", required=True)
    ap.add_argument("--out-dir", default="reports")
    args = ap.parse_args()

    alerts = load_alerts(args.input)
    print(f"[1] {len(alerts)} alertes chargées")

    # 2. Triage : sévérité >= 10 (le flag n'est pas dans le bruit)
    high = [a for a in alerts if (a.get("rule", {}).get("level") or 0) >= 10]
    print(f"[2] Triage niveau >= 10 : {len(high)} alertes")
    print("    " + ", ".join(f"{rid} x{n}" for rid, n in
          Counter(a['rule']['id'] for a in high).most_common()))

    # 3. Leurres
    decoys = find_decoys(alerts)
    for tok, info in decoys.items():
        print(f"[3] Leurre écarté : {tok} -> '{info['decoded']}' (répété sur {info['hosts']} hôtes)")

    # 4. Fragments
    frags = collect_fragments(alerts, decoys)
    print(f"[4] {len(frags)} fragments uniques trouvés dans la chaîne d'attaque :")
    for i, f in enumerate(frags, 1):
        print(f"    {i}. {f['time'][:19]}  {f['host']:<12} règle {f['rule']:<7} {f['source']:<28} {f['fragment']}")

    # 5. Assemblage + décodage
    assembled = "".join(f["fragment"] for f in frags)
    decoded = b64decode_safe(assembled)
    print(f"[5] Concaténation : {assembled}")
    print(f"    Décodage base64 : {decoded}")
    m = FLAG_RE.search(decoded or "")
    flag = m.group(0) if m else None
    print(f"\n>>> FLAG : {flag}" if flag else "\n>>> Flag non trouvé")

    Path(args.out_dir).mkdir(exist_ok=True)
    out = {"flag": flag, "fragments": frags, "assembled_base64": assembled,
           "decoys": decoys, "triage_level_ge_10": len(high)}
    Path(args.out_dir, "flag_result.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[+] Résultat écrit dans {args.out_dir}/flag_result.json")


if __name__ == "__main__":
    main()
