#!/usr/bin/env python3
"""
D2 - Reconstruction de la chaîne d'attaque (timeline + MITRE ATT&CK)

Part du résultat de flag_hunter.py (hôte compromis, IP C2) puis remonte :
  - IP attaquante  = IP ayant déclenché la règle 5712 (brute force) sur l'hôte compromis
  - fenêtre        = de 10 min avant son 1er échec SSH jusqu'à 20 min après le dernier fragment
  - pivots         = IP attaquante / IP C2 (en source OU destination), IP de l'hôte
                     compromis (en source seulement : ce qui part de lui = mouvement latéral, C2)
Garde les alertes de la fenêtre qui touchent un pivot, ou qui portent le groupe « attack »
sur l'hôte compromis avec un niveau >= 7, et regroupe les lignes identiques consécutives
(ex. 18 échecs SSH -> 1 ligne).

Usage : python3 chain_timeline.py -i wazuh_alerts_advanced_ctf.json
"""
import argparse
import json
from datetime import timedelta
from pathlib import Path

from alert_parser import load_alerts, parse_timestamp


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-i", "--input", required=True)
    ap.add_argument("--result", default="reports/flag_result.json", help="sortie de flag_hunter.py")
    ap.add_argument("--out-dir", default="reports")
    args = ap.parse_args()

    alerts = sorted(load_alerts(args.input), key=lambda a: parse_timestamp(a["timestamp"]))
    res = json.loads(Path(args.result).read_text(encoding="utf-8"))
    frags = res["fragments"]
    t_first, t_last = parse_timestamp(frags[0]["time"]), parse_timestamp(frags[-1]["time"])
    victim = frags[0]["host"]
    victim_ip = next(a["agent"]["ip"] for a in alerts if a["agent"]["name"] == victim)
    c2_ip = next((a["data"]["dstip"] for a in alerts if a["rule"]["id"] in ("100210", "100230")
                  and (a.get("data") or {}).get("dstip")), None)

    brute = [a for a in alerts if a["rule"]["id"] == "5712" and a["agent"]["name"] == victim]
    attacker = (brute[0].get("data") or {}).get("srcip") if brute else None
    first_fail = next(a for a in alerts if a["rule"]["id"] == "5710" and a["agent"]["name"] == victim
                      and (a.get("data") or {}).get("srcip") == attacker)
    start = parse_timestamp(first_fail["timestamp"]) - timedelta(minutes=10)
    end = t_last + timedelta(minutes=20)
    ext_pivots = {p for p in (attacker, c2_ip) if p}
    print(f"Hôte compromis : {victim} ({victim_ip}) | IP attaquante : {attacker} | IP C2 : {c2_ip}")
    print(f"Fenêtre : {start:%Y-%m-%d %H:%M} -> {end:%H:%M} UTC\n")

    rows = []
    for a in alerts:
        t = parse_timestamp(a["timestamp"])
        if not (start <= t <= end):
            continue
        data = a.get("data") or {}
        if "ZmFrZV9mbGFn" in json.dumps(a):
            continue  # leurre
        touches_pivot = (data.get("srcip") in ext_pivots or data.get("dstip") in ext_pivots
                         or data.get("srcip") == victim_ip)
        victim_attack = (a["agent"]["name"] == victim and "attack" in a["rule"].get("groups", [])
                         and a["rule"]["level"] >= 7)
        if touches_pivot or victim_attack:
            mitre = a["rule"].get("mitre") or {}
            rows.append({"t": t, "host": a["agent"]["name"], "rule": a["rule"]["id"],
                         "level": a["rule"]["level"], "desc": a["rule"]["description"],
                         "tactic": ", ".join(mitre.get("tactic", [])), "tech": ", ".join(mitre.get("id", [])),
                         "src": data.get("srcip", ""), "log": (a.get("full_log") or "")[:70]})

    # regroupe les lignes consécutives identiques (même hôte, règle, IP source)
    grouped = []
    for r in rows:
        if grouped and (grouped[-1]["host"], grouped[-1]["rule"], grouped[-1]["src"]) == (r["host"], r["rule"], r["src"]):
            grouped[-1]["n"] += 1
            grouped[-1]["t_end"] = r["t"]
        else:
            grouped.append({**r, "n": 1, "t_end": r["t"]})

    print(f"{'Heure':<9} {'Hôte':<12} {'Règle':<7} {'Niv':>3} {'MITRE':<11} {'Tactique':<20} Détail")
    print("-" * 120)
    for g in grouped:
        span = f"{g['t']:%H:%M:%S}" + (f"-{g['t_end']:%H:%M}" if g["n"] > 1 else "")
        detail = g["desc"] + (f" (x{g['n']})" if g["n"] > 1 else "")
        print(f"{span:<9} {g['host']:<12} {g['rule']:<7} {g['level']:>3} {g['tech']:<11} {g['tactic']:<20} {detail}")

    Path(args.out_dir).mkdir(exist_ok=True)
    out = [{**g, "t": g["t"].isoformat(), "t_end": g["t_end"].isoformat()} for g in grouped]
    Path(args.out_dir, "chain_timeline.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n[+] {len(grouped)} étapes -> {args.out_dir}/chain_timeline.json")


if __name__ == "__main__":
    main()
