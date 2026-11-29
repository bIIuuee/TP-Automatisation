"""
reporter.py - Export du résumé en JSON et CSV (dossier reports/, nom horodaté UTC).
"""
from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

BASE_FIELDS = [
    "src_ip", "period", "count", "fail_count", "success_count", "allowed_count", "max_severity",
    "hosts", "rules", "users", "first_seen", "last_seen",
]
ENRICH_FIELDS = [
    "score", "reputation", "tags", "requires_human_review", "enrichment_source",
    "abuse_score", "country", "total_reports",
]


def _cell(value: Any) -> Any:
    """Les listes deviennent 'a;b;c' dans le CSV."""
    return ";".join(map(str, value)) if isinstance(value, (list, tuple)) else value


def export_report(summary: List[Dict[str, Any]], out_dir: str = "reports") -> Tuple[str, str]:
    """Écrit alert_summary_<UTC>.json et .csv ; retourne (chemin_json, chemin_csv)."""
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    json_path = Path(out_dir) / f"alert_summary_{stamp}.json"
    json_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    fields = BASE_FIELDS + [f for f in ENRICH_FIELDS if any(f in row for row in summary)]
    csv_path = Path(out_dir) / f"alert_summary_{stamp}.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for row in summary:
            writer.writerow({k: _cell(row.get(k, "")) for k in fields})

    return str(json_path), str(csv_path)
