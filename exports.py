"""CSV and JSON export helpers for alerts and reports."""

from __future__ import annotations

import csv
import io
import json
from typing import Iterable

from models import Alert

CSV_COLUMNS = [
    "id",
    "created_at",
    "rule_id",
    "type",
    "title",
    "severity",
    "confidence",
    "status",
    "action",
    "src_ip",
    "dst_ip",
    "vlan",
    "sensor",
    "mitre_ids",
    "source",
    "mttd_ms",
    "mttb_ms",
    "explanation",
]


def alerts_to_csv(alerts: Iterable[Alert]) -> str:
    """Serialize Alert rows to RFC-4180 CSV string."""
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=CSV_COLUMNS)
    writer.writeheader()
    for alert in alerts:
        d = alert.to_dict()
        writer.writerow(
            {
                "id": d["id"],
                "created_at": d["created_at"],
                "rule_id": d["rule_id"],
                "type": d["type"],
                "title": d["title"],
                "severity": d["severity"],
                "confidence": d["confidence"],
                "status": d["status"],
                "action": d["action"],
                "src_ip": d["src_ip"],
                "dst_ip": d["dst_ip"],
                "vlan": d["vlan"] if d["vlan"] is not None else "",
                "sensor": d["sensor"],
                "mitre_ids": ";".join(d["mitre_ids"]),
                "source": d["source"],
                "mttd_ms": d["mttd_ms"] if d["mttd_ms"] is not None else "",
                "mttb_ms": d["mttb_ms"] if d["mttb_ms"] is not None else "",
                "explanation": d["explanation"],
            }
        )
    return output.getvalue()


def alerts_to_json(alerts: Iterable[Alert], filters: dict | None = None) -> str:
    """Serialize Alert rows to pretty JSON with metadata."""
    rows = [a.to_dict() for a in alerts]
    payload = {
        "banner": "Lab Simulation Only - No Real Network Blocking",
        "count": len(rows),
        "filters": filters or {},
        "alerts": rows,
    }
    return json.dumps(payload, indent=2)
