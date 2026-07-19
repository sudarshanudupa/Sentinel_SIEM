import json
import uuid
from datetime import datetime, timezone
from typing import Any

from dateutil.parser import parse as parse_datetime


def _timestamp(value: Any) -> str:
    if not value:
        return datetime.now(timezone.utc).isoformat()
    try:
        parsed = parse_datetime(str(value))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat()
    except Exception:
        return datetime.now(timezone.utc).isoformat()


def normalize(envelope: dict[str, Any]) -> dict[str, Any]:
    source_type = envelope.get("source_type", "unknown")
    raw = envelope.get("raw")
    record = raw if isinstance(raw, dict) else _parse_string(raw)

    event_action = record.get("action") or record.get("event_type") or record.get("alert", {}).get("signature") or "unknown"
    outcome = record.get("status") or record.get("outcome")
    src_ip = record.get("source_ip") or record.get("src_ip") or record.get("src_ip_addr") or record.get("src")
    dst_ip = record.get("destination_ip") or record.get("dest_ip") or record.get("dst_ip") or record.get("dest")
    username = record.get("username") or record.get("user") or record.get("user.name")

    if "label" in record and "protocol_type" in record:
        event_category = "network_intrusion_dataset"
        event_action = str(record.get("label") or "unknown").strip()
        outcome = "success" if event_action == "normal" else "suspicious"
        severity = 20 if event_action == "normal" else 65
    elif source_type == "suricata":
        event_category = "intrusion_detection"
        event_action = record.get("alert", {}).get("signature", event_action)
        severity = 90 if record.get("alert", {}).get("severity", 3) <= 1 else 70
    elif source_type == "auth":
        event_category = "authentication"
        severity = 45 if outcome == "failure" else 20
    elif source_type == "firewall":
        event_category = "network"
        severity = 50 if str(record.get("action", "")).lower() == "blocked" else 15
    else:
        event_category = source_type
        severity = 20

    return {
        "@timestamp": _timestamp(record.get("timestamp") or record.get("@timestamp") or envelope.get("received_at")),
        "event": {
            "id": envelope.get("ingest_id", str(uuid.uuid4())),
            "category": event_category,
            "action": event_action,
            "outcome": outcome or "unknown",
            "severity": severity,
            "risk_score": severity,
        },
        "source": {"ip": src_ip, "port": record.get("source_port") or record.get("src_port")},
        "destination": {"ip": dst_ip, "port": record.get("destination_port") or record.get("dest_port")},
        "user": {"name": username},
        "host": {"name": record.get("hostname") or record.get("host")},
        "network": {"protocol": record.get("protocol") or record.get("protocol_type")},
        "observer": {"type": source_type, "name": envelope.get("source_name")},
        "message": record.get("message") or _message(record, event_action),
        "raw": {"original": raw if isinstance(raw, str) else json.dumps(raw)},
        "labels": {"tenant_id": record.get("tenant_id", "demo")},
    }


def _parse_string(raw: Any) -> dict[str, Any]:
    if raw is None:
        return {}
    text = str(raw)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {"message": text}


def _message(record: dict[str, Any], event_action: str) -> str:
    if "label" in record and "protocol_type" in record:
        return f"NSL-KDD {record.get('label')} traffic over {record.get('protocol_type')} service {record.get('service')}"
    return event_action
