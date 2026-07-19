import uuid
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any, Optional


class DetectionEngine:
    def __init__(self) -> None:
        self.failed_logins: dict[str, deque[dict[str, Any]]] = defaultdict(deque)

    def evaluate(self, event: dict[str, Any]) -> list[dict[str, Any]]:
        alerts = []
        if self._is_failed_login(event):
            alert = self._track_brute_force(event)
            if alert:
                alerts.append(alert)
        if event.get("observer", {}).get("type") == "suricata" and event.get("event", {}).get("severity", 0) >= 70:
            alerts.append(self._alert("IDS Critical Alert", "critical", 90, event, ["T1040", "T1059"]))
        if event.get("observer", {}).get("type") == "firewall" and str(event.get("event", {}).get("action", "")).lower() == "blocked":
            alerts.append(self._alert("Firewall Blocked Suspicious Traffic", "medium", 50, event, ["T1046"]))
        return alerts

    def _is_failed_login(self, event: dict[str, Any]) -> bool:
        return event.get("event", {}).get("category") == "authentication" and event.get("event", {}).get("outcome") == "failure"

    def _track_brute_force(self, event: dict[str, Any]) -> Optional[dict[str, Any]]:
        source_ip = event.get("source", {}).get("ip") or "unknown"
        now = datetime.now(timezone.utc)
        bucket = self.failed_logins[source_ip]
        bucket.append({"seen_at": now, "event": event})
        while bucket and bucket[0]["seen_at"] < now - timedelta(minutes=5):
            bucket.popleft()
        if len(bucket) == 5:
            return self._alert("Possible Brute Force Login", "high", 75, event, ["T1110"], [item["event"]["event"]["id"] for item in bucket])
        return None

    def _alert(
        self,
        title: str,
        severity: str,
        score: int,
        event: dict[str, Any],
        mitre: list[str],
        related_ids: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        return {
            "alert_id": str(uuid.uuid4()),
            "@timestamp": datetime.now(timezone.utc).isoformat(),
            "title": title,
            "description": f"{title} detected from normalized log telemetry.",
            "severity": severity,
            "risk_score": score,
            "status": "open",
            "rule": {"name": title, "mitre": mitre},
            "entities": {
                "source_ip": event.get("source", {}).get("ip"),
                "destination_ip": event.get("destination", {}).get("ip"),
                "user": event.get("user", {}).get("name"),
                "host": event.get("host", {}).get("name"),
            },
            "related_event_ids": related_ids or [event.get("event", {}).get("id")],
            "recommended_actions": ["Review related events", "Validate affected account or host", "Block malicious source if confirmed"],
        }
