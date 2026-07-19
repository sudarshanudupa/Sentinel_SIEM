from datetime import datetime, timezone
from elasticsearch import Elasticsearch

from app.core.config import settings


client = Elasticsearch(settings.elasticsearch_url)


def events_index() -> str:
    return f"siem-events-{datetime.now(timezone.utc):%Y.%m.%d}"


def alerts_index() -> str:
    return f"siem-alerts-{datetime.now(timezone.utc):%Y.%m}"


def search_events(query=None, size: int = 100) -> dict:
    body = {"query": {"match_all": {}}}
    if query:
        body = {
            "query": {
                "query_string": {
                    "query": query,
                    "fields": ["message", "source.ip", "destination.ip", "user.name", "host.name", "event.action"],
                }
            }
        }
    return client.search(index="siem-events-*", size=size, sort=["@timestamp:desc"], **body)


def search_alerts(status=None, severity=None, size: int = 100) -> dict:
    filters = []
    if status:
        filters.append({"term": {"status": status}})
    if severity:
        filters.append({"term": {"severity": severity}})
    query = {"bool": {"filter": filters}} if filters else {"match_all": {}}
    return client.search(index="siem-alerts-*", size=size, sort=["@timestamp:desc"], query=query)


def dashboard_summary() -> dict:
    events = client.count(index="siem-events-*", ignore_unavailable=True).get("count", 0)
    alerts = client.count(index="siem-alerts-*", ignore_unavailable=True).get("count", 0)
    critical = client.count(index="siem-alerts-*", ignore_unavailable=True, query={"term": {"severity": "critical"}}).get("count", 0)
    return {"events": events, "alerts": alerts, "critical_alerts": critical}


def clear_siem_data() -> dict:
    deleted = []
    for pattern in ["siem-events-*", "siem-alerts-*", "siem-deadletter-*"]:
        indices = list(client.indices.get(index=pattern, ignore_unavailable=True).keys())
        if not indices:
            deleted.append({"pattern": pattern, "indices": [], "acknowledged": True})
            continue
        response = client.indices.delete(index=",".join(indices), ignore_unavailable=True)
        deleted.append({"pattern": pattern, "indices": indices, "acknowledged": response.get("acknowledged", False)})
    return {"status": "cleared", "deleted": deleted}
