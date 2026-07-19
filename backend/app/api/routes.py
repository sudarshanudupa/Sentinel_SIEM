from fastapi import APIRouter, Query

from app.services.elastic import clear_siem_data, dashboard_summary, search_alerts, search_events

router = APIRouter(prefix="/api")


@router.get("/health")
def health() -> dict:
    return {"status": "ok"}


@router.get("/dashboard/summary")
def summary() -> dict:
    return dashboard_summary()


@router.get("/events/search")
def events(q=None, size: int = Query(100, le=500)) -> dict:
    result = search_events(q, size)
    return {"events": [hit["_source"] for hit in result["hits"]["hits"]]}


@router.get("/alerts")
def alerts(status=None, severity=None, size: int = Query(100, le=500)) -> dict:
    result = search_alerts(status, severity, size)
    return {"alerts": [hit["_source"] for hit in result["hits"]["hits"]]}


@router.delete("/admin/clear")
def clear_data() -> dict:
    return clear_siem_data()
