import json
import uuid
from datetime import datetime, timezone
from typing import Any, Union

from confluent_kafka import Producer
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import httpx
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    kafka_bootstrap_servers: str = "localhost:9092"
    raw_logs_topic: str = "raw.logs"


class LogEnvelope(BaseModel):
    source_type: str = Field(examples=["auth", "firewall", "suricata", "app"])
    source_name: str = "manual"
    records: list[Union[dict[str, Any], str]]


class UrlPreviewRequest(BaseModel):
    url: str


settings = Settings()
producer = Producer({"bootstrap.servers": settings.kafka_bootstrap_servers})
app = FastAPI(title="SIEM Ingestion Service")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/api/ingest/bulk")
def ingest_bulk(envelope: LogEnvelope) -> dict:
    accepted = 0
    for record in envelope.records:
        payload = {
            "ingest_id": str(uuid.uuid4()),
            "received_at": datetime.now(timezone.utc).isoformat(),
            "source_type": envelope.source_type,
            "source_name": envelope.source_name,
            "raw": record,
        }
        key = envelope.source_name.encode("utf-8")
        producer.produce(settings.raw_logs_topic, key=key, value=json.dumps(payload).encode("utf-8"))
        accepted += 1
    producer.flush()
    return {"status": "accepted", "events_received": accepted, "topic": settings.raw_logs_topic}


@app.post("/api/preview/url")
def preview_url(request: UrlPreviewRequest) -> dict:
    with httpx.Client(timeout=30.0, follow_redirects=True) as client:
        response = client.get(request.url)
        response.raise_for_status()
        content_type = response.headers.get("content-type", "")
        return {
            "url": request.url,
            "content_type": content_type,
            "text": response.text,
        }
