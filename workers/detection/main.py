import json
from datetime import datetime, timezone

from confluent_kafka import Consumer, Producer
from elasticsearch import Elasticsearch
from pydantic_settings import BaseSettings

from rules.engine import DetectionEngine


class Settings(BaseSettings):
    kafka_bootstrap_servers: str = "localhost:9092"
    elasticsearch_url: str = "http://localhost:9200"
    normalized_events_topic: str = "normalized.events"
    alerts_topic: str = "alerts.created"


settings = Settings()
consumer = Consumer(
    {
        "bootstrap.servers": settings.kafka_bootstrap_servers,
        "group.id": "siem-detection-worker",
        "auto.offset.reset": "earliest",
    }
)
producer = Producer({"bootstrap.servers": settings.kafka_bootstrap_servers})
es = Elasticsearch(settings.elasticsearch_url)
engine = DetectionEngine()


def alerts_index() -> str:
    return f"siem-alerts-{datetime.now(timezone.utc):%Y.%m}"


def main() -> None:
    consumer.subscribe([settings.normalized_events_topic])
    while True:
        msg = consumer.poll(1.0)
        if msg is None or msg.error():
            continue
        event = json.loads(msg.value().decode("utf-8"))
        for alert in engine.evaluate(event):
            es.index(index=alerts_index(), id=alert["alert_id"], document=alert)
            producer.produce(settings.alerts_topic, key=alert["alert_id"].encode(), value=json.dumps(alert).encode())
        producer.flush()


if __name__ == "__main__":
    main()
