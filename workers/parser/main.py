import json
from datetime import datetime, timezone

from confluent_kafka import Consumer, Producer
from elasticsearch import Elasticsearch
from pydantic_settings import BaseSettings

from parsers.normalizer import normalize


class Settings(BaseSettings):
    kafka_bootstrap_servers: str = "localhost:9092"
    elasticsearch_url: str = "http://localhost:9200"
    raw_logs_topic: str = "raw.logs"
    normalized_events_topic: str = "normalized.events"
    dead_letter_topic: str = "dead.letter.logs"


settings = Settings()
consumer = Consumer(
    {
        "bootstrap.servers": settings.kafka_bootstrap_servers,
        "group.id": "siem-parser-worker",
        "auto.offset.reset": "earliest",
    }
)
producer = Producer({"bootstrap.servers": settings.kafka_bootstrap_servers})
es = Elasticsearch(settings.elasticsearch_url)


def index_name() -> str:
    return f"siem-events-{datetime.now(timezone.utc):%Y.%m.%d}"


def main() -> None:
    consumer.subscribe([settings.raw_logs_topic])
    while True:
        msg = consumer.poll(1.0)
        if msg is None or msg.error():
            continue
        try:
            envelope = json.loads(msg.value().decode("utf-8"))
            event = normalize(envelope)
            es.index(index=index_name(), id=event["event"]["id"], document=event)
            producer.produce(settings.normalized_events_topic, key=(event["source"].get("ip") or "").encode(), value=json.dumps(event).encode())
        except Exception as exc:
            producer.produce(settings.dead_letter_topic, value=json.dumps({"error": str(exc), "payload": msg.value().decode("utf-8")}).encode())
        finally:
            producer.flush()


if __name__ == "__main__":
    main()
