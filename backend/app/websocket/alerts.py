import asyncio
import json
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from confluent_kafka import Consumer

from app.core.config import settings

router = APIRouter()
clients: set[WebSocket] = set()


@router.websocket("/ws/alerts")
async def alert_socket(websocket: WebSocket) -> None:
    await websocket.accept()
    clients.add(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        clients.discard(websocket)


async def broadcast_alerts() -> None:
    consumer = Consumer(
        {
            "bootstrap.servers": settings.kafka_bootstrap_servers,
            "group.id": "siem-backend-alert-ws",
            "auto.offset.reset": "latest",
        }
    )
    consumer.subscribe([settings.alerts_topic])
    while True:
        msg = consumer.poll(1.0)
        if msg and not msg.error():
            payload = json.loads(msg.value().decode("utf-8"))
            stale = []
            for client in clients:
                try:
                    await client.send_json(payload)
                except RuntimeError:
                    stale.append(client)
            for client in stale:
                clients.discard(client)
        await asyncio.sleep(0.05)
