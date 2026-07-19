import asyncio
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router as api_router
from app.websocket.alerts import broadcast_alerts, router as ws_router

app = FastAPI(title="Enterprise SIEM API")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(api_router)
app.include_router(ws_router)


@app.on_event("startup")
async def startup() -> None:
    asyncio.create_task(broadcast_alerts())
