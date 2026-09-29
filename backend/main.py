"""
Project RAKSHAK - Passive IPsec Security Intelligence (NTRO PS-26160)
Clean Modular FastAPI Application Entry Point
"""

import asyncio
from contextlib import asynccontextmanager
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from core.config import logger
from api.routes import router
from services.live_sniffer import capture_engine


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Clean startup and shutdown lifecycle management for background capture threads."""
    logger.info("Project RAKSHAK Core Engine starting up...")
    try:
        logger.info(f"Verified LiveCaptureEngine (Default Physical Interface: {capture_engine.interface}).")
    except Exception as e:
        logger.warning(f"Startup notice for LiveCaptureEngine: {e}")
    yield
    logger.info("Project RAKSHAK Core Engine shutting down. Halting background capture threads...")
    capture_engine.stop()


app = FastAPI(
    title="Project RAKSHAK Backend",
    description="Passive IPsec Security Intelligence & Forensic Analysis API",
    version="2.0.0",
    lifespan=lifespan
)

# Enable Full Cross-Origin Resource Sharing (CORS)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount Modular API Router
app.include_router(router)


@app.get("/")
async def root():
    return {
        "service": "Project RAKSHAK Backend",
        "status": "ONLINE",
        "framework": "NIST SP 800-77 Rev. 1",
        "engine": "Scapy Passive Dissector (Modular Architecture)"
    }


@app.websocket("/ws/telemetry")
async def websocket_telemetry_endpoint(websocket: WebSocket):
    """
    Rate-limited WebSocket stream for live passive IPsec telemetry.
    Transmits aggregated telemetry object every 500ms without transmitting
    raw individual packets to avoid frontend re-render crashes.
    """
    await websocket.accept()
    logger.info("Live telemetry WebSocket client connected.")
    try:
        while True:
            await asyncio.sleep(0.5)
            data = capture_engine.get_telemetry()
            await websocket.send_json(data)
    except WebSocketDisconnect:
        logger.info("Live telemetry WebSocket client disconnected cleanly.")
    except Exception as e:
        logger.warning(f"Live telemetry WebSocket connection closed: {e}")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
