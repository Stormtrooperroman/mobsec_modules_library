import logging
import os
from contextlib import asynccontextmanager
from typing import Awaitable, Callable, Optional

import uvicorn
from fastapi import FastAPI, WebSocket, WebSocketDisconnect

from .base_module_manager import BaseModuleManager

logger = logging.getLogger(__name__)

ManagerFactory = Callable[[WebSocket, str], Awaitable[BaseModuleManager]]
LifespanInit = Callable[[], Awaitable[None]]


def create_module_app(
    title: str,
    manager_factory: ManagerFactory,
    lifespan_init: Optional[LifespanInit] = None,
) -> FastAPI:

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if lifespan_init is not None:
            await lifespan_init()
        yield

    app = FastAPI(title=title, lifespan=lifespan)

    @app.websocket("/ws/{device_id}")
    async def websocket_endpoint(websocket: WebSocket, device_id: str):
        await websocket.accept()
        logger.info("%s WebSocket connected for device %s", title, device_id)

        manager = await manager_factory(websocket, device_id)
        if not await manager.start():
            await websocket.close(code=4000, reason=f"Failed to start {title} manager")
            return

        try:
            while True:
                message = await websocket.receive()
                if message["type"] == "websocket.disconnect":
                    break
                if message["type"] == "websocket.receive" and "text" in message:
                    await manager.handle_message(websocket, device_id, message["text"])
        except WebSocketDisconnect:
            logger.info("%s WebSocket disconnected for device %s", title, device_id)
        except Exception as e:
            logger.error(
                "Error in %s session for device %s: %s", title, device_id, str(e)
            )
        finally:
            await manager.stop()

    return app


def run_module_server(app: FastAPI, default_port: int) -> None:
    port = int(os.getenv("PORT", str(default_port)))
    uvicorn.run(app, host="0.0.0.0", port=port)
