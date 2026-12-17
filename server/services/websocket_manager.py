# server/services/websocket_manager.py

import asyncio
import logging
from typing import Any, Dict, List, Optional

from fastapi import WebSocket

logger = logging.getLogger(__name__)


class ConnectionManager:
    """
    Central WebSocket connection manager.

    This is the ONLY WebSocket manager used by the application.
    It supports:
        - Browser connection registration
        - Browser disconnection
        - Async broadcasting
        - Thread-safe synchronous broadcasting
    """

    def __init__(self):
        self.active_connections: List[WebSocket] = []
        self.main_loop: Optional[asyncio.AbstractEventLoop] = None

    async def connect(self, websocket: WebSocket) -> None:
        """
        Accept and register a new browser WebSocket connection.
        """

        await websocket.accept()

        if websocket not in self.active_connections:
            self.active_connections.append(websocket)

        # Store the FastAPI/Uvicorn event loop.
        self.main_loop = asyncio.get_running_loop()

        logger.info(
            "[WS] Client connected. Active connections: %d",
            len(self.active_connections),
        )

    def disconnect(self, websocket: WebSocket) -> None:
        """
        Remove a WebSocket connection.
        """

        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

        logger.info(
            "[WS] Client disconnected. Active connections: %d",
            len(self.active_connections),
        )

    async def _broadcast(self, message: Dict[str, Any]) -> None:
        """
        Async implementation of broadcasting JSON to all clients.
        """

        if not self.active_connections:
            logger.info("[WS] No active clients.")
            return

        disconnected: List[WebSocket] = []

        # Work on a copy because clients may disconnect during broadcast.
        for websocket in list(self.active_connections):

            try:
                await websocket.send_json(message)

            except Exception as exc:
                logger.warning(
                    "[WS] Failed to send message to client: %s",
                    exc,
                )

                disconnected.append(websocket)

        # Remove dead connections.
        for websocket in disconnected:
            self.disconnect(websocket)

        logger.info(
            "[WS] Broadcast complete. Delivered to %d client(s).",
            len(self.active_connections) - len(disconnected),
        )

    async def broadcast(self, message: Dict[str, Any]) -> None:
        """
        Async broadcast.

        Use this when already inside an async function.
        """

        await self._broadcast(message)

    def broadcast_sync(self, message: Dict[str, Any]) -> None:
        """
        Thread-safe synchronous broadcast.

        This is useful when EventService or another synchronous
        background operation needs to push data to WebSocket clients.
        """

        if not self.active_connections:
            logger.info(
                "[WS] Broadcast skipped: no active browser connections."
            )
            return

        target_loop = self.main_loop

        # If the stored loop is unavailable, try the current loop.
        if target_loop is None or target_loop.is_closed():

            try:
                target_loop = asyncio.get_running_loop()

            except RuntimeError:
                target_loop = None

        if target_loop is None or not target_loop.is_running():
            logger.error(
                "[WS] Cannot broadcast: FastAPI event loop is unavailable."
            )
            return

        try:
            asyncio.run_coroutine_threadsafe(
                self._broadcast(message),
                target_loop,
            )

            logger.info(
                "[WS] Broadcast queued for %d client(s).",
                len(self.active_connections),
            )

        except Exception as exc:
            logger.error(
                "[WS] Failed to queue broadcast: %s",
                exc,
                exc_info=True,
            )


# ============================================================
# SINGLE GLOBAL WEBSOCKET MANAGER
# ============================================================

ws_manager = ConnectionManager()