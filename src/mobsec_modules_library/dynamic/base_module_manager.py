from abc import ABC, abstractmethod
from fastapi import WebSocket


class BaseModuleManager(ABC):

    @abstractmethod
    async def start(self) -> bool:
        raise NotImplementedError

    @abstractmethod
    async def handle_message(
        self, websocket: WebSocket, device_id: str, text: str
    ) -> None:
        raise NotImplementedError

    async def stop(self) -> None:
        return None
