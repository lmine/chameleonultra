"""Abstract byte-stream transport interface for Chameleon Ultra sessions."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class Transport(ABC):
    """Abstract bidirectional byte stream used by :class:`ChameleonSession`.

    Implementations handle only raw transport I/O (USB serial, BLE GATT NUS,
    TCP sockets, or in-memory test mocks); framing, LRC checksums, and command
    matching live strictly in :mod:`chameleonultra.protocol`.
    """

    @property
    @abstractmethod
    def is_open(self) -> bool:
        """Return ``True`` while the transport connection is open."""

    @property
    def name(self) -> str:
        """Human-readable transport description for logs and CLI status output."""
        return self.__class__.__name__

    @abstractmethod
    def open(self) -> None:
        """Open the underlying connection, raising ``OpenFailError`` on failure."""

    @abstractmethod
    def close(self) -> None:
        """Close the underlying connection (must be idempotent)."""

    @abstractmethod
    def read(self, size: int = 1024, timeout: float = 0.1) -> bytes:
        """Read up to ``size`` bytes, waiting at most ``timeout`` seconds.

        Must return ``b""`` on timeout (not raise ``TimeoutError``), and raise
        an exception if the underlying connection has permanently failed/closed.
        """

    @abstractmethod
    def write(self, data: bytes) -> int:
        """Write ``data`` to the transport and return the number of bytes sent."""

    def __enter__(self) -> Transport:
        self.open()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} name={self.name!r} open={self.is_open}>"
