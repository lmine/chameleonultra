"""TCP socket stream transport for bridged Chameleon Ultra connections."""

from __future__ import annotations

import socket

from chameleonultra.protocol.exceptions import OpenFailError
from chameleonultra.transports.base import Transport


class TcpTransport(Transport):
    """Raw TCP stream transport (e.g. ``tcp:127.0.0.1:4321``).

    Args:
        host: Target hostname or IP address.
        port: Target TCP port number.
        connect_timeout: Timeout in seconds when establishing the TCP connection.
    """

    def __init__(self, host: str, port: int, connect_timeout: float = 5.0) -> None:
        self.host = host
        self.port = int(port)
        self.connect_timeout = connect_timeout
        self._sock: socket.socket | None = None

    @property
    def is_open(self) -> bool:
        return self._sock is not None

    @property
    def name(self) -> str:
        return f"tcp:{self.host}:{self.port}"

    def open(self) -> None:
        if self.is_open:
            return
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.connect_timeout)
            sock.connect((self.host, self.port))
            sock.settimeout(0.1)
            self._sock = sock
        except Exception as exc:
            sock.close()
            raise OpenFailError(exc) from exc

    def close(self) -> None:
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                sock.close()
            except Exception:
                pass

    def read(self, size: int = 1024, timeout: float = 0.1) -> bytes:
        sock = self._sock
        if sock is None:
            raise OSError("TCP socket is closed")
        if sock.gettimeout() != timeout:
            sock.settimeout(timeout)
        try:
            data = sock.recv(size)
        except socket.timeout:
            return b""
        if data == b"":
            raise OSError("TCP peer closed connection")
        return data

    def write(self, data: bytes) -> int:
        sock = self._sock
        if sock is None:
            raise OSError("TCP socket is closed")
        sock.sendall(data)
        return len(data)
