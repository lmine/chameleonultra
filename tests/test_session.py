"""Unit tests for ChameleonSession and ChameleonCMD using an in-memory mock transport."""

from __future__ import annotations

import queue
import struct
from typing import Callable

import pytest

from chameleonultra.protocol import (
    ChameleonCMD,
    ChameleonSession,
    Command,
    CommandInvalidError,
    FrameDecoder,
    NotOpenError,
    Status,
    UnexpectedResponseError,
    encode_frame,
)
from chameleonultra.transports.base import Transport


class MockTransport(Transport):
    """In-memory Transport that feeds TX frames through a handler back into RX."""

    def __init__(self, handler: Callable[[int, int, bytes], bytes | None]) -> None:
        self._handler = handler
        self._open = False
        self._decoder = FrameDecoder()
        self._rx_queue: queue.Queue[bytes] = queue.Queue()
        self.tx_frames: list[bytes] = []

    @property
    def is_open(self) -> bool:
        return self._open

    def open(self) -> None:
        self._open = True

    def close(self) -> None:
        self._open = False

    def read(self, size: int = 1024, timeout: float = 0.1) -> bytes:
        if not self._open:
            raise OSError("MockTransport closed")
        try:
            return self._rx_queue.get(timeout=timeout)
        except queue.Empty:
            return b""

    def write(self, data: bytes) -> int:
        if not self._open:
            raise OSError("MockTransport closed")
        self.tx_frames.append(data)
        for req in self._decoder.feed(data):
            reply = self._handler(req.cmd, req.status, req.data)
            if reply is not None:
                self._rx_queue.put(reply)
        return len(data)


def test_session_and_cmd_roundtrip_via_mock_transport() -> None:
    def handler(cmd: int, _status: int, _data: bytes) -> bytes:
        if cmd == Command.GET_APP_VERSION:
            return encode_frame(cmd, data=b"\x02\x01", status=Status.SUCCESS)
        if cmd == Command.GET_DEVICE_CHIP_ID:
            return encode_frame(cmd, data=bytes.fromhex("0123456789abcdef"), status=Status.SUCCESS)
        if cmd == Command.GET_BATTERY_INFO:
            return encode_frame(cmd, data=struct.pack("!HB", 4120, 95), status=Status.SUCCESS)
        if cmd == Command.GET_DEVICE_CAPABILITIES:
            caps = struct.pack(
                "!4H",
                Command.GET_APP_VERSION,
                Command.GET_DEVICE_CHIP_ID,
                Command.GET_BATTERY_INFO,
                Command.GET_DEVICE_CAPABILITIES,
            )
            return encode_frame(cmd, data=caps, status=Status.SUCCESS)
        return encode_frame(cmd, status=Status.INVALID_CMD)

    transport = MockTransport(handler)
    with ChameleonSession(transport) as session:
        cmd = ChameleonCMD(session)
        assert cmd.get_app_version() == (2, 1)
        assert cmd.get_device_chip_id() == "0123456789abcdef"
        assert cmd.get_battery_info() == (4120, 95)

        session.commands = cmd.get_device_capabilities()
        with pytest.raises(CommandInvalidError):
            cmd.get_device_mode()

    assert not session.is_open


def test_session_unexpected_status_and_timeout() -> None:
    def handler(cmd: int, _status: int, _data: bytes) -> bytes | None:
        if cmd == Command.GET_DEVICE_MODE:
            return encode_frame(cmd, status=Status.DEVICE_MODE_ERROR)
        # Drop GET_GIT_VERSION to trigger timeout
        return None

    with ChameleonSession(MockTransport(handler)) as session:
        cmd = ChameleonCMD(session)
        with pytest.raises(UnexpectedResponseError):
            cmd.get_device_mode()

        with pytest.raises(TimeoutError):
            session.send_cmd_sync(Command.GET_GIT_VERSION, timeout=0.2)


def test_send_on_closed_session_raises_not_open() -> None:
    session = ChameleonSession()
    with pytest.raises(NotOpenError):
        session.send_cmd_sync(Command.GET_APP_VERSION)
