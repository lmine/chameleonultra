"""Unit tests for transport target resolution and BLE MTU chunking/RX reassembly."""

from __future__ import annotations

import types
from unittest.mock import patch

import pytest

from chameleonultra.protocol.exceptions import OpenFailError
from chameleonultra.transports import (
    BleTransport,
    SerialTransport,
    TcpTransport,
    open_transport,
)
from chameleonultra.transports.ble import UUID_NUS_RX, UUID_NUS_TX


def test_open_transport_target_parsing() -> None:
    assert isinstance(open_transport(None), SerialTransport)
    assert isinstance(open_transport("usb"), SerialTransport)

    ser = open_transport("/dev/ttyACM0")
    assert isinstance(ser, SerialTransport)
    assert ser.port == "/dev/ttyACM0"

    ble_auto = open_transport("ble")
    assert isinstance(ble_auto, BleTransport)
    assert ble_auto.address is None

    ble_addr = open_transport("ble:AA:BB:CC:DD:EE:FF")
    assert isinstance(ble_addr, BleTransport)
    assert ble_addr.address == "AA:BB:CC:DD:EE:FF"

    tcp = open_transport("tcp:127.0.0.1:4321")
    assert isinstance(tcp, TcpTransport)
    assert tcp.host == "127.0.0.1"
    assert tcp.port == 4321

    with pytest.raises(OpenFailError):
        open_transport("tcp:127.0.0.1")

    with pytest.raises(OpenFailError):
        open_transport("tcp:127.0.0.1:notaport")


def test_ble_transport_chunks_writes_and_reassembles_notifications() -> None:
    written_chunks: list[tuple[str, bytes, bool]] = []
    notify_callback_holder: list = []

    class FakeBleakClient:
        def __init__(self, address, disconnected_callback=None, timeout=10.0):
            self.address = address
            self.mtu_size = 23  # 23 - 3 = 20-byte chunk size
            self.is_connected = False
            self.services = types.SimpleNamespace(
                get_characteristic=lambda _uuid: types.SimpleNamespace(
                    max_write_without_response_size=20
                )
            )

        async def connect(self):
            self.is_connected = True

        async def start_notify(self, uuid, callback):
            assert uuid == UUID_NUS_RX
            notify_callback_holder.append(callback)

        async def stop_notify(self, _uuid):
            return None

        async def write_gatt_char(self, uuid, chunk, response=False):
            written_chunks.append((uuid, bytes(chunk), response))

        async def disconnect(self):
            self.is_connected = False

    with patch("chameleonultra.transports.ble.BleakClient", FakeBleakClient):
        ble = BleTransport(address="AA:BB:CC:DD:EE:FF")
        ble.open()
        try:
            assert ble.is_open
            payload = bytes(range(45))
            sent = ble.write(payload)
            assert sent == 45
            assert [len(c[1]) for c in written_chunks] == [20, 20, 5]
            assert all(c[0] == UUID_NUS_TX and c[2] is False for c in written_chunks)
            assert b"".join(c[1] for c in written_chunks) == payload

            # Simulate fragmented GATT RX notifications
            cb = notify_callback_holder[0]
            cb(None, bytearray(b"hello "))
            cb(None, bytearray(b"chameleon"))
            received = ble.read(1024, timeout=0.5)
            assert received == b"hello chameleon"
        finally:
            ble.close()
        assert not ble.is_open
