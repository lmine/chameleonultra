"""Native Bluetooth Low Energy (BLE) transport via Nordic UART Service (NUS).

The Chameleon Ultra / Lite firmware exposes the standard Nordic UART Service
(``ble_main.c``):

* **Service UUID**: ``6e400001-b5a3-f393-e0a9-e50e24dcca9e``
* **TX Characteristic** (Host -> Device, Write Without Response):
  ``6e400002-b5a3-f393-e0a9-e50e24dcca9e``
* **RX Characteristic** (Device -> Host, GATT Notifications):
  ``6e400003-b5a3-f393-e0a9-e50e24dcca9e``

Because ``bleak`` is ``asyncio``-based while :class:`Transport` and
:class:`ChameleonSession` are synchronous, :class:`BleTransport` runs a
dedicated daemon thread hosting an ``asyncio`` event loop, exposes a
thread-safe RX notification queue for :meth:`read`, and chunks outgoing frames
according to the negotiated ATT MTU (defaulting safely to 20 bytes).
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import logging
import queue
import threading
from typing import Any

from bleak import BleakClient, BleakScanner

from chameleonultra.protocol.exceptions import OpenFailError
from chameleonultra.transports.base import Transport

logger = logging.getLogger("chameleonultra.transports.ble")

#: Nordic UART Service UUID advertised by Chameleon Ultra / Lite.
UUID_NUS_SERVICE: str = "6e400001-b5a3-f393-e0a9-e50e24dcca9e"

#: Nordic UART RX characteristic on peripheral (Host writes frames here).
UUID_NUS_TX: str = "6e400002-b5a3-f393-e0a9-e50e24dcca9e"

#: Nordic UART TX characteristic on peripheral (Host subscribes for notifications).
UUID_NUS_RX: str = "6e400003-b5a3-f393-e0a9-e50e24dcca9e"

#: Default BLE local device names advertised by Chameleon firmware.
BLE_DEVICE_NAMES: tuple[str, ...] = ("ChameleonUltra", "ChameleonLite")

#: Minimum ATT payload size (ATT_MTU 23 - 3-byte ATT header).
DEFAULT_BLE_MTU_PAYLOAD: int = 20


def _is_chameleon_adv(device: Any, adv_data: Any) -> bool:
    name = getattr(device, "name", None) or getattr(adv_data, "local_name", None)
    if name in BLE_DEVICE_NAMES:
        return True
    service_uuids = [u.lower() for u in (getattr(adv_data, "service_uuids", None) or ())]
    return UUID_NUS_SERVICE in service_uuids


async def _async_discover_ble(timeout: float = 5.0) -> list[dict[str, Any]]:
    discovered = await BleakScanner.discover(timeout=timeout, return_adv=True)
    results: list[dict[str, Any]] = []
    for device, adv in discovered.values():
        if _is_chameleon_adv(device, adv):
            results.append(
                {
                    "name": device.name or getattr(adv, "local_name", None) or "Unknown",
                    "address": device.address,
                    "rssi": getattr(adv, "rssi", None),
                }
            )
    results.sort(key=lambda item: item["rssi"] if item["rssi"] is not None else -999, reverse=True)
    return results


def discover_ble_devices(timeout: float = 5.0) -> list[dict[str, Any]]:
    """Scan for nearby Chameleon Ultra / Lite devices advertising BLE NUS.

    Returns:
        List of dicts containing ``name``, ``address``, and ``rssi``.
    """
    return asyncio.run(_async_discover_ble(timeout=timeout))


class BleTransport(Transport):
    """Native BLE Nordic UART Service (NUS) transport powered by ``bleak``.

    Args:
        address: Optional BLE MAC address / UUID. When ``None``, :meth:`open`
            scans for the first available ``ChameleonUltra`` or
            ``ChameleonLite`` device.
        scan_timeout: Scan duration in seconds when auto-discovering.
        connect_timeout: GATT connection timeout in seconds.
    """

    def __init__(
        self,
        address: str | None = None,
        scan_timeout: float = 8.0,
        connect_timeout: float = 10.0,
    ) -> None:
        self.address = address
        self.scan_timeout = scan_timeout
        self.connect_timeout = connect_timeout

        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._loop_ready = threading.Event()
        self._client: BleakClient | None = None
        self._rx_queue: queue.Queue[bytes] = queue.Queue()
        self._rx_buffer = bytearray()
        self._disconnected = threading.Event()
        self._chunk_size: int = DEFAULT_BLE_MTU_PAYLOAD
        self._connected_name: str | None = None

    @property
    def is_open(self) -> bool:
        return (
            self._client is not None
            and not self._disconnected.is_set()
            and self._loop is not None
            and self._loop.is_running()
        )

    @property
    def name(self) -> str:
        target = self.address or self._connected_name or "auto"
        return f"ble:{target}"

    def _start_loop_thread(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._loop_ready.clear()

        def _run() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            self._loop = loop
            self._loop_ready.set()
            try:
                loop.run_forever()
            finally:
                loop.close()

        self._thread = threading.Thread(
            target=_run, name="chameleon-ble-loop", daemon=True
        )
        self._thread.start()
        self._loop_ready.wait(timeout=5.0)

    def _run_coro(self, coro: Any, timeout: float | None = None) -> Any:
        if self._loop is None or not self._loop.is_running():
            raise OSError("BLE event loop is not running")
        future: concurrent.futures.Future[Any] = asyncio.run_coroutine_threadsafe(
            coro, self._loop
        )
        return future.result(timeout=timeout)

    def _on_disconnect(self, _client: BleakClient) -> None:
        logger.info("BLE device disconnected (%s)", self.name)
        self._disconnected.set()

    def _on_rx_notification(self, _sender: Any, data: bytearray) -> None:
        if data:
            self._rx_queue.put(bytes(data))

    def _determine_chunk_size(self, client: BleakClient) -> int:
        services = getattr(client, "services", None)
        if services is not None:
            char = services.get_characteristic(UUID_NUS_TX)
            if char is not None:
                max_write = getattr(char, "max_write_without_response_size", None)
                if isinstance(max_write, int) and max_write >= DEFAULT_BLE_MTU_PAYLOAD:
                    return max_write
        mtu = getattr(client, "mtu_size", None)
        if isinstance(mtu, int) and mtu > 3:
            return max(DEFAULT_BLE_MTU_PAYLOAD, mtu - 3)
        return DEFAULT_BLE_MTU_PAYLOAD

    async def _async_open(self) -> None:
        target: Any = self.address
        if target is None:
            device = await BleakScanner.find_device_by_filter(
                _is_chameleon_adv, timeout=self.scan_timeout
            )
            if device is None:
                raise OpenFailError(
                    "Could not find ChameleonUltra or ChameleonLite over BLE"
                )
            self.address = device.address
            self._connected_name = device.name
            target = device

        client = BleakClient(
            target,
            disconnected_callback=self._on_disconnect,
            timeout=self.connect_timeout,
        )
        await client.connect()
        self._chunk_size = self._determine_chunk_size(client)
        await client.start_notify(UUID_NUS_RX, self._on_rx_notification)
        self._client = client
        self._disconnected.clear()
        logger.debug("Connected BLE %s (chunk_size=%d)", self.name, self._chunk_size)

    async def _async_write(self, data: bytes) -> None:
        client = self._client
        if client is None or self._disconnected.is_set():
            raise OSError("BLE connection is closed")
        for offset in range(0, len(data), self._chunk_size):
            chunk = data[offset : offset + self._chunk_size]
            await client.write_gatt_char(UUID_NUS_TX, chunk, response=False)

    async def _async_close(self) -> None:
        client = self._client
        self._client = None
        if client is not None:
            try:
                if getattr(client, "is_connected", False):
                    try:
                        await client.stop_notify(UUID_NUS_RX)
                    except Exception:
                        pass
                    await client.disconnect()
            except Exception as exc:
                logger.debug("Error closing BLE client: %s", exc)

    def open(self) -> None:
        if self.is_open:
            return
        self._rx_buffer.clear()
        while not self._rx_queue.empty():
            try:
                self._rx_queue.get_nowait()
            except queue.Empty:
                break
        self._disconnected.clear()
        self._start_loop_thread()
        try:
            self._run_coro(
                self._async_open(),
                timeout=self.scan_timeout + self.connect_timeout + 5.0,
            )
        except OpenFailError:
            self.close()
            raise
        except Exception as exc:
            self.close()
            raise OpenFailError(exc) from exc

    def close(self) -> None:
        self._disconnected.set()
        loop = self._loop
        if loop is not None and loop.is_running():
            try:
                self._run_coro(self._async_close(), timeout=5.0)
            except Exception:
                pass
            loop.call_soon_threadsafe(loop.stop)
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        self._loop = None
        self._client = None

    def read(self, size: int = 1024, timeout: float = 0.1) -> bytes:
        if self._disconnected.is_set() and not self._rx_buffer and self._rx_queue.empty():
            raise OSError("BLE connection is closed")

        if not self._rx_buffer:
            try:
                first = self._rx_queue.get(timeout=timeout)
                self._rx_buffer.extend(first)
            except queue.Empty:
                if self._disconnected.is_set():
                    raise OSError("BLE connection is closed") from None
                return b""

        while len(self._rx_buffer) < size:
            try:
                self._rx_buffer.extend(self._rx_queue.get_nowait())
            except queue.Empty:
                break

        chunk = bytes(self._rx_buffer[:size])
        del self._rx_buffer[:size]
        return chunk

    def write(self, data: bytes) -> int:
        if not self.is_open:
            raise OSError("BLE connection is closed")
        self._run_coro(self._async_write(data), timeout=10.0)
        return len(data)
