"""Pluggable transport implementations (USB serial, BLE, TCP) for Chameleon Ultra."""

from __future__ import annotations

from typing import Union

from chameleonultra.protocol.exceptions import OpenFailError
from chameleonultra.transports.base import Transport
from chameleonultra.transports.ble import (
    BLE_DEVICE_NAMES,
    DEFAULT_BLE_MTU_PAYLOAD,
    UUID_NUS_RX,
    UUID_NUS_SERVICE,
    UUID_NUS_TX,
    BleTransport,
    discover_ble_devices,
)
from chameleonultra.transports.serial import (
    CHAMELEON_USB_PID,
    CHAMELEON_USB_VID,
    DEFAULT_BAUDRATE,
    SerialTransport,
    discover_serial_ports,
)
from chameleonultra.transports.tcp import TcpTransport


def open_transport(target: Union[str, Transport, None] = None) -> Transport:
    """Resolve a connection target string or :class:`Transport` into a Transport.

    Supported target formats:
        * ``None`` or ``"usb"`` -> :class:`SerialTransport` (auto-detect USB)
        * ``"ble"`` -> :class:`BleTransport` (auto-discover over BLE)
        * ``"ble:<address>"`` -> :class:`BleTransport` for a specific address
        * ``"tcp:<host>:<port>"`` -> :class:`TcpTransport`
        * Any other string (e.g. ``"/dev/ttyACM0"``, ``"COM3"``) ->
          :class:`SerialTransport` for that port
        * A :class:`Transport` instance -> returned unchanged
    """
    if isinstance(target, Transport):
        return target
    if target is None or target == "" or target.lower() == "usb":
        return SerialTransport()
    if target.lower() == "ble":
        return BleTransport()
    if target.lower().startswith("ble:"):
        address = target[4:].strip()
        if not address:
            return BleTransport()
        return BleTransport(address=address)
    if target.lower().startswith("tcp:"):
        host, _, port_str = target[4:].partition(":")
        if not host or not port_str:
            raise OpenFailError("Invalid TCP target; expected tcp:<host>:<port>")
        try:
            port_num = int(port_str)
        except ValueError as exc:
            raise OpenFailError(f"Invalid TCP port: {port_str!r}") from exc
        return TcpTransport(host=host, port=port_num)
    return SerialTransport(port=target)


__all__ = [
    "BLE_DEVICE_NAMES",
    "BleTransport",
    "CHAMELEON_USB_PID",
    "CHAMELEON_USB_VID",
    "DEFAULT_BAUDRATE",
    "DEFAULT_BLE_MTU_PAYLOAD",
    "SerialTransport",
    "TcpTransport",
    "Transport",
    "UUID_NUS_RX",
    "UUID_NUS_SERVICE",
    "UUID_NUS_TX",
    "discover_ble_devices",
    "discover_serial_ports",
    "open_transport",
]
