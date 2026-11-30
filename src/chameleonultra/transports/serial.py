"""USB CDC-ACM serial transport and device discovery for Chameleon Ultra."""

from __future__ import annotations

import os
import platform
import subprocess
from typing import Any

import serial
import serial.tools.list_ports

from chameleonultra.protocol.exceptions import OpenFailError
from chameleonultra.transports.base import Transport

#: USB Vendor ID assigned to Chameleon Ultra / Lite CDC-ACM devices.
CHAMELEON_USB_VID: int = 0x6868

#: USB Product ID assigned to Chameleon Ultra / Lite CDC-ACM devices.
CHAMELEON_USB_PID: int = 0x8686

#: Standard baud rate for USB CDC-ACM (ignored by native USB, required by pyserial).
DEFAULT_BAUDRATE: int = 115200

_ANDROID = "android" in platform.release()


def discover_serial_ports() -> list[str]:
    """Return serial device paths for connected Chameleon Ultra/Lite hardware.

    Scans ``serial.tools.list_ports.comports()`` for ``VID == 0x6868`` and
    includes a Windows/WSL fallback using ``powershell.exe`` when running under
    WSL.
    """
    ports: list[str] = []
    if "Microsoft" in platform.uname().release:
        path_dirs = os.environ.get("PATH", "").split(os.pathsep)
        path_dirs.append("/mnt/c/Windows/System32/WindowsPowerShell/v1.0/")
        powershell_path: str | None = None
        for prefix in path_dirs:
            candidate = os.path.join(prefix, "powershell.exe")
            if not os.path.isdir(candidate) and os.access(candidate, os.X_OK):
                powershell_path = candidate
                break
        if powershell_path:
            process = subprocess.Popen(
                [
                    powershell_path,
                    "Get-PnPDevice -Class Ports -PresentOnly |"
                    " where {$_.DeviceID -like '*VID_6868&PID_8686*'} |"
                    " Select-Object -First 1 FriendlyName |"
                    " % FriendlyName |"
                    " select-string COM\\d+ |"
                    "% { $_.matches.value }",
                ],
                stdout=subprocess.PIPE,
            )
            res = process.communicate()[0]
            com_port = res.decode("utf-8", errors="ignore").strip()
            if com_port:
                ports.append(com_port.replace("COM", "/dev/ttyS"))

    for port_info in serial.tools.list_ports.comports():
        if port_info.vid == CHAMELEON_USB_VID and port_info.device not in ports:
            ports.append(port_info.device)

    return ports


class SerialTransport(Transport):
    """USB CDC-ACM / serial port transport backed by ``pyserial``.

    Args:
        port: Serial device path (e.g. ``"/dev/ttyACM0"`` or ``"COM3"``). If
            ``None``, :meth:`open` auto-discovers the first Chameleon Ultra USB
            device via :func:`discover_serial_ports`.
        baudrate: Serial baud rate (defaults to ``115200``).
    """

    def __init__(self, port: str | None = None, baudrate: int = DEFAULT_BAUDRATE) -> None:
        self.port = port
        self.baudrate = baudrate
        self._serial: Any = None

    @property
    def is_open(self) -> bool:
        return self._serial is not None and bool(self._serial.is_open)

    @property
    def name(self) -> str:
        return f"serial:{self.port or 'auto'}"

    def open(self) -> None:
        if self.is_open:
            return
        if _ANDROID:
            raise OpenFailError(
                "COM port is not supported on Android; use a USB-serial to TCP bridge"
            )

        target_port = self.port
        if target_port is None:
            found = discover_serial_ports()
            if not found:
                raise OpenFailError("No Chameleon Ultra USB serial device found")
            target_port = found[0]
            self.port = target_port

        try:
            ser = serial.Serial(port=target_port, baudrate=self.baudrate)
            try:
                ser.dtr = True  # Required by USB CDC-ACM; virtual BLE/PTY ports may ignore
            except Exception:
                pass
            ser.timeout = 0.1
            self._serial = ser
        except Exception as exc:
            raise OpenFailError(exc) from exc

    def close(self) -> None:
        ser = self._serial
        self._serial = None
        if ser is not None:
            try:
                ser.close()
            except Exception:
                pass

    def read(self, size: int = 1024, timeout: float = 0.1) -> bytes:
        ser = self._serial
        if ser is None or not ser.is_open:
            raise OSError("Serial port is closed")
        if ser.timeout != timeout:
            ser.timeout = timeout
        # Read at least 1 byte (blocking up to timeout), then drain waiting bytes
        first = ser.read(1)
        if not first:
            return b""
        waiting = getattr(ser, "in_waiting", 0)
        if waiting > 0 and size > 1:
            return bytes(first + ser.read(min(waiting, size - 1)))
        return bytes(first)

    def write(self, data: bytes) -> int:
        ser = self._serial
        if ser is None or not ser.is_open:
            raise OSError("Serial port is closed")
        return int(ser.write(data))
