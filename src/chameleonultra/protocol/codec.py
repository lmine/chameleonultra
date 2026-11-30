"""Sans-I/O binary wire codec for the Chameleon Ultra protocol.

Every command request and device response uses the exact same framed binary
packet format over all transports (USB CDC-ACM, BLE Nordic UART Service, TCP).

Wire Frame Layout (Big-Endian / Network Byte Order)
---------------------------------------------------
::

    Offset  Size  Field     Type      Description
    ------  ----  --------  --------  ------------------------------------------
      0       1   sof       uint8     Start-of-frame marker, always 0x11
      1       1   lrc1      uint8     LRC checksum of byte 0 (always 0xEF)
      2       2   cmd       uint16BE  Command ID (see ``enums.Command``)
      4       2   status    uint16BE  0x0000 in requests; ``enums.Status`` in responses
      6       2   length    uint16BE  Payload length N in bytes (0 <= N <= 4096)
      8       1   lrc2      uint8     LRC checksum of header bytes [0..7]
      9       N   data      bytes     Command-specific payload (big-endian by convention)
      9+N     1   lrc3      uint8     LRC checksum of frame bytes [0..8+N]

LRC Checksum Algorithm
----------------------
Each LRC byte is the 8-bit two's-complement checksum (Longitudinal Redundancy
Check) of all preceding bytes in its covered region::

    lrc = (0x100 - (sum(region) & 0xFF)) & 0xFF

Because ``(sum(region) + lrc) & 0xFF == 0``, a receiver can validate each stage
immediately as bytes stream in over USB serial or fragmented BLE notifications.

Example: ``ENTER_BOOTLOADER`` (``cmd = 1010 = 0x03F2``, ``status = 0``, ``len = 0``)::

    0x11                    # SOF
    0xEF                    # LRC1 = (0x100 - 0x11) & 0xFF
    0x03 0xF2               # cmd = 1010
    0x00 0x00               # status = 0
    0x00 0x00               # length = 0
    0x0B                    # LRC2 = (0x100 - ((0x11+0xEF+0x03+0xF2) & 0xFF)) & 0xFF
    (no payload)
    0x00                    # LRC3 = (0x100 - sum(bytes[0..8])) & 0xFF
"""

from __future__ import annotations

import logging
import struct
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)

#: Start-of-frame marker byte for every Chameleon Ultra packet.
DATA_FRAME_SOF: int = 0x11

#: Maximum allowed payload length in bytes (matches firmware buffer limit).
DATA_MAX_LENGTH: int = 4096

#: Struct format for the fixed 8-byte header prefix: SOF, LRC1, cmd, status, length.
HEADER_FORMAT: str = "!BBHHH"
HEADER_SIZE: int = struct.calcsize(HEADER_FORMAT)  # 8 bytes

#: Offset of LRC2 and start of payload data.
HEADER_WITH_LRC2_SIZE: int = HEADER_SIZE + 1  # 9 bytes


@dataclass
class Response:
    """Decoded response packet returned by a Chameleon Ultra device.

    Attributes:
        cmd: Numeric command ID echoed by the device (see :class:`enums.Command`).
        status: Numeric status code returned by the device (see :class:`enums.Status`).
        data: Raw payload bytes (empty ``b""`` if payload length was 0).
        parsed: Optional structured value attached by :class:`commands.ChameleonCMD`.
    """

    cmd: int
    status: int
    data: bytes = b""
    parsed: Any = None


def lrc_calc(array: bytes | bytearray | memoryview) -> int:
    """Compute the 8-bit two's-complement LRC checksum over ``array``.

    The returned value satisfies ``(sum(array) + lrc_calc(array)) & 0xFF == 0``.
    """
    return (0x100 - (sum(array) & 0xFF)) & 0xFF


def encode_frame(cmd: int, data: bytes | bytearray | None = None, status: int = 0) -> bytes:
    """Encode a command ID, status, and payload into a framed Chameleon wire packet.

    Args:
        cmd: Firmware command ID (uint16, e.g. ``Command.GET_APP_VERSION``).
        data: Optional payload bytes (up to :data:`DATA_MAX_LENGTH` bytes).
        status: Optional 16-bit status field (``0`` for host requests).

    Returns:
        Complete binary frame ready to write to any transport.

    Raises:
        ValueError: If ``len(data)`` exceeds :data:`DATA_MAX_LENGTH`.
    """
    payload = bytes(data) if data is not None else b""
    if len(payload) > DATA_MAX_LENGTH:
        raise ValueError(
            f"Payload length {len(payload)} exceeds maximum {DATA_MAX_LENGTH}"
        )

    frame = bytearray(
        struct.pack(
            f"!BBHHHB{len(payload)}sB",
            DATA_FRAME_SOF,
            0x00,
            cmd,
            status,
            len(payload),
            0x00,
            payload,
            0x00,
        )
    )
    frame[1] = lrc_calc(frame[:1])
    frame[HEADER_SIZE] = lrc_calc(frame[:HEADER_SIZE])
    frame[HEADER_WITH_LRC2_SIZE + len(payload)] = lrc_calc(
        frame[: HEADER_WITH_LRC2_SIZE + len(payload)]
    )
    return bytes(frame)


class FrameDecoder:
    """Incremental Sans-I/O decoder for Chameleon Ultra response frames.

    Feed arbitrary byte chunks (1 byte from serial, 20-byte BLE notifications,
    or full TCP segments) into :meth:`feed`. Whenever one or more valid frames
    complete, they are returned as :class:`Response` instances.

    If a framing error occurs (missing SOF, bad LRC1/LRC2/LRC3, or oversized
    payload), the decoder logs a warning, clears its internal buffer, and
    resynchronizes on the next valid ``0x11`` SOF byte.
    """

    def __init__(self, max_length: int = DATA_MAX_LENGTH) -> None:
        self.max_length = max_length
        self._buffer = bytearray()
        self._cmd = 0
        self._status = 0
        self._length = 0

    def reset(self) -> None:
        """Discard any partially buffered frame state."""
        self._buffer.clear()
        self._cmd = 0
        self._status = 0
        self._length = 0

    def feed(self, chunk: bytes | bytearray) -> list[Response]:
        """Consume ``chunk`` and return any complete, validated :class:`Response` objects."""
        responses: list[Response] = []

        for byte in chunk:
            pos = len(self._buffer)
            self._buffer.append(byte)

            if pos == 0:
                if byte != DATA_FRAME_SOF:
                    logger.warning("Data frame missing SOF byte (got 0x%02x)", byte)
                    self.reset()
            elif pos == 1:
                if byte != lrc_calc(self._buffer[:1]):
                    logger.warning("Data frame SOF LRC1 mismatch")
                    self.reset()
            elif pos == HEADER_SIZE:
                if byte != lrc_calc(self._buffer[:HEADER_SIZE]):
                    logger.warning("Data frame header LRC2 mismatch")
                    self.reset()
                    continue
                _, _, self._cmd, self._status, self._length = struct.unpack(
                    HEADER_FORMAT, self._buffer[:HEADER_SIZE]
                )
                if self._length > self.max_length:
                    logger.warning(
                        "Data frame payload length %d exceeds max %d",
                        self._length,
                        self.max_length,
                    )
                    self.reset()
            elif pos == HEADER_WITH_LRC2_SIZE + self._length:
                if byte == lrc_calc(self._buffer[:pos]):
                    payload = bytes(
                        self._buffer[
                            HEADER_WITH_LRC2_SIZE : HEADER_WITH_LRC2_SIZE + self._length
                        ]
                    )
                    responses.append(
                        Response(cmd=self._cmd, status=self._status, data=payload)
                    )
                else:
                    logger.warning("Data frame payload LRC3 mismatch")
                self.reset()

        return responses
