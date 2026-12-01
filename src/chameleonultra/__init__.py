"""Chameleon Ultra Python protocol library, transports, and CLI client."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from chameleonultra.protocol import (
    AnimationMode,
    BatteryHealth,
    ButtonPressFunction,
    ButtonType,
    ChameleonCMD,
    ChameleonCom,
    ChameleonError,
    ChameleonSession,
    Command,
    CommandInvalidError,
    Crypto1,
    FrameDecoder,
    FrameError,
    HIDFormat,
    MfcKeyType,
    MfcValueBlockOperator,
    MifareClassicDarksideStatus,
    MifareClassicPrngType,
    MifareClassicWriteMode,
    MifareUltralightWriteMode,
    NotOpenError,
    OpenFailError,
    Response,
    SlotNumber,
    Status,
    TagSenseType,
    TagSpecificType,
    UnexpectedResponseError,
    encode_frame,
    lrc_calc,
)

if TYPE_CHECKING:
    from chameleonultra.transports import (
        BleTransport,
        SerialTransport,
        TcpTransport,
        Transport,
        discover_ble_devices,
        discover_serial_ports,
        open_transport,
    )

__version__ = "2.0.0"  # x-release-please-version

_TRANSPORT_EXPORTS = {
    "BleTransport",
    "SerialTransport",
    "TcpTransport",
    "Transport",
    "discover_ble_devices",
    "discover_serial_ports",
    "open_transport",
}


def __getattr__(name: str) -> Any:
    """Lazily import transport symbols so ``chameleonultra.protocol`` stays dependency-free."""
    if name in _TRANSPORT_EXPORTS:
        from chameleonultra import transports

        return getattr(transports, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "AnimationMode",
    "BatteryHealth",
    "BleTransport",
    "ButtonPressFunction",
    "ButtonType",
    "ChameleonCMD",
    "ChameleonCom",
    "ChameleonError",
    "ChameleonSession",
    "Command",
    "CommandInvalidError",
    "Crypto1",
    "FrameDecoder",
    "FrameError",
    "HIDFormat",
    "MfcKeyType",
    "MfcValueBlockOperator",
    "MifareClassicDarksideStatus",
    "MifareClassicPrngType",
    "MifareClassicWriteMode",
    "MifareUltralightWriteMode",
    "NotOpenError",
    "OpenFailError",
    "Response",
    "SerialTransport",
    "SlotNumber",
    "Status",
    "TagSenseType",
    "TagSpecificType",
    "TcpTransport",
    "Transport",
    "UnexpectedResponseError",
    "__version__",
    "discover_ble_devices",
    "discover_serial_ports",
    "encode_frame",
    "lrc_calc",
    "open_transport",
]
