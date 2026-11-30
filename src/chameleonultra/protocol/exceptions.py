"""Exception hierarchy for the Chameleon Ultra protocol and transport layers."""


class ChameleonError(Exception):
    """Base exception for all Chameleon Ultra errors."""


class NotOpenError(ChameleonError):
    """Raised when an operation is attempted on a closed session or transport."""


class OpenFailError(ChameleonError):
    """Raised when opening a serial, BLE, or TCP transport fails."""


class CommandInvalidError(ChameleonError):
    """Raised when the device rejects or does not support a command ID."""


class FrameError(ChameleonError):
    """Raised when an outgoing or incoming wire frame violates protocol limits or LRC checks."""


class UnexpectedResponseError(ChameleonError):
    """Raised when a command returns a status code outside its accepted statuses."""


# Backward-compatible aliases matching upstream script names
NotOpenException = NotOpenError
OpenFailException = OpenFailError
CMDInvalidException = CommandInvalidError
