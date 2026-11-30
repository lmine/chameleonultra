"""Thread-safe framed request/response session over any pluggable Transport.

``ChameleonSession`` (also aliased as ``ChameleonCom`` for backward compatibility)
sits between the pure Sans-I/O wire codec (:mod:`chameleonultra.protocol.codec`)
and byte-stream transports (:mod:`chameleonultra.transports`).

Threading Model
---------------
When :meth:`ChameleonSession.open` opens a transport, three daemon threads run
until :meth:`ChameleonSession.close` is called or the transport disconnects:

1. **Receive thread** (``_receive_loop``): reads chunks from ``transport.read()``,
   feeds them to :class:`~chameleonultra.protocol.codec.FrameDecoder`, and
   dispatches completed :class:`~chameleonultra.protocol.codec.Response` objects
   either to an async callback or to the waiting synchronous caller's
   ``threading.Event``.
2. **Transfer thread** (``_transfer_loop``): pulls queued request tasks,
   registers their pending wait entry under ``_wait_lock``, and writes the
   encoded wire frame via ``transport.write()``.
3. **Timeout thread** (``_timeout_loop``): periodically checks pending requests
   against their deadline and signals timeouts cleanly without polling busy-loops.

All diagnostics go to ``logging.getLogger("chameleonultra.protocol")`` — this
module never prints to stdout or calls ``sys.exit()``.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Union

from chameleonultra.protocol.codec import FrameDecoder, Response, encode_frame
from chameleonultra.protocol.enums import Command, Status
from chameleonultra.protocol.exceptions import (
    CommandInvalidError,
    NotOpenError,
    OpenFailError,
)

if TYPE_CHECKING:
    from chameleonultra.transports.base import Transport

logger = logging.getLogger("chameleonultra.protocol")

#: Default read/poll interval (seconds) used by background I/O loops.
THREAD_BLOCKING_TIMEOUT: float = 0.1


@dataclass
class _PendingRequest:
    """In-flight command tracking entry protected by ``_wait_lock``."""

    cmd: int
    end_time: float
    callback: Callable[[int, int | None, bytes | None], Any] | None = None
    event: threading.Event = field(default_factory=threading.Event)
    response: Response | None = None
    timed_out: bool = False
    error: BaseException | None = None


@dataclass
class _SendTask:
    """Queued outgoing command frame awaiting transmission."""

    cmd: int
    frame: bytes
    timeout: float
    close_after: bool
    pending: _PendingRequest


class ChameleonSession:
    """Framed request/response session with a Chameleon Ultra device.

    Can wrap an explicit :class:`~chameleonultra.transports.base.Transport`
    instance or resolve a target string (serial port path, ``"usb"``, ``"ble"``,
    ``"ble:<addr>"``, or ``"tcp:<host>:<port>"``) via :meth:`open`.

    Supports use as a context manager::

        with ChameleonSession(SerialTransport("/dev/ttyACM0")) as session:
            cmd = ChameleonCMD(session)
            print(cmd.get_app_version())
    """

    def __init__(self, transport: Transport | None = None) -> None:
        self.transport: Transport | None = transport
        self.commands: list[int] = []

        self._decoder = FrameDecoder()
        self._send_queue: queue.Queue[_SendTask] = queue.Queue()
        self._wait_lock = threading.Lock()
        self._pending: dict[int, _PendingRequest] = {}
        self._closing = threading.Event()
        self._threads: list[threading.Thread] = []

    def __enter__(self) -> ChameleonSession:
        if not self.is_open:
            if self.transport is None:
                raise NotOpenError("No transport configured for ChameleonSession")
            self.open(self.transport)
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    @property
    def is_open(self) -> bool:
        """Return ``True`` if a transport is attached and currently open."""
        return self.transport is not None and self.transport.is_open

    def isOpen(self) -> bool:
        """Compatibility alias for :attr:`is_open`."""
        return self.is_open

    def open(self, target: Union[Transport, str, None] = None) -> ChameleonSession:
        """Open a transport connection and start background I/O threads.

        Args:
            target: A :class:`Transport` instance, a target string (serial port,
                ``"usb"``, ``"ble"``, ``"ble:<addr>"``, ``"tcp:<host>:<port>"``),
                or ``None`` to open the transport passed to ``__init__`` (or
                auto-detect USB if none was provided).

        Returns:
            ``self`` for convenient chaining.

        Raises:
            OpenFailError: If opening the underlying transport fails.
        """
        if self.is_open:
            return self

        if target is None:
            if self.transport is not None:
                transport = self.transport
            else:
                from chameleonultra.transports import open_transport

                transport = open_transport(None)
        elif isinstance(target, str):
            from chameleonultra.transports import open_transport

            transport = open_transport(target)
        else:
            transport = target

        try:
            transport.open()
        except OpenFailError:
            raise
        except Exception as exc:
            raise OpenFailError(exc) from exc

        self.transport = transport
        self._decoder.reset()
        self._clear_queues_and_pending()
        self._closing.clear()

        self._threads = [
            threading.Thread(
                target=self._receive_loop,
                name="chameleon-rx",
                daemon=True,
            ),
            threading.Thread(
                target=self._transfer_loop,
                name="chameleon-tx",
                daemon=True,
            ),
            threading.Thread(
                target=self._timeout_loop,
                name="chameleon-timeout",
                daemon=True,
            ),
        ]
        for thread in self._threads:
            thread.start()

        return self

    def check_open(self) -> None:
        """Raise :class:`NotOpenError` if the session is not open."""
        if not self.is_open:
            raise NotOpenError("Session is not open; call open() first.")

    def close(self) -> None:
        """Close the transport and signal all background I/O threads to stop."""
        self._closing.set()
        transport = self.transport
        self.transport = None
        if transport is not None:
            try:
                transport.close()
            except Exception as exc:
                logger.debug("Error closing transport: %s", exc)

        # Unblock any synchronous callers waiting on a response
        with self._wait_lock:
            for req in self._pending.values():
                if req.response is None and not req.timed_out:
                    req.error = NotOpenError("Connection closed while waiting for response")
                req.event.set()
            self._pending.clear()

        while not self._send_queue.empty():
            try:
                self._send_queue.get_nowait()
                self._send_queue.task_done()
            except queue.Empty:
                break

        self.commands = []

    def _clear_queues_and_pending(self) -> None:
        with self._wait_lock:
            self._pending.clear()
        while not self._send_queue.empty():
            try:
                self._send_queue.get_nowait()
                self._send_queue.task_done()
            except queue.Empty:
                break

    @staticmethod
    def lrc_calc(array: Union[bytearray, bytes]) -> int:
        """Compute the 8-bit LRC checksum (delegates to :func:`codec.lrc_calc`)."""
        from chameleonultra.protocol.codec import lrc_calc

        return lrc_calc(array)

    @staticmethod
    def make_data_frame_bytes(
        cmd: int, data: Union[bytes, None] = None, status: int = 0
    ) -> bytes:
        """Encode a command frame (delegates to :func:`codec.encode_frame`)."""
        return encode_frame(cmd, data, status)

    def _receive_loop(self) -> None:
        while not self._closing.is_set() and self.is_open:
            transport = self.transport
            if transport is None:
                break
            try:
                chunk = transport.read(1024, timeout=THREAD_BLOCKING_TIMEOUT)
            except Exception as exc:
                if not self._closing.is_set():
                    logger.warning("Transport read error (%s), closing session", exc)
                    self.close()
                break

            if not chunk:
                continue

            for response in self._decoder.feed(chunk):
                self._log_rx(response)
                self._dispatch_response(response)

    def _dispatch_response(self, response: Response) -> None:
        callback: Callable[[int, int | None, bytes | None], Any] | None = None
        with self._wait_lock:
            pending = self._pending.get(response.cmd)
            if pending is None:
                logger.debug("No pending task waiting for cmd=%d", response.cmd)
                return
            if pending.callback is not None:
                callback = pending.callback
                del self._pending[response.cmd]
            else:
                pending.response = response
                pending.event.set()

        if callback is not None:
            try:
                callback(response.cmd, response.status, response.data)
            except Exception:
                logger.exception("Unhandled error in command callback for cmd=%d", response.cmd)

    def _transfer_loop(self) -> None:
        while not self._closing.is_set() and self.is_open:
            try:
                task = self._send_queue.get(block=True, timeout=THREAD_BLOCKING_TIMEOUT)
            except queue.Empty:
                continue

            transport = self.transport
            if transport is None:
                self._send_queue.task_done()
                break

            with self._wait_lock:
                task.pending.end_time = time.monotonic() + task.timeout
                self._pending[task.cmd] = task.pending

            try:
                transport.write(task.frame)
            except Exception as exc:
                if not self._closing.is_set():
                    logger.warning("Transport write error (%s), closing session", exc)
                    with self._wait_lock:
                        task.pending.error = exc
                        task.pending.event.set()
                    self._send_queue.task_done()
                    self.close()
                else:
                    self._send_queue.task_done()
                break

            self._send_queue.task_done()
            if task.close_after:
                self.close()

    def _timeout_loop(self) -> None:
        while not self._closing.is_set() and self.is_open:
            now = time.monotonic()
            expired_callbacks: list[
                tuple[int, Callable[[int, int | None, bytes | None], Any]]
            ] = []

            with self._wait_lock:
                for cmd_id, req in list(self._pending.items()):
                    if req.response is None and not req.timed_out and now > req.end_time:
                        if req.callback is not None:
                            expired_callbacks.append((cmd_id, req.callback))
                            del self._pending[cmd_id]
                        else:
                            req.timed_out = True
                            req.event.set()

            for cmd_id, cb in expired_callbacks:
                try:
                    cb(cmd_id, None, None)
                except Exception:
                    logger.exception("Unhandled error in timeout callback for cmd=%d", cmd_id)

            self._closing.wait(THREAD_BLOCKING_TIMEOUT)

    @staticmethod
    def _format_cmd(cmd: int) -> str:
        try:
            return f"{cmd} {Command(cmd).name}"
        except ValueError:
            return f"{cmd} (UNKNOWN)"

    def _log_tx(self, cmd: int, status: int, data: bytes | None) -> None:
        if logger.isEnabledFor(logging.DEBUG):
            status_str = f"[{status:04x}]" if status != 0 else ""
            hexdata = data.hex() if data else ""
            logger.debug("TX => %s%s %s", self._format_cmd(cmd), status_str, hexdata)

    def _log_rx(self, response: Response) -> None:
        if logger.isEnabledFor(logging.DEBUG):
            try:
                status_str = str(Status(response.status))
            except ValueError:
                status_str = f"0x{response.status:04x}"
            logger.debug(
                "RX <= %s | %s | %s",
                self._format_cmd(response.cmd),
                status_str,
                response.data.hex(),
            )

    def send_cmd_auto(
        self,
        cmd: int,
        data: Union[bytes, None] = None,
        status: int = 0,
        callback: Callable[[int, int | None, bytes | None], Any] | None = None,
        timeout: float = 3,
        close: bool = False,
    ) -> _PendingRequest:
        """Queue a command frame for asynchronous transmission.

        Args:
            cmd: Command ID (see :class:`~chameleonultra.protocol.enums.Command`).
            data: Optional raw payload bytes.
            status: Optional 16-bit status header value (normally ``0``).
            callback: Optional ``callback(cmd, status, data)`` invoked on reply
                or timeout (where ``status`` and ``data`` are ``None``).
            timeout: Seconds before the command times out.
            close: If ``True``, close the session right after sending (used for DFU).
        """
        self.check_open()
        self._log_tx(cmd, status, data)
        frame = encode_frame(cmd, data, status)
        pending = _PendingRequest(
            cmd=cmd,
            end_time=time.monotonic() + timeout,
            callback=callback if callable(callback) else None,
        )
        with self._wait_lock:
            self._pending.pop(cmd, None)
        self._send_queue.put(
            _SendTask(
                cmd=cmd,
                frame=frame,
                timeout=timeout,
                close_after=close,
                pending=pending,
            )
        )
        return pending

    def send_cmd_sync(
        self,
        cmd: int,
        data: Union[bytes, None] = None,
        status: int = 0,
        timeout: float = 3,
    ) -> Response:
        """Send a command frame and block until the matching response arrives.

        Raises:
            NotOpenError: If the session is closed before or during the call.
            CommandInvalidError: If ``self.commands`` is populated and ``cmd`` is
                not supported, or if the device replies with ``Status.INVALID_CMD``.
            TimeoutError: If no response arrives within ``timeout`` seconds.
        """
        if self.commands and cmd not in self.commands:
            raise CommandInvalidError(
                f"This device doesn't declare that it can support this command: {cmd}.\n"
                "Make sure firmware is up to date and matches client"
            )

        pending = self.send_cmd_auto(cmd, data, status, callback=None, timeout=timeout)
        # Wait with a small safety cushion beyond the timeout loop
        signaled = pending.event.wait(timeout=timeout + 1.0)

        with self._wait_lock:
            self._pending.pop(cmd, None)

        if pending.error is not None:
            raise pending.error
        if pending.timed_out or not signaled or pending.response is None:
            raise TimeoutError(f"CMD {cmd} exec timeout")

        if pending.response.status == Status.INVALID_CMD:
            raise CommandInvalidError(f"Device unsupported cmd: {cmd}")
        return pending.response


#: Backward-compatible alias for code expecting the legacy ``ChameleonCom`` name.
ChameleonCom = ChameleonSession
