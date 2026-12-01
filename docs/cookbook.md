# Cookbook

Practical Python recipes using the `chameleonultra` library.

## Connecting Over Different Transports

=== "USB Serial"

    ```python
    from chameleonultra import ChameleonCMD, ChameleonSession, SerialTransport

    with ChameleonSession(SerialTransport("/dev/ttyACM0")) as session:
        cmd = ChameleonCMD(session)
        print("Firmware:", cmd.get_app_version())
    ```

=== "Native BLE"

    ```python
    from chameleonultra import BleTransport, ChameleonCMD, ChameleonSession, discover_ble_devices

    for dev in discover_ble_devices(timeout=4.0):
        print(dev["name"], dev["address"], dev["rssi"])

    with ChameleonSession(BleTransport()) as session:
        cmd = ChameleonCMD(session)
        print("Battery (mV, %):", cmd.get_battery_info())
    ```

=== "TCP Bridge"

    ```python
    from chameleonultra import ChameleonCMD, ChameleonSession, TcpTransport

    with ChameleonSession(TcpTransport("127.0.0.1", 4321)) as session:
        cmd = ChameleonCMD(session)
        print("Chip ID:", cmd.get_device_chip_id())
    ```

## Managing Emulation Slots

```python
from chameleonultra import (
    ChameleonCMD,
    ChameleonSession,
    SerialTransport,
    SlotNumber,
    TagSenseType,
    TagSpecificType,
)

with ChameleonSession(SerialTransport()) as session:
    cmd = ChameleonCMD(session)

    # Switch to Slot 2, configure as MIFARE Classic 1k, and set a nickname
    cmd.set_active_slot(SlotNumber.SLOT_2)
    cmd.set_slot_tag_type(SlotNumber.SLOT_2, TagSpecificType.MIFARE_1024)
    cmd.set_slot_data_default(SlotNumber.SLOT_2, TagSpecificType.MIFARE_1024)
    cmd.set_slot_enable(SlotNumber.SLOT_2, TagSenseType.HF, True)
    cmd.set_slot_tag_nick(SlotNumber.SLOT_2, TagSenseType.HF, "Office Badge")
    cmd.slot_data_config_save()

    print("Active slot:", SlotNumber.from_fw(cmd.get_active_slot()))
    print("HF nick:", cmd.get_slot_tag_nick(SlotNumber.SLOT_2, TagSenseType.HF))
```

## Continuous Card-Reader Polling (HF + LF)

```python
import time

from chameleonultra import (
    ChameleonCMD,
    ChameleonSession,
    SerialTransport,
    UnexpectedResponseError,
)


def on_card_detected(kind: str, uid_hex: str) -> None:
    print(f"[{kind}] Card detected: {uid_hex}")


with ChameleonSession(SerialTransport()) as session:
    cmd = ChameleonCMD(session)
    cmd.set_device_reader_mode(True)

    last_seen: str | None = None
    while True:
        found: tuple[str, str] | None = None

        try:
            tags = cmd.hf14a_scan()
            found = ("HF-14A", tags[0]["uid"].hex().upper())
        except UnexpectedResponseError:
            try:
                _tag_type, raw_id = cmd.em410x_scan()
                found = ("LF-EM410X", raw_id.hex().upper())
            except UnexpectedResponseError:
                pass

        if found is None:
            last_seen = None
        else:
            key = f"{found[0]}:{found[1]}"
            if key != last_seen:
                last_seen = key
                on_card_detected(*found)

        time.sleep(0.25)
```

## Implementing a Custom `Transport`

Because `ChameleonSession` depends only on [`Transport`](api/transports.md), you can back it with any byte stream (e.g., an async queue, WebSocket proxy, or in-memory test harness):

```python
from chameleonultra import ChameleonCMD, ChameleonSession, Transport


class MyCustomTransport(Transport):
    def __init__(self) -> None:
        self._open = False

    @property
    def is_open(self) -> bool:
        return self._open

    def open(self) -> None:
        self._open = True

    def close(self) -> None:
        self._open = False

    def read(self, size: int = 1024, timeout: float = 0.1) -> bytes:
        return b""

    def write(self, data: bytes) -> int:
        return len(data)
```
