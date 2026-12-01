# Getting Started

## Prerequisites

- **Python 3.9+** and **[uv](https://docs.astral.sh/uv/)**
- For optional native Mifare attack tools (`native/bin/`): `gcc`/`g++`, `make`, OpenSSL headers (`libssl-dev`), and CMake (`<4`, runnable via `uvx --from "cmake<4" cmake`)

## Installation

```bash
uv sync --dev
```

## Linux USB / udev Rules

On Linux, install the udev rule to prevent **ModemManager** from probing the CDC-ACM serial port and to grant non-root `dialout` group access:

```bash
sudo cp driver/79-chameleon-usb-device-blacklist-dialout.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules
sudo udevadm trigger
```

## Building Optional Native Mifare Helper Binaries

MIFARE key-recovery attacks (`nested`, `hardnested`, `darkside`, `senested`, `mfkey32`, `mfkey64`, `mfulc_des_brute`) invoke compiled C executables in `native/bin/`:

```bash
mkdir -p native/out
uvx --from "cmake<4" cmake -S native -B native/out -DCMAKE_BUILD_TYPE=Release
uvx --from "cmake<4" cmake --build native/out --config Release --parallel
```

## Connecting from Python

### Using Explicit Transports

```python
from chameleonultra import (
    BleTransport,
    ChameleonCMD,
    ChameleonSession,
    SerialTransport,
    TcpTransport,
)

# USB Serial (auto-detect or explicit port)
with ChameleonSession(SerialTransport("/dev/ttyACM0")) as session:
    cmd = ChameleonCMD(session)
    print(cmd.get_app_version())

# Native BLE (auto-scan for ChameleonUltra/ChameleonLite or pass MAC/UUID)
with ChameleonSession(BleTransport()) as session:
    cmd = ChameleonCMD(session)
    print(cmd.get_battery_info())

# TCP bridge
with ChameleonSession(TcpTransport("127.0.0.1", 4321)) as session:
    cmd = ChameleonCMD(session)
    print(cmd.get_device_chip_id())
```

### Using `session.open(target)` Strings

```python
from chameleonultra import ChameleonCMD, ChameleonSession

with ChameleonSession().open("ble") as session:  # or "usb", "ble:AA:BB:CC:DD:EE:FF", "tcp:127.0.0.1:4321"
    cmd = ChameleonCMD(session)
    print(cmd.get_device_address())
```

### Custom Transports

You can plug any custom byte stream into `ChameleonSession` by subclassing [`Transport`](api/transports.md) (`open`, `close`, `read`, `write`, `is_open`).

### Host-Driven Reader Polling Example

```python
import time
from chameleonultra import (
    ChameleonCMD,
    ChameleonSession,
    SerialTransport,
    UnexpectedResponseError,
)

with ChameleonSession(SerialTransport()) as session:
    cmd = ChameleonCMD(session)
    cmd.set_device_reader_mode(True)

    last_uid: str | None = None
    while True:
        try:
            tags = cmd.hf14a_scan()
            uid_hex = tags[0]["uid"].hex().upper()
            if uid_hex != last_uid:
                last_uid = uid_hex
                print(f"Detected card: {uid_hex}")
        except UnexpectedResponseError:
            last_uid = None
        time.sleep(0.25)
```
