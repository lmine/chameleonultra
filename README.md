# chameleonultra

Standalone Python protocol library, pluggable transports (USB serial, native BLE, TCP), and interactive CLI client for the **Chameleon Ultra / Lite**, extracted from [RfidResearchGroup/ChameleonUltra](https://github.com/RfidResearchGroup/ChameleonUltra) (commit `6009a5fb8adbb92d3efb548eaac9e501bd179801`) and restructured as a standard `src/`-layout Python package.

- **License:** GPL-3.0 (see [LICENSE](LICENSE))
- **Protocol & firmware maintenance guide:** [docs/protocol.md](docs/protocol.md)

## Package Layout

```text
src/chameleonultra/
  protocol/     # Pure Sans-I/O frame codec, enums, typed commands, session, Crypto1
  transports/   # Pluggable Transport ABC + USB Serial, native BLE (bleak), TCP
  tools/        # Wrapper for optional compiled C Mifare attack binaries
  cli/          # Interactive REPL & per-command modules (`chameleonultra`)
native/         # Optional CMake/C Mifare attack tools -> built into native/bin/
driver/         # Linux udev rules
docs/           # Wire protocol specification & maintenance guide
tests/          # Unit & hardware-in-the-loop tests
```

## Setup

```bash
uv sync --dev
```

## Using the Python Package

```python
from chameleonultra import ChameleonCMD, ChameleonSession, BleTransport, SerialTransport

# Over USB serial (auto-detect or explicit port)
with ChameleonSession(SerialTransport("/dev/ttyACM0")) as session:
    cmd = ChameleonCMD(session)
    print("Firmware:", cmd.get_app_version())
    print("Chip ID:", cmd.get_device_chip_id())

# Over native Bluetooth Low Energy (Nordic UART Service)
with ChameleonSession(BleTransport()) as session:
    cmd = ChameleonCMD(session)
    print("Battery:", cmd.get_battery_info())
```

You can also pass a target string directly (`session.open("usb")`, `session.open("ble")`, `session.open("ble:AA:BB:CC:DD:EE:FF")`, or `session.open("tcp:127.0.0.1:4321")`), or plug in any custom subclass of `chameleonultra.Transport`.

## Running the CLI Client

```bash
# Interactive REPL
uv run chameleonultra

# Auto-connect on startup over USB or BLE
uv run chameleonultra --usb
uv run chameleonultra --ble
uv run chameleonultra --ble AA:BB:CC:DD:EE:FF
uv run chameleonultra -p tcp:127.0.0.1:4321

# One-shot commands & protocol frame debug logging
uv run chameleonultra --usb -c "hw version" -c "hw battery"
uv run chameleonultra --debug --ble -c "hw chipid"
```

Inside the interactive REPL:

```text
hw connect                  # Auto-detect USB serial
hw connect -p /dev/ttyACM0  # Explicit serial port
hw connect --scan-ble       # Scan nearby Chameleon Ultra/Lite BLE devices
hw connect --ble            # Connect to first Chameleon BLE device
hw connect --ble <ADDRESS>  # Connect to specific BLE address
hw connect -p tcp:host:port # Connect over TCP bridge
```

## Building Native Mifare Helper Binaries

Optional C tools (`nested`, `staticnested`, `darkside`, `mfkey32`, `mfkey32v2`, `mfkey64`, `staticnested_1nt`, `staticnested_2x1nt_rf08s`, `staticnested_2x1nt_rf08s_1key`, `mfulc_des_brute`, `hardnested`) compile into `native/bin/`:

```bash
mkdir -p native/out
uvx --from "cmake<4" cmake -S native -B native/out -DCMAKE_BUILD_TYPE=Release
uvx --from "cmake<4" cmake --build native/out --config Release --parallel
```

## Linux USB / udev Rules

On Linux, install the udev rule to prevent ModemManager from probing the CDC-ACM serial port and to grant `dialout` group access without `sudo`:

```bash
sudo cp driver/79-chameleon-usb-device-blacklist-dialout.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules
sudo udevadm trigger
```

## Running Tests

Hardware-independent unit & CLI tests:

```bash
uv run pytest
uv run python tests/test_jablotron_modulator.py
```

Hardware-in-the-loop tests (`tests/test_ultra.py`, `tests/test_hard_acquire.py`) require a connected Chameleon Ultra device.

## CI & Releases

- **CI (`.github/workflows/ci.yml`):** Runs on pushes to `main` and pull requests—linting + protocol decoupling checks, `pytest` across Linux (Python 3.10–3.13), macOS, and Windows, native CMake builds, and wheel build verification.
- **Releases (`.github/workflows/release.yml`):** Powered by **Release Please** (`release-please-config.json` & `.release-please-manifest.json`):
  1. Use [Conventional Commits](https://www.conventionalcommits.org/) on `main` (`fix:` bumps patch, `feat:` bumps minor, `feat!:` / `BREAKING CHANGE:` bumps major).
  2. Release Please automatically opens/updates a Release PR bumping `pyproject.toml`, `src/chameleonultra/__init__.py`, and `CHANGELOG.md`.
  3. Merging the Release PR creates the `vX.Y.Z` tag and GitHub Release, then builds and attaches the Python wheel/sdist, native C helper archives (`linux-x86_64`, `macos-arm64`), and `SHA256SUMS.txt`.

> **GitHub repo setup:** Under **Settings → Actions → General → Workflow permissions**, enable **"Allow GitHub Actions to create and approve pull requests"** so Release Please can open Release PRs.
