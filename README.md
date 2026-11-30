# Chameleon Ultra CLI (Standalone)

Standalone Python CLI client and companion native Mifare attack helper tools extracted from [RfidResearchGroup/ChameleonUltra](https://github.com/RfidResearchGroup/ChameleonUltra).

- **Upstream repository:** https://github.com/RfidResearchGroup/ChameleonUltra
- **Extracted commit SHA:** `6009a5fb8adbb92d3efb548eaac9e501bd179801`
- **License:** GPL-3.0 (see [LICENSE](LICENSE))

## Prerequisites

- [uv](https://docs.astral.sh/uv/)
- For building the optional native Mifare C helper binaries (`script/bin/`): `gcc`/`g++`, `make`, OpenSSL development headers (`libssl-dev`), and CMake (`<4`, runnable via `uvx --from "cmake<4" cmake`)

## Setup

Create the virtual environment and install dependencies with `uv`:

```bash
uv sync
```

Include development tools (`pytest`, `ruff`, `pyrefly`):

```bash
uv sync --dev
```

## Running the CLI

Interactive REPL:

```bash
uv run chameleon-cli
```

One-shot command execution:

```bash
uv run chameleon-cli -c "hw version"
```

Or run the script directly:

```bash
uv run python script/chameleon_cli_main.py
```

## Building Native Mifare Helper Binaries

The native C tools (`nested`, `staticnested`, `darkside`, `mfkey32`, `mfkey32v2`, `mfkey64`, `staticnested_1nt`, `staticnested_2x1nt_rf08s`, `staticnested_2x1nt_rf08s_1key`, `mfulc_des_brute`, `hardnested`) are compiled into `script/bin/`:

```bash
mkdir -p src/out
uvx --from "cmake<4" cmake -S src -B src/out -DCMAKE_BUILD_TYPE=Release
uvx --from "cmake<4" cmake --build src/out --config Release --parallel
```

## Linux USB / udev Rules

On Linux, install the udev rule to prevent ModemManager from grabbing the Chameleon Ultra serial port and to grant `dialout` group permissions:

```bash
sudo cp driver/79-chameleon-usb-device-blacklist-dialout.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules
sudo udevadm trigger
```

## Running Tests

Hardware-independent tests:

```bash
uv run pytest script/tests/test_cli_entrypoint.py
uv run python -m unittest script/tests/test_crypto1.py
uv run python script/tests/test_jablotron_modulator.py
```

Hardware-in-the-loop tests (`script/tests/test_ultra.py`, `script/tests/test_hard_acquire.py`) require a physical Chameleon Ultra device connected over USB.
