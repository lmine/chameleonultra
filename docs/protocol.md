# Chameleon Ultra Wire Protocol & Maintainer Guide

This document describes the binary framing protocol spoken by the Chameleon Ultra / Chameleon Lite firmware (`firmware/application/src/app_cmd.c` and `ble_main.c` in upstream [RfidResearchGroup/ChameleonUltra](https://github.com/RfidResearchGroup/ChameleonUltra)) and explains how to keep `chameleonultra` up to date when firmware changes.

---

## 1. Binary Frame Layout

All transports (USB CDC-ACM serial, BLE Nordic UART Service, and TCP bridges) carry the exact same framed binary packets in **big-endian (network byte order)**:

```
 0      1      2   3    4   5    6   7    8      9 .. 9+N-1    9+N
+------+------+--------+--------+--------+------+------------+------+
| SOF  | LRC1 |  cmd   | status | length | LRC2 |   data     | LRC3 |
| 0x11 | u8   | u16 BE | u16 BE | u16 BE | u8   | N bytes    | u8   |
+------+------+--------+--------+--------+------+------------+------+
|<----- header (8 bytes) --------------->|
|<---------------- header + LRC2 (9 bytes) ----------------->|
|<---------------- full frame (10 + N bytes) ----------------------->|
```

| Offset | Size | Field    | Type       | Description |
|-------:|-----:|----------|------------|-------------|
| `0`    | `1`  | `sof`    | `uint8`    | Start-of-frame marker, always `0x11` (`DATA_FRAME_SOF`) |
| `1`    | `1`  | `lrc1`   | `uint8`    | LRC over byte `[0]` (always `0xEF`) |
| `2`    | `2`  | `cmd`    | `uint16BE` | Command ID from `chameleonultra.protocol.enums.Command` |
| `4`    | `2`  | `status` | `uint16BE` | `0x0000` in host requests; `Status` code in device responses |
| `6`    | `2`  | `length` | `uint16BE` | Payload length `N` in bytes (`0 <= N <= 4096`) |
| `8`    | `1`  | `lrc2`   | `uint8`    | LRC over header bytes `[0..7]` |
| `9`    | `N`  | `data`   | `bytes`    | Command-specific payload (`struct` big-endian by convention) |
| `9+N`  | `1`  | `lrc3`   | `uint8`    | LRC over bytes `[0..8+N]` (covers header, LRC2, and payload) |

Implemented in [`src/chameleonultra/protocol/codec.py`](../src/chameleonultra/protocol/codec.py).

---

## 2. LRC Checksum Calculation

Each LRC byte is the 8-bit two's-complement Longitudinal Redundancy Check of its preceding region:

```python
lrc = (0x100 - (sum(region) & 0xFF)) & 0xFF
```

Because `(sum(region) + lrc) & 0xFF == 0`, the streaming decoder (`FrameDecoder`) validates each stage incrementally:

1. `byte[0] == 0x11` (SOF)
2. `byte[1] == lrc_calc(bytes[0:1])` (`LRC1 == 0xEF`)
3. `byte[8] == lrc_calc(bytes[0:8])` (`LRC2`), followed by `length <= 4096`
4. `byte[9+N] == lrc_calc(bytes[0:9+N])` (`LRC3`)

### Worked Hex Examples

1. **`GET_APP_VERSION`** (`cmd = 1000 = 0x03E8`, `status = 0`, `len = 0`):
   - Header `[0..7]`: `11 ef 03 e8 00 00 00 00`
   - Sum = `0x11 + 0xEF + 0x03 + 0xE8 = 0x1EB` -> `sum & 0xFF = 0xEB`
   - `LRC2` = `(0x100 - 0xEB) & 0xFF = 0x15`
   - Bytes `[0..8]`: `11 ef 03 e8 00 00 00 00 15` (sum mod 256 = `0x00`) -> `LRC3 = 0x00`
   - Full frame: `11 ef 03 e8 00 00 00 00 15 00`

2. **`ENTER_BOOTLOADER`** (`cmd = 1010 = 0x03F2`, `status = 0`, `len = 0`):
   - Full frame: `11 ef 03 f2 00 00 00 00 0b 00`

---

## 3. Transports

All transports implement [`Transport`](../src/chameleonultra/transports/base.py) (`open`, `close`, `read`, `write`, `is_open`):

| Transport | Class | Details |
|-----------|-------|---------|
| **USB Serial** | [`SerialTransport`](../src/chameleonultra/transports/serial.py) | USB CDC-ACM, VID `0x6868`, PID `0x8686`, baud `115200`, `DTR = True` |
| **Native BLE** | [`BleTransport`](../src/chameleonultra/transports/ble.py) | Nordic UART Service (NUS) via `bleak`:<br>- Service: `6e400001-b5a3-f393-e0a9-e50e24dcca9e`<br>- TX (Host -> Device, write without response): `6e400002-b5a3-f393-e0a9-e50e24dcca9e`<br>- RX (Device -> Host, GATT notify): `6e400003-b5a3-f393-e0a9-e50e24dcca9e`<br>- Advertised names: `ChameleonUltra`, `ChameleonLite`<br>- Outgoing frames are chunked to the negotiated ATT MTU payload (`max(20, mtu - 3)`). |
| **TCP** | [`TcpTransport`](../src/chameleonultra/transports/tcp.py) | Raw TCP byte stream (`tcp:<host>:<port>`). |

---

## 4. Command ID & Status Code Ranges

Defined in [`src/chameleonultra/protocol/enums.py`](../src/chameleonultra/protocol/enums.py):

- **`Command` ranges**:
  - `1000 – 1999`: Device, slots, settings, battery, BLE pairing/bonds, capabilities, DFU
  - `2000 – 2999`: HF (13.56 MHz) reader commands (ISO14443-A, Mifare Classic, Ultralight/NTAG)
  - `3000 – 3999`: LF (125 kHz) reader, sniffer, and T55xx writer commands
  - `4000 – 4999`: HF (13.56 MHz) tag emulation commands
  - `5000 – 5999`: LF (125 kHz) tag emulation commands
  - `6000 – 6999`: ISO14443-4 T=CL APDU & EMV commands

- **`Status` ranges**:
  - `0x00 – 0x08`: HF RFID statuses (`HF_TAG_OK = 0x00`, `MF_ERR_AUTH = 0x06`, ...)
  - `0x40 – 0x41`: LF RFID statuses (`LF_TAG_OK = 0x40`, `LF_TAG_NO_FOUND = 0x41`)
  - `0x60 – 0x72`: Device/API statuses (`SUCCESS = 0x68`, `INVALID_CMD = 0x67`, `DEVICE_MODE_ERROR = 0x66`, ...)

---

## 5. How to Add or Update a Firmware Command

When upstream firmware adds or modifies a command:

1. **Add enum values** in [`src/chameleonultra/protocol/enums.py`](../src/chameleonultra/protocol/enums.py):
   - Add the new ID to `Command` (and any new `Status` or tag-type enums).
2. **Add the typed method** on `ChameleonCMD` in [`src/chameleonultra/protocol/commands.py`](../src/chameleonultra/protocol/commands.py):
   - Pack request bytes with `struct.pack("!...", ...)`.
   - Send via `self.device.send_cmd_sync(Command.YOUR_CMD, payload)`.
   - Decorate with `@expect_response(Status.SUCCESS)` (or `[Status.HF_TAG_OK, ...]` for RF commands) and populate `resp.parsed`.
3. **Add unit tests** in [`tests/test_session.py`](../tests/test_session.py) using an in-memory mock transport to verify exact TX bytes and RX parsing.
4. **Expose in the CLI** (if needed) under the matching group module in `src/chameleonultra/cli/commands/` (`hw.py`, `hf_14a.py`, `hf_mf.py`, `hf_mfu.py`, `hf_des.py`, `hf_seos.py`, `lf.py`, `emv.py`, `data.py`).
