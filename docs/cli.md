# CLI Usage

The `chameleonultra` command provides both an interactive REPL (with tab completion and command history in `~/.chameleon_history`) and one-shot `-c` execution.

## Launching & Connecting

```bash
# Interactive REPL
uv run chameleonultra

# Connect automatically on startup
uv run chameleonultra --usb
uv run chameleonultra --usb /dev/ttyACM0
uv run chameleonultra --ble
uv run chameleonultra --ble AA:BB:CC:DD:EE:FF
uv run chameleonultra -p tcp:127.0.0.1:4321

# One-shot commands + protocol frame debug logging
uv run chameleonultra --usb -c "hw version" -c "hw battery"
uv run chameleonultra --debug --ble -c "hw chipid"
```

Inside the interactive prompt:

```text
hw connect                       # Auto-detect USB serial
hw connect -p /dev/ttyACM0       # Specific serial port
hw connect --scan-ble            # Scan for nearby Chameleon Ultra/Lite BLE devices
hw connect --ble                 # Connect to first Chameleon BLE device
hw connect --ble <ADDRESS>       # Connect to specific BLE address
hw connect -p tcp:127.0.0.1:4321 # Connect via TCP bridge
hw disconnect                    # Close active connection
```

The prompt prefix updates to reflect the active transport (`[USB]`, `[BLE]`, `[TCP]`, or `[Offline]`).

## Identifying & Reading Cards

### High Frequency (13.56 MHz)

```text
hf 14a scan      # UID, ATQA, SAK, ATS, and guessed card type
hf 14a info      # Extended ISO14443-A & MIFARE Classic PRNG/version info
```

### MIFARE Classic 1k/4k Memory

```text
# Automatic key recovery + dump (.dic, .key, .bin)
hf mf autopwn

# Check known/default keys and export key files
hf mf fchk --1k --export-key keys.key --export-dic keys.dic

# Display card memory directly or from a dump file
hf mf view --1k -k keys.key
hf mf view -d card.bin

# Dump full card memory to .bin or .hex
hf mf dump -d keys.dic -f card.bin

# Read a single block
hf mf rdbl --blk 0 -a -k FFFFFFFFFFFF
```

### MIFARE Ultralight / NTAG, DESFire, EMV

```text
hf mfu dump      # Dump all Ultralight/NTAG pages
hf mfu rdpg -p 0 # Read a single page
hf des info      # DESFire version & application IDs
emv scan         # Read public EMV payment card info
```

### Low Frequency (125 kHz)

```text
lf em 410x read
lf hid prox read
lf ioprox read
lf pac read
lf viking read
lf jablotron read
lf pyramid read
lf em 4x05 read
```

## Command Groups

Use `dump_help` or `<command> -h` inside the REPL to inspect every flag across all groups:

- `hw` (`hw slot`, `hw settings`) — connection, mode, battery, slots, animations, button actions, BLE pairing/bonds, DFU
- `hf` (`hf 14a`, `hf mf`, `hf mfu`, `hf des`, `hf seos`) — 13.56 MHz reading, key attacks, and emulation
- `lf` (`lf em`, `lf hid`, `lf ioprox`, `lf pac`, `lf viking`, `lf jablotron`, `lf idteck`, `lf pyramid`, `lf generic`) — 125 kHz reading, T55xx cloning, sniffing, and emulation
- `data` — inspect/plot/demodulate captured LF samples
- `emv` — EMV scanning and APDU tools
