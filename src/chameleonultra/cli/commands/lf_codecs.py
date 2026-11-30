"""CLI command module: ``lf_codecs``."""

from __future__ import annotations

IDTECK_PREAMBLE_HEX = "4944544B"


IDTECK_PREAMBLE_INT = 0x4944544B


def _idteck_compute_checksum(payload_lo3: int) -> int:
    """Compute the IDTECK checksum byte from the low 3 bytes of the 4-byte payload.

    Matches the formula used by Proxmark3 (cmdlfidteck.c): the checksum is the
    sum of the three non-checksum payload bytes, taken modulo 256.
    """
    return ((payload_lo3 >> 16) + (payload_lo3 >> 8) + payload_lo3) & 0xFF


def _idteck_compose_frame(card_id: int) -> bytes:
    """Compose an 8-byte IDTECK frame from a 24-bit card ID.

    The frame is preamble + [checksum][card_id bytes reversed] where the
    reversal and checksum placement match the layout observed on real IDTECK
    cards (see cmdlfidteck.c in the Proxmark3 client). This helper is exposed
    for future CLI use (e.g. `lf idteck compose --cn`); it is not wired into
    any command yet.
    """
    card_id &= 0xFFFFFF
    # The card ID is stored with bytes reversed in the payload; mirror PM3.
    reversed_id = (
        ((card_id & 0xFF) << 16)
        | ((card_id >> 8) & 0xFF) << 8
        | ((card_id >> 16) & 0xFF)
    )
    chksum = _idteck_compute_checksum(reversed_id)
    payload = (chksum << 24) | reversed_id
    return bytes.fromhex(IDTECK_PREAMBLE_HEX) + payload.to_bytes(4, "big")


def _idteck_frame_info(frame: bytes) -> dict:
    """Parse an 8-byte IDTECK frame into its components.

    Returns a dict with: preamble_hex, preamble_valid, payload_hex, checksum,
    checksum_expected, checksum_valid, card_id (24-bit extracted from payload
    bytes 1-3 with the byte-reversal convention used by PM3).
    """
    if len(frame) != 8:
        raise ValueError("IDTECK frame must be exactly 8 bytes")
    preamble = int.from_bytes(frame[:4], "big")
    payload = int.from_bytes(frame[4:], "big")
    chksum = (payload >> 24) & 0xFF
    lo3 = payload & 0xFFFFFF
    expected = _idteck_compute_checksum(lo3)
    card_id = ((lo3 >> 16) & 0xFF) | ((lo3 >> 8) & 0xFF) << 8 | (lo3 & 0xFF) << 16
    return {
        "preamble_hex": f"{preamble:08X}",
        "preamble_valid": preamble == IDTECK_PREAMBLE_INT,
        "payload_hex": f"{payload:08X}",
        "checksum": chksum,
        "checksum_expected": expected,
        "checksum_valid": chksum == expected,
        "card_id": card_id,
    }


def jablotron_card_id(raw_bytes: bytes) -> int:
    """Convert 5 raw Jablotron bytes to decimal card number via BCD."""
    card_id = 0
    for b in raw_bytes:
        card_id = card_id * 100 + ((b >> 4) * 10) + (b & 0x0F)
    return card_id


def pac_encode_raw(card_id: bytes) -> bytes:
    """Encode 8-byte card ID to 16-byte T55XX bitstream (128 bits).

    Frame: 0xFF sync (8 bits) + 12 × 10-bit UART frames.
    UART frame: start(0) + 7 data bits LSB-first + odd parity + stop(1).
    Payload: STX(0x02), '2', '0', card_id[0..7], XOR checksum.
    """
    payload = [0x02, 0x32, 0x30] + list(card_id)
    xor_check = 0
    for b in card_id:
        xor_check ^= b
    payload.append(xor_check)

    bits = [1] * 8  # sync marker 0xFF
    for byte_val in payload:
        bits.append(0)  # start bit
        ones = 0
        for i in range(7):
            bit = (byte_val >> i) & 1
            bits.append(bit)
            ones += bit
        bits.append(0 if (ones & 1) else 1)  # odd parity
        bits.append(1)  # stop bit

    raw = bytearray(16)
    for i in range(128):
        if bits[i]:
            raw[i >> 3] |= 1 << (7 - (i & 7))
    return bytes(raw)


def pac_decode_raw(raw: bytes) -> bytes:
    """Decode 16-byte T55XX bitstream to 8-byte card ID.

    Validates sync, UART framing, header, and checksum.
    """
    if len(raw) != 16:
        raise ValueError("Raw data must be exactly 16 bytes (128 bits)")

    def get_bit(pos):
        return (raw[pos >> 3] >> (7 - (pos & 7))) & 1

    # Sync marker
    for i in range(8):
        if not get_bit(i):
            raise ValueError("Invalid sync marker (expected 0xFF)")

    decoded = []
    for f in range(12):
        start = 8 + f * 10
        if get_bit(start):
            raise ValueError(f"Invalid start bit in UART frame {f}")
        byte_val = 0
        ones = 0
        for i in range(7):
            if get_bit(start + 1 + i):
                byte_val |= 1 << i
                ones += 1
        if get_bit(start + 8):
            ones += 1
        if (ones & 1) == 0:
            raise ValueError(f"Parity error in UART frame {f}")
        if not get_bit(start + 9):
            raise ValueError(f"Invalid stop bit in UART frame {f}")
        decoded.append(byte_val)

    if decoded[0] != 0x02:
        raise ValueError(f"Invalid STX: 0x{decoded[0]:02X}")
    if decoded[1] != 0x32 or decoded[2] != 0x30:
        raise ValueError("Invalid header (expected '20')")

    card_id = bytes(decoded[3:11])
    xor_check = 0
    for b in card_id:
        xor_check ^= b
    if xor_check != decoded[11]:
        raise ValueError(
            f"Checksum error: expected 0x{xor_check:02X}, got 0x{decoded[11]:02X}"
        )

    return card_id


def pyramid_decode(raw: bytes):
    """Decode a 16-byte (128-bit) Farpointe/Pyramid frame.

    Mirrors Proxmark's demodPyramid: strip the odd-parity bit from every 8-bit
    group of bits 8..127 (15 groups -> 105 data bits), find the leading-1
    format sentinel, then read facility code / card number per the detected
    format length. Returns (fmt_len, facility_code_or_None, card_number).
    """
    if len(raw) != 16:
        raise ValueError("Pyramid frame must be exactly 16 bytes (128 bits)")
    bits = [(raw[i >> 3] >> (7 - (i & 7))) & 1 for i in range(128)]

    # strip odd parity: 15 groups of 8 (bits 8..127) -> 105 data bits
    dep = []
    for word in range(8, 128, 8):
        dep.extend(bits[word : word + 7])  # keep 7 data bits, drop parity

    def d2i(off, n):
        v = 0
        for i in range(n):
            v = (v << 1) | dep[off + i]
        return v

    # leading-1 sentinel marks the start of the format field
    j = next((i for i, v in enumerate(dep) if v), len(dep))
    fmt_len = len(dep) - j - 8

    if fmt_len == 26:
        return fmt_len, d2i(73, 8), d2i(81, 16)
    elif fmt_len == 45:
        return 42, d2i(53, 10), d2i(63, 32)
    else:
        return fmt_len, None, d2i(81, 16)
