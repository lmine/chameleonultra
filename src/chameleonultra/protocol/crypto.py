"""Pure-Python Crypto1, Mifare nonce/parity helpers, and command response decorator."""

from __future__ import annotations

import re
from functools import wraps
from typing import Any, Callable, Union

from chameleonultra.protocol.enums import Status
from chameleonultra.protocol.exceptions import UnexpectedResponseError

LFSR48_FILTER_A = 0x9E98
LFSR48_FILTER_B = 0xB48E
LFSR48_FILTER_C = 0xEC57E80A
LFSR48_POLY = 0xE882B0AD621
U8_TO_ODD4 = [
    ((i & 0x80) >> 4) + ((i & 0x20) >> 3) + ((i & 0x08) >> 2) + ((i & 0x02) >> 1)
    for i in range(256)
]
EVEN_PARITY_U8 = [0 for _ in range(256)]

for _i in range(256):
    _tmp = _i
    _tmp ^= _tmp >> 4
    _tmp ^= _tmp >> 2
    EVEN_PARITY_U8[_i] = (_tmp ^ (_tmp >> 1)) & 1


def u8_to_odd4(u8: int) -> int:
    return U8_TO_ODD4[u8 & 0xFF]


def get_bit(num: int, x: int = 0) -> int:
    return (num >> x) & 1


def even_parity_u8(u8: int) -> int:
    return EVEN_PARITY_U8[u8 & 0xFF]


def odd_parity_u8(u8: int) -> int:
    return even_parity_u8(u8) ^ 1


def even_parity_u16(u16: int) -> int:
    return even_parity_u8((u16 >> 8) ^ u16)


def even_parity_u48(u48: int) -> int:
    return even_parity_u16((u48 >> 32) ^ (u48 >> 16) ^ u48)


def swap_endian_u16(u16: int) -> int:
    return ((u16 & 0xFF) << 8) | ((u16 >> 8) & 0xFF)


def swap_endian_u32(u32: int) -> int:
    return swap_endian_u16(u32 & 0xFFFF) << 16 | swap_endian_u16((u32 >> 16) & 0xFFFF)


class Crypto1:
    """Pure-Python implementation of the Mifare Classic Crypto1 stream cipher."""

    def __init__(self, new_lfsr48: int = 0):
        self.lfsr48 = new_lfsr48

    @property
    def key(self) -> str:
        tmp, key = self.lfsr48, bytearray(6)
        for i in range(6):
            key[i] = tmp & 0xFF
            tmp >>= 8
        return key.hex()

    @key.setter
    def key(self, key: str) -> None:
        if not re.match(r"^[a-fA-F0-9]{12}$", key):
            raise ValueError(f"Invalid hex format key: {key}")
        tmp, self.lfsr48 = int(key, 16), 0
        for _ in range(6):
            self.lfsr48 = (self.lfsr48 << 8) | tmp & 0xFF
            tmp >>= 8

    def lfsr48_filter(self) -> int:
        f = 0
        f |= get_bit(LFSR48_FILTER_B, u8_to_odd4(self.lfsr48 >> 8))
        f |= get_bit(LFSR48_FILTER_A, u8_to_odd4(self.lfsr48 >> 16)) << 1
        f |= get_bit(LFSR48_FILTER_A, u8_to_odd4(self.lfsr48 >> 24)) << 2
        f |= get_bit(LFSR48_FILTER_B, u8_to_odd4(self.lfsr48 >> 32)) << 3
        f |= get_bit(LFSR48_FILTER_A, u8_to_odd4(self.lfsr48 >> 40)) << 4
        return get_bit(LFSR48_FILTER_C, f)

    def lfsr48_bit(self, bit_in: int = 0, is_encrypted: bool = False) -> int:
        out_bit = self.lfsr48_filter()
        bit_feedback = (
            even_parity_u48(LFSR48_POLY & self.lfsr48)
            ^ (bit_in & 1)
            ^ (is_encrypted & out_bit)
        )
        self.lfsr48 = (bit_feedback << 47) | (self.lfsr48 >> 1)
        return out_bit

    def lfsr48_u8(self, u8_in: int = 0, is_encrypted: bool = False) -> int:
        out_u8 = 0
        for i in range(8):
            tmp = self.lfsr48_bit(u8_in >> i, is_encrypted) << i
            out_u8 |= tmp
        return out_u8

    def lfsr48_u32(self, u32_in: int = 0, is_encrypted: bool = False) -> int:
        out_u32 = 0
        for i in range(3, -1, -1):
            bit_offset = i << 3
            out_u32 |= self.lfsr48_u8(u32_in >> bit_offset, is_encrypted) << bit_offset
        return out_u32

    @staticmethod
    def prng_next(lfsr32: int, n: int = 1) -> int:
        lfsr32 = swap_endian_u32(lfsr32)
        for _ in range(n):
            lfsr32 = even_parity_u8(0x2D & (lfsr32 >> 16)) << 31 | (lfsr32 >> 1)
        return swap_endian_u32(lfsr32)

    @staticmethod
    def mfkey32_is_reader_has_key(
        uid: int, nt: int, nrEnc: int, arEnc: int, key: str
    ) -> bool:
        state = Crypto1()
        state.key = key
        state.lfsr48_u32(uid ^ nt, False)  # ks0
        state.lfsr48_u32(nrEnc, True)  # ks1
        ks2 = state.lfsr48_u32(0, False)  # ks2
        ar = arEnc ^ ks2
        return ar == Crypto1.prng_next(nt, 64)


# ---------------------------------------------------------------------------
# Hardnested nonce sum-property tracking (migrated from hardnested_utils.py)
# ---------------------------------------------------------------------------

hardnested_sums = [
    0,
    32,
    56,
    64,
    80,
    96,
    104,
    112,
    120,
    128,
    136,
    144,
    152,
    160,
    176,
    192,
    200,
    224,
    256,
]
hardnested_nonces_sum_map: list[bool] = []
hardnested_first_byte_num: int = 0
hardnested_first_byte_sum: int = 0


def evenparity32(n: int) -> int:
    """Compute even parity of a 32-bit integer (``nt_enc``)."""
    ret = 0
    for i in range(32):
        if (n & (1 << i)) != 0:
            ret += 1
    return ret % 2


def check_nonce_unique_sum(nt: int, par: int) -> None:
    """Record a unique first byte of ``nt_enc`` and accumulate its parity sum.

    Note: not thread-safe; call :func:`reset` before each acquisition run.
    """
    global hardnested_first_byte_sum, hardnested_first_byte_num
    first_byte = nt >> 24
    if not hardnested_nonces_sum_map[first_byte]:
        hardnested_first_byte_sum += evenparity32((nt & 0xFF000000) | (par & 0x08))
        hardnested_nonces_sum_map[first_byte] = True
        hardnested_first_byte_num += 1


def reset() -> None:
    """Reset the hardnested unique-first-byte tracking tables."""
    global hardnested_first_byte_sum, hardnested_first_byte_num, hardnested_nonces_sum_map
    hardnested_nonces_sum_map = [False] * 256
    hardnested_first_byte_sum = 0
    hardnested_first_byte_num = 0


# ---------------------------------------------------------------------------
# Nonce & parity helpers used by ChameleonCMD
# ---------------------------------------------------------------------------


def _swap_endian(x: int) -> int:
    x = ((x >> 8) & 0x00FF00FF) | ((x & 0x00FF00FF) << 8)
    x = (x >> 16) | (x << 16)
    return x & 0xFFFFFFFF


def prng_successor(x: int, n: int) -> int:
    """Advance the 16/32-bit Mifare Classic PRNG state ``x`` by ``n`` steps."""
    x = _swap_endian(x)
    while n > 0:
        x = (x >> 1) | ((((x >> 16) ^ (x >> 18) ^ (x >> 19) ^ (x >> 21)) & 0x1) << 31)
        x = x & 0xFFFFFFFF
        n -= 1
    return _swap_endian(x)


def reconstruct_full_nt(response_data: bytes, offset: int) -> int:
    """Reconstruct a full 32-bit Mifare nonce from a 2-byte compressed nonce."""
    nt = int.from_bytes(response_data[offset : offset + 2], byteorder="big")
    return (nt << 16) | prng_successor(nt, 16)


def parity_to_str(nt_par_err: int) -> str:
    """Format a 4-bit Mifare parity error nibble as a 4-character ``'0'/'1'`` string."""
    return "".join(
        [
            str((nt_par_err >> 3) & 1),
            str((nt_par_err >> 2) & 1),
            str((nt_par_err >> 1) & 1),
            str(nt_par_err & 1),
        ]
    )


def odd_parity_byte(value: int) -> int:
    """Return the odd parity bit (0 or 1) for an 8-bit unsigned integer."""
    assert 0 <= value <= 255
    for i in (4, 2, 1):
        value ^= value >> i
    return (value & 1) ^ 1


def expect_response(accepted_responses: Union[int, list[int]]) -> Callable[..., Any]:
    """Decorator validating that a :class:`Response` has an expected status code.

    On success, returns ``response.parsed``. Otherwise raises
    :class:`UnexpectedResponseError` with a human-readable :class:`Status` message.
    """
    if isinstance(accepted_responses, int):
        accepted_responses = [accepted_responses]

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(func)
        def error_throwing_func(*args: Any, **kwargs: Any) -> Any:
            ret = func(*args, **kwargs)
            if ret.status not in accepted_responses:
                try:
                    status_string = str(Status(ret.status))
                except ValueError:
                    status_string = (
                        f"Unexpected response and unknown status {ret.status}"
                    )
                raise UnexpectedResponseError(status_string)
            return ret.parsed

        return error_throwing_func

    return decorator
