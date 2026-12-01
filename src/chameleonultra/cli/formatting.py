"""Terminal color helpers and table/hexdump formatting utilities for the CLI."""

from __future__ import annotations

from collections.abc import Iterable
from typing import TypeVar

import colorama

_T = TypeVar("_T")

CR = colorama.Fore.RED
CG = colorama.Fore.GREEN
CB = colorama.Fore.BLUE
CC = colorama.Fore.CYAN
CY = colorama.Fore.YELLOW
CM = colorama.Fore.MAGENTA
C0 = colorama.Style.RESET_ALL


def color_string(*args: tuple[str, str]) -> str:
    """Concatenate `(color, text)` pairs and append a reset sequence."""
    result = [f"{arg[0]}{arg[1]}" for arg in args]
    result.append(C0)
    return "".join(result)


def print_mem_dump(bindata: bytes, blocksize: int, blocks_per_sector: int = 4) -> None:
    """Pretty-print a sector/block hex + ASCII memory dump."""
    hexadecimal_len = blocksize * 3 + 1
    ascii_len = blocksize + 1
    print(f"[=] ----+-----+{hexadecimal_len * '-'}+{ascii_len * '-'}")
    print(f"[=] sec | blk | data{(hexadecimal_len - 5) * ' '}| ascii")
    print(f"[=] ----+-----+{hexadecimal_len * '-'}+{ascii_len * '-'}")

    blocks = [bindata[i : i + blocksize] for i in range(0, len(bindata), blocksize)]
    for blk_index, b in enumerate(blocks):
        sec_index = blk_index // blocks_per_sector
        if sec_index > 31:
            blocks_per_sector = 16
        sec_str = f"{sec_index:2}" if blk_index % blocks_per_sector == 0 else "  "
        hexstr = " ".join(b.hex()[i : i + 2] for i in range(0, len(b.hex()), 2))
        asciistr = "".join(
            chr(byte) if 31 < byte < 127 else "." for byte in b
        )
        print(f"[=]  {sec_str} | {blk_index:3} | {hexstr.upper()} | {asciistr} ")


def print_key_table(key_map: dict[str, dict[int, str]]) -> None:
    """Pretty-print recovered Mifare Classic sector A/B key table."""
    key_width = max(
        max(len(k) for k in key_map["A"].values()),
        max(len(k) for k in key_map["B"].values()),
        len("key A"),
        len("key B"),
    )
    header_line = f"[=] {'-' * 5}+{'-' * (key_width + 2)}+{'-' * (key_width + 2)}"
    print(header_line)
    print(f"[=]  sec | key A{' ' * (key_width - 5)} | key B{' ' * (key_width - 5)}")
    print(header_line)
    for sec, (a, b) in enumerate(zip(key_map["A"].values(), key_map["B"].values())):
        print(f"[=]  {sec:02d}  | {a:{key_width}} | {b:{key_width}}")
    print(header_line)


def tqdm_if_exists(iterator: Iterable[_T]) -> Iterable[_T]:
    """Wrap `iterator` in `tqdm` if installed, otherwise return it unchanged."""
    try:
        import tqdm

        return tqdm.tqdm(iterator)
    except ImportError:
        return iterator
