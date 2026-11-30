"""CLI command module: ``hf_14a``."""

from __future__ import annotations

import argparse
import re
from enum import Enum


from chameleonultra.cli.formatting import (
    C0,
    CB,
    CC,
    CG,
    CR,
    CY,
    color_string,
)
from chameleonultra.cli.parser import ArgumentParserNoExit
from chameleonultra.cli.registry import (
    hf_14a,
)
from chameleonultra.protocol import (
    Crypto1,
    MifareClassicPrngType,
    Status,
)
from chameleonultra.protocol.crypto import odd_parity_byte
from chameleonultra.tools.runner import (
    _TOOL_BLOCKED,
    _TOOL_MISSING,
    _TOOL_NO_KEY,
    _run_mfkey32v2_sniff,
    _run_mfkey64,
)
from chameleonultra.cli.commands.base import BaseCLIUnit, DeviceRequiredUnit, ReaderRequiredUnit

type_id_SAK_dict = {
    0x00: "MIFARE Ultralight Classic/C/EV1/Nano | NTAG 2xx",
    0x08: "MIFARE Classic 1K | Plus SE 1K | Plug S 2K | Plus X 2K",
    0x09: "MIFARE Mini 0.3k",
    0x10: "MIFARE Plus 2K",
    0x11: "MIFARE Plus 4K",
    0x18: "MIFARE Classic 4K | Plus S 4K | Plus X 4K",
    0x19: "MIFARE Classic 2K",
    0x20: "MIFARE Plus EV1/EV2 | DESFire EV1/EV2/EV3 | DESFire Light | NTAG 4xx | "
    "MIFARE Plus S 2/4K | MIFARE Plus X 2/4K | MIFARE Plus SE 1K | SEOS",
    0x28: "SmartMX with MIFARE Classic 1K",
    0x38: "SmartMX with MIFARE Classic 4K",
}


@hf_14a.command("config")
class HF14AConfig(DeviceRequiredUnit):
    class Config(Enum):
        def __new__(cls, value, desc):
            obj = object.__new__(cls)
            obj._value_ = value
            obj.desc = desc
            return obj

        @classmethod
        def choices(cls):
            return [elem.name for elem in cls]

        @classmethod
        def format(cls, index):
            item = cls(index)
            color = CG if index == 0 else CR
            return f" - {cls.__name__.upper()} override: {color_string((color, item.name))} ( {item.desc} )"

        @classmethod
        def help(cls):
            return " / ".join([f"{elem.desc}" for elem in cls])

    class Bcc(Config):
        std = (0, "follow standard")
        fix = (1, "fix bad BCC")
        ignore = (2, "ignore bad BCC, always use card BCC")

    class Cl2(Config):
        std = (0, "follow standard")
        force = (1, "always do CL2")
        skip = (2, "always skip CL2")

    class Cl3(Config):
        std = (0, "follow standard")
        force = (1, "always do CL3")
        skip = (2, "always skip CL3")

    class Rats(Config):
        std = (0, "follow standard")
        force = (1, "always do RATS")
        skip = (2, "always skip RATS")

    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Configure 14a settings (use with caution)"
        parser.add_argument(
            "--std",
            action="store_true",
            help="Reset default configuration (follow standard)",
        )
        parser.add_argument(
            "--bcc", type=str, choices=self.Bcc.choices(), help=self.Bcc.help()
        )
        parser.add_argument(
            "--cl2", type=str, choices=self.Cl2.choices(), help=self.Cl2.help()
        )
        parser.add_argument(
            "--cl3", type=str, choices=self.Cl3.choices(), help=self.Cl3.help()
        )
        parser.add_argument(
            "--rats", type=str, choices=self.Rats.choices(), help=self.Rats.help()
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        change_requested = False
        if args.std:
            config = {"bcc": 0, "cl2": 0, "cl3": 0, "rats": 0}
            change_requested = True
        else:
            config = self.cmd.hf14a_get_config()
        if args.bcc:
            config["bcc"] = self.Bcc[args.bcc].value
            change_requested = True
        if args.cl2:
            config["cl2"] = self.Cl2[args.cl2].value
            change_requested = True
        if args.cl3:
            config["cl3"] = self.Cl3[args.cl3].value
            change_requested = True
        if args.rats:
            config["rats"] = self.Rats[args.rats].value
            change_requested = True
        if change_requested:
            self.cmd.hf14a_set_config(config)
            config = self.cmd.hf14a_get_config()
        print("HF 14a config")
        print(self.Bcc.format(config["bcc"]))
        print(self.Cl2.format(config["cl2"]))
        print(self.Cl3.format(config["cl3"]))
        print(self.Rats.format(config["rats"]))


@hf_14a.command("scan")
class HF14AScan(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Scan 14a tag, and print basic information"
        return parser

    def check_mf1_nt(self):
        # detect mf1 support
        if self.cmd.mf1_detect_support():
            # detect prng
            print("- Mifare Classic technology")
            prng_type = self.cmd.mf1_detect_prng()
            print(f"  # Prng: {MifareClassicPrngType(prng_type)}")

    def sak_info(self, data_tag):
        # detect the technology in use based on SAK
        int_sak = data_tag["sak"][0]
        if int_sak in type_id_SAK_dict:
            print(f"- Guessed type(s) from SAK: {type_id_SAK_dict[int_sak]}")

    def scan(self, deep=False):
        resp = self.cmd.hf14a_scan()
        if resp is not None:
            for data_tag in resp:
                print(f"- UID  : {data_tag['uid'].hex().upper()}")
                print(
                    f"- ATQA : {data_tag['atqa'].hex().upper()} "
                    f"(0x{int.from_bytes(data_tag['atqa'], byteorder='little'):04x})"
                )
                print(f"- SAK  : {data_tag['sak'].hex().upper()}")
                if len(data_tag["ats"]) > 0:
                    print(f"- ATS  : {data_tag['ats'].hex().upper()}")
                if deep:
                    self.sak_info(data_tag)
                    # TODO: following checks cannot be done yet if multiple cards are present
                    if len(resp) == 1:
                        self.check_mf1_nt()
                        # TODO: check for ATS support on 14A3 tags
                    else:
                        print("Multiple tags detected, skipping deep tests...")
        else:
            print("ISO14443-A Tag no found")

    def on_exec(self, args: argparse.Namespace):
        self.scan()


@hf_14a.command("info")
class HF14AInfo(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Scan 14a tag, and print detail information"
        return parser

    def on_exec(self, args: argparse.Namespace):
        scan = HF14AScan()
        scan.device_com = self.device_com
        scan.scan(deep=True)


@hf_14a.command("raw")
class HF14ARaw(ReaderRequiredUnit):
    def bool_to_bit(self, value):
        return 1 if value else 0

    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.formatter_class = argparse.RawDescriptionHelpFormatter
        parser.description = "Send raw command"
        parser.add_argument(
            "-a",
            "--activate-rf",
            help="Active signal field ON without select",
            action="store_true",
            default=False,
        )
        parser.add_argument(
            "-s",
            "--select-tag",
            help="Active signal field ON with select",
            action="store_true",
            default=False,
        )
        # TODO: parser.add_argument('-3', '--type3-select-tag',
        #           help="Active signal field ON with ISO14443-3 select (no RATS)", action='store_true', default=False,)
        parser.add_argument(
            "-d", "--data", type=str, metavar="<hex>", help="Data to be sent"
        )
        parser.add_argument(
            "-b",
            "--bits",
            type=int,
            metavar="<dec>",
            help="Number of bits to send. Useful for send partial byte",
        )
        parser.add_argument(
            "-c",
            "--crc",
            help="Calculate and append CRC",
            action="store_true",
            default=False,
        )
        parser.add_argument(
            "-r",
            "--no-response",
            help="Do not read response",
            action="store_true",
            default=False,
        )
        parser.add_argument(
            "-cc",
            "--crc-clear",
            help="Verify and clear CRC of received data",
            action="store_true",
            default=False,
        )
        parser.add_argument(
            "-k",
            "--keep-rf",
            help="Keep signal field ON after receive",
            action="store_true",
            default=False,
        )
        parser.add_argument(
            "-t",
            "--timeout",
            type=int,
            metavar="<dec>",
            help="Timeout in ms",
            default=100,
        )
        parser.epilog = """
examples/notes:
  hf 14a raw -b 7 -d 40 -k
  hf 14a raw -d 43 -k
  hf 14a raw -d 3000 -c
  hf 14a raw -sc -d 6000
"""
        return parser

    def on_exec(self, args: argparse.Namespace):
        options = {
            "activate_rf_field": self.bool_to_bit(args.activate_rf),
            "wait_response": self.bool_to_bit(not args.no_response),
            "append_crc": self.bool_to_bit(args.crc),
            "auto_select": self.bool_to_bit(args.select_tag),
            "keep_rf_field": self.bool_to_bit(args.keep_rf),
            "check_response_crc": self.bool_to_bit(args.crc_clear),
            # 'auto_type3_select': self.bool_to_bit(args.type3-select-tag),
        }
        data: str = args.data
        if data is not None:
            data = data.replace(" ", "")
            if re.match(r"^[0-9a-fA-F]+$", data):
                if len(data) % 2 != 0:
                    print(
                        f" [!] {color_string((CR, 'The length of the data must be an integer multiple of 2.'))}"
                    )
                    return
                else:
                    data_bytes = bytes.fromhex(data)
            else:
                print(f" [!] {color_string((CR, 'The data must be a HEX string'))}")
                return
        else:
            data_bytes = []
        if args.bits is not None and args.crc:
            print(
                f" [!] {color_string((CR, '--bits and --crc are mutually exclusive'))}"
            )
            return

        # Exec 14a raw cmd.
        resp = self.cmd.hf14a_raw(options, args.timeout, data_bytes, args.bits)
        if len(resp) > 0:
            print(
                # print head
                " - "
                +
                # print data
                " ".join([hex(byte).replace("0x", "").rjust(2, "0") for byte in resp])
            )
        else:
            print(f" [*] {color_string((CY, 'No response'))}")


@hf_14a.command("sniff")
class HF14ASniff(BaseCLIUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Capture ISO14443A reader frames while CU acts as a tag. "
            "Place CU near a reader — all commands the reader sends are logged. "
            "Useful for understanding what a reader expects before configuring emulation."
        )
        parser.add_argument(
            "--timeout",
            type=int,
            default=5000,
            metavar="MS",
            help="Listen duration in milliseconds (default: 5000, max: 30000, firmware blocks for full duration)",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        timeout = max(1, min(30000, args.timeout))
        print(f" Listening for reader frames for {timeout}ms...")
        print(" Place CU near a reader now.")
        print()

        try:
            resp = self.cmd.hf14a_sniff(timeout_ms=timeout)
        except Exception as e:
            if "CMDInvalid" in type(e).__name__ or "2020" in str(e):
                print(
                    f"{CR}Command not supported — reflash firmware to enable hf 14a sniff{C0}"
                )
            else:
                print(f"{CR}{e}{C0}")
            return

        if resp.status not in (Status.HF_TAG_OK, Status.SUCCESS):
            cb_count = 0
            if resp.data and len(resp.data) >= 2:
                cb_count = (resp.data[0] << 8) | resp.data[1]
            if cb_count > 0:
                print(
                    f"{CY} Callback fired {cb_count}x but no valid frames buffered{C0}"
                )
            else:
                print(" No frames captured — no reader detected")
            return

        # Parse packed frame buffer: [2 bytes bits BE][N bytes data] ...
        # Bit 15 of szBits: 0 = reader→card, 1 = card→reader (new firmware).
        # Old firmware always sends bit15=0; parser is backward compatible.
        buf = bytes(resp.data)
        frames = []  # (szBits, data, is_tx, parity)
        i = 0
        while i + 2 <= len(buf):
            hdr = (buf[i] << 8) | buf[i + 1]
            i += 2
            is_tx = bool(hdr & 0x8000)
            szBits = hdr & 0x7FFF
            if szBits == 0:
                break
            szBytes = (szBits + 7) // 8
            if i + szBytes > len(buf):
                break
            raw = buf[i : i + szBytes]
            i += szBytes

            # parity array: parity for each byte of data array
            parity_bits = []

            # ISO14443-A frames include one parity bit per byte.
            # Short frames (< 8 bits, e.g. REQA=7 bits) have no parity.
            # All other frames: szBits = data_bytes * 9, strip every 9th bit.
            if szBits >= 8 and szBits % 9 == 0:
                n_bytes = szBits // 9
                all_bits = []
                for byte in raw:
                    for b in range(8):
                        all_bits.append((byte >> b) & 1)
                stripped = []
                for nb in range(n_bytes):
                    val = 0
                    for b in range(8):
                        val |= all_bits[nb * 9 + b] << b
                    stripped.append(val)
                    parity_bits.append(all_bits[nb * 9 + 8])
                data = bytes(stripped)
                szBits = n_bytes * 8
            else:
                data = raw

            frames.append((szBits, data, is_tx, parity_bits))

        if not frames:
            print(f"{CR}No frames decoded{C0}")
            return

        rx_count = sum(1 for _, _, tx, _ in frames if not tx)
        tx_count = sum(1 for _, _, tx, _ in frames if tx)
        if tx_count > 0:
            print(
                f" Captured : {CG}{len(frames)}{C0} frame(s)  "
                f"({CY}{rx_count}{C0} reader→card  {CG}{tx_count}{C0} card→reader)"
            )
        else:
            print(
                f" Captured : {CG}{len(frames)}{C0} frame(s)  "
                f"{CY}(reader→card only — reflash for both directions){C0}"
            )
        print()
        print(f"  {'#':>3}  {'dir':<3}  {'bits':>4}  {'hex data':<42}  decoded")
        print(f"  {'---':>3}  {'---':<3}  {'----':>4}  {'-' * 42}  {'-' * 35}")
        # Context for MIFARE Classic authentication decoding (NT / NR||AR)
        expect_nt = False
        expect_nr_ar = False
        last_auth_keytype = None
        last_auth_block = None

        for n, (szBits, data, is_tx, parity_bits) in enumerate(frames):
            if len(data) == len(parity_bits):
                hex_str = " ".join(
                    f"{b:02x}{'!' if odd_parity_byte(b) != p else ' '}"
                    for (b, p) in zip(data, parity_bits)
                )
            else:
                hex_str = " ".join(f"{b:02x}" for b in data)

            # is_tx==True means CU transmitted (card -> reader).
            # is_tx==False means reader -> card.
            decoded_ctx = None
            col_ctx = None

            # Reader -> card: AUTH command (0x60/0x61 + block + CRC-A)
            if (
                (not is_tx)
                and szBits == 32
                and len(data) == 4
                and data[0] in (0x60, 0x61)
            ):
                last_auth_keytype = "A" if data[0] == 0x60 else "B"
                last_auth_block = data[1]
                expect_nt = True
                expect_nr_ar = False
                decoded_ctx = f"MIFARE Classic AUTH Key{last_auth_keytype} block=0x{last_auth_block:02X} ({last_auth_block})"
                col_ctx = CG

            # Card -> reader: NT (32-bit) immediately after AUTH
            elif is_tx and expect_nt and szBits == 32 and len(data) == 4:
                nt = data.hex()
                decoded_ctx = f"AUTH: NT (card nonce) = {nt}"
                col_ctx = CG
                expect_nt = False
                expect_nr_ar = True

            # Reader -> card: NR||AR (64-bit) immediately after NT (encrypted)
            elif (not is_tx) and expect_nr_ar and szBits == 64 and len(data) == 8:
                nr = data[:4].hex()
                ar = data[4:].hex()
                decoded_ctx = f"AUTH continuation: NR||AR (enc)  NR={nr}  AR={ar}"
                col_ctx = CG
                expect_nr_ar = False

            # Fallback to generic frame decoder
            decoded, col = _decode_14a_frame_col(data, szBits)
            if decoded_ctx is not None:
                decoded, col = decoded_ctx, col_ctx

            dir_str = f"{CG}<<<{C0}" if is_tx else f"{CY}>>>{C0}"
            print(
                f"  {CY}{n + 1:>3}{C0}  {dir_str}  {szBits:>4}  {hex_str:<42}  {col}{decoded}{C0}"
            )

        # Summary block (pass only reader→card frames for protocol decode)
        print()
        _print_14a_sniff_summary(
            [(szBits, data, is_tx) for (szBits, data, is_tx, parity) in frames]
        )  # full frames needed for nonce extraction


@hf_14a.command("auth-trace")
class HF14AAuthTrace(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.formatter_class = argparse.RawDescriptionHelpFormatter
        parser.description = (
            "Run a full reader-side ISO14443A + MIFARE Classic Crypto1 auth "
            "against a real card and print every wire frame: REQA → ATQA → "
            "anticoll/SELECT → SAK → (RATS/ATS) → AUTH(0x60/0x61) → NT → "
            "NR||AR (enc) → AT (enc), with host-side Crypto1 decryption of "
            "the auth sub-frames for verification."
        )
        parser.add_argument(
            "--blk",
            "--block",
            type=int,
            required=True,
            metavar="<dec>",
            help="Target block number",
        )
        keytype_group = parser.add_mutually_exclusive_group()
        keytype_group.add_argument(
            "-a", "-A", action="store_true", help="Use Key A (default)"
        )
        keytype_group.add_argument("-b", "-B", action="store_true", help="Use Key B")
        parser.add_argument(
            "-k",
            "--key",
            type=str,
            required=True,
            metavar="<hex>",
            help="6-byte sector key (12 hex chars)",
        )
        parser.add_argument(
            "-t",
            "--timeout",
            type=int,
            default=5000,
            metavar="<ms>",
            help="Tag-presence polling timeout in ms (1-30000, default 5000)",
        )
        parser.epilog = """
examples:
  hf 14a auth-trace --blk 0 -k FFFFFFFFFFFF
  hf 14a auth-trace --blk 4 -b -k A0A1A2A3A4A5
  hf 14a auth-trace --blk 0 -k FFFFFFFFFFFF -t 10000   # wait up to 10s for tag
"""
        return parser

    def on_exec(self, args: argparse.Namespace):
        # Validate key
        key_hex = args.key.replace(" ", "")
        if not re.match(r"^[0-9a-fA-F]{12}$", key_hex):
            print(f" [!] {color_string((CR, 'Key must be exactly 12 hex characters'))}")
            return
        key_bytes = bytes.fromhex(key_hex)
        key_type = 0x61 if args.b else 0x60
        block = args.blk
        timeout_ms = max(1, min(30000, int(args.timeout)))

        print(
            f" Running auth trace: block={block} keyType={'B' if args.b else 'A'} key={key_hex.upper()}"
        )
        print(
            f" Waiting up to {timeout_ms} ms for a MIFARE Classic card... "
            f"({CY}place CU on a card now{C0})"
        )
        print()

        try:
            resp = self.cmd.hf14a_auth_trace(
                block, key_type, key_bytes, timeout_ms=timeout_ms
            )
        except Exception as e:
            if "CMDInvalid" in type(e).__name__ or "2017" in str(e):
                print(
                    f"{CR}Command not supported — reflash firmware to enable hf 14a auth-trace{C0}"
                )
            else:
                print(f"{CR}{e}{C0}")
            return

        # Status legend:
        #   HF_TAG_OK   — auth succeeded, full trace
        #   HF_TAG_NO   — no card / scan failed
        #   MF_ERR_AUTH — auth failed (wrong key / wrong block), partial trace returned
        #   HF_ERR_STAT — no NT received, partial trace returned
        if resp.status == Status.HF_TAG_NO:
            print(f"{CR} No 14443A tag in field — auth aborted{C0}")
            return

        if not resp.data:
            print(f"{CR} No frames returned (status={Status(resp.status).name}){C0}")
            return

        # Parse packed frame buffer — same format as hf 14a sniff.
        # [bits_be16][data...]; bit15 of bits = direction (1 = card→reader).
        buf = bytes(resp.data)
        frames = []  # (szBits, data, is_tx)
        i = 0
        while i + 2 <= len(buf):
            hdr = (buf[i] << 8) | buf[i + 1]
            i += 2
            is_tx = bool(hdr & 0x8000)
            szBits = hdr & 0x7FFF
            if szBits == 0:
                break
            szBytes = (szBits + 7) // 8
            if i + szBytes > len(buf):
                break
            raw = buf[i : i + szBytes]
            i += szBytes
            # Auth-trace stores parity-stripped data (firmware byte/bits
            # transfer primitives strip parity automatically), so szBits is
            # always a multiple of 8 — no unwrap needed.
            frames.append((szBits, raw, is_tx))

        if not frames:
            print(f"{CR}No frames decoded{C0}")
            return

        # Header
        rx_count = sum(1 for _, _, tx in frames if not tx)
        tx_count = sum(1 for _, _, tx in frames if tx)
        status_label = {
            Status.HF_TAG_OK: f"{CG}auth OK{C0}",
            Status.MF_ERR_AUTH: f"{CR}auth FAILED{C0}",
            Status.HF_ERR_STAT: f"{CR}no NT received{C0}",
        }.get(Status(resp.status), f"{CY}status={Status(resp.status).name}{C0}")
        print(
            f" Captured : {CG}{len(frames)}{C0} frame(s)  "
            f"({CY}{rx_count}{C0} reader→card  {CG}{tx_count}{C0} card→reader)  "
            f"{status_label}"
        )
        print()
        print(f"  {'#':>3}  {'dir':<3}  {'bits':>4}  {'hex data':<42}  decoded")
        print(f"  {'---':>3}  {'---':<3}  {'----':>4}  {'-' * 42}  {'-' * 35}")

        # Auth-state tracker — annotate AUTH cmd, NT, NR||AR, AT specifically.
        auth_state = "idle"  # idle → cmd_seen → nt_seen → nr_ar_seen → done
        last_auth_keytype = None
        last_auth_block = None
        nt_int = None
        nr_ar_enc = None
        at_enc = None
        uid_bytes = b""

        for n, (szBits, data, is_tx) in enumerate(frames):
            hex_str = " ".join(f"{b:02x}" for b in data)
            decoded_ctx = None
            col_ctx = None

            # Capture UID from the first anticoll RX (CL1 response): 5 bytes.
            # If first byte is 0x88 it's a cascading 7-byte UID — second segment
            # gives bytes 3..6. For 4-byte UID, all four bytes are here.
            if is_tx and szBits == 40 and len(data) == 5 and not uid_bytes:
                if data[0] == 0x88:
                    uid_bytes = data[1:4]  # CT|UID0|UID1|UID2|BCC
                else:
                    uid_bytes = data[0:4]
            elif is_tx and szBits == 40 and len(data) == 5 and len(uid_bytes) == 3:
                uid_bytes = uid_bytes + data[0:4]  # 7-byte UID complete

            # AUTH cmd: 0x60/0x61 + block + 2 CRC bytes, reader→card, 32 bits
            if (
                (not is_tx)
                and szBits == 32
                and len(data) == 4
                and data[0] in (0x60, 0x61)
            ):
                last_auth_keytype = "A" if data[0] == 0x60 else "B"
                last_auth_block = data[1]
                auth_state = "cmd_seen"
                decoded_ctx = f"AUTH Key{last_auth_keytype} block=0x{last_auth_block:02X} ({last_auth_block}) +CRC"
                col_ctx = CG

            # NT: 4 bytes, card→reader, immediately after AUTH cmd
            elif is_tx and auth_state == "cmd_seen" and szBits == 32 and len(data) == 4:
                nt_int = int.from_bytes(data, "big")
                auth_state = "nt_seen"
                decoded_ctx = f"NT (card nonce, plaintext) = {data.hex().upper()}"
                col_ctx = CG

            # NR||AR encrypted: 8 bytes, reader→card, after NT
            elif (
                (not is_tx)
                and auth_state == "nt_seen"
                and szBits == 64
                and len(data) == 8
            ):
                nr_ar_enc = bytes(data)
                auth_state = "nr_ar_seen"
                decoded_ctx = f"NR||AR (enc)  NR={data[:4].hex().upper()}  AR={data[4:].hex().upper()}"
                col_ctx = CG

            # AT encrypted: 4 bytes, card→reader, after NR||AR
            elif (
                is_tx and auth_state == "nr_ar_seen" and szBits == 32 and len(data) == 4
            ):
                at_enc = bytes(data)
                auth_state = "done"
                decoded_ctx = f"AT (enc) = {data.hex().upper()}"
                col_ctx = CG

            decoded, col = _decode_14a_frame_col(data, szBits)
            if decoded_ctx is not None:
                decoded, col = decoded_ctx, col_ctx

            dir_str = f"{CG}<<<{C0}" if is_tx else f"{CY}>>>{C0}"
            print(
                f"  {CY}{n + 1:>3}{C0}  {dir_str}  {szBits:>4}  {hex_str:<42}  {col}{decoded}{C0}"
            )

        # Crypto1 verification block — if we have NT + NR||AR, decrypt AR/AT
        # and confirm they match prng_successor(NT, 32) / prng_successor(NT, 64).
        print()
        if nt_int is not None and nr_ar_enc is not None and len(uid_bytes) >= 4:
            uid32 = int.from_bytes(uid_bytes[-4:], "big")  # last 4 bytes for cascade≥2
            print(f" {CC}Crypto1 analysis:{C0}")
            print(f"   UID (low 4 bytes) : {uid_bytes[-4:].hex().upper()}")
            print(f"   NT (plaintext)    : {nt_int:08X}")
            print(
                f"   NR (fixed in fw)  : 12345678  (encrypted on wire: {nr_ar_enc[:4].hex().upper()})"
            )
            ar_expected = Crypto1.prng_next(nt_int, 64)
            at_expected = Crypto1.prng_next(nt_int, 96)
            if at_enc is not None:
                # Re-run Crypto1 forward to recover ks2 (AR keystream) and ks3 (AT keystream).
                state = Crypto1()
                state.key = key_hex
                state.lfsr48_u32(uid32 ^ nt_int, False)  # ks0
                state.lfsr48_u32(int.from_bytes(nr_ar_enc[:4], "big"), True)  # ks1
                ks_ar = state.lfsr48_u32(0, False)  # ks2 (AR keystream)
                ks_at = state.lfsr48_u32(0, False)  # ks3 (AT keystream)
                ar_int = int.from_bytes(nr_ar_enc[4:], "big")
                ar_decoded = ar_int ^ ks_ar
                ar_ok = ar_decoded == ar_expected
                ar_colour = CG if ar_ok else CR
                ar_mark = "✓" if ar_ok else "✗"
                print(
                    f"   AR expected       : {ar_expected:08X}  = prng_successor(NT, 64)"
                )
                print(f"   AR (encrypted)    : {nr_ar_enc[4:].hex().upper()}")
                print(
                    f"   AR decrypted      : {ar_colour}{ar_decoded:08X}{C0}  {ar_colour}{ar_mark} "
                    f"{'MATCH' if ar_ok else 'MISMATCH — wrong key or replay'}{C0}"
                )
                at_int = int.from_bytes(at_enc, "big")
                at_decoded = at_int ^ ks_at
                ok = at_decoded == at_expected
                colour = CG if ok else CR
                mark = "✓" if ok else "✗"
                print(
                    f"   AT expected       : {at_expected:08X}  = prng_successor(NT, 96)"
                )
                print(f"   AT (encrypted)    : {at_enc.hex().upper()}")
                print(
                    f"   AT decrypted      : {colour}{at_decoded:08X}{C0}  {colour}{mark} "
                    f"{'MATCH — auth verified' if ok else 'MISMATCH — wrong key or replay'}{C0}"
                )
                # Cross-check against mfkey32 prediction too.
                nr_enc_int = int.from_bytes(nr_ar_enc[:4], "big")
                ar_enc_int = int.from_bytes(nr_ar_enc[4:], "big")
                key_match = Crypto1.mfkey32_is_reader_has_key(
                    uid32, nt_int, nr_enc_int, ar_enc_int, key_hex
                )
                if key_match:
                    print(
                        f"   mfkey32 forward   : {CG}key {key_hex.upper()} verified against NT/NR/AR{C0}"
                    )
            else:
                print(f"   {CR}AT not received — auth was rejected by the card{C0}")
        elif nt_int is not None:
            print(
                f" {CY}Auth aborted before NR||AR — NT={nt_int:08X}, no further analysis{C0}"
            )


def _decode_sw(sw1: int, sw2: int) -> str:
    """Decode an ISO 7816-4 status word pair."""
    exact = {
        0x9000: "OK",
        0x6100: "Response bytes available",
        0x6283: "File deactivated",
        0x6300: "Auth failed",
        0x6400: "No changes",
        0x6581: "Memory failure",
        0x6700: "Wrong length",
        0x6881: "Logical channel not supported",
        0x6882: "Secure messaging not supported",
        0x6900: "Command not allowed",
        0x6981: "Command incompatible with file structure",
        0x6982: "Security status not satisfied",
        0x6983: "Auth method blocked",
        0x6984: "Referenced data invalidated",
        0x6985: "Conditions of use not satisfied",
        0x6986: "Command not allowed — no EF selected",
        0x6A00: "Wrong parameters P1-P2",
        0x6A80: "Incorrect data in command",
        0x6A81: "Function not supported",
        0x6A82: "File not found",
        0x6A83: "Record not found",
        0x6A84: "Not enough memory",
        0x6A85: "Lc inconsistent with TLV",
        0x6A86: "Incorrect parameters P1-P2",
        0x6A87: "Lc inconsistent with P1-P2",
        0x6A88: "Referenced data not found",
        0x6B00: "Wrong parameters P1-P2",
        0x6D00: "Instruction not supported",
        0x6E00: "Class not supported",
        0x6F00: "Unknown error",
    }
    key = (sw1 << 8) | sw2
    if key in exact:
        return exact[key]
    if sw1 == 0x61:
        return f"Response bytes available: {sw2}"
    if sw1 == 0x62:
        return f"Warning — no info change: {sw2:02X}"
    if sw1 == 0x63:
        return f"Warning — state changed: {sw2:02X}"
    if sw1 == 0x6C:
        return f"Wrong Le — use {sw2}"
    if sw1 == 0x90:
        return "OK"
    if sw1 == 0x91:
        return "Proprietary OK"
    return ""


def _decode_14a_frame_col(data: bytes, szBits: int):
    """Return (description, colour) for a 14A frame."""
    if not data:
        return "", C0
    b0 = data[0]

    # ---------------------------------------------------------------------
    # ISO14443-A "reply" frames that often show as "unknown" in hf 14a sniff
    # because the sniffer doesn't know if a frame is reader->card or card->reader.
    # We infer by payload length/bits and known structures.
    # ---------------------------------------------------------------------
    # ATQA: Answer To Request (Type A) - 2 bytes / 16 bits (tag -> reader).
    # Transmitted LSB first. Common MIFARE Classic ATQA is 0x0004 => '04 00'.
    # Be conservative: avoid mislabeling common commands like 0x93 0x20 (ANTICOLL).
    if szBits == 16 and len(data) == 2:
        not_atqa_prefixes = {
            0x93,
            0x95,
            0x97,  # ANTICOLL / SELECT cascade levels
            0x50,  # HLTA
            0x60,
            0x61,  # MIFARE Classic AUTH
            0x30,  # READ
            0xA0,
            0xA2,  # WRITE variants
            0xE0,  # RATS
        }
        if data[0] not in not_atqa_prefixes:
            atqa = data[0] | (data[1] << 8)  # LSB first in air
            return f"ATQA (Answer To Request, Type A) = 0x{atqa:04X}", CG

    # SAK: Select Acknowledge — 1 byte on air, but the trace may include the
    # 2-byte CRC-A appended, giving 3 bytes / 24 bits total.
    if (szBits == 8 and len(data) == 1) or (szBits == 24 and len(data) == 3):
        sak = data[0]
        # Reuse existing NXP SAK classification table if present
        # (type_id_SAK_dict is defined near top of file).
        try:
            sak_type = type_id_SAK_dict.get(sak, "")
        except Exception:
            sak_type = ""
        if sak_type:
            return f"SAK (Select Acknowledge) = 0x{sak:02X}  [{sak_type}]", CG
        return f"SAK (Select Acknowledge) = 0x{sak:02X}", CG

    # Anticollision CL1 response: 4 UID bytes + BCC = 5 bytes / 40 bits.
    # BCC is XOR of UID bytes.
    if szBits == 40 and len(data) == 5:
        uid0, uid1, uid2, uid3, bcc = data
        calc = uid0 ^ uid1 ^ uid2 ^ uid3
        if calc == bcc:
            uid = bytes([uid0, uid1, uid2, uid3]).hex()
            return f"ANTICOLL CL1 response: UID={uid}  BCC=0x{bcc:02X} (OK)", CG
        # If BCC doesn't match, still label it as anticoll-like, but warn.
        uid = bytes(data[:4]).hex()
        return f"ANTICOLL-like: UID={uid}  BCC=0x{bcc:02X} (expected 0x{calc:02X})", CY

    # Short frames (7-bit)
    if szBits == 7:
        if b0 == 0x26:
            return "REQA", CG
        if b0 == 0x52:
            return "WUPA", CG
        return f"short(0x{b0:02x})", CC

    # Anti-collision / Select
    if b0 == 0x93:
        if len(data) > 1 and data[1] == 0x70:
            uid = " ".join(f"{b:02x}" for b in data[2:6]) if len(data) >= 6 else ""
            return f"SELECT CL1  UID={uid}", CB
        nvb = f"NVB={data[1]:02x}" if len(data) > 1 else ""
        return f"ANTICOLL CL1  {nvb}", CB
    if b0 == 0x95:
        if len(data) > 1 and data[1] == 0x70:
            uid = " ".join(f"{b:02x}" for b in data[2:6]) if len(data) >= 6 else ""
            return f"SELECT CL2  UID={uid}", CB
        nvb = f"NVB={data[1]:02x}" if len(data) > 1 else ""
        return f"ANTICOLL CL2  {nvb}", CB
    if b0 == 0x97:
        if len(data) > 1 and data[1] == 0x70:
            uid = " ".join(f"{b:02x}" for b in data[2:6]) if len(data) >= 6 else ""
            return f"SELECT CL3  UID={uid}", CB
        nvb = f"NVB={data[1]:02x}" if len(data) > 1 else ""
        return f"ANTICOLL CL3  {nvb}", CB

    # HALT (0x50 0x00 + CRC — b1 may vary after parity strip)
    if b0 == 0x50:
        return "HALT", CC

    # S-DESELECT (ISO14443-4 block)
    if b0 == 0xC2:
        return "S-DESELECT", CC

    # PPS
    if b0 == 0xD0:
        return f"PPS  PPS1={data[1]:02x}" if len(data) > 1 else "PPS", CC

    # RATS
    if b0 == 0xE0:
        fsdi = (data[1] >> 4) if len(data) > 1 else 0
        cid = (data[1] & 0xF) if len(data) > 1 else 0
        return f"RATS  FSDI={fsdi} CID={cid}", CC

    # MIFARE Classic commands
    if b0 == 0x60:
        return f"AUTH KeyA  block={data[1]}" if len(data) > 1 else "AUTH KeyA", CR
    if b0 == 0x61:
        return f"AUTH KeyB  block={data[1]}" if len(data) > 1 else "AUTH KeyB", CR
    # Encrypted nonce / auth response (follows AUTH, first byte varies)
    if szBits == 72:
        return "(encrypted nonce — auth challenge/response)", CC

    if b0 == 0x30:
        return f"READ  block={data[1]}" if len(data) > 1 else "READ", CC
    if b0 == 0xA0:
        return f"WRITE block={data[1]}" if len(data) > 1 else "WRITE", CY
    if b0 == 0x40:
        return "MAGIC WUPC1", CY
    if b0 == 0x43:
        return "MAGIC WUPC2", CY
    if b0 == 0x41:
        return "MAGIC WIPE", CR

    # ISO 7816-4 APDUs
    if len(data) >= 2 and b0 in (0x00, 0x80, 0x90, 0xA0):
        cla, ins = data[0], data[1]
        p1 = data[2] if len(data) > 2 else 0
        p2 = data[3] if len(data) > 3 else 0
        # SELECT FILE / AID
        if cla == 0x00 and ins == 0xA4:
            if len(data) > 5:
                aid = " ".join(f"{b:02x}" for b in data[5 : 5 + data[4]])
                # Identify known AIDs
                aid_raw = bytes(data[5 : 5 + data[4]])
                name = _known_aid(aid_raw)
                label = f"SELECT AID  {aid.upper()}"
                if name:
                    label += f"  ({name})"
                return label, CY
            return "SELECT", CY
        # READ BINARY
        if cla == 0x00 and ins == 0xB0:
            return (
                f"READ BINARY  off={p1 << 8 | p2} len={data[4] if len(data) > 4 else 0}",
                CC,
            )
        # READ RECORD
        if cla == 0x00 and ins == 0xB2:
            sfi = p2 >> 3
            return f"READ RECORD  SFI={sfi} rec={p1}", CC
        # GET DATA
        if cla == 0x80 and ins == 0xCA:
            tag = (p1 << 8) | p2
            name = _known_bertag(tag)
            return f"GET DATA  {p1:02x}{p2:02x}" + (f"  ({name})" if name else ""), CC
        # GET PROCESSING OPTIONS
        if cla == 0x80 and ins == 0xA8:
            return "GPO  (Get Processing Options)", CY
        # GENERATE AC
        if cla == 0x80 and ins == 0xAE:
            actype = {0x00: "AAC", 0x40: "TC", 0x80: "ARQC"}.get(
                p1 & 0xC0, f"AC/{p1:02x}"
            )
            return f"GENERATE AC  requesting {actype}", CR
        # VERIFY
        if cla == 0x00 and ins == 0x20:
            return "VERIFY PIN", CY
        # INTERNAL AUTHENTICATE
        if cla == 0x00 and ins == 0x88:
            return "INTERNAL AUTH", CR
        # EXTERNAL AUTHENTICATE
        if cla == 0x00 and ins == 0x82:
            return "EXTERNAL AUTH", CR
        # MANAGE CHANNEL
        if cla == 0x00 and ins == 0x70:
            return "MANAGE CHANNEL", CC
        return f"APDU  CLA={cla:02x} INS={ins:02x} P1={p1:02x} P2={p2:02x}", CY

    # ISO 7816-4 status word — scan last 2 bytes (and last 4 if CRC present)
    sw_label = ""
    for sw_offset in (-2, -4):
        if len(data) >= abs(sw_offset):
            s1, s2 = data[sw_offset], data[sw_offset + 1]
            lbl = _decode_sw(s1, s2)
            if lbl:
                sw_label = f"SW {s1:02X} {s2:02X}  {lbl}"
                break
    if sw_label:
        return sw_label, CY

    # Unknown — show first byte
    return f"unknown (0x{b0:02x})", CC


def _known_aid(aid: bytes) -> str:
    table = {
        bytes.fromhex("a0000000031010"): "Visa Credit/Debit",
        bytes.fromhex("a0000000032010"): "Visa Electron",
        bytes.fromhex("a0000000033010"): "Visa Classic",
        bytes.fromhex("a0000000038010"): "Visa Plus",
        bytes.fromhex("a0000000041010"): "Mastercard",
        bytes.fromhex("a0000000043060"): "Maestro",
        bytes.fromhex("a000000025010801"): "AmEx",
        bytes.fromhex("a0000000181002"): "Mastercard Debit",
        bytes.fromhex("d2760000850101"): "NDEF (NFC Forum)",
        bytes.fromhex("d27600002545"): "NDEF Type 4",
        bytes.fromhex("315041592e5359532e4444463031"): "PPSE (2PAY.SYS.DDF01)",
    }
    return table.get(aid, "")


def _known_bertag(tag: int) -> str:
    table = {
        0x9F36: "ATC",
        0x9F13: "Last Online ATC",
        0x9F17: "PIN Try Counter",
        0x9F4F: "Log Format",
        0x9F4E: "Merchant Name",
    }
    return table.get(tag, "")


def _extract_sniff_nonces(frames):
    """
    Extract MIFARE Classic auth nonces from a complete frame list (reader + card).

    Walks frames looking for the 3-pass auth pattern:
      1. reader→card  AUTH (0x60/0x61 + block)         -- not is_tx
      2. card→reader  nt  (4 bytes, tag nonce)         -- is_tx
      3. reader→card  {nr}{ar}  (8 bytes)              -- not is_tx

    The current UID is tracked from SELECT (NVB=0x70) reader→card frames.

    Returns a list of dicts: { uid, block, key_type, nt, nr, ar }
    Paired nonces for the same (uid, block, key_type) appear consecutively.
    """
    nonces = []
    uid_hex = None

    for i, (szBits, data, is_tx) in enumerate(frames):
        if not data:
            continue

        # Track UID from completed SELECT (NVB=0x70), reader→card
        if (
            not is_tx
            and data[0] in (0x93, 0x95, 0x97)
            and len(data) >= 6
            and data[1] == 0x70
        ):
            # bytes [2:6] = UID0..UID3; skip cascade byte 0x88 for multi-level UIDs
            if not (data[0] == 0x93 and data[2] == 0x88):
                uid_hex = "".join(f"{b:02X}" for b in data[2:6])

        # AUTH command: reader→card, 0x60 (KeyA) or 0x61 (KeyB)
        if not is_tx and data[0] in (0x60, 0x61) and len(data) >= 2:
            key_type = "A" if data[0] == 0x60 else "B"
            block = data[1]

            # frame i+1: card→reader, exactly 4 bytes = nt (tag nonce)
            if i + 1 >= len(frames):
                continue
            _, d1, tx1 = frames[i + 1]
            if not tx1 or len(d1) != 4:
                continue
            nt_hex = "".join(f"{b:02X}" for b in d1)

            # frame i+2: reader→card, exactly 8 bytes = {nr} || {ar}
            if i + 2 >= len(frames):
                continue
            _, d2, tx2 = frames[i + 2]
            if tx2 or len(d2) != 8:
                continue
            nr_hex = "".join(f"{b:02X}" for b in d2[:4])
            ar_hex = "".join(f"{b:02X}" for b in d2[4:])

            nonces.append(
                {
                    "uid": uid_hex or "00000000",
                    "block": block,
                    "key_type": key_type,
                    "nt": nt_hex,
                    "nr": nr_hex,
                    "ar": ar_hex,
                }
            )

    return nonces


def _print_14a_sniff_summary(frames):
    """Print a decoded summary of the sniff session."""
    uid_cl1 = None
    uid_cl2 = None
    uid_cl3 = None
    aids = []
    auth_blocks = []  # (key_type, block)
    auth_seen = False
    arqc_seen = False
    tc_seen = False
    halted = False
    rats_seen = False
    atc_tag = None
    amount = None

    for szBits, data, is_tx in frames:
        if not data or is_tx:  # protocol decode uses reader→card frames only
            continue
        b0 = data[0]

        # Extract UID from anticoll frames (NVB != 70 = anticoll, NVB = 70 = select)
        # Anticoll frame with NVB=41 means we're requesting UID bytes
        # The *response* from the tag contains the UID — but we only see reader frames
        # So extract from SELECT (NVB=70) which contains the full UID
        if b0 in (0x93, 0x95, 0x97) and len(data) >= 5 and data[1] == 0x70:
            uid_bytes = bytes(data[2:6])
            if b0 == 0x93:
                if data[2] == 0x88:
                    uid_cl1 = None  # cascade tag, UID continues in CL2
                else:
                    uid_cl1 = uid_bytes
            elif b0 == 0x95:
                uid_cl2 = uid_bytes
            elif b0 == 0x97:
                uid_cl3 = uid_bytes

        # Extract partial UID from anticoll frames — the tag sends back UID bytes
        # We capture the reader's anticoll command which may contain partial UID
        # NVB high nibble = number of full bytes sent, low nibble = bits
        # NVB=41 means reader sent 4 bits, so tag should respond with rest
        # NVB=e1 (225) is unusual — may be tag response captured by NFCT

        # RATS
        if b0 == 0xE0:
            rats_seen = True

        # SELECT AID
        if b0 == 0x00 and len(data) > 5 and data[1] == 0xA4:
            aid = bytes(data[5 : 5 + data[4]])
            name = _known_aid(aid)
            entry = aid.hex().upper()
            if name:
                entry += f"  ({name})"
            if entry not in aids:
                aids.append(entry)

        # MIFARE Classic auth
        if b0 in (0x60, 0x61) and len(data) > 1:
            auth_seen = True
            key_type = "KeyA" if b0 == 0x60 else "KeyB"
            block = data[1]
            if (key_type, block) not in auth_blocks:
                auth_blocks.append((key_type, block))

        # GENERATE AC — check AC type
        if b0 == 0x80 and len(data) > 2 and data[1] == 0xAE:
            if (data[2] & 0xC0) == 0x80:
                arqc_seen = True
            if (data[2] & 0xC0) == 0x40:
                tc_seen = True

        # GET DATA — ATC
        if b0 == 0x80 and len(data) > 2 and data[1] == 0xCA:
            tag = (data[2] << 8) | data[3]
            atc_tag = _known_bertag(tag) or f"{data[2]:02x}{data[3]:02x}"

        # GPO — extract amount if PDOL present
        if b0 == 0x80 and len(data) > 4 and data[1] == 0xA8:
            # Amount is usually first 6 bytes of PDOL data at offset 4+
            if len(data) >= 11:
                amt_bytes = data[5:11]
                amt = int.from_bytes(amt_bytes, "big")
                if amt > 0:
                    amount = amt

        # HALT / DESELECT
        if b0 == 0x50 or b0 == 0xC2:
            halted = True

    # Build UID from cascade levels
    uid_bytes = None
    if uid_cl1 and uid_cl2:
        uid_bytes = uid_cl1 + uid_cl2
        if uid_cl3:
            uid_bytes = uid_bytes + uid_cl3
    elif uid_cl1:
        uid_bytes = uid_cl1

    # Do NOT attempt to extract UID from anticoll frames (81-bit NVB=e1):
    # those frames are the CU's own emulated tag responding, so the UID
    # would always be the active slot's UID — not useful information.
    # Only report UID when we see a completed SELECT (NVB=70).

    print(f" {'─' * 55}")
    if uid_bytes:
        uid_str = " ".join(f"{b:02X}" for b in uid_bytes)
        cascade = f"  ({len(uid_bytes)}-byte UID)" if uid_bytes else ""
        print(f" {CC}UID      :{C0} {CG}{uid_str}{cascade}{C0}")
    if rats_seen:
        print(f" {CC}Protocol :{C0} ISO14443-4 (RATS seen)")
    for aid in aids:
        print(f" {CC}AID      :{C0} {CY}{aid}{C0}")
    if amount is not None:
        major = amount // 100
        minor = amount % 100
        print(f" {CC}Amount   :{C0} {CG}{major}.{minor:02d}{C0}  (raw={amount})")
    if auth_blocks:
        for key_type, block in auth_blocks:
            print(
                f" {CC}Auth     :{C0} {CR}MIFARE Classic {key_type} block={block}{C0}"
            )
    elif auth_seen:
        print(f" {CC}Auth     :{C0} {CR}MIFARE Classic auth detected{C0}")
    if arqc_seen:
        print(f" {CC}Auth type:{C0} {CR}ARQC — online authorisation requested{C0}")
    if tc_seen:
        print(f" {CC}Auth type:{C0} {CG}TC — approved offline{C0}")
    if atc_tag:
        print(f" {CC}ATC      :{C0} tag {atc_tag}  (transaction counter)")
    if halted:
        print(f" {CC}End      :{C0} HALT / DESELECT")
    if not uid_bytes and not aids and not auth_seen and not rats_seen:
        print(
            f" {CC}Note     :{C0} anti-collision incomplete — no SELECT seen (reader could not complete exchange)"
        )

    # ── Nonce cracking ─────────────────────────────────────────────────────
    nonces = _extract_sniff_nonces(frames)
    if nonces:
        from collections import defaultdict

        groups = defaultdict(list)
        for n in nonces:
            groups[(n["uid"], n["block"], n["key_type"])].append(n)

        print()
        print(f" {'-' * 55}")
        total = sum(len(v) for v in groups.values())
        print(f" {CC}Nonces   :{C0} {total} auth exchange(s) captured")

        for (uid, block, kt), ns in groups.items():
            print(f"   Block {block} Key {kt}  uid={uid}")
            for idx, n in enumerate(ns):
                print(f"     [{idx}] nt={n['nt']}  nr={n['nr']}  ar={n['ar']}")

            if len(ns) >= 2:
                # Case A: two paired incomplete auths.
                # ns[1].nt is the {at} the CU sent after exchange 0's {nr}/{ar};
                # the reader treated it as the fresh nt for the next auth round.
                # mfkey64 is deterministic; mfkey32v2 is a probabilistic fallback.
                n0, n1 = ns[0], ns[1]
                cmd64 = f"mfkey64 {uid} {n0['nt']} {n0['nr']} {n0['ar']} {n1['nt']}"
                cmd32 = (
                    f"mfkey32v2 {uid} {n0['nt']} {n0['nr']} {n0['ar']}"
                    f" {n1['nt']} {n1['nr']} {n1['ar']}"
                )

                # Always print both command strings so the user can run them
                # manually even when the binaries are unavailable/blocked.
                print(f"   {CC}mfkey64 :{C0} {cmd64}")
                print(f"   {CC}mfkey32v2:{C0} {cmd32}")

                key = _run_mfkey64(uid, n0["nt"], n0["nr"], n0["ar"], n1["nt"])

                if key not in (_TOOL_MISSING, _TOOL_BLOCKED, _TOOL_NO_KEY):
                    print(f"   {CG}Key: [{key.upper()}]{C0}")

                elif key == _TOOL_MISSING:
                    print(
                        f"   {CY}mfkey64 binary not found in bin/ — "
                        f"copy the command above and run it manually{C0}"
                    )

                elif key == _TOOL_BLOCKED:
                    print(
                        f"   {CY}mfkey64 could not be executed "
                        f"(antivirus / permissions) — "
                        f"run the command above manually{C0}"
                    )

                else:
                    # _TOOL_NO_KEY — mfkey64 ran but found nothing (rare);
                    # try mfkey32v2 as probabilistic fallback.
                    result32 = _run_mfkey32v2_sniff(n0, n1)

                    if result32 not in (_TOOL_MISSING, _TOOL_BLOCKED, _TOOL_NO_KEY):
                        print(f"   {CG}Key: [{result32.upper()}]{C0} (via mfkey32v2)")

                    elif result32 == _TOOL_MISSING:
                        print(
                            f"   {CY}mfkey64 found no key and mfkey32v2 is not in bin/ — "
                            f"run the commands above manually{C0}"
                        )

                    elif result32 == _TOOL_BLOCKED:
                        print(
                            f"   {CY}mfkey64 found no key and mfkey32v2 could not be "
                            f"executed (antivirus / permissions) — "
                            f"run the commands above manually{C0}"
                        )

                    else:
                        print(
                            f"   {CR}Key not found by either tool — "
                            f"capture more nonce exchanges and retry{C0}"
                        )

            elif len(ns) == 1:
                # Single capture — can't crack without a paired exchange
                n = ns[0]
                print(
                    f"   {CY}Only one exchange captured — "
                    f"need a second auth to crack{C0}"
                )
                print(
                    f"   {CC}When paired, run:{C0} "
                    f"mfkey64 {uid} {n['nt']} {n['nr']} {n['ar']} <nt2>"
                )
