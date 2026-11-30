"""CLI command module: ``base``."""

from __future__ import annotations

import argparse
import re
import subprocess
import threading
import timeit
from typing import Union


from chameleonultra.cli.formatting import (
    CR,
    CY,
    color_string,
)
from chameleonultra.cli.parser import ArgsParserError, ArgumentParserNoExit
from chameleonultra.protocol import (
    ChameleonCMD,
    ChameleonSession,
    HIDFormat,
    MfcKeyType,
    SlotNumber,
    TagSpecificType,
)
from chameleonultra.tools.runner import (
    default_cwd,
)
from chameleonultra.cli.commands.lf_codecs import (
    IDTECK_PREAMBLE_HEX,
    _idteck_frame_info,
    pac_decode_raw,
)

def load_key_file(import_key, keys):
    """
    Load binary key file and append its content to the provided set of keys.
    Each key is 6 bytes concatenated.
    """
    with open(import_key.name, "rb") as file:
        data = file.read()
    for i in range(0, len(data), 6):
        key = data[i : i + 6]
        if len(key) == 6:
            keys.add(key)
    return keys


def load_dic_file(import_dic, keys):
    """
    Load dictionary file and append its content to the provided set of keys.
    Each key is a 12-char hex string on a new line.
    """
    with open(import_dic.name, "r") as file:
        for line in file:
            line = line.strip()
            if line:
                keys.add(bytes.fromhex(line))
    return keys


class BaseCLIUnit:
    def __init__(self):
        # new a device command transfer and receiver instance(Send cmd and receive response)
        self._device_com: Union[ChameleonSession, None] = None
        self._device_cmd: Union[ChameleonCMD, None] = None

    @property
    def device_com(self) -> ChameleonSession:
        assert self._device_com is not None
        return self._device_com

    @device_com.setter
    def device_com(self, com):
        self._device_com = com
        self._device_cmd = ChameleonCMD(self._device_com)

    @property
    def cmd(self) -> ChameleonCMD:
        assert self._device_cmd is not None
        return self._device_cmd

    def args_parser(self) -> ArgumentParserNoExit:
        """
            CMD unit args.

        :return:
        """
        raise NotImplementedError("Please implement this")

    def before_exec(self, args: argparse.Namespace):
        """
            Call a function before exec cmd.

        :return: function references
        """
        return True

    def on_exec(self, args: argparse.Namespace):
        """
            Call a function on cmd match.

        :return: function references
        """
        raise NotImplementedError("Please implement this")

    def after_exec(self, args: argparse.Namespace):
        """
            Call a function after exec cmd.

        :return: function references
        """
        return True

    @staticmethod
    def sub_process(cmd, cwd=default_cwd):
        class ShadowProcess:
            def __init__(self):
                self.output = ""
                self.time_start = timeit.default_timer()
                self._process = subprocess.Popen(
                    cmd,
                    cwd=cwd,
                    shell=True,
                    stderr=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                )
                threading.Thread(target=self.thread_read_output).start()

            def thread_read_output(self):
                while self._process.poll() is None:
                    assert self._process.stdout is not None
                    data = self._process.stdout.read(1024)
                    if len(data) > 0:
                        self.output += data.decode(encoding="utf-8")

            def get_time_distance(self, ms=True):
                if ms:
                    return round((timeit.default_timer() - self.time_start) * 1000, 2)
                else:
                    return round(timeit.default_timer() - self.time_start, 2)

            def is_running(self):
                return self._process.poll() is None

            def is_timeout(self, timeout_ms):
                time_distance = self.get_time_distance()
                if time_distance > timeout_ms:
                    return True
                return False

            def get_output_sync(self):
                return self.output

            def get_ret_code(self):
                return self._process.poll()

            def stop_process(self):
                # noinspection PyBroadException
                try:
                    self._process.kill()
                except Exception:
                    pass

            def get_process(self):
                return self._process

            def wait_process(self):
                return self._process.wait()

        return ShadowProcess()


class DeviceRequiredUnit(BaseCLIUnit):
    """
    Make sure of device online
    """

    def before_exec(self, args: argparse.Namespace):
        ret = self.device_com.isOpen()
        if ret:
            return True
        else:
            print("Please connect to chameleon device first (use 'hw connect').")
            return False


class ReaderRequiredUnit(DeviceRequiredUnit):
    """
    Make sure of device enter to reader mode.
    """

    def before_exec(self, args: argparse.Namespace):
        if not super().before_exec(args):
            return False

        if self.cmd.is_device_reader_mode():
            return True

        self.cmd.set_device_reader_mode(True)
        print("Switch to {  Tag Reader  } mode successfully.")
        return True


class SlotIndexArgsUnit(DeviceRequiredUnit):
    @staticmethod
    def add_slot_args(parser: ArgumentParserNoExit, mandatory=False):
        slot_choices = [x.value for x in SlotNumber]
        help_str = f"Slot Index: {slot_choices} Default: active slot"

        parser.add_argument(
            "-s",
            "--slot",
            type=int,
            required=mandatory,
            help=help_str,
            metavar="<1-8>",
            choices=slot_choices,
        )
        return parser


class SlotIndexArgsAndGoUnit(SlotIndexArgsUnit):
    def before_exec(self, args: argparse.Namespace):
        if super().before_exec(args):
            self.prev_slot_num = SlotNumber.from_fw(self.cmd.get_active_slot())
            if args.slot is not None:
                self.slot_num = args.slot
                if self.slot_num != self.prev_slot_num:
                    self.cmd.set_active_slot(self.slot_num)
            else:
                self.slot_num = self.prev_slot_num
            return True
        return False

    def after_exec(self, args: argparse.Namespace):
        if self.prev_slot_num != self.slot_num:
            self.cmd.set_active_slot(self.prev_slot_num)


class SenseTypeArgsUnit(DeviceRequiredUnit):
    @staticmethod
    def add_sense_type_args(parser: ArgumentParserNoExit):
        sense_group = parser.add_mutually_exclusive_group(required=True)
        sense_group.add_argument("--hf", action="store_true", help="HF type")
        sense_group.add_argument("--lf", action="store_true", help="LF type")
        return parser


class MF1AuthArgsUnit(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.add_argument(
            "--blk",
            "--block",
            type=int,
            required=True,
            metavar="<dec>",
            help="The block where the key of the card is known",
        )
        type_group = parser.add_mutually_exclusive_group()
        type_group.add_argument(
            "-a", "-A", action="store_true", help="Known key is A key (default)"
        )
        type_group.add_argument(
            "-b", "-B", action="store_true", help="Known key is B key"
        )
        parser.add_argument(
            "-k",
            "--key",
            type=str,
            required=True,
            metavar="<hex>",
            help="tag sector key",
        )
        return parser

    def get_param(self, args):
        class Param:
            def __init__(self):
                self.block = args.blk
                self.type = MfcKeyType.B if args.b else MfcKeyType.A
                key: str = args.key
                if not re.match(r"^[a-fA-F0-9]{12}$", key):
                    raise ArgsParserError("key must include 12 HEX symbols")
                self.key: bytearray = bytearray.fromhex(key)

        return Param()


class HF14AAntiCollArgsUnit(DeviceRequiredUnit):
    @staticmethod
    def add_hf14a_anticoll_args(parser: ArgumentParserNoExit):
        parser.add_argument("--uid", type=str, metavar="<hex>", help="Unique ID")
        parser.add_argument(
            "--atqa", type=str, metavar="<hex>", help="Answer To Request"
        )
        parser.add_argument(
            "--sak", type=str, metavar="<hex>", help="Select AcKnowledge"
        )
        ats_group = parser.add_mutually_exclusive_group()
        ats_group.add_argument(
            "--ats", type=str, metavar="<hex>", help="Answer To Select"
        )
        ats_group.add_argument(
            "--delete-ats", action="store_true", help="Delete Answer To Select"
        )
        return parser

    def update_hf14a_anticoll(self, args, uid, atqa, sak, ats):
        anti_coll_data_changed = False
        change_requested = False
        if args.uid is not None:
            change_requested = True
            uid_str: str = args.uid.strip()
            if re.match(r"[a-fA-F0-9]+", uid_str) is not None:
                new_uid = bytes.fromhex(uid_str)
                if len(new_uid) not in [4, 7, 10]:
                    raise Exception("UID length error")
            else:
                raise Exception("UID must be hex")
            if new_uid != uid:
                uid = new_uid
                anti_coll_data_changed = True
            else:
                print(color_string((CY, "Requested UID already set")))
        if args.atqa is not None:
            change_requested = True
            atqa_str: str = args.atqa.strip()
            if re.match(r"[a-fA-F0-9]{4}", atqa_str) is not None:
                new_atqa = bytes.fromhex(atqa_str)
            else:
                raise Exception("ATQA must be 4-byte hex")
            if new_atqa != atqa:
                atqa = new_atqa
                anti_coll_data_changed = True
            else:
                print(color_string((CY, "Requested ATQA already set")))
        if args.sak is not None:
            change_requested = True
            sak_str: str = args.sak.strip()
            if re.match(r"[a-fA-F0-9]{2}", sak_str) is not None:
                new_sak = bytes.fromhex(sak_str)
            else:
                raise Exception("SAK must be 2-byte hex")
            if new_sak != sak:
                sak = new_sak
                anti_coll_data_changed = True
            else:
                print(color_string((CY, "Requested SAK already set")))
        if (args.ats is not None) or args.delete_ats:
            change_requested = True
            if args.delete_ats:
                new_ats = b""
            else:
                ats_str: str = args.ats.strip()
                if re.match(r"[a-fA-F0-9]+", ats_str) is not None:
                    new_ats = bytes.fromhex(ats_str)
                else:
                    raise Exception("ATS must be hex")
            if new_ats != ats:
                ats = new_ats
                anti_coll_data_changed = True
            else:
                print(color_string((CY, "Requested ATS already set")))
        if anti_coll_data_changed:
            self.cmd.hf14a_set_anti_coll_data(uid, atqa, sak, ats)
        return change_requested, anti_coll_data_changed, uid, atqa, sak, ats


class MFUAuthArgsUnit(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()

        def key_parser(key: str) -> bytes:
            try:
                key = bytes.fromhex(key)
            except ValueError:
                raise ValueError("Key should be a hex string")

            if len(key) not in [4, 16]:
                raise ValueError("Key should either be 4 or 16 bytes long")

            return key

        parser.add_argument(
            "-k",
            "--key",
            type=key_parser,
            metavar="<hex>",
            help="Authentication key: 4 bytes (UL EV1/NTAG password) "
            "or 16 bytes (Ultralight-C 3DES key, cipher order).",
        )
        parser.add_argument(
            "-l",
            action="store_true",
            dest="swap_endian",
            help="Swap endianness of the key.",
        )

        return parser

    def get_param(self, args):
        key = args.key

        if key is not None and args.swap_endian:
            key = bytearray(key)
            for i in range(len(key)):
                key[i] = key[len(key) - 1 - i]
            key = bytes(key)

        class Param:
            def __init__(self, key):
                self.key = key

        return Param(key)

    def on_exec(self, args: argparse.Namespace):
        raise NotImplementedError("Please implement this")


class LFEMIdArgsUnit(DeviceRequiredUnit):
    @staticmethod
    def add_card_arg(parser: ArgumentParserNoExit, required=False):
        parser.add_argument(
            "--id", type=str, required=required, help="EM410x tag id", metavar="<hex>"
        )
        return parser

    def before_exec(self, args: argparse.Namespace):
        if not super().before_exec(args):
            return False
        if args.id is None or not re.match(
            r"^([a-fA-F0-9]{10}|[a-fA-F0-9]{26})$", args.id
        ):
            raise ArgsParserError("ID must include 10 or 26 HEX symbols")
        return True

    def args_parser(self) -> ArgumentParserNoExit:
        raise NotImplementedError("Please implement this")

    def on_exec(self, args: argparse.Namespace):
        raise NotImplementedError("Please implement this")


class LFHIDIdArgsUnit(DeviceRequiredUnit):
    @staticmethod
    def add_card_arg(parser: ArgumentParserNoExit, required=False):
        formats = [x.name for x in HIDFormat]
        parser.add_argument(
            "-f",
            "--format",
            type=str,
            required=required,
            help="HIDProx card format",
            metavar="",
            choices=formats,
        )
        parser.add_argument(
            "--fc",
            type=int,
            required=False,
            help="HIDProx tag facility code",
            metavar="<int>",
        )
        parser.add_argument(
            "--cn",
            type=int,
            required=required,
            help="HIDProx tag card number",
            metavar="<int>",
        )
        parser.add_argument(
            "--il",
            type=int,
            required=False,
            help="HIDProx tag issue level",
            metavar="<int>",
        )
        parser.add_argument(
            "--oem", type=int, required=False, help="HIDProx tag OEM", metavar="<int>"
        )
        return parser

    @staticmethod
    def check_limits(
        format: int,
        fc: Union[int, None],
        cn: Union[int, None],
        il: Union[int, None],
        oem: Union[int, None],
    ):
        limits = {
            HIDFormat.H10301: [0xFF, 0xFFFF, 0, 0],
            HIDFormat.IND26: [0xFFF, 0xFFF, 0, 0],
            HIDFormat.IND27: [0x1FFF, 0x3FFF, 0, 0],
            HIDFormat.INDASC27: [0x1FFF, 0x3FFF, 0, 0],
            HIDFormat.TECOM27: [0x7FF, 0xFFFF, 0, 0],
            HIDFormat.W2804: [0xFF, 0x7FFF, 0, 0],
            HIDFormat.IND29: [0x1FFF, 0xFFFF, 0, 0],
            HIDFormat.ATSW30: [0xFFF, 0xFFFF, 0, 0],
            HIDFormat.ADT31: [0xF, 0x7FFFFF, 0, 0],
            HIDFormat.HCP32: [0, 0x3FFF, 0, 0],
            HIDFormat.HPP32: [0xFFF, 0x7FFFF, 0, 0],
            HIDFormat.KASTLE: [0xFF, 0xFFFF, 0x1F, 0],
            HIDFormat.KANTECH: [0xFF, 0xFFFF, 0, 0],
            HIDFormat.WIE32: [0xFFF, 0xFFFF, 0, 0],
            HIDFormat.D10202: [0x7F, 0xFFFFFF, 0, 0],
            HIDFormat.H10306: [0xFFFF, 0xFFFF, 0, 0],
            HIDFormat.N10002: [0xFFFF, 0xFFFF, 0, 0],
            HIDFormat.OPTUS34: [0x3FF, 0xFFFF, 0, 0],
            HIDFormat.SMP34: [0x3FF, 0xFFFF, 0x7, 0],
            HIDFormat.BQT34: [0xFF, 0xFFFFFF, 0, 0],
            HIDFormat.C1K35S: [0xFFF, 0xFFFFF, 0, 0],
            HIDFormat.C15001: [0xFF, 0xFFFF, 0, 0x3FF],
            HIDFormat.S12906: [0xFF, 0xFFFFFF, 0x3, 0],
            HIDFormat.ACTPHID: [0xFF, 0xFFFFFF, 0, 0x3FF],
            HIDFormat.SIE36: [0x3FFFF, 0xFFFF, 0, 0],
            HIDFormat.H10320: [0, 99999999, 0, 0],
            HIDFormat.H10302: [0, 0x7FFFFFFFF, 0, 0],
            HIDFormat.H10304: [0xFFFF, 0x7FFFF, 0, 0],
            HIDFormat.P10004: [0x1FFF, 0x3FFFF, 0, 0],
            HIDFormat.HGEN37: [0, 0xFFFFFFFF, 0, 0],
            HIDFormat.MDI37: [0xF, 0x1FFFFFFF, 0, 0],
        }
        limit = limits.get(HIDFormat(format))
        if limit is None:
            return True
        if fc is not None and fc > limit[0]:
            raise ArgsParserError(
                f"{HIDFormat(format)}: Facility Code must between 0 to {limit[0]}"
            )
        if cn is not None and cn > limit[1]:
            raise ArgsParserError(
                f"{HIDFormat(format)}: Card Number must between 0 to {limit[1]}"
            )
        if il is not None and il > limit[2]:
            raise ArgsParserError(
                f"{HIDFormat(format)}: Issue Level must between 0 to {limit[2]}"
            )
        if oem is not None and oem > limit[3]:
            raise ArgsParserError(
                f"{HIDFormat(format)}: OEM must between 0 to {limit[3]}"
            )

    def before_exec(self, args: argparse.Namespace):
        if super().before_exec(args):
            format = HIDFormat.H10301.value
            if args.format is not None:
                format = HIDFormat[args.format].value
            LFHIDIdArgsUnit.check_limits(format, args.fc, args.cn, args.il, args.oem)
            return True
        return False

    def args_parser(self) -> ArgumentParserNoExit:
        raise NotImplementedError()

    def on_exec(self, args: argparse.Namespace):
        raise NotImplementedError()


class LFHIDIdReadArgsUnit(DeviceRequiredUnit):
    @staticmethod
    def add_card_arg(parser: ArgumentParserNoExit, required=False):
        formats = [x.name for x in HIDFormat]
        parser.add_argument(
            "-f",
            "--format",
            type=str,
            required=False,
            help="HIDProx card format hint",
            metavar="",
            choices=formats,
        )
        return parser

    def args_parser(self) -> ArgumentParserNoExit:
        raise NotImplementedError()

    def on_exec(self, args: argparse.Namespace):
        raise NotImplementedError()


class LFIOProxIdArgsUnit(DeviceRequiredUnit):
    """
    IOProx identity arguments:
      --ver <int>  version (0-255)
      --fc  <int>  facility (0-255)
      --cn  <int>  card number (0-65535)
      --raw8 <hex8> raw 8 bytes hex, e.g. 007854E03A5D65AB
    """

    @staticmethod
    def add_card_arg(parser: ArgumentParserNoExit, required=False):
        parser.add_argument(
            "--ver", type=int, required=False, help="ioProx version", metavar="<int>"
        )
        parser.add_argument(
            "--fc",
            type=str,
            required=False,
            help="ioProx facility code, e.g., 83 or 0x53",
            metavar="<str>",
        )
        parser.add_argument(
            "--cn",
            type=int,
            required=required,
            help="ioProx card number",
            metavar="<int>",
        )
        parser.add_argument(
            "--raw8",
            type=str,
            required=False,
            help="ioProx raw 8 bytes hex (e.g. 00AABBCCDDEEFF55)",
            metavar="<hex8>",
        )
        return parser

    @staticmethod
    def _check_u8(name: str, v: int):
        if v < 0 or v > 0xFF:
            raise ArgsParserError(f"{name} must be 0..255")

    @staticmethod
    def _check_u16(name: str, v: int):
        if v < 0 or v > 0xFFFF:
            raise ArgsParserError(f"{name} must be 0..65535")

    @staticmethod
    def parse_raw8(raw8: str) -> bytes:
        s = raw8.replace(" ", "").replace("0x", "").strip()
        b = bytes.fromhex(s)
        if len(b) != 8:
            raise ArgsParserError(
                "ioProx --raw must be exactly 8 bytes (16 hex chars), e.g. 007854E03A5D65AB"
            )
        return b

    @staticmethod
    def checksum5(b1, b2, b3, b4, b5) -> int:
        return (0xFF - ((b1 + b2 + b3 + b4 + b5) & 0xFF)) & 0xFF

    def before_exec(self, args: argparse.Namespace):
        if not super().before_exec(args):
            return False

        # validate if provided
        if args.ver is not None:
            self._check_u8("version", args.ver)
        if args.fc is not None:
            val = int(args.fc, 0)
            self._check_u8("facility", val)
            args.fc = val
        if args.cn is not None:
            self._check_u16("card number", args.cn)

        # if raw is present, validate it
        if args.raw8 is not None:
            self.parse_raw8(args.raw8)

        return True


class LFIOProxReadArgsUnit(DeviceRequiredUnit):
    @staticmethod
    def add_card_arg(parser: ArgumentParserNoExit, required=False):
        parser.add_argument(
            "-v", "--verbose", action="store_true", help="Verbose output"
        )
        return parser


class LFVikingIdArgsUnit(DeviceRequiredUnit):
    @staticmethod
    def add_card_arg(parser: ArgumentParserNoExit, required=False):
        parser.add_argument(
            "--id", type=str, required=required, help="Viking tag id", metavar="<hex>"
        )
        return parser

    def before_exec(self, args: argparse.Namespace):
        if not super().before_exec(args):
            return False
        if args.id is None or not re.match(r"^[a-fA-F0-9]{8}$", args.id):
            raise ArgsParserError("ID must include 8 HEX symbols")
        return True

    def args_parser(self) -> ArgumentParserNoExit:
        raise NotImplementedError("Please implement this")

    def on_exec(self, args: argparse.Namespace):
        raise NotImplementedError("Please implement this")


class LFJablotronIdArgsUnit(DeviceRequiredUnit):
    @staticmethod
    def add_card_arg(parser: ArgumentParserNoExit, required=False):
        parser.add_argument(
            "--id",
            type=str,
            required=required,
            help="Jablotron tag id (5 bytes hex)",
            metavar="<hex>",
        )
        return parser

    def before_exec(self, args: argparse.Namespace):
        if not super().before_exec(args):
            return False
        if args.id is None or not re.match(r"^[a-fA-F0-9]{10}$", args.id):
            raise ArgsParserError("ID must include 10 HEX symbols (5 bytes)")
        return True

    def args_parser(self) -> ArgumentParserNoExit:
        raise NotImplementedError("Please implement this")

    def on_exec(self, args: argparse.Namespace):
        raise NotImplementedError("Please implement this")


class LFIdteckIdArgsUnit(DeviceRequiredUnit):
    """Argument parser for IDTECK: 16-hex = full 64-bit frame (preamble + payload)."""

    @staticmethod
    def add_card_arg(parser: ArgumentParserNoExit, required=False):
        parser.add_argument(
            "--id",
            type=str,
            required=required,
            help="IDTECK frame in hex: 16 chars for the full 64-bit frame, or "
            "8 chars for the 32-bit payload only (preamble 4944544B is auto-prepended).",
            metavar="<hex>",
        )
        return parser

    def before_exec(self, args: argparse.Namespace):
        if not super().before_exec(args):
            return False
        if args.id is None:
            # No id provided: the caller (e.g. econfig in readback form) is
            # allowed to proceed without one. Subcommands that require an id
            # declare it with required=True on the parser argument.
            return True
        if re.match(r"^[a-fA-F0-9]{16}$", args.id):
            pass
        elif re.match(r"^[a-fA-F0-9]{8}$", args.id):
            args.id = IDTECK_PREAMBLE_HEX + args.id
        else:
            raise ArgsParserError("ID must be 8 or 16 HEX symbols")

        # Informational checksum check: some readers validate a checksum on
        # the payload; emit a warning when it does not match the computed
        # value but do not block the operation, since not all IDTECK readers
        # enforce it.
        info = _idteck_frame_info(bytes.fromhex(args.id))
        if not info["preamble_valid"]:
            print(
                f"{color_string((CR, 'WARNING'))}: frame preamble {info['preamble_hex']} "
                f"is not the IDTECK {IDTECK_PREAMBLE_HEX} — reader will likely reject it"
            )
        if not info["checksum_valid"]:
            print(
                f"{color_string((CY, 'note'))}: payload checksum 0x{info['checksum']:02X} "
                f"does not match computed 0x{info['checksum_expected']:02X} "
                f"(some readers ignore this, some may reject)"
            )
        return True

    def args_parser(self) -> ArgumentParserNoExit:
        raise NotImplementedError("Please implement this")

    def on_exec(self, args: argparse.Namespace):
        raise NotImplementedError("Please implement this")


class LFPacIdArgsUnit(DeviceRequiredUnit):
    @staticmethod
    def add_card_arg(parser: ArgumentParserNoExit, required=False):
        group = parser.add_mutually_exclusive_group(required=required)
        group.add_argument(
            "--cn",
            type=str,
            help="Card number (8 ASCII characters, e.g. CARD0001)",
            metavar="<ascii>",
        )
        group.add_argument(
            "--raw",
            type=str,
            help="T55XX bitstream (32 hex chars, PM3 raw format)",
            metavar="<hex>",
        )
        return parser

    def before_exec(self, args: argparse.Namespace):
        if not super().before_exec(args):
            return False
        if args.cn is not None:
            if len(args.cn) != 8:
                raise ArgsParserError("Card number must be exactly 8 characters")
            try:
                args.id = args.cn.encode("ascii").hex()
            except UnicodeEncodeError:
                raise ArgsParserError("Card number must be ASCII characters only")
        elif args.raw is not None:
            if not re.match(r"^[a-fA-F0-9]{32}$", args.raw):
                raise ArgsParserError(
                    "Raw must be exactly 32 hex characters (128-bit T55XX bitstream)"
                )
            try:
                card_id = pac_decode_raw(bytes.fromhex(args.raw))
            except ValueError as e:
                raise ArgsParserError(f"Invalid PAC raw data: {e}")
            args.id = card_id.hex()
        else:
            args.id = None
            return True
        # PAC uses 7-bit UART frames; MSB of each byte is not encoded
        id_bytes = bytes.fromhex(args.id)
        if any(b > 0x7F for b in id_bytes):
            raise ArgsParserError(
                "PAC card IDs are 7-bit only (each byte must be 0x00-0x7F)"
            )
        return True

    def args_parser(self) -> ArgumentParserNoExit:
        raise NotImplementedError("Please implement this")

    def on_exec(self, args: argparse.Namespace):
        raise NotImplementedError("Please implement this")


class TagTypeArgsUnit(DeviceRequiredUnit):
    @staticmethod
    def add_type_args(parser: ArgumentParserNoExit):
        type_names = [t.name for t in TagSpecificType.list()]
        help_str = "Tag Type: " + ", ".join(type_names)
        parser.add_argument(
            "-t",
            "--type",
            type=str,
            required=True,
            metavar="TAG_TYPE",
            help=help_str,
            choices=type_names,
        )
        return parser

    def args_parser(self) -> ArgumentParserNoExit:
        raise NotImplementedError()

    def on_exec(self, args: argparse.Namespace):
        raise NotImplementedError()
