"""CLI command module: ``hf_mfu``."""

from __future__ import annotations

import argparse
import queue
import re
import struct
import subprocess
import sys
import threading
import time


from chameleonultra.cli.formatting import (
    CG,
    CR,
    CY,
    color_string,
)
from chameleonultra.cli.parser import ArgumentParserNoExit
from chameleonultra.cli.registry import (
    hf_mfu,
)
from chameleonultra.protocol import (
    CommandInvalidError,
    MifareUltralightWriteMode,
    SlotNumber,
    TagSpecificType,
    UnexpectedResponseError,
)
from chameleonultra.tools.runner import (
    default_cwd,
)
from chameleonultra.cli.commands.base import (
    DeviceRequiredUnit,
    HF14AAntiCollArgsUnit,
    MFUAuthArgsUnit,
    ReaderRequiredUnit,
    SlotIndexArgsAndGoUnit,
)

@hf_mfu.command("ercnt")
class HFMFUERCNT(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Read MIFARE Ultralight / NTAG counter value."
        parser.add_argument(
            "-c", "--counter", type=int, required=True, help="Counter index."
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        value, no_tearing = self.cmd.mfu_read_emu_counter_data(args.counter)
        print(f" - Value: {value:06x} ({value})")
        if no_tearing:
            print(f" - Tearing: {color_string((CG, 'not set'))}")
        else:
            print(f" - Tearing: {color_string((CR, 'set'))}")


@hf_mfu.command("ewcnt")
class HFMFUEWCNT(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Write MIFARE Ultralight / NTAG counter value."
        parser.add_argument(
            "-c", "--counter", type=int, required=True, help="Counter index."
        )
        parser.add_argument(
            "-v", "--value", type=int, required=True, help="Counter value (24-bit)."
        )
        parser.add_argument(
            "-t",
            "--reset-tearing",
            action="store_true",
            help="Reset tearing event flag.",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.value > 0xFFFFFF:
            print(color_string((CR, f"Counter value {args.value:#x} is too large.")))
            return

        self.cmd.mfu_write_emu_counter_data(
            args.counter, args.value, args.reset_tearing
        )

        print("- Ok")


@hf_mfu.command("rdpg")
class HFMFURDPG(MFUAuthArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = super().args_parser()
        parser.description = "MIFARE Ultralight / NTAG read one page"
        parser.add_argument(
            "-p",
            "--page",
            type=int,
            required=True,
            metavar="<dec>",
            help="The page where the key will be used against",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        param = self.get_param(args)

        if param.key is not None and len(param.key) == 16:
            try:
                data = self.cmd.mf0_ulc_read(param.key, args.page, 1)
                print(f" - Data: {bytes(data[:4]).hex()}")
            except UnexpectedResponseError:
                print(color_string((CR, " - Auth failed")))
            return

        options = {
            "activate_rf_field": 0,
            "wait_response": 1,
            "append_crc": 1,
            "auto_select": 1,
            "keep_rf_field": 0,
            "check_response_crc": 1,
        }

        if param.key is not None:
            options["keep_rf_field"] = 1
            try:
                resp = self.cmd.hf14a_raw(
                    options=options,
                    resp_timeout_ms=200,
                    data=struct.pack("!B", 0x1B) + param.key,
                )

                failed_auth = len(resp) < 2
                if not failed_auth:
                    print(f" - PACK: {resp[:2].hex()}")
            except Exception:
                # failed auth may cause tags to be lost
                failed_auth = True

            options["keep_rf_field"] = 0
            options["auto_select"] = 0
        else:
            failed_auth = False

        if not failed_auth:
            resp = self.cmd.hf14a_raw(
                options=options,
                resp_timeout_ms=200,
                data=struct.pack("!BB", 0x30, args.page),
            )
            print(f" - Data: {resp[:4].hex()}")
        else:
            try:
                self.cmd.hf14a_raw(
                    options=options,
                    resp_timeout_ms=200,
                    data=struct.pack("!BB", 0x30, args.page),
                )
            except (ValueError, CommandInvalidError, TimeoutError):
                # we may lose the tag again here
                pass
            print(color_string((CR, " - Auth failed")))


@hf_mfu.command("wrpg")
class HFMFUWRPG(MFUAuthArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = super().args_parser()
        parser.description = "MIFARE Ultralight / NTAG write one page"
        parser.add_argument(
            "-p",
            "--page",
            type=int,
            required=True,
            metavar="<dec>",
            help="The index of the page to write to.",
        )
        parser.add_argument(
            "-d",
            "--data",
            type=bytes.fromhex,
            required=True,
            metavar="<hex>",
            help="Your page data, as a 4 byte (8 character) hex string.",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        param = self.get_param(args)

        data = args.data
        if len(data) != 4:
            print(
                color_string(
                    (CR, "Page data should be a 4 byte (8 character) hex string")
                )
            )
            return

        if param.key is not None and len(param.key) == 16:
            try:
                self.cmd.mf0_ulc_write(param.key, args.page, data)
                print(" - Ok")
            except UnexpectedResponseError:
                print(color_string((CR, "Write failed.")))
            return

        options = {
            "activate_rf_field": 0,
            "wait_response": 1,
            "append_crc": 1,
            "auto_select": 1,
            "keep_rf_field": 0,
            "check_response_crc": 0,
        }

        if param.key is not None:
            options["keep_rf_field"] = 1
            options["check_response_crc"] = 1
            try:
                resp = self.cmd.hf14a_raw(
                    options=options,
                    resp_timeout_ms=200,
                    data=struct.pack("!B", 0x1B) + param.key,
                )

                failed_auth = len(resp) < 2
                if not failed_auth:
                    print(f" - PACK: {resp[:2].hex()}")
            except Exception:
                # failed auth may cause tags to be lost
                failed_auth = True

            options["keep_rf_field"] = 0
            options["auto_select"] = 0
            options["check_response_crc"] = 0
        else:
            failed_auth = False

        if not failed_auth:
            resp = self.cmd.hf14a_raw(
                options=options,
                resp_timeout_ms=200,
                data=struct.pack("!BB", 0xA2, args.page) + data,
            )

            if resp[0] == 0x0A:
                print(" - Ok")
            else:
                print(color_string((CR, f"Write failed ({resp[0]:#04x}).")))
        else:
            # send a command just to disable the field. use read to avoid corrupting the data
            try:
                self.cmd.hf14a_raw(
                    options=options,
                    resp_timeout_ms=200,
                    data=struct.pack("!BB", 0x30, args.page),
                )
            except (ValueError, CommandInvalidError, TimeoutError):
                # we may lose the tag again here
                pass
            print(color_string((CR, " - Auth failed")))


@hf_mfu.command("setkey")
class HFMFUSETKEY(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Change the MIFARE Ultralight C 3DES key (authenticate with the current key, then write the new key)"

        def key16(key: str) -> bytes:
            try:
                key = bytes.fromhex(key)
            except ValueError:
                raise ValueError("Key should be a hex string")
            if len(key) != 16:
                raise ValueError("Ultralight-C 3DES key must be 16 bytes")
            return key

        parser.add_argument(
            "-k",
            "--key",
            type=key16,
            required=True,
            metavar="<hex>",
            help="Current 16-byte 3DES key (cipher order).",
        )
        parser.add_argument(
            "-n",
            "--new-key",
            type=key16,
            required=True,
            metavar="<hex>",
            help="New 16-byte 3DES key (cipher order).",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        try:
            self.cmd.mf0_ulc_set_key(args.key, args.new_key)
            print(" - Ok")
        except UnexpectedResponseError:
            print(
                color_string((CR, " - Failed (wrong current key or key page locked)"))
            )


@hf_mfu.command("eview")
class HFMFUEVIEW(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "MIFARE Ultralight / NTAG view emulator data"
        return parser

    def on_exec(self, args: argparse.Namespace):
        nr_pages = self.cmd.mfu_get_emu_pages_count()
        page = 0
        while page < nr_pages:
            count = min(nr_pages - page, 16)
            data = self.cmd.mfu_read_emu_page_data(page, count)
            for i in range(0, len(data), 4):
                print(f"#{page + (i >> 2):02x}: {data[i : i + 4].hex()}")
            page += count


@hf_mfu.command("eload")
class HFMFUELOAD(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "MIFARE Ultralight / NTAG load emulator data"
        parser.add_argument(
            "-f", "--file", required=True, type=str, help="File to load data from."
        )
        parser.add_argument(
            "-t",
            "--type",
            type=str,
            required=False,
            help="Force writing as either raw binary or hex.",
            choices=["bin", "hex"],
        )
        return parser

    def get_param(self, args):
        class Param:
            def __init__(self):
                pass

        return Param()

    def on_exec(self, args: argparse.Namespace):
        file_type = args.type
        if file_type is None:
            if args.file.endswith(".eml") or args.file.endswith(".txt"):
                file_type = "hex"
            else:
                file_type = "bin"

        if file_type == "hex":
            with open(args.file, "r") as f:
                data = f.read()
            data = re.sub("#.*$", "", data, flags=re.MULTILINE)
            data = bytes.fromhex(data)
        else:
            with open(args.file, "rb") as f:
                data = f.read()

        # this will throw an exception on incorrect slot type
        nr_pages = self.cmd.mfu_get_emu_pages_count()
        size = nr_pages * 4
        if len(data) > size:
            print(
                color_string(
                    (
                        CR,
                        f"Dump file is too large for the current slot (expected {size} bytes).",
                    )
                )
            )
            return
        elif (len(data) % 4) > 0:
            print(
                color_string((CR, "Dump file's length is not a multiple of 4 bytes."))
            )
            return
        elif len(data) < size:
            print(
                color_string(
                    (
                        CY,
                        f"Dump file is smaller than the current slot's memory ({len(data)} < {size}).",
                    )
                )
            )

        nr_pages = len(data) >> 2
        page = 0
        while page < nr_pages:
            offset = page * 4
            cur_count = min(16, nr_pages - page)

            if offset >= len(data):
                page_data = bytes.fromhex("00000000") * cur_count
            else:
                page_data = data[offset : offset + 4 * cur_count]

            self.cmd.mfu_write_emu_page_data(page, page_data)
            page += cur_count

        print(" - Ok")


@hf_mfu.command("esave")
class HFMFUESAVE(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "MIFARE Ultralight / NTAG save emulator data"
        parser.add_argument(
            "-f", "--file", required=True, type=str, help="File to save data to."
        )
        parser.add_argument(
            "-t",
            "--type",
            type=str,
            required=False,
            help="Force writing as either raw binary or hex.",
            choices=["bin", "hex"],
        )
        return parser

    def get_param(self, args):
        class Param:
            def __init__(self):
                pass

        return Param()

    def on_exec(self, args: argparse.Namespace):
        file_type = args.type
        fd = None
        save_as_eml = False

        if file_type is None:
            if args.file.endswith(".eml") or args.file.endswith(".txt"):
                file_type = "hex"
            else:
                file_type = "bin"

        if file_type == "hex":
            fd = open(args.file, "w+")
            save_as_eml = True
        else:
            fd = open(args.file, "wb+")

        with fd:
            # this will throw an exception on incorrect slot type
            nr_pages = self.cmd.mfu_get_emu_pages_count()

            fd.truncate(0)

            # write version and signature as comments if saving as .eml
            if save_as_eml:
                try:
                    version = self.cmd.mf0_ntag_get_version_data()

                    fd.write(f"# Version: {version.hex()}\n")
                except (ValueError, CommandInvalidError, TimeoutError):
                    pass  # slot does not have version data

                try:
                    signature = self.cmd.mf0_ntag_get_signature_data()

                    if signature != b"\x00" * 32:
                        fd.write(f"# Signature: {signature.hex()}\n")
                except (ValueError, CommandInvalidError, TimeoutError):
                    pass  # slot does not have signature data

            page = 0
            while page < nr_pages:
                cur_count = min(32, nr_pages - page)

                data = self.cmd.mfu_read_emu_page_data(page, cur_count)
                if save_as_eml:
                    for i in range(0, len(data), 4):
                        fd.write(data[i : i + 4].hex() + "\n")
                else:
                    fd.write(data)

                page += cur_count

        print(" - Ok")


@hf_mfu.command("rcnt")
class HFMFURCNT(MFUAuthArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = super().args_parser()
        parser.description = "MIFARE Ultralight / NTAG read counter"
        parser.add_argument(
            "-c",
            "--counter",
            type=int,
            required=True,
            metavar="<dec>",
            help="Index of the counter to read (always 0 for NTAG, 0-2 for Ultralight EV1).",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        param = self.get_param(args)

        if param.key is not None and len(param.key) == 16:
            print(
                color_string(
                    (CR, "rcnt is not available for Ultralight-C (3DES) tags.")
                )
            )
            return

        options = {
            "activate_rf_field": 0,
            "wait_response": 1,
            "append_crc": 1,
            "auto_select": 1,
            "keep_rf_field": 0,
            "check_response_crc": 1,
        }

        if param.key is not None:
            options["keep_rf_field"] = 1
            try:
                resp = self.cmd.hf14a_raw(
                    options=options,
                    resp_timeout_ms=200,
                    data=struct.pack("!B", 0x1B) + param.key,
                )

                failed_auth = len(resp) < 2
                if not failed_auth:
                    print(f" - PACK: {resp[:2].hex()}")
            except Exception:
                # failed auth may cause tags to be lost
                failed_auth = True

            options["keep_rf_field"] = 0
            options["auto_select"] = 0
        else:
            failed_auth = False

        if not failed_auth:
            resp = self.cmd.hf14a_raw(
                options=options,
                resp_timeout_ms=200,
                data=struct.pack("!BB", 0x39, args.counter),
            )
            print(f" - Data: {resp[:3].hex()}")
        else:
            try:
                self.cmd.hf14a_raw(
                    options=options,
                    resp_timeout_ms=200,
                    data=struct.pack("!BB", 0x39, args.counter),
                )
            except (ValueError, CommandInvalidError, TimeoutError):
                # we may lose the tag again here
                pass
            print(color_string((CR, " - Auth failed")))


@hf_mfu.command("dump")
class HFMFUDUMP(MFUAuthArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = super().args_parser()
        parser.description = "MIFARE Ultralight dump pages"
        parser.add_argument(
            "-p",
            "--page",
            type=int,
            required=False,
            metavar="<dec>",
            default=0,
            help="Manually set number of pages to dump",
        )
        parser.add_argument(
            "-q",
            "--qty",
            type=int,
            required=False,
            metavar="<dec>",
            help="Manually set number of pages to dump",
        )
        parser.add_argument(
            "-f",
            "--file",
            type=str,
            required=False,
            default="",
            help="Specify a filename for dump file",
        )
        parser.add_argument(
            "-t",
            "--type",
            type=str,
            required=False,
            choices=["bin", "hex"],
            help="Force writing as either raw binary or hex.",
        )
        return parser

    def do_dump(self, args: argparse.Namespace, param, fd, save_as_eml):
        if args.qty is not None:
            stop_page = min(args.page + args.qty, 256)
        else:
            stop_page = None

        tags = self.cmd.hf14a_scan()
        if len(tags) > 1:
            print(f"- {color_string((CR, 'Collision detected, leave only one tag.'))}")
            return
        elif len(tags) == 0:
            print(f"- {color_string((CR, 'No tag detected.'))}")
            return
        elif tags[0]["atqa"] != b"\x44\x00" or tags[0]["sak"] != b"\x00":
            err = color_string(
                (
                    CR,
                    f"Tag is not Mifare Ultralight compatible (ATQA {tags[0]['atqa'].hex()} SAK {tags[0]['sak'].hex()}).",
                )
            )
            print(f"- {err}")
            return

        if param.key is not None and len(param.key) == 16:
            print(" - Detected tag type as Mifare Ultralight C.")
            ulc_stop = stop_page if stop_page is not None else 0x2C
            count = min(ulc_stop - args.page, 48)
            if count > 0:
                try:
                    data = bytes(self.cmd.mf0_ulc_read(param.key, args.page, count))
                except UnexpectedResponseError:
                    print(color_string((CR, " - Auth failed")))
                    data = b""
                pages_read = len(data) // 4
                for idx in range(pages_read):
                    page_data = data[idx * 4 : idx * 4 + 4]
                    print(f" - Page {args.page + idx:2}: {page_data.hex()}")
                    if fd is not None:
                        if save_as_eml:
                            fd.write(page_data.hex() + "\n")
                        else:
                            fd.write(page_data)
                if 0 < pages_read < count:
                    print(
                        f"- {color_string((CY, 'Dump stopped early (page not readable without/again auth).'))}"
                    )
                if fd is not None and args.file != "":
                    print(f"- {color_string((CG, f'Dump written in {args.file}.'))}")
            return

        options = {
            "activate_rf_field": 0,
            "wait_response": 1,
            "append_crc": 1,
            "auto_select": 1,
            "keep_rf_field": 1,
            "check_response_crc": 1,
        }

        # if stop page isn't set manually, try autodetection
        if stop_page is None:
            tag_name = None

            # first try sending the GET_VERSION command
            try:
                version = self.cmd.hf14a_raw(
                    options=options, resp_timeout_ms=100, data=struct.pack("!B", 0x60)
                )
                if len(version) == 0:
                    version = None
            except (ValueError, CommandInvalidError, TimeoutError):
                version = None

            # try sending AUTHENTICATE command and observe the result
            try:
                supports_auth = (
                    len(
                        self.cmd.hf14a_raw(
                            options=options,
                            resp_timeout_ms=100,
                            data=struct.pack("!B", 0x1A),
                        )
                    )
                    != 0
                )
            except (ValueError, CommandInvalidError, TimeoutError):
                supports_auth = False

            if version is not None and not supports_auth:
                # either ULEV1 or NTAG
                assert len(version) == 8

                is_mikron_ulev1 = version[1] == 0x34 and version[2] == 0x21
                if (
                    (version[2] == 3 or is_mikron_ulev1)
                    and version[4] == 1
                    and version[5] == 0
                ):
                    # Ultralight EV1 V0
                    size_map = {
                        0x0B: ("Mifare Ultralight EV1 48b", 20),
                        0x0E: ("Mifare Ultralight EV1 128b", 41),
                    }
                elif version[2] == 4 and version[4] == 1 and version[5] == 0:
                    # NTAG 210/212/213/215/216 V0
                    size_map = {
                        0x0B: ("NTAG 210", 20),
                        0x0E: ("NTAG 212", 41),
                        0x0F: ("NTAG 213", 45),
                        0x11: ("NTAG 215", 135),
                        0x13: ("NTAG 216", 231),
                    }
                else:
                    size_map = {}

                if version[6] in size_map:
                    tag_name, stop_page = size_map[version[6]]
            elif version is None and supports_auth:
                # Ultralight C
                tag_name = "Mifare Ultralight C"
                stop_page = 48
            elif version is None and not supports_auth:
                try:
                    # Invalid command returning a NAK means that's some old type of NTAG.
                    self.cmd.hf14a_raw(
                        options=options,
                        resp_timeout_ms=100,
                        data=struct.pack("!B", 0xFF),
                    )

                    print(
                        color_string(
                            (CY, "Tag is likely NTAG 20x, reading until first error.")
                        )
                    )
                    stop_page = 256
                except (ValueError, CommandInvalidError, TimeoutError):
                    # Regular Ultralight
                    tag_name = "Mifare Ultralight"
                    stop_page = 16
            else:
                # This is probably Ultralight AES, but we don't support this one yet.
                pass

            if tag_name is not None:
                print(f" - Detected tag type as {tag_name}.")

            if stop_page is None:
                err_str = "Couldn't autodetect the expected card size, reading until first error."
                print(f"- {color_string((CY, err_str))}")
                stop_page = 256

        needs_stop = False

        if param.key is not None:
            try:
                resp = self.cmd.hf14a_raw(
                    options=options,
                    resp_timeout_ms=200,
                    data=struct.pack("!B", 0x1B) + param.key,
                )

                needs_stop = len(resp) < 2
                if not needs_stop:
                    print(f" - PACK: {resp[:2].hex()}")
            except Exception:
                # failed auth may cause tags to be lost
                needs_stop = True

            options["auto_select"] = 0

        # this handles auth failure
        if needs_stop:
            print(color_string((CR, " - Auth failed")))
            if fd is not None:
                fd.close()
                fd = None

        for i in range(args.page, stop_page):
            # this could be done once in theory but the command would need to be optimized properly
            if param.key is not None and not needs_stop:
                resp = self.cmd.hf14a_raw(
                    options=options,
                    resp_timeout_ms=200,
                    data=struct.pack("!B", 0x1B) + param.key,
                )
                options["auto_select"] = 0  # prevent resets

            # disable the rf field after the last command
            if i == (stop_page - 1) or needs_stop:
                options["keep_rf_field"] = 0

            try:
                resp = self.cmd.hf14a_raw(
                    options=options,
                    resp_timeout_ms=200,
                    data=struct.pack("!BB", 0x30, i),
                )
            except (ValueError, CommandInvalidError, TimeoutError):
                # probably lost tag, but we still need to disable rf field
                resp = None

            if needs_stop:
                # break if this command was sent just to disable RF field
                break
            elif resp is None or len(resp) == 0:
                # we need to disable RF field if we reached the last valid page so send one more read command
                needs_stop = True
                continue

            # after the read we are sure we no longer need to select again
            options["auto_select"] = 0

            # TODO: can be optimized as we get 4 pages at once but beware of wrapping
            # in case of end of memory or LOCK on ULC and no key provided
            data = resp[:4]
            print(f" - Page {i:2}: {data.hex()}")
            if fd is not None:
                if save_as_eml:
                    fd.write(data.hex() + "\n")
                else:
                    fd.write(data)

        if needs_stop and stop_page != 256:
            print(f"- {color_string((CY, 'Dump is shorter than expected.'))}")
        if args.file != "":
            print(f"- {color_string((CG, f'Dump written in {args.file}.'))}")

    def on_exec(self, args: argparse.Namespace):
        param = self.get_param(args)

        file_type = args.type
        fd = None
        save_as_eml = False

        if args.file != "":
            if file_type is None:
                if args.file.endswith(".eml") or args.file.endswith(".txt"):
                    file_type = "hex"
                else:
                    file_type = "bin"

            if file_type == "hex":
                fd = open(args.file, "w+")
                save_as_eml = True
            else:
                fd = open(args.file, "wb+")

        if fd is not None:
            with fd:
                fd.truncate(0)
                self.do_dump(args, param, fd, save_as_eml)
        else:
            self.do_dump(args, param, fd, save_as_eml)


@hf_mfu.command("version")
class HFMFUVERSION(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Request MIFARE Ultralight / NTAG version data."
        return parser

    def on_exec(self, args: argparse.Namespace):
        options = {
            "activate_rf_field": 0,
            "wait_response": 1,
            "append_crc": 1,
            "auto_select": 1,
            "keep_rf_field": 0,
            "check_response_crc": 1,
        }

        resp = self.cmd.hf14a_raw(
            options=options, resp_timeout_ms=200, data=struct.pack("!B", 0x60)
        )
        print(f" - Data: {resp[:8].hex()}")


@hf_mfu.command("signature")
class HFMFUSIGNATURE(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Request MIFARE Ultralight / NTAG ECC signature data."
        return parser

    def on_exec(self, args: argparse.Namespace):
        options = {
            "activate_rf_field": 0,
            "wait_response": 1,
            "append_crc": 1,
            "auto_select": 1,
            "keep_rf_field": 0,
            "check_response_crc": 1,
        }

        resp = self.cmd.hf14a_raw(
            options=options, resp_timeout_ms=200, data=struct.pack("!BB", 0x3C, 0x00)
        )
        print(f" - Data: {resp[:32].hex()}")


@hf_mfu.command("authnonce")
class HFMFUAUTHNONCE(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Get authentication nonce from MIFARE Ultralight C tag."
        return parser

    def on_exec(self, args: argparse.Namespace):
        options = {
            "activate_rf_field": 0,
            "wait_response": 1,
            "append_crc": 1,
            "auto_select": 1,
            "keep_rf_field": 0,
            "check_response_crc": 1,
        }

        resp = self.cmd.hf14a_raw(
            options=options, resp_timeout_ms=200, data=struct.pack("!BB", 0x1A, 0x00)
        )
        # Response is 0xAF + 8 bytes nonce + 2 bytes CRC = 11 bytes
        # We want to display just the 8-byte nonce (skip 0xAF prefix)
        if len(resp) >= 9 and resp[0] == 0xAF:
            print(f" - Nonce: {resp[1:9].hex()}")
        else:
            print(f" - Error: Unexpected response: {resp.hex()}")


class CrackEffect:
    """
    A class to create a visual effect of cracking blocks of data.
    """

    def __init__(
        self, num_blocks: int = 4, block_size: int = 8, scramble_delay: float = 0.01
    ):
        """
        Initialize the CrackEffect class with the given parameters.

        Args:
            num_blocks (int): Number of blocks to display. Default is 4.
            block_size (int): Size of each block in characters. Default is 8.
            scramble_delay (float): Delay between each scramble update in seconds. Default is 0.01.
        """
        self.num_blocks = num_blocks
        self.block_size = block_size
        self.scramble_delay = scramble_delay
        self.message_queue = queue.Queue()
        self.revealed = [""] * num_blocks
        self.stop_event = threading.Event()
        self.cracked_blocks = set()
        self.display_lock = threading.Lock()
        self.output_enabled = True

    def generate_random_hex(self) -> str:
        """Generate a random hex string of block_size length."""
        import random

        hex_chars = "0123456789ABCDEF"
        return "".join(random.choice(hex_chars) for _ in range(self.block_size))

    def format_block(self, block: str, is_cracked: bool) -> str:
        """Format a block with appropriate color based on its state."""
        if is_cracked:
            return f"\033[1;34m{block}\033[0m"  # Bold blue
        return f"\033[96m{block}\033[0m"  # Bright cyan

    def draw_static_box(self):
        """Draw the initial static box."""
        if not self.output_enabled:
            return
        width = (self.block_size + 1) * self.num_blocks + 4
        print("")  # Add some padding above
        print("╔" + "═" * width + "╗")
        print("║" + " " * width + "║")
        print("║" + " " * width + "║")
        print("║" + " " * width + "║")
        print("╚" + "═" * width + "╝")
        # Move cursor to the middle line
        sys.stdout.write("\033[3A")  # Move up 3 lines to middle row
        sys.stdout.flush()

    def print_above(self, data):
        """Print the given data above the box and redraws the box."""
        if not self.output_enabled:
            print(data)
            return
        with self.display_lock:
            # Move cursor above the box and clean the line
            sys.stdout.write("\033[2A\033[1G\033[K" + data)
            self.draw_static_box()

    def display_current_state(self):
        """Display the current state of all blocks."""
        if not self.output_enabled:
            return
        with self.display_lock:
            formatted_blocks = [
                self.format_block(block, i in self.cracked_blocks)
                for i, block in enumerate(self.revealed)
            ]
            display_text = " ".join(formatted_blocks)

            # Update only the middle line
            sys.stdout.write(f"\r║  {display_text}   ║")
            sys.stdout.flush()

    def scramble_effect(self):
        """Run the main loop for the scrambling effect."""
        if not self.output_enabled:
            return
        while not self.stop_event.is_set():
            # Update all non-cracked blocks with random values
            for block in range(self.num_blocks):
                if block not in self.cracked_blocks:
                    self.revealed[block] = self.generate_random_hex()

            self.display_current_state()
            time.sleep(self.scramble_delay)

    def erase_key(self):
        """Erase random parts of the key."""
        if not self.output_enabled:
            return
        for block in range(self.num_blocks):
            if block not in self.cracked_blocks:
                self.revealed[block] = "." * self.block_size
        self.display_current_state()

    def process_message_queue(self):
        """Process incoming cracked blocks from the queue."""
        if not self.output_enabled:
            return
        while not self.stop_event.is_set():
            try:
                block_idx, cracked_text = self.message_queue.get(timeout=0.1)
                self.revealed[block_idx] = cracked_text
                self.cracked_blocks.add(block_idx)
                self.display_current_state()

                # Check if all blocks are cracked
                if len(self.cracked_blocks) == self.num_blocks:
                    self.stop_event.set()
                    print("\n" * 3)  # Add newlines after completion
                    break
            except queue.Empty:
                continue
            except Exception as e:
                print(f"\nError processing message: {e}")
                break

    def add_cracked_block(self, block_idx: int, text: str):
        """Add a cracked block to the message queue."""
        if not 0 <= block_idx < self.num_blocks:
            raise ValueError(f"Block index {block_idx} out of range")
        if len(text) != self.block_size:
            raise ValueError(f"Block text must be {self.block_size} characters")
        self.message_queue.put((block_idx, text))

    def start(self):
        """Start the cracking effect."""
        self.draw_static_box()

        # Create and start the worker threads
        scramble_thread = threading.Thread(target=self.scramble_effect)
        process_thread = threading.Thread(target=self.process_message_queue)

        scramble_thread.daemon = True
        process_thread.daemon = True

        scramble_thread.start()
        process_thread.start()

        # Wait for both threads to complete
        process_thread.join()
        self.stop_event.set()
        scramble_thread.join()


@hf_mfu.command("ulcg")
class HFMFUULCG(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Key recovery for Giantec ULCG and USCUID-UL cards (won't work on NXP cards!)"
        parser.add_argument(
            "-c",
            "--challenges",
            type=int,
            default=1000,
            help="Number of challenges to collect (default: 1000)",
        )
        parser.add_argument(
            "-t",
            "--threads",
            type=int,
            default=1,
            help="Number of threads for key recovery (default: 1)",
        )
        parser.add_argument(
            "-j",
            "--json",
            type=str,
            help="Path to JSON file to load or save challenges",
        )
        parser.add_argument(
            "-o",
            "--offline",
            action="store_true",
            help="Use offline mode with pre-collected challenges",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        import json

        if not args.offline:
            challenges = self.collect_challenges(args.challenges)
            if challenges is None:
                return
            if args.json:
                with open(args.json, "w") as f:
                    json.dump(challenges, f)
                print(f"[+] Challenges saved to {args.json}.")
                print("[!] Beware that the card key is now erased!")
                return
        else:
            if not args.json:
                print("[-] Error: --json required for offline mode")
                return
            with open(args.json, "r") as f:
                challenges = json.load(f)

        self.crack_key(challenges, args.threads, args.offline)

    def collect_challenges(self, num_challenges):
        """Collect challenges from the card and check if it is vulnerable."""
        # Sanity check: make sure an Ultralight C is detected
        resp = self.cmd.hf14a_scan()
        if resp is None or len(resp) == 0:
            print("[-] Error: No tag detected")
            return None

        # Check SAK for Ultralight C (SAK should be 0x00)
        print("[+] Checking for Ultralight C...")

        # Check AUTH0 configuration
        options = {
            "activate_rf_field": 0,
            "wait_response": 1,
            "append_crc": 1,
            "auto_select": 1,
            "keep_rf_field": 0,
            "check_response_crc": 1,
        }

        # Read page 40-43 (config pages)
        resp = self.cmd.hf14a_raw(
            options=options, resp_timeout_ms=200, data=struct.pack("!BB", 0x30, 0x28)
        )  # READ page 40

        if len(resp) < 16:
            print(
                "[-] Error: Card not unlocked. Run relay attack in UNLOCK mode first."
            )
            return None

        # Check AUTH0 (should be >= 0x30)
        minimum_auth_page = resp[8]
        if minimum_auth_page < 48:
            print(
                "[-] Error: Card not unlocked. Run relay attack in UNLOCK mode first."
            )
            return None

        # Check lock bit
        is_locked_key = ((resp[1] & 0x80) >> 7) == 1
        if is_locked_key:
            print("[-] Error: Card is not vulnerable (key is locked)")
            return None

        print(
            "[+] All sanity checks \033[1;32mpassed\033[0m. Checking if card is vulnerable.\033[?25l"
        )

        # Collect 100 challenges to check for collision
        challenges_collected = 0
        challenges_100 = set()
        challenges = {}
        collision = False

        while challenges_collected < num_challenges:
            resp = self.cmd.hf14a_raw(
                options=options,
                resp_timeout_ms=200,
                data=struct.pack("!BB", 0x1A, 0x00),
            )
            if len(resp) >= 9 and resp[0] == 0xAF:
                hex_challenge = resp[1:9].hex().upper()
                if hex_challenge in challenges_100:
                    collision = True
                    challenges["challenge_100"] = hex_challenge
                    break
                else:
                    challenges_100.add(hex_challenge)
                challenges_collected += 1

        print(f"\r[+] Challenges collected: \033[96m{challenges_collected}\033[0m")
        if collision:
            print("[+] Status: \033[1;31mVulnerable\033[0m\033[?25h")
        else:
            print("[+] Status: \033[1;32mNot vulnerable\033[0m\033[?25h")
            return None

        # Card is vulnerable, proceed with attack
        print("[+] Collecting key-specific challenges...")

        # Overwrite block 47 and collect challenge_75
        self.write_block(47, b"\x00\x00\x00\x00")
        resp = self.cmd.hf14a_raw(
            options=options, resp_timeout_ms=200, data=struct.pack("!BB", 0x1A, 0x00)
        )
        if len(resp) >= 9 and resp[0] == 0xAF:
            challenges["challenge_75"] = resp[1:9].hex().upper()
        print("[+] 75 collection complete")

        # Overwrite block 46 and collect challenge_50
        self.write_block(46, b"\x00\x00\x00\x00")
        resp = self.cmd.hf14a_raw(
            options=options, resp_timeout_ms=200, data=struct.pack("!BB", 0x1A, 0x00)
        )
        if len(resp) >= 9 and resp[0] == 0xAF:
            challenges["challenge_50"] = resp[1:9].hex().upper()
        print("[+] 50 collection complete")

        # Overwrite block 45 and collect challenge_25
        self.write_block(45, b"\x00\x00\x00\x00")
        resp = self.cmd.hf14a_raw(
            options=options, resp_timeout_ms=200, data=struct.pack("!BB", 0x1A, 0x00)
        )
        if len(resp) >= 9 and resp[0] == 0xAF:
            challenges["challenge_25"] = resp[1:9].hex().upper()
        print("[+] 25 collection complete")

        # Overwrite block 44 and collect challenge_0
        self.write_block(44, b"\x00\x00\x00\x00")
        resp = self.cmd.hf14a_raw(
            options=options, resp_timeout_ms=200, data=struct.pack("!BB", 0x1A, 0x00)
        )
        if len(resp) >= 9 and resp[0] == 0xAF:
            challenges["challenge_0"] = resp[1:9].hex().upper()
        print("[+] 0 collection complete")

        return challenges

    def write_block(self, block, data):
        """Write a block using hf14a_raw"""
        options = {
            "activate_rf_field": 0,
            "wait_response": 1,
            "append_crc": 1,
            "auto_select": 1,
            "keep_rf_field": 0,
            "check_response_crc": 1,
        }
        # WRITE command (0xA2) + block number + 4 bytes of data
        cmd_data = struct.pack("!BB4s", 0xA2, block, data)
        self.cmd.hf14a_raw(options=options, resp_timeout_ms=200, data=cmd_data)

    def crack_key(self, challenges, num_threads, offline):
        """Crack the key using collected challenges"""
        import signal
        import traceback

        key_segment_values = {0: "00" * 4, 1: "00" * 4, 2: "00" * 4, 3: "00" * 4}
        key_found = False

        print("[+] Cracking in progress...\033[?25l")

        # Create and start the cracking effect
        crack_effect = CrackEffect()
        effect_thread = threading.Thread(target=crack_effect.start)
        effect_thread.start()

        def signal_handler(sig, frame):
            print("\n\n\n[!] Interrupt received, stopping...\033[?25h")
            crack_effect.stop_event.set()
            sys.exit(0)

        signal.signal(signal.SIGINT, signal_handler)

        ciphertexts = {
            1: challenges["challenge_25"],
            0: challenges["challenge_50"],
            3: challenges["challenge_75"],
            2: challenges["challenge_100"],
        }

        try:
            for key_segment_idx in [1, 0, 3, 2]:
                ciphertext = ciphertexts[key_segment_idx]

                cmd = [
                    str(default_cwd / "mfulc_des_brute"),
                    "-c",
                    challenges["challenge_0"],
                    ciphertext,
                    "".join(key_segment_values.values()),
                    str(key_segment_idx + 1),
                    str(num_threads),
                ]

                try:
                    result = subprocess.run(
                        cmd, capture_output=True, text=True, timeout=3600
                    )

                    if "Could not detect LFSR" in result.stderr:
                        key_found = False
                        crack_effect.stop_event.set()
                        crack_effect.erase_key()
                        print(f"\n\n\n[-] Error: {result.stderr}\033[?25h")
                        break

                    if "No matching key was found" in result.stdout:
                        key_found = False
                        crack_effect.stop_event.set()
                        crack_effect.erase_key()
                        print(
                            f"\n\n\n[-] Error: No matching key found for segment {key_segment_idx + 1}\033[?25h"
                        )
                        break

                    if "Full key (hex): " not in result.stdout:
                        key_found = False
                        crack_effect.stop_event.set()
                        crack_effect.erase_key()
                        print(
                            "\n\n\n[-] Error: Unexpected output from mfulc_des_brute\033[?25h"
                        )
                        break

                    # Extract the key segment from output
                    full_key_line = [
                        line
                        for line in result.stdout.split("\n")
                        if "Full key (hex):" in line
                    ][0]
                    full_key = full_key_line.split("Full key (hex): ")[1].strip()
                    key_segment_values[key_segment_idx] = full_key[
                        (8 * key_segment_idx) :
                    ][:8]
                    key_found = True
                    crack_effect.add_cracked_block(
                        key_segment_idx, key_segment_values[key_segment_idx]
                    )

                except subprocess.TimeoutExpired:
                    key_found = False
                    crack_effect.stop_event.set()
                    crack_effect.erase_key()
                    print(
                        f"\n\n\n[-] Error: Timeout cracking segment {key_segment_idx + 1}\033[?25h"
                    )
                    break
                except Exception as e:
                    key_found = False
                    crack_effect.stop_event.set()
                    crack_effect.erase_key()
                    print(f"\n\n\n[-] Error: {e}\033[?25h")
                    break
        except Exception as e:
            crack_effect.stop_event.set()
            print(f"\n\n\nAn error occurred: {e}\033[?25h")
            traceback.print_exc()
        finally:
            effect_thread.join()

        if key_found:
            result_key = "".join(key_segment_values.values())
            formatted_key = f"\033[1;34m{result_key}\033[0m"
            print(f"[+] Found key: {formatted_key}\033[?25h")
            if offline:
                print(
                    "You can restore found key on the card with appropriate write commands"
                )
            else:
                # Restore the key on the card
                print("[+] Restoring key to card...")
                key_bytes = bytes.fromhex(result_key)

                # Need to swap endianness in 8-byte chunks before writing
                # UL-C stores key with swapped endianness
                key_swapped = bytearray(16)
                # Swap first 8 bytes
                for i in range(8):
                    key_swapped[i] = key_bytes[7 - i]
                # Swap second 8 bytes
                for i in range(8):
                    key_swapped[8 + i] = key_bytes[15 - i]

                # Write 4 blocks of 4 bytes each
                for i in range(4):
                    block = 44 + i
                    data = bytes(key_swapped[i * 4 : (i + 1) * 4])
                    self.write_block(block, data)
                print("[+] Key restored on the card")


@hf_mfu.command("econfig")
class HFMFUEConfig(SlotIndexArgsAndGoUnit, HF14AAntiCollArgsUnit, DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Settings of Mifare Ultralight / NTAG emulator"
        self.add_slot_args(parser)
        self.add_hf14a_anticoll_args(parser)
        uid_magic_group = parser.add_mutually_exclusive_group()
        uid_magic_group.add_argument(
            "--enable-uid-magic", action="store_true", help="Enable UID magic mode"
        )
        uid_magic_group.add_argument(
            "--disable-uid-magic", action="store_true", help="Disable UID magic mode"
        )

        # Add this new write mode parameter
        write_names = [w.name for w in MifareUltralightWriteMode.list()]
        help_str = "Write Mode: " + ", ".join(write_names)
        parser.add_argument(
            "--write", type=str, help=help_str, metavar="MODE", choices=write_names
        )

        parser.add_argument(
            "--set-version",
            type=bytes.fromhex,
            help="Set data to be returned by the GET_VERSION command.",
        )
        parser.add_argument(
            "--set-signature",
            type=bytes.fromhex,
            help="Set data to be returned by the READ_SIG command.",
        )
        parser.add_argument(
            "--reset-auth-cnt",
            action="store_true",
            help="Resets the counter of unsuccessful authentication attempts.",
        )

        detection_group = parser.add_mutually_exclusive_group()
        detection_group.add_argument(
            "--enable-log",
            action="store_true",
            help="Enable password authentication logging",
        )
        detection_group.add_argument(
            "--disable-log",
            action="store_true",
            help="Disable password authentication logging",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        aux_data_changed = False
        aux_data_change_requested = False

        if args.set_version is not None:
            aux_data_change_requested = True
            aux_data_changed = True

            if len(args.set_version) != 8:
                print(color_string((CR, "Version data should be 8 bytes long.")))
                return

            try:
                self.cmd.mf0_ntag_set_version_data(args.set_version)
            except (ValueError, CommandInvalidError, TimeoutError):
                print(
                    color_string((CR, "Tag type does not support GET_VERSION command."))
                )
                return

        if args.set_signature is not None:
            aux_data_change_requested = True
            aux_data_changed = True

            if len(args.set_signature) != 32:
                print(color_string((CR, "Signature data should be 32 bytes long.")))
                return

            try:
                self.cmd.mf0_ntag_set_signature_data(args.set_signature)
            except (ValueError, CommandInvalidError, TimeoutError):
                print(color_string((CR, "Tag type does not support READ_SIG command.")))
                return

        if args.reset_auth_cnt:
            aux_data_change_requested = True
            old_value = self.cmd.mfu_reset_auth_cnt()
            if old_value != 0:
                aux_data_changed = True
                print(
                    f"- Unsuccessful auth counter has been reset from {old_value} to 0."
                )

        # collect current settings
        anti_coll_data = self.cmd.hf14a_get_anti_coll_data()
        if len(anti_coll_data) == 0:
            print(
                color_string(
                    (CR, f"Slot {self.slot_num} does not contain any HF 14A config")
                )
            )
            return
        uid = anti_coll_data["uid"]
        atqa = anti_coll_data["atqa"]
        sak = anti_coll_data["sak"]
        ats = anti_coll_data["ats"]
        slotinfo = self.cmd.get_slot_info()
        fwslot = SlotNumber.to_fw(self.slot_num)
        hf_tag_type = TagSpecificType(slotinfo[fwslot]["hf"])
        if hf_tag_type not in [
            TagSpecificType.MF0ICU1,
            TagSpecificType.MF0ICU2,
            TagSpecificType.MF0UL11,
            TagSpecificType.MF0UL21,
            TagSpecificType.NTAG_210,
            TagSpecificType.NTAG_212,
            TagSpecificType.NTAG_213,
            TagSpecificType.NTAG_215,
            TagSpecificType.NTAG_216,
        ]:
            print(
                color_string(
                    (
                        CR,
                        f"Slot {self.slot_num} not configured as MIFARE Ultralight / NTAG",
                    )
                )
            )
            return
        change_requested, change_done, uid, atqa, sak, ats = self.update_hf14a_anticoll(
            args, uid, atqa, sak, ats
        )

        if args.enable_uid_magic:
            change_requested = True
            self.cmd.mf0_ntag_set_uid_magic_mode(True)
            magic_mode = True
        elif args.disable_uid_magic:
            change_requested = True
            self.cmd.mf0_ntag_set_uid_magic_mode(False)
            magic_mode = False
        else:
            magic_mode = self.cmd.mf0_ntag_get_uid_magic_mode()

        # Add this new write mode handling
        write_mode = None
        if args.write is not None:
            change_requested = True
            new_write_mode = MifareUltralightWriteMode[args.write]
            try:
                current_write_mode = self.cmd.mf0_ntag_get_write_mode()
                if new_write_mode != current_write_mode:
                    self.cmd.mf0_ntag_set_write_mode(new_write_mode)
                    change_done = True
                    write_mode = new_write_mode
                else:
                    print(color_string((CY, "Requested write mode already set")))
            except (ValueError, CommandInvalidError, TimeoutError):
                print(
                    color_string(
                        (
                            CR,
                            "Failed to set write mode. Check if device firmware supports this feature.",
                        )
                    )
                )

        detection = self.cmd.mf0_ntag_get_detection_enable()
        if args.enable_log:
            change_requested = True
            if detection is not None:
                if not detection:
                    detection = True
                    self.cmd.mf0_ntag_set_detection_enable(detection)
                    change_done = True
                else:
                    print(
                        color_string(
                            (
                                CY,
                                "Requested logging of MFU authentication data already enabled",
                            )
                        )
                    )
            else:
                print(
                    color_string(
                        (CR, "Detection functionality not available in this firmware")
                    )
                )
        elif args.disable_log:
            change_requested = True
            if detection is not None:
                if detection:
                    detection = False
                    self.cmd.mf0_ntag_set_detection_enable(detection)
                    change_done = True
                else:
                    print(
                        color_string(
                            (
                                CY,
                                "Requested logging of MFU authentication data already disabled",
                            )
                        )
                    )
            else:
                print(
                    color_string(
                        (CR, "Detection functionality not available in this firmware")
                    )
                )

        if change_done or aux_data_changed:
            print(" - MFU/NTAG Emulator settings updated")
        if not (change_requested or aux_data_change_requested):
            atqa_string = f"{atqa.hex().upper()} (0x{int.from_bytes(atqa, byteorder='little'):04x})"
            print(f"- {'Type:':40}{color_string((CY, hf_tag_type))}")
            print(f"- {'UID:':40}{color_string((CY, uid.hex().upper()))}")
            print(f"- {'ATQA:':40}{color_string((CY, atqa_string))}")
            print(f"- {'SAK:':40}{color_string((CY, sak.hex().upper()))}")
            if len(ats) > 0:
                print(f"- {'ATS:':40}{color_string((CY, ats.hex().upper()))}")

            # Display UID Magic status
            magic_status = "enabled" if magic_mode else "disabled"
            print(f"- {'UID Magic:':40}{color_string((CY, magic_status))}")

            # Add this to display write mode if available
            try:
                write_mode = MifareUltralightWriteMode(
                    self.cmd.mf0_ntag_get_write_mode()
                )
                print(f"- {'Write mode:':40}{color_string((CY, write_mode))}")
            except (ValueError, CommandInvalidError, TimeoutError):
                # Write mode not supported in current firmware
                pass

            # Existing version/signature display code
            try:
                version = self.cmd.mf0_ntag_get_version_data().hex().upper()
                print(f"- {'Version:':40}{color_string((CY, version))}")
            except (ValueError, CommandInvalidError, TimeoutError):
                pass

            try:
                signature = self.cmd.mf0_ntag_get_signature_data().hex().upper()
                print(f"- {'Signature:':40}{color_string((CY, signature))}")
            except (ValueError, CommandInvalidError, TimeoutError):
                pass

            try:
                detection = (
                    color_string((CG, "enabled"))
                    if self.cmd.mf0_ntag_get_detection_enable()
                    else color_string((CR, "disabled"))
                )
                print(f"- {'Log (password) mode:':40}{f'{detection}'}")
            except (ValueError, CommandInvalidError, TimeoutError):
                pass


@hf_mfu.command("edetect")
class HFMFUEDetect(SlotIndexArgsAndGoUnit, DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Get Mifare Ultralight / NTAG emulator detection logs"
        self.add_slot_args(parser)
        parser.add_argument(
            "--count",
            type=int,
            help="Number of log entries to retrieve",
            metavar="COUNT",
        )
        parser.add_argument(
            "--index",
            type=int,
            default=0,
            help="Starting index (default: 0)",
            metavar="INDEX",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        detection_enabled = self.cmd.mf0_ntag_get_detection_enable()
        if not detection_enabled:
            print(color_string((CY, "Detection logging is disabled for this slot")))
            return

        total_count = self.cmd.mf0_ntag_get_detection_count()
        print(f"Total detection log entries: {total_count}")

        if total_count == 0:
            print(color_string((CY, "No detection logs available")))
            return

        if args.count is not None:
            entries_to_get = min(args.count, total_count - args.index)
        else:
            entries_to_get = total_count - args.index

        if entries_to_get <= 0:
            print(color_string((CY, f"No entries available from index {args.index}")))
            return

        logs = self.cmd.mf0_ntag_get_detection_log(args.index)

        print(
            f"\nPassword detection logs (showing {len(logs)} entries from index {args.index}):"
        )
        print("-" * 50)

        for i, log_entry in enumerate(logs):
            actual_index = args.index + i
            password = log_entry["password"]
            print(f"{actual_index:3d}: {color_string((CY, password.upper()))}")
