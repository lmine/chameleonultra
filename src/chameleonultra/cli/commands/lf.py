"""CLI command module: ``lf``."""

from __future__ import annotations

import argparse
import re
import struct


from chameleonultra.cli import state as _cli_state
from chameleonultra.cli.formatting import (
    C0,
    CG,
    CR,
    CY,
    color_string,
)
from chameleonultra.cli.parser import ArgsParserError, ArgumentParserNoExit
from chameleonultra.cli.registry import (
    lf,
    lf_em_410x,
    lf_em_4x05,
    lf_generic,
    lf_hid_prox,
    lf_idteck,
    lf_ioprox,
    lf_jablotron,
    lf_pac,
    lf_pyramid,
    lf_viking,
)
from chameleonultra.protocol import (
    HIDFormat,
    SlotNumber,
    Status,
    TagSpecificType,
)
from chameleonultra.cli.commands.base import (
    LFEMIdArgsUnit,
    LFHIDIdArgsUnit,
    LFHIDIdReadArgsUnit,
    LFIOProxIdArgsUnit,
    LFIOProxReadArgsUnit,
    LFIdteckIdArgsUnit,
    LFJablotronIdArgsUnit,
    LFPacIdArgsUnit,
    LFVikingIdArgsUnit,
    ReaderRequiredUnit,
    SlotIndexArgsAndGoUnit,
)
from chameleonultra.cli.commands.lf_codecs import (
    _idteck_frame_info,
    jablotron_card_id,
    pac_encode_raw,
    pyramid_decode,
)

@lf_em_410x.command("read")
class LFEMRead(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Scan em410x tag and print id"
        return parser

    def on_exec(self, args: argparse.Namespace):
        data = self.cmd.em410x_scan()
        print(f"{TagSpecificType(data[0])}: {color_string((CG, data[1].hex()))}")


@lf_em_410x.command("write")
class LFEM410xWriteT55xx(LFEMIdArgsUnit, ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Write em410x id to t55xx"
        return self.add_card_arg(parser, required=True)

    def on_exec(self, args: argparse.Namespace):
        id_hex = args.id
        if len(id_hex) not in (10, 26):
            raise ArgsParserError(
                "Writing to T55xx supports 5-byte EM410X (10 hex) or 13-byte Electra (26 hex) IDs."
            )
        id_bytes = bytes.fromhex(id_hex)
        self.cmd.em410x_write_to_t55xx(id_bytes)
        print(f" - EM410x ID write done: {id_hex}")


@lf_em_410x.command("econfig")
class LFEM410xEconfig(SlotIndexArgsAndGoUnit, LFEMIdArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set emulated em410x card id"
        self.add_slot_args(parser)
        self.add_card_arg(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.id is not None:
            self.cmd.em410x_set_emu_id(bytes.fromhex(args.id))
            print(" - Set em410x tag id success.")
        else:
            response = self.cmd.em410x_get_emu_id()
            print(" - Get em410x tag id success.")
            print(f"ID: {response.hex()}")


@lf_hid_prox.command("read")
class LFHIDProxRead(LFHIDIdReadArgsUnit, ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Scan hid prox tag and print card format, facility code, card number, issue level and OEM code"
        return self.add_card_arg(parser, required=True)

    def on_exec(self, args: argparse.Namespace):
        format = 0
        if args.format is not None:
            format = HIDFormat[args.format].value
        (format, fc, cn1, cn2, il, oem) = self.cmd.hidprox_scan(format)
        cn = (cn1 << 32) + cn2
        print(f"HIDProx/{HIDFormat(format)}")
        if fc > 0:
            print(f" FC: {color_string((CG, fc))}")
        if il > 0:
            print(f" IL: {color_string((CG, il))}")
        if oem > 0:
            print(f" OEM: {color_string((CG, oem))}")
        print(f" CN: {color_string((CG, cn))}")


@lf_hid_prox.command("write")
class LFHIDProxWriteT55xx(LFHIDIdArgsUnit, ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Write hidprox card data to t55xx"
        return self.add_card_arg(parser, required=True)

    def on_exec(self, args: argparse.Namespace):
        if args.fc is None:
            args.fc = 0
        if args.il is None:
            args.il = 0
        if args.oem is None:
            args.oem = 0
        format = HIDFormat[args.format]
        id = struct.pack(
            ">BIBIBH",
            format.value,
            args.fc,
            (args.cn >> 32),
            args.cn & 0xFFFFFFFF,
            args.il,
            args.oem,
        )
        self.cmd.hidprox_write_to_t55xx(id)
        print(f"HIDProx/{format}")
        if args.fc > 0:
            print(f" FC: {args.fc}")
        if args.il > 0:
            print(f" IL: {args.il}")
        if args.oem > 0:
            print(f" OEM: {args.oem}")
        print(f" CN: {args.cn}")
        print("write done.")


@lf_hid_prox.command("econfig")
class LFHIDProxEconfig(SlotIndexArgsAndGoUnit, LFHIDIdArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set emulated hidprox card id"
        self.add_slot_args(parser)
        self.add_card_arg(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.cn is not None:
            slotinfo = self.cmd.get_slot_info()
            selected = SlotNumber.from_fw(self.cmd.get_active_slot())
            lf_tag_type = TagSpecificType(slotinfo[selected - 1]["lf"])
            if lf_tag_type != TagSpecificType.HIDProx:
                print(f"{color_string((CR, 'WARNING'))}: Slot type not set to HIDProx.")
            if args.fc is None:
                args.fc = 0
            if args.il is None:
                args.il = 0
            if args.oem is None:
                args.oem = 0
            format = HIDFormat.H10301
            if args.format is not None:
                format = HIDFormat[args.format]
            id = struct.pack(
                ">BIBIBH",
                format.value,
                args.fc,
                (args.cn >> 32),
                args.cn & 0xFFFFFFFF,
                args.il,
                args.oem,
            )
            self.cmd.hidprox_set_emu_id(id)
            print(" - SET hidprox tag id success.")
        else:
            (format, fc, cn1, cn2, il, oem) = self.cmd.hidprox_get_emu_id()
            cn = (cn1 << 32) + cn2
            print(" - GET hidprox tag id success.")
            print(f" - HIDProx/{HIDFormat(format)}")
            if fc > 0:
                print(f"   FC: {color_string((CG, fc))}")
            if il > 0:
                print(f"   IL: {color_string((CG, il))}")
            if oem > 0:
                print(f"   OEM: {color_string((CG, oem))}")
            print(f"   CN: {color_string((CG, cn))}")


@lf_ioprox.command("read")
class LFIOProxRead(LFIOProxReadArgsUnit, ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Scan ioProx tag and print version, facility, card number and raw"
        )
        return self.add_card_arg(parser, required=False)

    def on_exec(self, args: argparse.Namespace):
        ver, fc, cn, raw8, *futureuse = self.cmd.ioprox_scan()
        print("ioProx XSF format")
        print(f"   Version: {color_string((CG, ver))}")
        print(f"   Facility: {color_string((CG, f'{fc} [0x{fc:02X}]'))}")
        print(f"   ID: {color_string((CY, cn))}")
        print(f"   Raw: {color_string((CY, raw8.hex().upper()))}")


@lf_ioprox.command("write")
class LFIOProxWriteT55xx(LFIOProxIdArgsUnit, ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Write ioProx card data to t55xx"
        return self.add_card_arg(parser, required=False)

    def on_exec(self, args: argparse.Namespace):
        # defaults
        ver = args.ver if args.ver is not None else 1
        fc = args.fc if args.fc is not None else 0
        cn = args.cn if args.cn is not None else 0

        # raw8 priority
        if args.raw8 is not None:
            raw8 = self.parse_raw8(args.raw8)
            ver, fc, cn, raw8, *futureuse = self.cmd.ioprox_decode_raw(raw8)
        else:
            res = self.cmd.ioprox_compose_id(args.ver, args.fc, args.cn)
            raw8 = res[3]

        payload16 = struct.pack(">BBH8s4x", ver & 0xFF, fc & 0xFF, cn & 0xFFFF, raw8)
        self.cmd.ioprox_write_to_t55xx(payload16)

        print("ioProx XSF format")
        print(f"   Version: {color_string((CG, ver))}")
        print(f"   Facility: {color_string((CG, f'{fc} [0x{fc:02X}]'))}")
        print(f"   ID: {color_string((CY, cn))}")
        print(f"   Raw: {color_string((CY, raw8.hex().upper()))}")
        print("Write done.")


@lf_ioprox.command("econfig")
class LFIOProxEconfig(SlotIndexArgsAndGoUnit, LFIOProxIdArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set/Get emulated ioProx card id (stored in slot)"
        self.add_slot_args(parser)
        self.add_card_arg(
            parser, required=False
        )  # SET when --cn or --raw present; GET otherwise
        return parser

    def on_exec(self, args: argparse.Namespace):
        do_set = (
            (args.cn is not None)
            or (args.raw8 is not None)
            or (args.fc is not None)
            or (args.ver is not None)
        )

        if do_set:
            # warn if slot isn't ioProx
            slotinfo = self.cmd.get_slot_info()
            selected = SlotNumber.from_fw(self.cmd.get_active_slot())
            lf_tag_type = TagSpecificType(slotinfo[selected - 1]["lf"])
            if lf_tag_type != TagSpecificType.ioProx:
                print(f"{color_string((CR, 'WARNING'))}: Slot type not set to IOProx.")

            # defaults
            ver = args.ver if args.ver is not None else 1
            fc = args.fc if args.fc is not None else 0
            cn = args.cn if args.cn is not None else 0

            # raw8 priority
            if args.raw8 is not None:
                raw8 = self.parse_raw8(args.raw8)
                ver, fc, cn, raw8, *futureuse = self.cmd.ioprox_decode_raw(raw8)
            else:
                res = self.cmd.ioprox_compose_id(args.ver, args.fc, args.cn)
                raw8 = res[3]

            payload16 = struct.pack(
                ">BBH8s4x", ver & 0xFF, fc & 0xFF, cn & 0xFFFF, raw8
            )

            self.cmd.ioprox_set_emu_id(payload16)

            print("ioProx XSF format")
            print(f"   Version: {color_string((CG, ver))}")
            print(f"   Facility: {color_string((CG, f'{fc} [0x{fc:02X}]'))}")
            print(f"   ID: {color_string((CY, cn))}")
            print(f"   Raw: {color_string((CY, raw8.hex().upper()))}")

        else:
            # GET
            ver, fc, cn, raw8, *futureuse = self.cmd.ioprox_get_emu_id()
            print("ioProx XSF format")
            print(f"   Version: {color_string((CG, ver))}")
            print(f"   Facility: {color_string((CG, f'{fc} [0x{fc:02X}]'))}")
            print(f"   ID: {color_string((CY, cn))}")
            print(f"   Raw: {color_string((CY, raw8.hex().upper()))}")


@lf_pac.command("read")
class LFPacRead(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Scan PAC/Stanley tag and print card ID"
        return parser

    def on_exec(self, args: argparse.Namespace):
        card_id = self.cmd.pac_scan()
        card_id_ascii = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in card_id)
        raw = pac_encode_raw(card_id)
        print(
            f" PAC/Stanley - CN: {color_string((CG, card_id_ascii))} | Raw: {raw.hex().upper()}"
        )


@lf_pac.command("write")
class LFPacWriteT55xx(LFPacIdArgsUnit, ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Write PAC/Stanley id to T55xx"
        return self.add_card_arg(parser, required=True)

    def on_exec(self, args: argparse.Namespace):
        id_bytes = bytes.fromhex(args.id)
        self.cmd.pac_write_to_t55xx(id_bytes)
        id_ascii = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in id_bytes)
        raw = pac_encode_raw(id_bytes)
        print(f" - PAC/Stanley write done - CN: {id_ascii} | Raw: {raw.hex().upper()}")


@lf_pac.command("econfig")
class LFPacEconfig(SlotIndexArgsAndGoUnit, LFPacIdArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set emulated PAC/Stanley card ID"
        self.add_slot_args(parser)
        self.add_card_arg(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.id is not None:
            slotinfo = self.cmd.get_slot_info()
            selected = SlotNumber.from_fw(self.cmd.get_active_slot())
            lf_tag_type = TagSpecificType(slotinfo[selected - 1]["lf"])
            if lf_tag_type != TagSpecificType.PAC:
                print(f"{color_string((CR, 'WARNING'))}: Slot type not set to PAC.")
            self.cmd.pac_set_emu_id(bytes.fromhex(args.id))
            print(" - Set PAC/Stanley tag id success.")
        else:
            response = self.cmd.pac_get_emu_id()
            card_id_ascii = "".join(
                chr(b) if 0x20 <= b < 0x7F else "." for b in response
            )
            raw = pac_encode_raw(response)
            print(" - Get PAC/Stanley tag id success.")
            print(f"CN: {card_id_ascii} | Raw: {raw.hex().upper()}")


@lf_viking.command("read")
class LFVikingRead(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Scan Viking tag and print id"
        return parser

    def on_exec(self, args: argparse.Namespace):
        id = self.cmd.viking_scan()
        print(f" Viking: {color_string((CG, id.hex()))}")


@lf_viking.command("write")
class LFVikingWriteT55xx(LFVikingIdArgsUnit, ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Write Viking id to t55xx"
        return self.add_card_arg(parser, required=True)

    def on_exec(self, args: argparse.Namespace):
        id_hex = args.id
        id_bytes = bytes.fromhex(id_hex)
        self.cmd.viking_write_to_t55xx(id_bytes)
        print(f" - Viking ID(8H): {id_hex} write done.")


@lf_viking.command("econfig")
class LFVikingEconfig(SlotIndexArgsAndGoUnit, LFVikingIdArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set emulated Viking card id"
        self.add_slot_args(parser)
        self.add_card_arg(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.id is not None:
            slotinfo = self.cmd.get_slot_info()
            selected = SlotNumber.from_fw(self.cmd.get_active_slot())
            lf_tag_type = TagSpecificType(slotinfo[selected - 1]["lf"])
            if lf_tag_type != TagSpecificType.Viking:
                print(f"{color_string((CR, 'WARNING'))}: Slot type not set to Viking.")
            self.cmd.viking_set_emu_id(bytes.fromhex(args.id))
            print(" - Set Viking tag id success.")
        else:
            response = self.cmd.viking_get_emu_id()
            print(" - Get Viking tag id success.")
            print(f"ID: {response.hex().upper()}")


@lf_idteck.command("write")
class LFIdteckWriteT55xx(LFIdteckIdArgsUnit, ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Clone an IDTECK PSK1 frame onto a T55xx tag."
        return self.add_card_arg(parser, required=True)

    def on_exec(self, args: argparse.Namespace):
        id_hex = args.id
        id_bytes = bytes.fromhex(id_hex)
        self.cmd.idteck_write_to_t55xx(id_bytes)
        print(f" - IDTECK frame {id_hex} written to T55xx.")


@lf_idteck.command("econfig")
class LFIdteckEconfig(SlotIndexArgsAndGoUnit, LFIdteckIdArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Get or set the IDTECK emulated id on a slot. "
            "Provide --id to set; omit it to read back the current value."
        )
        self.add_slot_args(parser)
        self.add_card_arg(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.id is not None:
            slotinfo = self.cmd.get_slot_info()
            selected = SlotNumber.from_fw(self.cmd.get_active_slot())
            lf_tag_type = TagSpecificType(slotinfo[selected - 1]["lf"])
            if lf_tag_type != TagSpecificType.IDTECK:
                print(
                    f"{color_string((CR, 'WARNING'))}: Slot LF type is not IDTECK. "
                    f"Set it with: hw slot type -s <n> -t IDTECK"
                )
            self.cmd.idteck_set_emu_id(bytes.fromhex(args.id))
            print(f" - IDTECK emu id set to {args.id.upper()}.")
        else:
            response = self.cmd.idteck_get_emu_id()
            info = _idteck_frame_info(response)
            print(f" - IDTECK emu id: {response.hex().upper()}")
            print(
                f"   Preamble : {info['preamble_hex']}"
                + (
                    ""
                    if info["preamble_valid"]
                    else f"  {color_string((CR, '(not IDTK)'))}"
                )
            )
            print(f"   Payload  : {info['payload_hex']}")
            print(f"   Card ID  : {info['card_id']} (0x{info['card_id']:06X})")
            chk_tag = (
                color_string((CG, "ok"))
                if info["checksum_valid"]
                else color_string((CY, "mismatch"))
            )
            print(
                f"   Checksum : 0x{info['checksum']:02X} (expected 0x{info['checksum_expected']:02X}, {chk_tag})"
            )


@lf.command("clone")
class LFT55xxClone(ReaderRequiredUnit):
    """
    Clone a scanned or manually-specified LF card ID onto a blank T55xx tag.

    Supported types and their required arguments:

      em410x   --id <10 hex>         e.g. --id DEADBEEF88
      electra  --id <26 hex>         e.g. --id DEADBEEF880102030405060708
      hid      -f <format> --cn <n>  e.g. -f H10301 --fc 10 --cn 1234
      ioprox   --ver <n> --fc <n> --cn <n>   OR   --raw8 <16 hex>
      pac      --id <8 ASCII>        e.g. --id 11223344
      viking   --id <8 hex>          e.g. --id DEADBEEF
      idteck   --id <16 hex>         e.g. --id 4944544BDEADBEEF
                                      (or 8 hex for payload only; preamble auto-prepended)

    Only supported on Chameleon Ultra (Lite has no LF writer).
    """

    TYPES = ["em410x", "electra", "hid", "ioprox", "pac", "viking", "idteck"]

    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Clone a LF card ID onto a blank T55xx tag.\n"
            "Supported types: em410x, electra, hid, ioprox, pac, viking, idteck.\n"
            "Only supported on Chameleon Ultra (Lite has no LF writer)."
        )
        parser.add_argument(
            "-t",
            "--type",
            type=str,
            required=True,
            choices=self.TYPES,
            metavar="TYPE",
            help="Card type: " + ", ".join(self.TYPES),
        )
        # EM410x / Electra / Viking
        parser.add_argument(
            "--id",
            type=str,
            required=False,
            metavar="HEX",
            help="Card ID in hex: 10 for em410x, 26 for electra, 8 for viking, 8 or 16 for idteck; 8 ASCII chars for pac",
        )
        # HID Prox
        parser.add_argument(
            "-f",
            "--format",
            type=str,
            required=False,
            choices=[x.name for x in HIDFormat],
            metavar="FORMAT",
            help="HID Prox format, e.g. H10301 (required for hid type)",
        )
        parser.add_argument(
            "--fc",
            type=int,
            required=False,
            metavar="INT",
            help="Facility code (HID / ioProx)",
        )
        parser.add_argument(
            "--cn",
            type=int,
            required=False,
            metavar="INT",
            help="Card number (HID / ioProx)",
        )
        parser.add_argument(
            "--il",
            type=int,
            required=False,
            metavar="INT",
            help="Issue level (HID, optional)",
        )
        parser.add_argument(
            "--oem",
            type=int,
            required=False,
            metavar="INT",
            help="OEM code (HID, optional)",
        )
        # ioProx
        parser.add_argument(
            "--ver",
            type=int,
            required=False,
            metavar="INT",
            help="Version byte (ioProx)",
        )
        parser.add_argument(
            "--raw8",
            type=str,
            required=False,
            metavar="HEX",
            help="ioProx raw 8 bytes in hex, e.g. 007854E03A5D65AB",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        # Clone requires LF writer — only available on Chameleon Ultra (not Lite)
        if self.cmd.get_device_model() != 0:
            print(" - Error: LF clone requires Chameleon Ultra. Lite has no LF writer.")
            return
        t = args.type

        if t in ("em410x", "electra"):
            if args.id is None:
                raise ArgsParserError("--id is required for em410x / electra")
            expected = 10 if t == "em410x" else 26
            if not re.match(r"^[a-fA-F0-9]{" + str(expected) + r"}$", args.id):
                raise ArgsParserError(
                    f"--id must be exactly {expected} hex characters for {t}"
                )
            id_bytes = bytes.fromhex(args.id)
            self.cmd.em410x_write_to_t55xx(id_bytes)
            label = "EM410x Electra" if t == "electra" else "EM410x"
            print(f" - {label} ID cloned to T55xx: {args.id.upper()}")

        elif t == "hid":
            if args.format is None:
                raise ArgsParserError("-f/--format is required for hid")
            if args.cn is None:
                raise ArgsParserError("--cn is required for hid")
            fmt = HIDFormat[args.format]
            fc = args.fc if args.fc is not None else 0
            il = args.il if args.il is not None else 0
            oem = args.oem if args.oem is not None else 0
            LFHIDIdArgsUnit.check_limits(fmt.value, fc, args.cn, il, oem)
            cn = args.cn
            id_bytes = struct.pack(
                ">BIBIBH",
                fmt.value,
                fc,
                (cn >> 32),
                cn & 0xFFFFFFFF,
                il,
                oem,
            )
            self.cmd.hidprox_write_to_t55xx(id_bytes)
            print(" - HID Prox cloned to T55xx")
            print(f"   Format : {fmt.name}")
            if fc:
                print(f"   FC     : {fc}")
            if il:
                print(f"   IL     : {il}")
            if oem:
                print(f"   OEM    : {oem}")
            print(f"   CN     : {cn}")

        elif t == "ioprox":
            ver = args.ver if args.ver is not None else 1
            fc = int(args.fc) if args.fc is not None else 0
            cn = args.cn if args.cn is not None else 0
            if args.raw8 is not None:
                raw8 = LFIOProxIdArgsUnit.parse_raw8(args.raw8)
                ver, fc, cn, raw8, *_ = self.cmd.ioprox_decode_raw(raw8)
            else:
                res = self.cmd.ioprox_compose_id(ver, fc, cn)
                raw8 = res[3]
            payload16 = struct.pack(
                ">BBH8s4x", ver & 0xFF, fc & 0xFF, cn & 0xFFFF, raw8
            )
            self.cmd.ioprox_write_to_t55xx(payload16)
            print(" - ioProx cloned to T55xx")
            print(f"   Ver    : {ver}")
            print(f"   FC     : {fc} [0x{fc:02X}]")
            print(f"   CN     : {cn}")
            print(f"   Raw8   : {raw8.hex().upper()}")

        elif t == "pac":
            if args.id is None:
                raise ArgsParserError("--id is required for pac (8 ASCII characters)")
            if len(args.id) != 8:
                raise ArgsParserError("--id must be exactly 8 ASCII characters for pac")
            id_bytes = args.id.encode("ascii")
            self.cmd.pac_write_to_t55xx(id_bytes)
            print(f" - PAC/Stanley ID cloned to T55xx: {args.id}")

        elif t == "viking":
            if args.id is None:
                raise ArgsParserError("--id is required for viking")
            if not re.match(r"^[a-fA-F0-9]{8}$", args.id):
                raise ArgsParserError(
                    "--id must be exactly 8 hex characters for viking"
                )
            id_bytes = bytes.fromhex(args.id)
            self.cmd.viking_write_to_t55xx(id_bytes)
            print(f" - Viking ID cloned to T55xx: {args.id.upper()}")

        elif t == "idteck":
            if args.id is None:
                raise ArgsParserError("--id is required for idteck (8 or 16 hex)")
            if re.match(r"^[a-fA-F0-9]{16}$", args.id):
                id_hex = args.id
            elif re.match(r"^[a-fA-F0-9]{8}$", args.id):
                id_hex = "4944544B" + args.id  # prepend "IDTK" preamble
            else:
                raise ArgsParserError("--id must be 8 or 16 hex characters for idteck")
            id_bytes = bytes.fromhex(id_hex)
            self.cmd.idteck_write_to_t55xx(id_bytes)
            print(f" - IDTECK frame cloned to T55xx: {id_hex.upper()}")


@lf_generic.command("adcread")
class LFADCGenericRead(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Read ADC and return the array"
        return parser

    def on_exec(self, args: argparse.Namespace):
        resp = self.cmd.adc_generic_read()

        if resp is not None:
            print(f"generic read data[{len(resp)}]:")
            width = 50
            for i in range(0, len(resp), width):
                chunk = resp[i : i + width]
                hexpart = " ".join(f"{b:02x}" for b in chunk)
                binpart = "".join("1" if b >= 0xBF else "0" for b in chunk)
                print(f"{i:04x} {hexpart:<{width * 3}} {binpart}")

            avg = 0
            for val in resp:
                avg += val
            print(f"avg: {hex(round(avg / len(resp)))}")
        else:
            print("generic read error")


@lf_jablotron.command("read")
class LFJablotronRead(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Scan Jablotron tag and print id"
        return parser

    def on_exec(self, args: argparse.Namespace):
        id = self.cmd.jablotron_scan()
        card_id = jablotron_card_id(id)
        print(f" Jablotron ID: {color_string((CG, id.hex().upper()))}")
        print(f" Card number:  {color_string((CY, str(card_id)))}")


@lf_jablotron.command("write")
class LFJablotronWriteT55xx(LFJablotronIdArgsUnit, ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Write Jablotron id to t55xx"
        return self.add_card_arg(parser, required=True)

    def on_exec(self, args: argparse.Namespace):
        id_hex = args.id
        id_bytes = bytes.fromhex(id_hex)
        self.cmd.jablotron_write_to_t55xx(id_bytes)
        print(f" - Jablotron ID: {id_hex.upper()} write done.")


@lf_jablotron.command("econfig")
class LFJablotronEconfig(SlotIndexArgsAndGoUnit, LFJablotronIdArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set emulated Jablotron card id"
        self.add_slot_args(parser)
        self.add_card_arg(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.id is not None:
            slotinfo = self.cmd.get_slot_info()
            selected = SlotNumber.from_fw(self.cmd.get_active_slot())
            lf_tag_type = TagSpecificType(slotinfo[selected - 1]["lf"])
            if lf_tag_type != TagSpecificType.Jablotron:
                print(
                    f"{color_string((CR, 'WARNING'))}: Slot type not set to Jablotron."
                )
            self.cmd.jablotron_set_emu_id(bytes.fromhex(args.id))
            print(" - Set Jablotron tag id success.")
        else:
            response = self.cmd.jablotron_get_emu_id()
            card_id = jablotron_card_id(response)
            print(" - Get Jablotron tag id success.")
            print(f"ID: {response.hex().upper()}")
            print(f"Card: {card_id}")


@lf_pyramid.command("read")
class LFPyramidRead(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Scan a Farpointe/Pyramid tag and print card number and raw frame"
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        raw = self.cmd.pyramid_scan()
        fmt_len, fc, card = pyramid_decode(raw)
        print("Farpointe/Pyramid")
        print(f"   Format length: {color_string((CG, str(fmt_len)))}")
        if fc is not None:
            print(f"   Facility:      {color_string((CG, f'{fc} [0x{fc:02X}]'))}")
        print(f"   Card number:   {color_string((CY, str(card)))}")
        print(f"   Raw:           {color_string((CY, raw.hex().upper()))}")


@lf_em_4x05.command("read")
class LFEm4x05Read(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Scan EM4x05 or EM4x69 tag (reader-talk-first) and print config, UID"
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        try:
            pwd = int(args.pwd, 16) if hasattr(args, "pwd") and args.pwd else 0
        except ValueError:
            print(f"{CR}Invalid password, expected hex{C0}")
            return
        (config, uid, uid_hi, is_em4x69, uid_block) = self.cmd.em4x05_scan(pwd=pwd)
        tag_label = "EM4x69" if is_em4x69 else "EM4x05"
        rl = bool((config >> 6) & 1)
        print(f" Tag type : {CG}{tag_label}{C0}")
        print(f" Config   : {CG}{config:#010x}{C0}")
        print(f" UID block: {CG}{uid_block}{C0}")
        if rl:
            print(
                f" Auth     : {CG}LOGIN used (pwd={args.pwd.upper() if hasattr(args, 'pwd') and args.pwd else '00000000'}){C0}"
            )
        if is_em4x69:
            uid64 = (uid_hi << 32) | uid
            print(f" UID (64) : {CG}{uid64:016x}{C0}")
        else:
            print(f" UID      : {CG}{uid:08x}{C0}")


@lf.command("sniff")
class LFSniff(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Capture raw LF field ADC samples (125kHz, 8µs/sample). "
            "~0x80 = field on, lower values = gap or no field."
        )
        parser.add_argument(
            "--timeout",
            type=int,
            default=2000,
            metavar="MS",
            help="Capture duration in milliseconds (default: 2000, max: 10000, firmware blocks for full duration)",
        )
        parser.add_argument(
            "--out",
            type=str,
            default=None,
            metavar="FILE",
            help="Save raw samples to binary file (for offline analysis)",
        )
        parser.add_argument(
            "--hex", action="store_true", help="Print hex dump of samples to screen"
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        timeout = max(1, min(10000, args.timeout))
        print(f" Capturing LF field for {timeout}ms at 125kHz (8µs/sample)...")
        resp = self.cmd.lf_sniff(timeout_ms=timeout)

        if resp.status != Status.LF_TAG_OK or not resp.data:
            print(f"{CR}No samples captured{C0}")
            return

        data = bytes(resp.data)
        _cli_state.last_lf_capture = data

        n = len(data)
        duration_ms = n * 8 / 1000
        print(f" Captured : {CG}{n}{C0} bytes ({duration_ms:.1f}ms)")

        mn = min(data)
        mx = max(data)
        mean = sum(data) // len(data)
        print(
            f" Range    : {CG}0x{mn:02x}{C0} – {CG}0x{mx:02x}{C0}  mean: {CG}0x{mean:02x}{C0}"
        )

        # Detect real field gaps — they drop to near zero (0x00-0x40),
        # well below the steady carrier (~0xb0). Use half of mean as threshold
        # to avoid false positives from the antenna startup transient.
        gap_threshold = mean // 2
        # Skip first 200 samples (1.6ms) to ignore startup ringing
        steady_data = data[200:]
        gap_count = sum(1 for b in steady_data if b < gap_threshold)
        if gap_count > 0:
            print(
                f" Gaps     : {CG}{gap_count}{C0} samples below 0x{gap_threshold:02x} (real field drops)"
            )
        else:
            print(
                f" Gaps     : {CR}none detected — flat carrier (no gap commands sent){C0}"
            )

        if args.hex:
            print()
            print(f"  addr  {'hex bytes':47s}  level")
            print(f"  ----  {'-' * 47}  ----------------")
            for i in range(0, min(n, 256), 16):
                row = data[i : i + 16]
                hex_part = " ".join(f"{b:02x}" for b in row)
                bar = ""
                for b in row:
                    if b < 0x10:
                        bar += "_"  # gap / field off
                    elif b < 0x40:
                        bar += "."  # ringing decay
                    elif b < 0x80:
                        bar += "-"  # low
                    elif b < 0xA0:
                        bar += "+"  # mid
                    elif b < 0xC0:
                        bar += "o"  # steady carrier
                    elif b < 0xE0:
                        bar += "O"  # high
                    else:
                        bar += "#"  # clipped 0xff
                print(f"  {i:04x}  {hex_part:<47s}  {bar}")
            if n > 256:
                print(f"  ... ({n - 256} more bytes, use --out to save all)")
            print()
            print("  _ gap  . ringing  - low  + mid  o carrier  O high  # clipped")

        if args.out:
            try:
                with open(args.out, "wb") as f:
                    f.write(data)
                print(f" Saved    : {CG}{args.out}{C0} ({n} bytes)")
            except Exception as e:
                print(f"{CR}Failed to save: {e}{C0}")
