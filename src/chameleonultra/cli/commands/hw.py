"""CLI command module: ``hw``."""

from __future__ import annotations

import argparse
import re
import time


from chameleonultra.cli.formatting import (
    C0,
    CC,
    CG,
    CR,
    CY,
    color_string,
)
from chameleonultra.cli.parser import ArgumentParserNoExit
from chameleonultra.cli.registry import (
    hw,
    hw_settings,
    hw_slot,
)
from chameleonultra.protocol import (
    AnimationMode,
    BatteryHealth,
    ButtonPressFunction,
    ButtonType,
    Command,
    HIDFormat,
    MifareClassicPrngType,
    MifareClassicWriteMode,
    SlotNumber,
    Status,
    TagSenseType,
    TagSpecificType,
    UnexpectedResponseError,
)
from chameleonultra.cli.commands.base import (
    BaseCLIUnit,
    DeviceRequiredUnit,
    SenseTypeArgsUnit,
    SlotIndexArgsAndGoUnit,
    SlotIndexArgsUnit,
    TagTypeArgsUnit,
)
from chameleonultra.cli.commands.lf_codecs import (
    _idteck_frame_info,
    jablotron_card_id,
    pac_encode_raw,
)
from chameleonultra.transports import discover_ble_devices, discover_serial_ports

@hw.command("connect")
class HWConnect(BaseCLIUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Connect to Chameleon Ultra over USB serial, BLE, or TCP"
        parser.add_argument(
            "-p",
            "--port",
            type=str,
            required=False,
            help="Serial port (/dev/ttyACM0, COM3), ble[:addr], or tcp:host:port",
        )
        parser.add_argument(
            "--ble",
            nargs="?",
            const="ble",
            default=None,
            metavar="ADDRESS",
            help="Connect over native BLE (optional MAC/UUID address)",
        )
        parser.add_argument(
            "--scan-ble",
            action="store_true",
            help="Scan for nearby Chameleon Ultra/Lite BLE devices and exit",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.scan_ble:
            print("Scanning for Chameleon Ultra/Lite BLE devices...")
            devices = discover_ble_devices()
            if not devices:
                print("No Chameleon BLE devices found.")
                return
            for dev in devices:
                rssi = f"{dev['rssi']} dBm" if dev["rssi"] is not None else "n/a"
                print(f"  {dev['name']:16} {dev['address']}  (RSSI: {rssi})")
            return

        target: str | None = args.port
        if args.ble is not None:
            target = "ble" if args.ble == "ble" else f"ble:{args.ble}"

        try:
            if target is None:
                ports = discover_serial_ports()
                if not ports:
                    print(
                        "Chameleon not found, please connect the device or try connecting manually with -p or --ble."
                    )
                    return
                target = ports[0]

            self.device_com.open(target)
            self.device_com.commands = self.cmd.get_device_capabilities()
            major, minor = self.cmd.get_app_version()
            model = ["Ultra", "Lite"][self.cmd.get_device_model()]
            print(f" {{ Chameleon {model} connected: v{major}.{minor} }}")

        except Exception as e:
            print(color_string((CR, f"Chameleon Connect fail: {str(e)}")))
            self.device_com.close()


@hw.command("disconnect")
class HWDisconnect(BaseCLIUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Disconnect chameleon"
        return parser

    def on_exec(self, args: argparse.Namespace):
        self.device_com.close()


@hw.command("mode")
class HWMode(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Get or change device mode: tag reader or tag emulator"
        mode_group = parser.add_mutually_exclusive_group()
        mode_group.add_argument(
            "-r", "--reader", action="store_true", help="Set reader mode"
        )
        mode_group.add_argument(
            "-e", "--emulator", action="store_true", help="Set emulator mode"
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.reader:
            self.cmd.set_device_reader_mode(True)
            print("Switch to {  Tag Reader  } mode successfully.")
        elif args.emulator:
            self.cmd.set_device_reader_mode(False)
            print("Switch to { Tag Emulator } mode successfully.")
        else:
            print(
                f"- Device Mode ( Tag {'Reader' if self.cmd.is_device_reader_mode() else 'Emulator'} )"
            )


@hw.command("chipid")
class HWChipId(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Get device chipset ID"
        return parser

    def on_exec(self, args: argparse.Namespace):
        print(" - Device chip ID: " + self.cmd.get_device_chip_id())


@hw.command("address")
class HWAddress(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Get device address (used with Bluetooth)"
        return parser

    def on_exec(self, args: argparse.Namespace):
        print(" - Device address: " + self.cmd.get_device_address())


@hw.command("version")
class HWVersion(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Get current device firmware version"
        return parser

    def on_exec(self, args: argparse.Namespace):
        fw_version_tuple = self.cmd.get_app_version()
        fw_version = f"v{fw_version_tuple[0]}.{fw_version_tuple[1]}"
        git_version = self.cmd.get_git_version()
        model = ["Ultra", "Lite"][self.cmd.get_device_model()]
        print(f" - Chameleon {model}, Version: {fw_version} ({git_version})")


@hw_slot.command("list")
class HWSlotList(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Get information about slots"
        parser.add_argument(
            "--short",
            action="store_true",
            help="Hide slot nicknames and Mifare Classic emulator settings",
        )
        return parser

    def get_slot_name(self, slot, sense):
        try:
            name = self.cmd.get_slot_tag_nick(slot, sense)
            return {
                "baselen": len(name),
                "metalen": len(CC + C0),
                "name": color_string((CC, name)),
            }
        except UnexpectedResponseError:
            return {"baselen": 0, "metalen": 0, "name": ""}
        except UnicodeDecodeError:
            name = "UTF8 Err"
            return {
                "baselen": len(name),
                "metalen": len(CC + C0),
                "name": color_string((CC, name)),
            }

    def on_exec(self, args: argparse.Namespace):
        slotinfo = self.cmd.get_slot_info()
        selected = SlotNumber.from_fw(self.cmd.get_active_slot())
        current = selected
        enabled = self.cmd.get_enabled_slots()
        maxnamelength = 0

        slotnames = []
        all_nicks = self.cmd.get_all_slot_nicks()
        for slot_data in all_nicks:
            hfn = {
                "baselen": len(slot_data["hf"]),
                "metalen": len(CC + C0),
                "name": color_string((CC, slot_data["hf"])),
            }
            lfn = {
                "baselen": len(slot_data["lf"]),
                "metalen": len(CC + C0),
                "name": color_string((CC, slot_data["lf"])),
            }
            m = max(hfn["baselen"], lfn["baselen"])
            maxnamelength = m if m > maxnamelength else maxnamelength
            slotnames.append({"hf": hfn, "lf": lfn})

        for slot in SlotNumber:
            fwslot = SlotNumber.to_fw(slot)
            status = f"({color_string((CG, 'active'))})" if slot == selected else ""
            try:
                hf_tag_type = TagSpecificType(slotinfo[fwslot]["hf"])
            except ValueError:
                hf_tag_type = TagSpecificType.UNDEFINED
                hf_unknown = slotinfo[fwslot]["hf"]
            else:
                hf_unknown = None
            try:
                lf_tag_type = TagSpecificType(slotinfo[fwslot]["lf"])
            except ValueError:
                lf_tag_type = TagSpecificType.UNDEFINED
                lf_unknown = slotinfo[fwslot]["lf"]
            else:
                lf_unknown = None
            print(f" - {f'Slot {slot}:':{4 + maxnamelength + 1}} {status}")

            # HF
            field_length = maxnamelength + slotnames[fwslot]["hf"]["metalen"] + 1
            status = (
                f"({color_string((CR, 'disabled'))})"
                if not enabled[fwslot]["hf"]
                else ""
            )
            print(f"   HF: {slotnames[fwslot]['hf']['name']:{field_length}}", end="")
            print(status, end="")
            if hf_unknown is not None:
                print(color_string((CR, f"Unknown ({hf_unknown})")))
            elif hf_tag_type != TagSpecificType.UNDEFINED:
                color = CY if enabled[fwslot]["hf"] else C0
                print(color_string((color, hf_tag_type)))
            else:
                print("undef")
            if (
                (not args.short)
                and enabled[fwslot]["hf"]
                and hf_tag_type != TagSpecificType.UNDEFINED
                and hf_unknown is None
            ):
                if current != slot:
                    self.cmd.set_active_slot(slot)
                    current = slot
                anti_coll_data = self.cmd.hf14a_get_anti_coll_data()
                uid = anti_coll_data["uid"]
                atqa = anti_coll_data["atqa"]
                sak = anti_coll_data["sak"]
                ats = anti_coll_data["ats"]
                # print('    - ISO14443A emulator settings:')
                atqa_hex_le = f"(0x{int.from_bytes(atqa, byteorder='little'):04x})"
                print(f"      {'UID:':40}{color_string((CY, uid.hex().upper()))}")
                print(
                    f"      {'ATQA:':40}{color_string((CY, f'{atqa.hex().upper()} {atqa_hex_le}'))}"
                )
                print(f"      {'SAK:':40}{color_string((CY, sak.hex().upper()))}")
                if len(ats) > 0:
                    print(f"      {'ATS:':40}{color_string((CY, ats.hex().upper()))}")
                if hf_tag_type in [
                    TagSpecificType.MIFARE_Mini,
                    TagSpecificType.MIFARE_1024,
                    TagSpecificType.MIFARE_2048,
                    TagSpecificType.MIFARE_4096,
                ]:
                    config = self.cmd.mf1_get_emulator_config()
                    # print('    - Mifare Classic emulator settings:')
                    enabled_str = color_string((CG, "enabled"))
                    disabled_str = color_string((CR, "disabled"))
                    print(
                        f"      {'Gen1A magic mode:':40}"
                        f"{enabled_str if config['gen1a_mode'] else disabled_str}"
                    )
                    print(
                        f"      {'Gen2 magic mode:':40}"
                        f"{enabled_str if config['gen2_mode'] else disabled_str}"
                    )
                    print(
                        f"      {'Use anti-collision data from block 0:':40}"
                        f"{enabled_str if config['block_anti_coll_mode'] else disabled_str}"
                    )
                    try:
                        print(
                            f"      {'Write mode:':40}"
                            f"{color_string((CY, MifareClassicWriteMode(config['write_mode'])))}"
                        )
                    except ValueError:
                        print(
                            f"      {'Write mode:':40}{color_string((CR, 'invalid value!'))}"
                        )
                    print(
                        f"      {'Log (mfkey32) mode:':40}"
                        f"{enabled_str if config['detection'] else disabled_str}"
                    )
                    try:
                        prng_resp = self.cmd.mf1_get_prng_type()
                        prng_type = MifareClassicPrngType(prng_resp.parsed)
                        print(
                            f"      {'PRNG type:':40}"
                            f"{color_string((CY, str(prng_type)))}"
                        )
                    except Exception:
                        pass

            # LF
            field_length = maxnamelength + slotnames[fwslot]["lf"]["metalen"] + 1
            status = (
                f"({color_string((CR, 'disabled'))})"
                if not enabled[fwslot]["lf"]
                else ""
            )
            print(f"   LF: {slotnames[fwslot]['lf']['name']:{field_length}}", end="")
            print(status, end="")
            if lf_unknown is not None:
                print(color_string((CR, f"Unknown ({lf_unknown})")))
            elif lf_tag_type != TagSpecificType.UNDEFINED:
                color = CY if enabled[fwslot]["lf"] else C0
                print(color_string((color, lf_tag_type)))
            else:
                print("undef")
            if (
                (not args.short)
                and enabled[fwslot]["lf"]
                and lf_tag_type != TagSpecificType.UNDEFINED
                and lf_unknown is None
            ):
                if current != slot:
                    self.cmd.set_active_slot(slot)
                    current = slot
                if lf_tag_type == TagSpecificType.EM410X:
                    id = self.cmd.em410x_get_emu_id()
                    print(f"      {'ID:':40}{color_string((CY, id.hex().upper()))}")
                if lf_tag_type == TagSpecificType.HIDProx:
                    (format, fc, cn1, cn2, il, oem) = self.cmd.hidprox_get_emu_id()
                    cn = (cn1 << 32) + cn2
                    print(
                        f"      {'Format:':40}{color_string((CY, HIDFormat(format)))}"
                    )
                    if fc > 0:
                        print(f"      {'FC:':40}{color_string((CG, fc))}")
                    if il > 0:
                        print(f"      {'IL:':40}{color_string((CG, il))}")
                    if oem > 0:
                        print(f"      {'OEM:':40}{color_string((CG, oem))}")
                    print(f"      {'CN:':40}{color_string((CG, cn))}")
                if lf_tag_type == TagSpecificType.ioProx:
                    ver, fc, cn, raw8, *futureuse = self.cmd.ioprox_get_emu_id()
                    print(f"      {'Version:':40}{color_string((CG, ver))}")
                    print(
                        f"      {'Facility:':40}{color_string((CG, f'{fc} [0x{fc:02X}]'))}"
                    )
                    print(f"      {'ID:':40}{color_string((CY, cn))}")
                    print(f"      {'Raw:':40}{color_string((CY, raw8.hex().upper()))}")
                if lf_tag_type == TagSpecificType.Viking:
                    id = self.cmd.viking_get_emu_id()
                    print(f"      {'ID:':40}{color_string((CY, id.hex().upper()))}")
                if lf_tag_type == TagSpecificType.Jablotron:
                    id = self.cmd.jablotron_get_emu_id()
                    card_id = jablotron_card_id(id)
                    print(f"      {'ID:':40}{color_string((CY, id.hex().upper()))}")
                    print(f"      {'Card:':40}{color_string((CG, str(card_id)))}")
                if lf_tag_type == TagSpecificType.PAC:
                    id = self.cmd.pac_get_emu_id()
                    id_ascii = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in id)
                    raw = pac_encode_raw(id)
                    print(f"      {'CN:':40}{color_string((CY, id_ascii))}")
                    print(f"      {'Raw:':40}{color_string((CY, raw.hex().upper()))}")
                if lf_tag_type == TagSpecificType.IDTECK:
                    frame = self.cmd.idteck_get_emu_id()
                    info = _idteck_frame_info(frame)
                    card_id_str = f"{info['card_id']} (0x{info['card_id']:06X})"
                    print(
                        f"      {'Frame:':40}{color_string((CY, frame.hex().upper()))}"
                    )
                    print(f"      {'Card ID:':40}{color_string((CG, card_id_str))}")
        if current != selected:
            self.cmd.set_active_slot(selected)


@hw_slot.command("prng")
class HWSlotPrng(SlotIndexArgsAndGoUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Get or set the PRNG type for the MF1 emulator of a slot. "
            "PRNG controls the nonce used during MIFARE Classic authentication: "
            "0=Static (fixed), 1=Weak (LFSR/predictable), 2=Hard (unpredictable). "
            "Omit --type to read the current setting."
        )
        self.add_slot_args(parser)
        parser.add_argument(
            "-t",
            "--type",
            type=int,
            choices=[0, 1, 2],
            metavar="<0|1|2>",
            help="PRNG type: 0=Static, 1=Weak, 2=Hard",
            default=None,
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.type is None:
            # Read current PRNG type
            resp = self.cmd.mf1_get_prng_type()
            try:
                prng_type = MifareClassicPrngType(resp.parsed)
                print(
                    f" - Slot {self.slot_num} PRNG type: {color_string((CY, str(prng_type)))} ({resp.parsed})"
                )
            except ValueError:
                print(
                    f" - Slot {self.slot_num} PRNG type: {color_string((CR, f'unknown ({resp.parsed})'))} "
                )
        else:
            self.cmd.mf1_set_prng_type(args.type)
            prng_type = MifareClassicPrngType(args.type)
            print(
                f" - Slot {self.slot_num} PRNG type set to: {color_string((CG, str(prng_type)))} ({args.type})"
            )


@hw_slot.command("change")
class HWSlotSet(SlotIndexArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set emulation tag slot activated"
        return self.add_slot_args(parser, mandatory=True)

    def on_exec(self, args: argparse.Namespace):
        slot_index = args.slot
        self.cmd.set_active_slot(slot_index)
        print(f" - Set slot {slot_index} activated success.")


@hw_slot.command("type")
class HWSlotType(TagTypeArgsUnit, SlotIndexArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set emulation tag type"
        self.add_slot_args(parser)
        self.add_type_args(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        tag_type = TagSpecificType[args.type]
        if args.slot is not None:
            slot_num = args.slot
        else:
            slot_num = SlotNumber.from_fw(self.cmd.get_active_slot())
        self.cmd.set_slot_tag_type(slot_num, tag_type)
        self.cmd.set_slot_data_default(slot_num, tag_type)
        print(f" - Set slot {slot_num} tag type success.")


@hw_slot.command("delete")
class HWDeleteSlotSense(SlotIndexArgsUnit, SenseTypeArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Delete sense type data for a specific slot"
        self.add_slot_args(parser)
        self.add_sense_type_args(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.slot is not None:
            slot_num = args.slot
        else:
            slot_num = SlotNumber.from_fw(self.cmd.get_active_slot())
        if args.lf:
            sense_type = TagSenseType.LF
        else:
            sense_type = TagSenseType.HF
        self.cmd.delete_slot_sense_type(slot_num, sense_type)
        print(f" - Delete slot {slot_num} {sense_type.name} tag type success.")


@hw_slot.command("init")
class HWSlotInit(TagTypeArgsUnit, SlotIndexArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set emulation tag data to default"
        self.add_slot_args(parser)
        self.add_type_args(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        tag_type = TagSpecificType[args.type]
        if args.slot is not None:
            slot_num = args.slot
        else:
            slot_num = SlotNumber.from_fw(self.cmd.get_active_slot())
        self.cmd.set_slot_data_default(slot_num, tag_type)
        print(" - Set slot tag data init success.")


@hw_slot.command("enable")
class HWSlotEnable(SlotIndexArgsUnit, SenseTypeArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Enable tag slot"
        self.add_slot_args(parser)
        self.add_sense_type_args(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.slot is not None:
            slot_num = args.slot
        else:
            slot_num = SlotNumber.from_fw(self.cmd.get_active_slot())
        if args.lf:
            sense_type = TagSenseType.LF
        else:
            sense_type = TagSenseType.HF
        self.cmd.set_slot_enable(slot_num, sense_type, True)
        print(f" - Enable slot {slot_num} {sense_type.name} success.")


@hw_slot.command("disable")
class HWSlotDisable(SlotIndexArgsUnit, SenseTypeArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Disable tag slot"
        self.add_slot_args(parser)
        self.add_sense_type_args(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        slot_num = args.slot
        if args.lf:
            sense_type = TagSenseType.LF
        else:
            sense_type = TagSenseType.HF
        self.cmd.set_slot_enable(slot_num, sense_type, False)
        print(f" - Disable slot {slot_num} {sense_type.name} success.")


@hw_slot.command("nick")
class HWSlotNick(SlotIndexArgsUnit, SenseTypeArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Get/Set/Delete tag nick name for slot"
        self.add_slot_args(parser)
        self.add_sense_type_args(parser)
        action_group = parser.add_mutually_exclusive_group()
        action_group.add_argument(
            "-n", "--name", type=str, required=False, help="Set tag nick name for slot"
        )
        action_group.add_argument(
            "-d", "--delete", action="store_true", help="Delete tag nick name for slot"
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.slot is not None:
            slot_num = args.slot
        else:
            slot_num = SlotNumber.from_fw(self.cmd.get_active_slot())
        if args.lf:
            sense_type = TagSenseType.LF
        else:
            sense_type = TagSenseType.HF
        if args.name is not None:
            name: str = args.name
            self.cmd.set_slot_tag_nick(slot_num, sense_type, name)
            print(f" - Set tag nick name for slot {slot_num} {sense_type.name}: {name}")
        elif args.delete:
            self.cmd.delete_slot_tag_nick(slot_num, sense_type)
            print(f" - Delete tag nick name for slot {slot_num} {sense_type.name}")
        else:
            res = self.cmd.get_slot_tag_nick(slot_num, sense_type)
            print(f" - Get tag nick name for slot {slot_num} {sense_type.name}: {res}")


@hw_slot.command("store")
class HWSlotUpdate(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Store slots config & data to device flash"
        return parser

    def on_exec(self, args: argparse.Namespace):
        self.cmd.slot_data_config_save()
        print(" - Store slots config and data from device memory to flash success.")


@hw_slot.command("openall")
class HWSlotOpenAll(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Open all slot and set to default data"
        return parser

    def on_exec(self, args: argparse.Namespace):
        # what type you need set to default?
        hf_type = TagSpecificType.MIFARE_1024
        lf_type = TagSpecificType.EM410X

        # set all slot
        for slot in SlotNumber:
            print(f" Slot {slot} setting...")
            # first to set tag type
            self.cmd.set_slot_tag_type(slot, hf_type)
            self.cmd.set_slot_tag_type(slot, lf_type)
            # to init default data
            self.cmd.set_slot_data_default(slot, hf_type)
            self.cmd.set_slot_data_default(slot, lf_type)
            # finally, we can enable this slot.
            self.cmd.set_slot_enable(slot, TagSenseType.HF, True)
            self.cmd.set_slot_enable(slot, TagSenseType.LF, True)
            print(f" Slot {slot} setting done.")

        # update config and save to flash
        self.cmd.slot_data_config_save()
        print(" - Succeeded opening all slots and setting data to default.")


@hw.command("dfu")
class HWDFU(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Restart application to bootloader/DFU mode"
        return parser

    def on_exec(self, args: argparse.Namespace):
        print("Application restarting...")
        self.cmd.enter_bootloader()
        # In theory, after the above command is executed, the dfu mode will enter, and then the USB will restart,
        # To judge whether to enter the USB successfully, we only need to judge whether the USB becomes the VID and PID
        # of the DFU device.
        # At the same time, we remember to confirm the information of the device,
        # it is the same device when it is consistent.
        print(" - Enter success @.@~")
        # let time for comm thread to send dfu cmd and close port
        time.sleep(0.1)


@hw_settings.command("animation")
class HWSettingsAnimation(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Get or change current animation mode value"
        mode_names = [m.name for m in list(AnimationMode)]
        help_str = "Mode: " + ", ".join(mode_names)
        parser.add_argument(
            "-m",
            "--mode",
            type=str,
            required=False,
            help=help_str,
            metavar="MODE",
            choices=mode_names,
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.mode is not None:
            mode = AnimationMode[args.mode]
            self.cmd.set_animation_mode(mode)
            print("Animation mode change success.")
            print(color_string((CY, "Do not forget to store your settings in flash!")))
        else:
            print(AnimationMode(self.cmd.get_animation_mode()))


@hw_settings.command("sleeptimeout")
class HWSettingsSleepTimeout(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Get or set the wake timeout after a button press (5-60 seconds)"
        )
        parser.add_argument(
            "-s",
            "--seconds",
            type=int,
            required=False,
            help="Wake timeout in seconds (5-60)",
            metavar="SECONDS",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.seconds is not None:
            seconds = args.seconds
            if seconds < 5:
                print(
                    color_string(
                        (
                            CR,
                            "Error: value is too low. Please enter a value between 5 and 60 seconds.",
                        )
                    )
                )
                return
            if seconds > 60:
                print(
                    color_string(
                        (
                            CR,
                            "Error: value is too high. Please enter a value between 5 and 60 seconds.",
                        )
                    )
                )
                return
            if seconds >= 30:
                print(
                    color_string(
                        (
                            CY,
                            "Warning: a long wake timeout will drain the battery faster.",
                        )
                    )
                )
            self.cmd.set_sleep_timeout(seconds)
            print(f"Wake timeout set to {seconds} seconds.")
            print(color_string((CY, "Do not forget to store your settings in flash!")))
        else:
            current = self.cmd.get_sleep_timeout()
            print(f"Current wake timeout: {current} seconds")


@hw_settings.command("bleclearbonds")
class HWSettingsBleClearBonds(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Clear all BLE bindings. Warning: effect is immediate!"
        parser.add_argument(
            "--force", default=False, action="store_true", help="Just to be sure"
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        if not args.force:
            print(
                "If you are you really sure, read the command documentation to see how to proceed."
            )
            return
        self.cmd.delete_all_ble_bonds()
        print(" - Successfully clear all bonds")


@hw_settings.command("store")
class HWSettingsStore(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Store current settings to flash"
        return parser

    def on_exec(self, args: argparse.Namespace):
        print("Storing settings...")
        if self.cmd.save_settings():
            print(" - Store success @.@~")
        else:
            print(" - Store failed")


@hw_settings.command("reset")
class HWSettingsReset(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Reset settings to default values"
        parser.add_argument(
            "--force", default=False, action="store_true", help="Just to be sure"
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        if not args.force:
            print(
                "If you are you really sure, read the command documentation to see how to proceed."
            )
            return
        print("Initializing settings...")
        if self.cmd.reset_settings():
            print(" - Reset success @.@~")
        else:
            print(" - Reset failed")


@hw.command("factory_reset")
class HWFactoryReset(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Wipe all slot data and custom settings and return to factory settings"
        )
        parser.add_argument(
            "--force", default=False, action="store_true", help="Just to be sure"
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        if not args.force:
            print(
                "If you are you really sure, read the command documentation to see how to proceed."
            )
            return
        if self.cmd.wipe_fds():
            print(" - Reset successful! Please reconnect.")
            # let time for comm thread to close port
            time.sleep(0.1)
        else:
            print(" - Reset failed!")


@hw.command("battery")
class HWBatteryInfo(DeviceRequiredUnit):
    # How much remaining battery is considered low?
    BATTERY_LOW_LEVEL = 30

    @staticmethod
    def battery_condition(voltage: int, percentage: int) -> str:
        if voltage >= 4100 and percentage >= 80:
            return "excellent"
        if voltage >= 3950 and percentage >= 60:
            return "good"
        if voltage >= 3750 and percentage >= 30:
            return "fair"
        if voltage >= 3600 and percentage >= 15:
            return "low"
        return "critical"

    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Get battery information, voltage and level"
        return parser

    def on_exec(self, args: argparse.Namespace):
        try:
            voltage, percentage, condition_code = self.cmd.get_battery_info_ex()
        except UnexpectedResponseError:
            voltage, percentage = self.cmd.get_battery_info()
            condition_code = None
        condition = HWBatteryInfo.battery_condition(voltage, percentage)
        if condition_code is not None:
            try:
                condition = BatteryHealth(condition_code).name.lower()
            except ValueError:
                pass
        print(" - Battery information:")
        print(f"   voltage    -> {voltage} mV")
        print(f"   percentage -> {percentage}%")
        print(f"   condition  -> {condition}")
        if percentage < HWBatteryInfo.BATTERY_LOW_LEVEL:
            print(color_string((CR, "[!] Low battery, please charge.")))


@hw_settings.command("btnpress")
class HWButtonSettingsGet(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Get or set button press function of Button A and Button B"
        button_group = parser.add_mutually_exclusive_group()
        button_group.add_argument("-a", "-A", action="store_true", help="Button A")
        button_group.add_argument("-b", "-B", action="store_true", help="Button B")
        duration_group = parser.add_mutually_exclusive_group()
        duration_group.add_argument(
            "-s", "--short", action="store_true", help="Short-press (default)"
        )
        duration_group.add_argument(
            "-l", "--long", action="store_true", help="Long-press"
        )
        function_names = [f.name for f in list(ButtonPressFunction)]
        function_descs = [f"{f.name} ({f})" for f in list(ButtonPressFunction)]
        help_str = "Function: " + ", ".join(function_descs)
        parser.add_argument(
            "-f",
            "--function",
            type=str,
            required=False,
            help=help_str,
            metavar="FUNCTION",
            choices=function_names,
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.function is not None:
            function = ButtonPressFunction[args.function]
            if not args.a and not args.b:
                print(
                    color_string(
                        (CR, "You must specify which button you want to change")
                    )
                )
                return
            if args.a:
                button = ButtonType.A
            else:
                button = ButtonType.B
            if args.long:
                self.cmd.set_long_button_press_config(button, function)
            else:
                self.cmd.set_button_press_config(button, function)
            print(
                f" - Successfully set function '{function}'"
                f" to Button {button.name} {'long-press' if args.long else 'short-press'}"
            )
            print(color_string((CY, "Do not forget to store your settings in flash!")))
        else:
            if args.a:
                button_list = [ButtonType.A]
            elif args.b:
                button_list = [ButtonType.B]
            else:
                button_list = list(ButtonType)
            for button in button_list:
                if not args.long:
                    resp = self.cmd.get_button_press_config(button)
                    button_fn = ButtonPressFunction(resp)
                    print(f"{color_string((CG, f'{button.name} short'))}: {button_fn}")
                if not args.short:
                    resp_long = self.cmd.get_long_button_press_config(button)
                    button_long_fn = ButtonPressFunction(resp_long)
                    print(
                        f"{color_string((CG, f'{button.name} long'))}: {button_long_fn}"
                    )
                print("")


@hw_settings.command("blekey")
class HWSettingsBLEKey(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Get or set the ble connect key"
        parser.add_argument(
            "-k", "--key", required=False, help="Ble connect key for your device"
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        key = self.cmd.get_ble_pairing_key()
        print(f" - The current key of the device(ascii): {color_string((CG, key))}")

        if args.key is not None:
            if len(args.key) != 6:
                print(
                    f" - {color_string((CR, 'The ble connect key length must be 6'))}"
                )
                return
            if re.match(r"[0-9]{6}", args.key):
                self.cmd.set_ble_connect_key(args.key)
                print(
                    f" - Successfully set ble connect key to : {color_string((CG, args.key))}"
                )
                print(
                    color_string((CY, "Do not forget to store your settings in flash!"))
                )
            else:
                print(
                    f" - {color_string((CR, 'Only 6 ASCII characters from 0 to 9 are supported.'))}"
                )


@hw_settings.command("blepair")
class HWBlePair(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Show or configure BLE pairing"
        set_group = parser.add_mutually_exclusive_group()
        set_group.add_argument(
            "-e", "--enable", action="store_true", help="Enable BLE pairing"
        )
        set_group.add_argument(
            "-d", "--disable", action="store_true", help="Disable BLE pairing"
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        is_pairing_enable = self.cmd.get_ble_pairing_enable()
        enabled_str = color_string((CG, "Enabled"))
        disabled_str = color_string((CR, "Disabled"))

        if not args.enable and not args.disable:
            if is_pairing_enable:
                print(f" - BLE pairing: {enabled_str}")
            else:
                print(f" - BLE pairing: {disabled_str}")
        elif args.enable:
            if is_pairing_enable:
                print(color_string((CY, "BLE pairing is already enabled.")))
                return
            self.cmd.set_ble_pairing_enable(True)
            print(f" - Successfully change ble pairing to {enabled_str}.")
            print(color_string((CY, "Do not forget to store your settings in flash!")))
        elif args.disable:
            if not is_pairing_enable:
                print(color_string((CY, "BLE pairing is already disabled.")))
                return
            self.cmd.set_ble_pairing_enable(False)
            print(f" - Successfully change ble pairing to {disabled_str}.")
            print(color_string((CY, "Do not forget to store your settings in flash!")))


@hw_settings.command("longpressthreshold")
class HWSettingsLongPressThreshold(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Get or set the long button press threshold (200-65535 ms)"
        parser.add_argument(
            "-d",
            "--duration",
            type=int,
            required=False,
            help="Threshold in milliseconds (200-65535)",
            metavar="MS",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.duration is not None:
            if args.duration < 200 or args.duration > 65535:
                print(
                    color_string((CR, "Error: value must be between 200 and 65535 ms."))
                )
                return
            self.cmd.set_long_press_threshold(args.duration)
            print(f"Long press threshold set to {args.duration} ms.")
            print(color_string((CY, "Do not forget to store your settings in flash!")))
        else:
            current = self.cmd.get_long_press_threshold()
            print(f"Current long press threshold: {current} ms")


@hw.command("raw")
class HWRaw(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Send raw command"
        cmd_names = sorted([c.name for c in list(Command)])
        help_str = "Command: " + ", ".join(cmd_names)
        command_group = parser.add_mutually_exclusive_group(required=True)
        command_group.add_argument(
            "-c",
            "--command",
            type=str,
            metavar="COMMAND",
            help=help_str,
            choices=cmd_names,
        )
        command_group.add_argument(
            "-n",
            "--num_command",
            type=int,
            metavar="<dec>",
            help="Numeric command ID: <dec>",
        )
        parser.add_argument(
            "-d", "--data", type=str, help="Data to send", default="", metavar="<hex>"
        )
        parser.add_argument(
            "-t",
            "--timeout",
            type=int,
            help="Timeout in seconds",
            default=3,
            metavar="<dec>",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.command is not None:
            command = Command[args.command]
        else:
            # We accept not-yet-known command ids as "hw raw" is meant for debugging
            command = args.num_command
        response = self.cmd.device.send_cmd_sync(
            command, data=bytes.fromhex(args.data), status=0x0, timeout=args.timeout
        )
        print(" - Received:")
        try:
            command = Command(response.cmd)
            print(f"   Command: {response.cmd} {command.name}")
        except ValueError:
            print(f"   Command: {response.cmd} (unknown)")

        status_string = f"   Status:  {response.status:#02x}"
        try:
            status = Status(response.status)
            status_string += f" {status.name}"
            status_string += f": {str(status)}"
        except ValueError:
            pass
        print(status_string)
        if response.data:
            print(f"   Data (HEX): {response.data.hex()}")
        else:
            print("   Data (HEX): (none)")
