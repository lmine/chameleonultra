#!/usr/bin/env python3
"""Interactive REPL and one-shot CLI entry point for Chameleon Ultra."""

from __future__ import annotations

import argparse
import logging
import pathlib
import sys
import traceback

import colorama
import prompt_toolkit
from prompt_toolkit.formatted_text import ANSI
from prompt_toolkit.history import FileHistory

import chameleonultra.cli.commands  # noqa: F401 - registers all commands on root
from chameleonultra.cli.commands.base import BaseCLIUnit
from chameleonultra.cli.formatting import CG, CR, CY, color_string
from chameleonultra.cli.parser import (
    ArgsParserError,
    CLITree,
    CustomNestedCompleter,
    ParserExitIntercept,
)
from chameleonultra.cli.registry import root
from chameleonultra.protocol import (
    ChameleonSession,
    UnexpectedResponseError,
)
from chameleonultra.tools.runner import check_tools
from chameleonultra.transports import BleTransport, TcpTransport

EXIT_SUCCESS = 0
EXIT_NONINTERACTIVE = 2

# create by http://patorjk.com/software/taag/#p=display&f=ANSI%20Shadow&t=Chameleon%20Ultra
BANNER = """
 ██████╗██╗  ██╗ █████╗ ██╗   ██╗███████╗██╗     ███████╗ █████╗ ██╗  ██╗
██╔════╝██║  ██║██╔══██╗███╗ ███║██╔════╝██║     ██╔════╝██╔══██╗███╗ ██║
██║     ███████║███████║████████║█████╗  ██║     █████╗  ██║  ██║████╗██║
██║     ██╔══██║██╔══██║██╔██╔██║██╔══╝  ██║     ██╔══╝  ██║  ██║██╔████║
╚██████╗██║  ██║██║  ██║██║╚═╝██║███████╗███████╗███████╗╚█████╔╝██║╚███║
 ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝   ╚═╝╚══════╝╚══════╝╚══════╝ ╚════╝ ╚═╝ ╚══╝
"""


class ChameleonCLI:
    """Interactive and one-shot command dispatcher for Chameleon Ultra."""

    def __init__(self) -> None:
        self.device_com = ChameleonSession()

    def get_cmd_node(
        self, node: CLITree, cmdline: list[str]
    ) -> tuple[CLITree, list[str]]:
        """Recursively traverse `root` to find the deepest matching command node."""
        if not cmdline:
            return node, []

        for child in node.children:
            if cmdline[0] == child.name:
                return self.get_cmd_node(child, cmdline[1:])

        return node, cmdline[:]

    def get_prompt(self) -> ANSI:
        """Build the dynamic prompt showing active transport (USB/BLE/TCP/Offline)."""
        if self.device_com.is_open:
            transport = self.device_com.transport
            if isinstance(transport, BleTransport):
                label = "BLE"
            elif isinstance(transport, TcpTransport):
                label = "TCP"
            else:
                label = "USB"
            status = color_string((CG, label))
        else:
            status = color_string((CR, "Offline"))

        return ANSI(f"[{status}] chameleon --> ")

    @staticmethod
    def print_banner() -> None:
        """Print the ASCII art Chameleon banner."""
        print(color_string((CY, BANNER)))

    def connect(self, target: str) -> None:
        """Execute `hw connect` against `target` (USB, BLE, or TCP)."""
        if target == "ble":
            self.exec_cmd("hw connect --ble")
        elif target.lower().startswith("ble:"):
            self.exec_cmd(f"hw connect --ble {target[4:]}")
        elif target.lower() == "usb":
            self.exec_cmd("hw connect")
        else:
            self.exec_cmd(f"hw connect -p {target}")

    def exec_cmd(self, cmd_str: str) -> None:
        """Parse and execute a single CLI command line."""
        if cmd_str == "":
            return

        if cmd_str in ("quit", "q", "e"):
            cmd_str = "exit"

        if cmd_str[0] in ";#%":
            cmd_str = "rem " + cmd_str[1:].lstrip()

        argv = cmd_str.split()
        tree_node, arg_list = self.get_cmd_node(root, argv)
        if not tree_node.cls:
            print("".ljust(18, "-") + "".ljust(10) + "".ljust(30, "-"))
            for child in tree_node.children:
                cmd_title = color_string((CG, child.name))
                if not child.cls:
                    help_line = f" - {cmd_title}".ljust(37) + f"{{ {child.help_text}... }}"
                else:
                    help_line = f" - {cmd_title}".ljust(37) + f"{child.help_text}"
                print(help_line)
            return

        unit: BaseCLIUnit = tree_node.cls()
        unit.device_com = self.device_com
        args_parse_result = unit.args_parser()

        assert args_parse_result is not None
        args: argparse.ArgumentParser = args_parse_result
        args.prog = tree_node.fullname
        try:
            args_parse_result = args.parse_args(arg_list)
            if getattr(args, "help_requested", False):
                return
        except ArgsParserError as e:
            args.print_help()
            print(color_string((CY, str(e).strip())))
            return
        except ParserExitIntercept:
            return

        try:
            if not unit.before_exec(args_parse_result):
                return

            error = None
            try:
                unit.on_exec(args_parse_result)
            except Exception as e:
                error = e
            unit.after_exec(args_parse_result)
            if error is not None:
                raise error

        except (UnexpectedResponseError, ArgsParserError) as e:
            print(color_string((CR, str(e))))
        except Exception:
            print(f"CLI exception: {color_string((CR, traceback.format_exc()))}")

    def startCLI(self) -> None:
        """Start the interactive `prompt_toolkit` REPL loop."""
        self.completer = CustomNestedCompleter.from_clitree(root)
        self.session = prompt_toolkit.PromptSession(
            completer=self.completer,
            history=FileHistory(str(pathlib.Path.home() / ".chameleon_history")),
        )

        self.print_banner()
        cmd_strs: list[str] = []
        while True:
            if cmd_strs:
                cmd_str = cmd_strs.pop(0)
            else:
                try:
                    cmd_str = self.session.prompt(self.get_prompt()).strip()
                    cmd_strs = (
                        cmd_str.replace("\r\n", "\n").replace("\r", "\n").split("\n")
                    )
                    cmd_str = cmd_strs.pop(0)
                except (EOFError, KeyboardInterrupt):
                    cmd_str = "exit"
            self.exec_cmd(cmd_str)


def build_arg_parser() -> argparse.ArgumentParser:
    """Build top-level CLI argument parser for `chameleonultra`."""
    parser = argparse.ArgumentParser(description="Chameleon Ultra CLI")
    parser.add_argument(
        "-p",
        "--port",
        type=str,
        default=None,
        help="connect on startup via serial port, ble[:addr], or tcp:host:port",
    )
    parser.add_argument(
        "--ble",
        nargs="?",
        const="ble",
        default=None,
        metavar="ADDRESS",
        help="connect over native BLE on startup (optional MAC/UUID address)",
    )
    parser.add_argument(
        "--usb",
        nargs="?",
        const="usb",
        default=None,
        metavar="PORT",
        help="connect over USB serial on startup (auto-detect or specify port)",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="enable verbose protocol frame debug logging",
    )
    parser.add_argument(
        "-c",
        "--command",
        action="append",
        help="execute one CLI command and exit; may be passed more than once",
    )
    return parser


def _warn_missing_tools() -> None:
    missing_tools = check_tools()
    if missing_tools:
        missing_tool_str = ", ".join(missing_tools)
        warn_str = (
            f"Note: optional Mifare tools not found: {missing_tool_str}. "
            "Mifare attack commands will not work."
        )
        print(color_string((CY, warn_str)))


def main(argv: list[str] | None = None) -> int:
    """Entry point for the `chameleonultra` executable."""
    if sys.version_info < (3, 9):
        raise RuntimeError("This package requires at least Python 3.9")

    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.debug:
        logging.basicConfig(
            level=logging.DEBUG,
            format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
        )

    colorama.init(autoreset=True)
    _warn_missing_tools()

    cli = ChameleonCLI()

    startup_target: str | None = args.port
    if args.ble is not None:
        startup_target = "ble" if args.ble == "ble" else f"ble:{args.ble}"
    elif args.usb is not None:
        startup_target = args.usb

    if startup_target is not None:
        cli.connect(startup_target)

    if args.command:
        for command in args.command:
            try:
                cli.exec_cmd(command)
            except SystemExit as e:
                if e.code == 996:
                    return EXIT_SUCCESS
                raise
        return EXIT_SUCCESS

    if not sys.stdin.isatty():
        parser.error("an interactive terminal is required unless --command is used")
        return EXIT_NONINTERACTIVE

    cli.startCLI()
    return EXIT_SUCCESS


if __name__ == "__main__":
    raise SystemExit(main())
