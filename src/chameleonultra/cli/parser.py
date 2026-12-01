"""Interactive command tree, non-exiting argparse wrapper, and prompt_toolkit completers."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Iterable
from typing import Any, NoReturn, TypeVar, Union

from prompt_toolkit.completion import Completer, NestedCompleter, WordCompleter
from prompt_toolkit.completion.base import CompleteEvent, Completion
from prompt_toolkit.document import Document

from chameleonultra.cli.formatting import CC, CG, CR, color_string

_T = TypeVar("_T")


class ArgsParserError(Exception):
    """Raised when command argument parsing fails in interactive mode."""


class ParserExitIntercept(Exception):
    """Raised instead of `SystemExit` when `--help` is requested in REPL mode."""


class ArgumentParserNoExit(argparse.ArgumentParser):
    """`ArgumentParser` subclass that raises exceptions instead of exiting the process."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.add_help = False
        self.description = "Please enter correct parameters"
        self.help_requested = False

    def exit(self, status: int = 0, message: Union[str, None] = None) -> NoReturn:
        if message:
            raise ParserExitIntercept(message)
        raise ParserExitIntercept("")

    def error(self, message: str) -> NoReturn:
        args = {"prog": self.prog, "message": message}
        raise ArgsParserError("%(prog)s: error: %(message)s\n" % args)


def print_help(self) -> None:
    """Colorize `argparse` help output for interactive REPL commands."""
    print("-" * 80)
    print(color_string((CR, self.prog)))

    raw_lines = self.format_help().splitlines()
    lines = [line for line in raw_lines if line.strip() or line == ""]

    usage_start = -1
    for i, line in enumerate(lines):
        if line.strip().startswith("usage:"):
            usage_start = i
            break

    if usage_start != -1:
        try:
            empty_after_usage = lines.index("", usage_start)
            usage = lines[usage_start:empty_after_usage]
            usage[0] = usage[0].replace("usage:", f"{color_string((CG, 'usage:'))}\n ")
            usage[0] = usage[0].replace(self.prog, color_string((CR, self.prog)))
            usage_to_print = [usage[0]] + [x[4:] for x in usage[1:]] + [""]
            print("\n".join(usage_to_print))
            lines = lines[empty_after_usage + 1 :]
        except ValueError:
            print("\n".join(lines[usage_start:]))
            lines = []

    if lines and lines[0].strip() != "":
        try:
            desc_end = lines.index("")
            desc = lines[:desc_end]
            print(color_string((CC, "\n".join(desc))))
            lines = lines[desc_end + 1 :]
        except ValueError:
            pass

    for line in lines:
        clean_line = line.strip().lower()
        if clean_line in ("positional arguments:", "options:", "optional arguments:"):
            print(color_string((CG, line)))
        else:
            print(line)

    print("")
    self.help_requested = True


# Monkey-patch ArgumentParserNoExit.print_help to match upstream help formatting
ArgumentParserNoExit.print_help = print_help  # type: ignore[method-assign]


class CLITree:
    """Hierarchical CLI command tree node (command group or leaf command)."""

    def __init__(
        self,
        name: str = "",
        help_text: Union[str, None] = None,
        fullname: Union[str, None] = None,
        children: Union[list["CLITree"], None] = None,
        cls=None,
        root: bool = False,
    ) -> None:
        self.name = name
        self.help_text = help_text
        self.fullname = fullname if fullname else name
        self.children = children if children else []
        self.cls = cls
        self.root = root
        if self.help_text is None and not root:
            assert self.cls is not None
            parser = self.cls().args_parser()
            assert parser is not None
            self.help_text = parser.description

    def subgroup(self, name: str, help_text: Union[str, None] = None) -> "CLITree":
        """Create and attach a child command group."""
        child = CLITree(
            name=name,
            fullname=f"{self.fullname} {name}" if not self.root else f"{name}",
            help_text=help_text,
        )
        self.children.append(child)
        return child

    def command(self, name: str) -> Callable[[type[_T]], type[_T]]:
        """Decorator registering a `BaseCLIUnit` subclass under this group."""

        def decorator(cls: type[_T]) -> type[_T]:
            self.children.append(
                CLITree(
                    name=name,
                    fullname=f"{self.fullname} {name}" if not self.root else f"{name}",
                    cls=cls,
                )
            )
            return cls

        return decorator


class CustomNestedCompleter(NestedCompleter):
    """`NestedCompleter` built recursively from a `CLITree`."""

    def __init__(
        self,
        options: dict[str, Any],
        ignore_case: bool = True,
        meta_dict: dict[str, Any] | None = None,
    ) -> None:
        self.options = options
        self.ignore_case = ignore_case
        self.meta_dict = meta_dict or {}

    def __repr__(self) -> str:
        return f"CustomNestedCompleter({self.options!r}, ignore_case={self.ignore_case!r})"

    @classmethod
    def from_clitree(cls, node: CLITree) -> "CustomNestedCompleter":
        options = {}
        meta_dict = {}
        for child_node in node.children:
            if child_node.cls:
                options[child_node.name] = ArgparseCompleter(
                    child_node.cls().args_parser()
                )
            else:
                options[child_node.name] = cls.from_clitree(child_node)
                meta_dict[child_node.name] = child_node.help_text
        return cls(options, meta_dict=meta_dict)

    def get_completions(
        self, document: Document, complete_event: CompleteEvent
    ) -> Iterable[Completion]:
        text = document.text_before_cursor.lstrip()
        stripped_len = len(document.text_before_cursor) - len(text)

        if " " in text:
            first_term = text.split()[0]
            completer = self.options.get(first_term)
            if completer is not None:
                remaining_text = text[len(first_term) :].lstrip()
                move_cursor = len(text) - len(remaining_text) + stripped_len
                new_document = Document(
                    remaining_text,
                    cursor_position=document.cursor_position - move_cursor,
                )
                yield from completer.get_completions(new_document, complete_event)
        else:
            completer = WordCompleter(
                list(self.options.keys()),
                ignore_case=self.ignore_case,
                meta_dict=self.meta_dict,
            )
            yield from completer.get_completions(document, complete_event)


class ArgparseCompleter(Completer):
    """`prompt_toolkit` completer for an `ArgumentParserNoExit` instance."""

    def __init__(self, parser: ArgumentParserNoExit) -> None:
        self.parser = parser

    def check_tokens(
        self, parsed: list[str], unparsed: list[str]
    ) -> tuple[list[str], list[str], dict[str, Any]]:
        suggestions: dict[str, Any] = {}

        def check_arg(tokens: list[str]) -> bool:
            return bool(tokens and tokens[0].startswith("-"))

        if not parsed and not unparsed:
            for action in self.parser._actions:
                for opt in action.option_strings:
                    suggestions[opt] = action.help
            return [], [], suggestions

        token = unparsed.pop(0)

        for action in self.parser._actions:
            if any(opt == token for opt in action.option_strings):
                parsed.append(token)
                if action.choices:
                    if unparsed:
                        value = unparsed.pop(0)
                        for choice in action.choices:
                            if str(choice).startswith(value):
                                suggestions[str(choice)] = None
                        parsed.append(value)
                        if check_arg(unparsed):
                            parsed, unparsed, suggestions = self.check_tokens(
                                parsed, unparsed
                            )
                    else:
                        for choice in action.choices:
                            suggestions[str(choice)] = None
                    break
                else:
                    if check_arg(unparsed):
                        parsed, unparsed, suggestions = self.check_tokens(
                            parsed, unparsed
                        )
                    break
            elif any(opt.startswith(token) for opt in action.option_strings):
                for opt in action.option_strings:
                    if opt.startswith(token):
                        suggestions[opt] = action.help

        if suggestions:
            unparsed.insert(0, token)

        return parsed, unparsed, suggestions

    def get_completions(
        self, document: Document, complete_event: CompleteEvent
    ) -> Iterable[Completion]:
        text = document.text_before_cursor
        word_before_cursor = document.text_before_cursor.split(" ")[-1]
        _, _, suggestions = self.check_tokens([], text.split())
        for key, suggestion in suggestions.items():
            yield Completion(
                key, -len(word_before_cursor), display=key, display_meta=suggestion
            )
