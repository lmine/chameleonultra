"""Verify all CLI command modules register cleanly and build valid parsers."""

from __future__ import annotations

import chameleonultra.cli.commands  # noqa: F401
from chameleonultra.cli.registry import root


def _collect_commands(node) -> list[tuple[str, type]]:
    cmds: list[tuple[str, type]] = []
    for child in node.children:
        if child.cls is not None:
            cmds.append((child.fullname, child.cls))
        cmds.extend(_collect_commands(child))
    return cmds


def test_all_expected_commands_registered_without_duplicates() -> None:
    cmds = _collect_commands(root)
    names = [name for name, _ in cmds]
    # 111 unique commands (duplicate hf 14a info on HF14ASniff intentionally removed)
    assert len(names) == 111
    assert len(names) == len(set(names))

    expected_groups = {
        "hw connect",
        "hw slot list",
        "hw settings animation",
        "hf 14a scan",
        "hf mf autopwn",
        "hf mfu dump",
        "hf des info",
        "hf seos eview",
        "lf em 410x read",
        "lf hid prox read",
        "data plot",
        "emv scan",
        "rem",
        "exit",
    }
    assert expected_groups.issubset(set(names))


def test_every_command_builds_argument_parser() -> None:
    for fullname, cls in _collect_commands(root):
        unit = cls()
        parser = unit.args_parser()
        assert parser is not None, f"{fullname} returned None from args_parser()"
