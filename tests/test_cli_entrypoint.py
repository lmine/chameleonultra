"""Subprocess entrypoint tests for the ``chameleonultra`` CLI."""

from __future__ import annotations

import subprocess
import sys


def run_cli(*args: str, stdin: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "chameleonultra.cli.main", *args],
        input=stdin,
        text=True,
        capture_output=True,
        timeout=10,
    )


def test_help_exits_without_starting_interactive_prompt() -> None:
    result = run_cli("--help")

    assert result.returncode == 0
    assert "usage:" in result.stdout
    assert "Chameleon Ultra CLI" in result.stdout
    assert "--ble" in result.stdout
    assert "--usb" in result.stdout
    assert "prompt_toolkit" not in result.stderr


def test_non_interactive_without_command_fails_cleanly() -> None:
    result = run_cli()

    assert result.returncode != 0
    assert "interactive terminal" in result.stderr
    assert "prompt_toolkit" not in result.stderr


def test_one_shot_command_runs_without_missing_tools_warning() -> None:
    result = run_cli("-c", "rem restructure test", "-c", "exit")

    assert result.returncode == 0
    assert "remark: restructure test" in result.stdout
    assert "optional Mifare tools not found" not in result.stdout
