"""Subprocess entrypoint tests for the ``chameleonultra`` CLI."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from chameleonultra.tools.runner import REQUIRED_TOOLS


def run_cli(
    *args: str, stdin: str = "", env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env is not None:
        merged_env.update(env)
    return subprocess.run(
        [sys.executable, "-m", "chameleonultra.cli.main", *args],
        input=stdin,
        text=True,
        capture_output=True,
        timeout=10,
        env=merged_env,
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


def test_one_shot_command_runs_without_missing_tools_warning(tmp_path: Path) -> None:
    for tool in REQUIRED_TOOLS:
        (tmp_path / tool).write_text("", encoding="utf-8")

    result = run_cli(
        "-c",
        "rem restructure test",
        "-c",
        "exit",
        env={"CHAMELEON_TOOLS_DIR": str(tmp_path)},
    )

    assert result.returncode == 0
    assert "remark: restructure test" in result.stdout
    assert "optional Mifare tools not found" not in result.stdout


def test_one_shot_command_warns_when_tools_missing(tmp_path: Path) -> None:
    result = run_cli(
        "-c",
        "rem no tools",
        "-c",
        "exit",
        env={"CHAMELEON_TOOLS_DIR": str(tmp_path)},
    )

    assert result.returncode == 0
    assert "remark: no tools" in result.stdout
    assert "optional Mifare tools not found" in result.stdout
