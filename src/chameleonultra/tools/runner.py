"""Subprocess wrappers for optional compiled C Mifare key-recovery tools."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REQUIRED_TOOLS: tuple[str, ...] = (
    "staticnested",
    "nested",
    "darkside",
    "mfkey32v2",
    "mfkey64",
    "staticnested_1nt",
    "staticnested_2x1nt_rf08s",
    "staticnested_2x1nt_rf08s_1key",
)

_KEY_PATTERN = re.compile("[a-fA-F0-9]{12}", flags=re.MULTILINE)

# Sentinel values returned by _run_mfkey64 / _run_mfkey32v2_sniff
# to distinguish "tool unavailable" from "tool ran but found no key".
_TOOL_MISSING = "MISSING"
_TOOL_BLOCKED = "BLOCKED"
_TOOL_NO_KEY = "NO_KEY"


def get_tools_dir() -> Path:
    """Resolve the directory containing compiled native Mifare attack binaries."""
    env_dir = os.environ.get("CHAMELEON_TOOLS_DIR")
    if env_dir:
        return Path(env_dir)
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS) / "bin"  # type: ignore[attr-defined]
    repo_native_bin = Path(__file__).resolve().parents[3] / "native" / "bin"
    if repo_native_bin.is_dir():
        return repo_native_bin
    pkg_bin = Path(__file__).resolve().parent / "bin"
    if pkg_bin.is_dir():
        return pkg_bin
    return repo_native_bin


default_cwd: Path = get_tools_dir()


def check_tools() -> list[str]:
    """Return names of any missing optional Mifare attack binaries."""
    tools_dir = get_tools_dir()
    missing: list[str] = []
    for tool in REQUIRED_TOOLS:
        if not any(tools_dir.glob(f"{tool}*")):
            missing.append(tool)
    return missing


def execute_tool(tool_name: str, args: list[str]) -> str:
    """Run a native helper binary from ``get_tools_dir()`` and return stdout/stderr."""
    tool_executable = f"{tool_name}.exe" if sys.platform == "win32" else tool_name
    tool_path = str(get_tools_dir() / tool_executable)
    cmd_recover_list = [tool_path, *args]

    with tempfile.NamedTemporaryFile(
        suffix=".log",
        prefix="output_",
        delete=True,
        mode="w+",
        encoding="utf-8",
        errors="replace",
    ) as temp_output_file:
        process = subprocess.Popen(
            cmd_recover_list,
            cwd=tempfile.gettempdir(),
            stdout=temp_output_file,
            stderr=subprocess.STDOUT,
        )
        ret_code = process.wait()
        temp_output_file.seek(0)
        output = temp_output_file.read()
        if ret_code:
            raise RuntimeError(f"Failed to execute tool: {output}")
        return output


def _sniff_tool_path(name: str) -> Path | None:
    """Return the Path to a cracking binary, or ``None`` if not present."""
    suffix = ".exe" if sys.platform == "win32" else ""
    p = get_tools_dir() / (name + suffix)
    return p if p.exists() else None


def _run_mfkey64(uid: str, nt: str, nr: str, ar: str, at: str) -> str:
    """Run ``mfkey64`` and return the recovered 12-hex-char key or a sentinel."""
    path = _sniff_tool_path("mfkey64")
    if path is None:
        return _TOOL_MISSING
    try:
        result = subprocess.run(
            [str(path), uid, nt, nr, ar, at],
            capture_output=True,
            timeout=30,
            encoding="ascii",
        )
    except FileNotFoundError:
        return _TOOL_MISSING
    except (PermissionError, OSError, subprocess.TimeoutExpired):
        return _TOOL_BLOCKED
    if result.returncode not in (0, 1):
        return _TOOL_BLOCKED
    sea_obj = _KEY_PATTERN.search(result.stdout)
    return sea_obj[0] if sea_obj is not None else _TOOL_NO_KEY


def _run_mfkey32v2(items: list[dict[str, Any]]) -> tuple[str, list[dict[str, Any]]] | None:
    """Multiprocessing worker used by ``HFMFELog`` to run ``mfkey32v2``."""
    exe = "mfkey32v2.exe" if sys.platform == "win32" else "mfkey32v2"
    output_str = subprocess.run(
        [
            get_tools_dir() / exe,
            items[0]["uid"],
            items[0]["nt"],
            items[0]["nr"],
            items[0]["ar"],
            items[1]["nt"],
            items[1]["nr"],
            items[1]["ar"],
        ],
        capture_output=True,
        check=True,
        encoding="ascii",
    ).stdout
    sea_obj = _KEY_PATTERN.search(output_str)
    if sea_obj is not None:
        return sea_obj[0], items
    return None


def _run_mfkey32v2_sniff(n0: dict[str, Any], n1: dict[str, Any]) -> str:
    """Sniff-path wrapper for ``mfkey32v2`` returning a key or sentinel."""
    path = _sniff_tool_path("mfkey32v2")
    if path is None:
        return _TOOL_MISSING
    try:
        result = subprocess.run(
            [
                str(path),
                n0["uid"],
                n0["nt"],
                n0["nr"],
                n0["ar"],
                n1["nt"],
                n1["nr"],
                n1["ar"],
            ],
            capture_output=True,
            timeout=30,
            encoding="ascii",
        )
    except FileNotFoundError:
        return _TOOL_MISSING
    except (PermissionError, OSError, subprocess.TimeoutExpired):
        return _TOOL_BLOCKED
    if result.returncode not in (0, 1):
        return _TOOL_BLOCKED
    sea_obj = _KEY_PATTERN.search(result.stdout)
    return sea_obj[0] if sea_obj is not None else _TOOL_NO_KEY
