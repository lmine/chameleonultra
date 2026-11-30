"""Shared mutable CLI session state (e.g. latest LF sniff capture buffer)."""

from __future__ import annotations

#: Most recent raw LF sniff byte capture populated by ``lf sniff`` and read by ``data *``.
last_lf_capture: bytes | None = None
