"""CLI command module: ``data``."""

from __future__ import annotations

import argparse


from chameleonultra.cli import state as _cli_state
from chameleonultra.cli.formatting import (
    C0,
    CG,
    CR,
)
from chameleonultra.cli.parser import ArgumentParserNoExit
from chameleonultra.cli.registry import (
    data,
)
from chameleonultra.cli.commands.base import BaseCLIUnit

def _get_capture():
    """Return last capture buffer or None."""
    if not _cli_state.last_lf_capture:
        return None
    return _cli_state.last_lf_capture


@data.command("hexsamples")
class DataHexsamples(BaseCLIUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Dump last LF sniff capture as hex bytes (PM3 style)"
        parser.add_argument(
            "-n",
            "--num",
            type=int,
            default=512,
            metavar="N",
            help="Number of bytes to display (default: 512)",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        buf = _get_capture()
        if buf is None:
            print(f"{CR}No capture in buffer — run lf sniff first{C0}")
            return
        n = min(args.num, len(buf))
        print(f" Buffer: {CG}{len(buf)}{C0} bytes total, showing {n}")
        print()
        for row in range(0, n, 16):
            chunk = buf[row : row + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        bar = ""
        for b in chunk:
            if b < 0x10:
                bar += "_"
            elif b < 0x40:
                bar += "."
            elif b < 0x80:
                bar += "-"
            elif b < 0xA0:
                bar += "+"
            elif b < 0xC0:
                bar += "o"
            elif b < 0xE0:
                bar += "O"
            else:
                bar += "#"
        print(f" {row // 16:02d} | {hex_part:<47s} | {bar}")
        print()
        print(" _ gap  . ringing  - low  + mid  o carrier  O high  # clipped")


@data.command("plot")
class DataPlot(BaseCLIUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Graphical waveform plot of last LF sniff capture (PyQt5 or matplotlib)"
        )
        parser.add_argument(
            "--start",
            type=int,
            default=0,
            metavar="N",
            help="Start sample (default: 0)",
        )
        parser.add_argument(
            "--len",
            type=int,
            default=4000,
            metavar="N",
            help="Number of samples to plot (default: all)",
        )
        parser.add_argument(
            "--ascii",
            action="store_true",
            help="Force ASCII plot even if GUI is available",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        buf = _get_capture()
        if buf is None:
            print(f"{CR}No capture in buffer — run lf sniff first{C0}")
            return

        start = max(0, args.start)
        end = min(len(buf), start + args.len)
        view = list(buf[start:end])
        n = len(view)

        # X axis: time in µs (1 sample = 8µs)
        xs = [((start + i) * 8) for i in range(n)]

        mean = sum(view) // n
        threshold = mean // 2

        if not args.ascii:
            # Try PyQt5 first, then matplotlib
            try:
                from PyQt5.QtWidgets import (  # noqa: F401 -- Validate optional GUI dependencies.
                    QApplication,
                    QMainWindow,
                    QVBoxLayout,
                    QWidget,
                )
                from PyQt5.QtCore import Qt  # noqa: F401
                import pyqtgraph as pg  # noqa: F401

                _plot_pyqtgraph(xs, view, mean, threshold, start, end)
                return
            except ImportError:
                pass
            try:
                import matplotlib

                matplotlib.use("Qt5Agg")
                import matplotlib.pyplot as plt

                _plot_matplotlib(xs, view, mean, threshold, start, end)
                return
            except ImportError:
                pass
            try:
                import matplotlib.pyplot as plt  # noqa: F401 -- Validate fallback backend.

                _plot_matplotlib(xs, view, mean, threshold, start, end)
                return
            except ImportError:
                print(" No GUI library found (install PyQt5+pyqtgraph or matplotlib)")
                print(" Falling back to ASCII plot...")

        # ASCII fallback
        w = 64
        bsize = max(1, n // w)
        buckets = []
        for i in range(0, n, bsize):
            chunk = view[i : i + bsize]
            buckets.append(sum(chunk) // len(chunk))
        buckets = buckets[:w]
        mn, mx = min(view), max(view)
        print(f" Samples {start}–{end}  range 0x{mn:02x}–0x{mx:02x}  mean 0x{mean:02x}")
        print()
        levels = [0xE0, 0xC0, 0xA0, 0x80, 0x60, 0x40, 0x20, 0x00]
        labels = ["0xff", "0xc0", "0xa0", "0x80", "0x60", "0x40", "0x20", "0x00"]
        for thresh, lbl in zip(levels, labels):
            row = "".join("#" if v >= thresh else " " for v in buckets)
            print(f" {lbl} |{row}|")
        print(f"        +{'-' * len(buckets)}+")


def _plot_matplotlib(xs, ys, mean, threshold, start, end):
    import matplotlib.pyplot as plt
    import matplotlib.patches as mpatches

    fig, ax = plt.subplots(figsize=(14, 5))
    fig.patch.set_facecolor("#1a1a2e")
    ax.set_facecolor("#0d1117")

    # Main waveform
    ax.plot(xs, ys, color="#00e5ff", linewidth=0.8, label="LF field")

    # Mean and gap threshold lines
    ax.axhline(
        mean, color="#ffb020", linewidth=0.8, linestyle="--", label=f"mean 0x{mean:02x}"
    )
    ax.axhline(
        threshold,
        color="#ff3d57",
        linewidth=0.8,
        linestyle=":",
        label=f"gap threshold 0x{threshold:02x}",
    )

    # Shade gap regions
    in_gap = False
    gap_start = 0
    for i, v in enumerate(ys):
        if not in_gap and v < threshold:
            in_gap = True
            gap_start = xs[i]
        elif in_gap and v >= threshold:
            ax.axvspan(gap_start, xs[i], alpha=0.25, color="#ff3d57", linewidth=0)
            in_gap = False
    if in_gap:
        ax.axvspan(gap_start, xs[-1], alpha=0.25, color="#ff3d57", linewidth=0)

    ax.set_xlabel("Time (µs)", color="#8899b4")
    ax.set_ylabel("ADC value", color="#8899b4")
    ax.set_title(
        f"LF Sniff — samples {start}–{end}  ({(end - start) * 8}µs)",
        color="#dde8f5",
        fontsize=11,
    )
    ax.set_ylim(0, 270)
    ax.set_xlim(xs[0], xs[-1])
    ax.tick_params(colors="#8899b4")
    for spine in ax.spines.values():
        spine.set_edgecolor("#21262d")
    ax.legend(
        facecolor="#161b22",
        edgecolor="#30363d",
        labelcolor="#c9d1d9",
        fontsize=8,
        loc="upper right",
    )
    ax.grid(True, color="#21262d", linewidth=0.5)

    gap_patch = mpatches.Patch(color="#ff3d57", alpha=0.4, label="field gap")
    handles, labels = ax.get_legend_handles_labels()
    ax.legend(
        handles + [gap_patch],
        labels + ["field gap"],
        facecolor="#161b22",
        edgecolor="#30363d",
        labelcolor="#c9d1d9",
        fontsize=8,
        loc="upper right",
    )

    plt.tight_layout()
    plt.show()


def _plot_pyqtgraph(xs, ys, mean, threshold, start, end):
    import sys
    from PyQt5.QtWidgets import QApplication
    import pyqtgraph as pg

    pg.setConfigOption("background", "#0d1117")
    pg.setConfigOption("foreground", "#8899b4")

    app = QApplication.instance() or QApplication(sys.argv)

    win = pg.GraphicsLayoutWidget(title="ChameleonUltra — LF Sniff")
    win.resize(1200, 400)
    win.setWindowTitle(f"LF Sniff — samples {start}–{end}  ({(end - start) * 8}µs)")

    plot = win.addPlot()
    plot.setLabel("bottom", "Time (µs)")
    plot.setLabel("left", "ADC value")
    plot.showGrid(x=True, y=True, alpha=0.2)
    plot.setYRange(0, 270)

    # Waveform
    plot.plot(xs, ys, pen=pg.mkPen("#00e5ff", width=1))

    # Mean line
    plot.addLine(y=mean, pen=pg.mkPen("#ffb020", width=1, style=pg.QtCore.Qt.DashLine))
    # Gap threshold line
    plot.addLine(
        y=threshold, pen=pg.mkPen("#ff3d57", width=1, style=pg.QtCore.Qt.DotLine)
    )

    # Shade gaps
    for i in range(len(ys) - 1):
        if ys[i] < threshold:
            r = pg.LinearRegionItem(
                [xs[i], xs[i + 1]],
                brush=pg.mkBrush(255, 61, 87, 40),
                pen=pg.mkPen(None),
                movable=False,
            )
            plot.addItem(r)

    # Legend / info panel
    legend_text = (
        '<span style="color:#8899b4; font-size:11px;">'
        '<span style="color:#00e5ff;">━</span> LF field (ADC)&nbsp;&nbsp;'
        '<span style="color:#ffb020;">- -</span> Mean&nbsp;&nbsp;'
        '<span style="color:#ff3d57;">···</span> Gap threshold (mean÷2)&nbsp;&nbsp;'
        '<span style="background:#ff3d57; opacity:0.3;">&nbsp;&nbsp;&nbsp;</span>'
        " Field gap (below threshold)&nbsp;&nbsp;"
        '<span style="color:#8899b4;">Ringing = exponential rise on field restore</span>'
        "</span>"
    )
    legend = pg.LabelItem(legend_text, justify="left")
    win.addItem(legend, row=1, col=0)

    win.show()
    app.exec_()


@data.command("manrawdecode")
class DataManrawdecode(BaseCLIUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Manchester decode the last LF sniff capture"
        parser.add_argument(
            "--clock",
            type=int,
            default=64,
            metavar="N",
            help="Clock divisor in Tc (default: 64 = RF/64)",
        )
        parser.add_argument(
            "--invert", action="store_true", help="Invert logic (high=0, low=1)"
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        buf = _get_capture()
        if buf is None:
            print(f"{CR}No capture in buffer — run lf sniff first{C0}")
            return

        # Binarise: above mean = 1 (carrier), below = 0 (gap)
        mean = sum(buf) // len(buf)
        threshold = mean // 2
        bits_raw = [1 if b > threshold else 0 for b in buf]
        if args.invert:
            bits_raw = [1 - b for b in bits_raw]

        # Find transitions and measure run lengths
        runs = []
        cur = bits_raw[0]
        count = 1
        for b in bits_raw[1:]:
            if b == cur:
                count += 1
            else:
                runs.append((cur, count))
                cur = b
                count = 1
        runs.append((cur, count))

        # Clock period in samples (1 sample = 8µs)
        half_clk = args.clock // 2  # samples per half-bit

        # Decode Manchester: half-bit transitions
        # Low->High = 0, High->Low = 1 (standard Manchester)
        decoded_bits = []
        tol = max(2, half_clk // 3)

        i = 0
        while i < len(runs):
            val, cnt = runs[i]
            # Short run = half period, long run = full period
            half = abs(cnt - half_clk) <= tol
            full = abs(cnt - args.clock) <= tol
            if half:
                # need next run to complete bit
                if i + 1 < len(runs):
                    nval, ncnt = runs[i + 1]
                    nhalf = abs(ncnt - half_clk) <= tol
                    if nhalf:
                        # two halves: transition val->nval
                        if val == 0 and nval == 1:
                            decoded_bits.append(0)
                        elif val == 1 and nval == 0:
                            decoded_bits.append(1)
                        i += 2
                        continue
            elif full:
                # biphase / stay same level for full period = repeated bit
                decoded_bits.append(val)
            i += 1

        if not decoded_bits:
            print(f"{CR}No bits decoded — check clock rate or signal quality{C0}")
            print(f" Mean threshold: 0x{threshold:02x}  Clock: RF/{args.clock}")
            return

        bits_str = "".join(str(b) for b in decoded_bits)
        hex_str = hex(int(bits_str, 2))[2:] if decoded_bits else ""

        print(
            f" Clock    : RF/{args.clock}  ({args.clock} Tc = {args.clock * 8}µs/bit)"
        )
        print(f" Threshold: 0x{threshold:02x}  Inverted: {args.invert}")
        print(f" Bits     : {CG}{len(decoded_bits)}{C0}")
        print()
        # Print in rows of 64
        for i in range(0, len(bits_str), 64):
            print(f"  {bits_str[i : i + 64]}")
        if hex_str:
            print()
            print(f" Hex: {CG}{hex_str[:64]}{C0}{'...' if len(hex_str) > 64 else ''}")


@data.command("modulation")
class DataModulation(BaseCLIUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Detect clock rate and modulation type in last LF capture"
        return parser

    def on_exec(self, args: argparse.Namespace):
        buf = _get_capture()
        if buf is None:
            print(f"{CR}No capture in buffer — run lf sniff first{C0}")
            return

        n = len(buf)
        mean = sum(buf) // n
        mn = min(buf)
        mx = max(buf)
        threshold = mean // 2

        print(f" Samples  : {CG}{n}{C0}  ({n * 8}µs)")
        print(f" Range    : 0x{mn:02x} – 0x{mx:02x}  mean: 0x{mean:02x}")
        print()

        # Check if there is any modulation at all
        dynamic_range = mx - mn
        if dynamic_range < 0x20:
            print(f" Modulation: {CR}none — flat carrier (no signal){C0}")
            return

        # Binarise
        bits = [1 if b > threshold else 0 for b in buf]

        # Measure run lengths (periods between transitions)
        runs = []
        cur = bits[0]
        count = 1
        for b in bits[1:]:
            if b == cur:
                count += 1
            else:
                runs.append(count)
                cur = b
                count = 1

        runs.append(count)

        if len(runs) < 4:
            print(f" Modulation: {CR}insufficient transitions{C0}")
            return

        sorted(runs)
        # Remove outliers (top/bottom 10%)
        max(1, len(runs) // 10)

        # Estimate clock: most common run length = half-period
        from collections import Counter

        run_counts = Counter(runs)
        most_common_run = run_counts.most_common(1)[0][0]

        # Map to nearest standard RF divider
        half_samples = most_common_run
        full_period_us = half_samples * 2 * 8  # us

        rf_dividers = [8, 16, 32, 40, 50, 64, 100, 128]
        tc_us = 8  # 1 Tc = 8µs at 125kHz
        best_div = min(rf_dividers, key=lambda d: abs(d * tc_us - full_period_us))

        print(f" Half-period : ~{most_common_run} samples = {most_common_run * 8}µs")
        print(f" Full period : ~{full_period_us}µs")
        print(f" Nearest RF  : {CG}RF/{best_div}{C0}  ({best_div * tc_us}µs/bit)")
        print()

        # Modulation type heuristic
        # Manchester: runs cluster around 1 value (half period) and 2x that (full period)
        # ASK/NRZ: long runs of same value
        # FSK: two distinct run lengths alternating

        unique_runs = set(runs)
        long_runs = [r for r in runs if r > most_common_run * 3]

        # Manchester has runs clustering at N and 2N (half and full period)
        # Check if second most common run is ~2x the most common
        tol = max(2, most_common_run // 3)
        top2 = run_counts.most_common(2)
        is_manchester = len(top2) >= 2 and abs(top2[1][0] - most_common_run * 2) <= tol

        if len(long_runs) > len(runs) * 0.3:
            mod = "ASK / NRZ (long steady periods)"
            col = CG
        elif is_manchester:
            mod = f"Manchester (RF/{best_div})"
            col = CG
        elif len(unique_runs) <= 4:
            mod = f"Biphase (RF/{best_div})"
            col = CG
        else:
            mod = "FSK or mixed (multiple run lengths)"
            col = CG

        print(f" Modulation : {col}{mod}{C0}")

        # Gap detection
        gap_threshold = mean // 2
        gaps = [i for i, b in enumerate(buf[200:]) if b < gap_threshold]

        if gaps:
            print(
                f" RTF gaps   : {CG}{len(gaps)}{C0} samples below 0x{gap_threshold:02x}"
                f" ^`^t gap commands present"
            )
        else:
            print(f" RTF gaps   : {CR}none ^`^t no gap commands detected{C0}")
