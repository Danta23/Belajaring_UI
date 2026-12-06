"""Generate PNG, macOS .icns, and Windows .ico icons from desktop/assets/netmon_ui.svg."""

from __future__ import annotations

import platform
import shutil
import struct
import subprocess
from pathlib import Path

from PyQt5 import QtCore, QtGui, QtSvg, QtWidgets


def render_png(svg_path: Path, out_png: Path, size: int) -> None:
    renderer = QtSvg.QSvgRenderer(str(svg_path))
    img = QtGui.QImage(size, size, QtGui.QImage.Format_ARGB32)
    img.fill(QtCore.Qt.transparent)
    painter = QtGui.QPainter(img)
    renderer.render(painter)
    painter.end()
    out_png.parent.mkdir(parents=True, exist_ok=True)
    img.save(str(out_png), "PNG")


def write_ico(png_paths: list[tuple[int, Path]], out_ico: Path) -> None:
    """Create a multi-resolution Windows .ico wrapping PNG frames."""
    entries = []
    blobs = []
    offset = 6 + 16 * len(png_paths)
    for size, p in png_paths:
        raw = p.read_bytes()
        dim = 0 if size >= 256 else size
        entries.append(struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(raw), offset))
        blobs.append(raw)
        offset += len(raw)
    header = struct.pack("<HHH", 0, 1, len(png_paths))
    out_ico.write_bytes(header + b"".join(entries) + b"".join(blobs))


def write_icns(png_map: dict[int, Path], out_icns: Path) -> None:
    """Create a standard Apple ICNS container embedding PNG icon frames."""
    chunk_types = {
        128: b"ic07",
        256: b"ic08",
        512: b"ic09",
        1024: b"ic10",
    }
    chunks = []
    for sz, tag in chunk_types.items():
        p = png_map.get(sz)
        if p and p.exists():
            raw = p.read_bytes()
            chunks.append(tag + struct.pack(">I", len(raw) + 8) + raw)
    body = b"".join(chunks)
    out_icns.write_bytes(b"icns" + struct.pack(">I", len(body) + 8) + body)


def main() -> int:
    app = QtWidgets.QApplication([])  # noqa: F841
    root = Path(__file__).resolve().parent.parent
    svg = root / "desktop" / "assets" / "netmon_ui.svg"
    assets = root / "desktop" / "assets"

    png_frames = []
    png_map: dict[int, Path] = {}
    for sz in (16, 32, 64, 128, 256, 512, 1024):
        out = assets / f"netmon_ui_{sz}.png"
        render_png(svg, out, sz)
        png_map[sz] = out
        if sz <= 256:
            png_frames.append((sz, out))

    write_ico(png_frames, assets / "netmon_ui.ico")
    write_icns(png_map, assets / "netmon_ui.icns")
    print(f"Generated PNGs, .ico, and .icns in {assets}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
