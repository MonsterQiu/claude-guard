#!/usr/bin/env python3
"""Build the control panel's rounded UI font from Nowar Rounded CN.

The panel draws its text in "Guard Rounded", a subset of Nowar Rounded CN
(有爱圆体 CN, SIL OFL 1.1, https://github.com/nowar-fonts): Latin, common
punctuation, all 6,763 GB2312 hanzi, and every other character that appears
in the Go sources, so that each string the app shows has its glyphs. Text
outside the subset (a rare character in a profile name) falls back to the
system font.

Under the OFL a subset is a Modified Version, which may not carry the
Reserved Font Names ("Nowar", "有爱", ...): the output is renamed
"Guard Rounded" and keeps the original copyright and license notices.

Usage (needs `pip install fonttools`):

    scripts/build-ui-font.py <dir with "有爱圆体 CN Extended*.ttf">

Writes internal/ui/fonts/GuardRounded-{Regular,Medium,Bold}.ttf.gz, which the
app unpacks when its window first opens.
"""

import gzip
import io
import pathlib
import re
import sys

from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.ttLib.tables._g_l_y_f import GlyphCoordinates

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "internal" / "ui" / "fonts"
FAMILY = "Guard Rounded"

# source file suffix -> (style, PostScript style)
WEIGHTS = {
    "": ("Regular", "Regular"),
    " Medium": ("Medium", "Medium"),
    " Bold": ("Bold", "Bold"),
}

RANGES = [
    (0x0020, 0x007E),  # Basic Latin
    (0x00A0, 0x00FF),  # Latin-1 Supplement
    (0x2010, 0x2027),  # dashes, quotes, bullets, ellipsis
    (0x2030, 0x205E),  # per mille, primes, ...
    (0x2190, 0x21FF),  # arrows
    (0x2212, 0x2212),  # minus
    (0x2713, 0x2717),  # check and cross marks
    (0x25A0, 0x25FF),  # geometric shapes
    (0x3000, 0x303F),  # CJK symbols and punctuation
    (0xFF01, 0xFF5E),  # fullwidth forms
    (0xFFE0, 0xFFE6),  # fullwidth signs
]


def gb2312_hanzi():
    for hi in range(0xB0, 0xF8):
        for lo in range(0xA1, 0xFF):
            try:
                yield bytes([hi, lo]).decode("gb2312")
            except UnicodeDecodeError:
                pass


def source_chars():
    for path in list((ROOT / "internal").rglob("*.go")) + list((ROOT / "cmd").rglob("*.go")):
        for ch in path.read_text(encoding="utf-8"):
            if ord(ch) > 0x7F and not re.match(r"\s", ch):
                yield ch


def unicodes():
    cps = set()
    for lo, hi in RANGES:
        cps.update(range(lo, hi + 1))
    cps.update(ord(c) for c in gb2312_hanzi())
    cps.update(ord(c) for c in source_chars())
    return sorted(cps)


def slim_middle_dot(font):
    """Shrink the middle dot (U+00B7) to the size of a full stop.

    The font draws it as a hanzi-centered dot half an em wide, which reads
    as a heavy bullet in the panel's "A · B" separators. Centered between
    the x-height and the hanzi's middle, on a narrow advance, it parts
    mixed Latin and hanzi text lightly.
    """
    gname = font.getBestCmap().get(0x00B7)
    if not gname:
        return
    glyf = font["glyf"]
    g = glyf[gname]
    if g.isComposite() or not g.numberOfContours:
        return
    scale, advance, center_y = 0.6, 300, 350
    cx, cy = (g.xMin + g.xMax) / 2, (g.yMin + g.yMax) / 2
    g.coordinates = GlyphCoordinates(
        [(round(advance / 2 + (x - cx) * scale), round(center_y + (y - cy) * scale)) for x, y in g.coordinates]
    )
    g.recalcBounds(glyf)
    font["hmtx"][gname] = (advance, g.xMin)


def rename(font, style, ps_style):
    name = font["name"]
    copyright_ = name.getDebugName(0)
    version = name.getDebugName(5) or "Version 1.0"
    keep = {0, 5, 7, 8, 9, 11, 12, 13, 14}
    name.names = [r for r in name.names if r.nameID in keep]
    full = f"{FAMILY} {style}" if style != "Regular" else FAMILY
    ps = f"{FAMILY.replace(' ', '')}-{ps_style}"
    records = {
        1: FAMILY if style in ("Regular", "Bold") else f"{FAMILY} {style}",
        2: style if style in ("Regular", "Bold") else "Regular",
        3: f"{ps};{version}",
        4: full,
        6: ps,
        16: FAMILY,
        17: style,
    }
    for name_id, value in records.items():
        name.setName(value, name_id, 3, 1, 0x409)
        name.setName(value, name_id, 1, 0, 0)
    note = (
        f"{FAMILY} is a subset of Nowar Rounded CN, renamed as the SIL Open Font "
        "License requires of Modified Versions."
    )
    name.setName(copyright_ + " " + note, 0, 3, 1, 0x409)


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    src = pathlib.Path(sys.argv[1])
    OUT.mkdir(parents=True, exist_ok=True)
    cps = unicodes()
    opts = subset.Options()
    opts.layout_features = ["*"]
    opts.name_IDs = ["*"]
    opts.name_languages = ["*"]
    opts.hinting = False
    opts.notdef_outline = True
    opts.glyph_names = False
    opts.drop_tables += ["DSIG"]
    for suffix, (style, ps_style) in WEIGHTS.items():
        path = src / f"有爱圆体 CN Extended{suffix}.ttf"
        font = TTFont(path)
        sub = subset.Subsetter(opts)
        sub.populate(unicodes=cps)
        sub.subset(font)
        slim_middle_dot(font)
        rename(font, style, ps_style)
        buf = io.BytesIO()
        font.save(buf)
        out = OUT / f"GuardRounded-{style}.ttf.gz"
        out.write_bytes(gzip.compress(buf.getvalue(), compresslevel=9, mtime=0))
        print(f"{out.relative_to(ROOT)}: {font['maxp'].numGlyphs} glyphs, "
              f"{len(buf.getvalue()) / 1e6:.2f} MB, {out.stat().st_size / 1e6:.2f} MB gzipped")


if __name__ == "__main__":
    main()
