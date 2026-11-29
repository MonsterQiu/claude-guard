#!/usr/bin/env python3
"""Build the control panel's rounded Latin font from Nowar Rounded CN.

The panel draws Latin letters, digits and Latin punctuation in "Guard
Rounded", the Latin part of Nowar Rounded CN (有爱圆体 CN, SIL OFL 1.1,
https://github.com/nowar-fonts): rounded, open-spaced figures for the
ports, addresses and times it shows, at about 25 KB a face. Hanzi and the
fullwidth punctuation around them (，。「」…) come from the system's own
Chinese font, PingFang SC or Microsoft YaHei UI, as in other apps, so the
app carries no CJK font.

Under the OFL a subset is a Modified Version, which may not carry the
Reserved Font Names ("Nowar", "有爱", ...): the output is renamed
"Guard Rounded" and keeps the original copyright and license notices.

Usage (needs `pip install fonttools`):

    scripts/build-ui-font.py <dir with "有爱圆体 CN Extended*.ttf">

Writes internal/ui/fonts/GuardRounded-{Regular,Medium,Bold}.ttf.
"""

import pathlib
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

# What Guard Rounded draws; internal/ui/fonts_test.go keeps the same list.
# The em dash and the ellipsis stay with the Chinese font, which sets them
# as Chinese text wants.
RANGES = [
    (0x0020, 0x007E),  # Basic Latin
    (0x00A0, 0x00FF),  # Latin-1 Supplement: · × ° ©
    (0x2013, 0x2013),  # en dash
    (0x2190, 0x2193),  # arrows
    (0x2212, 0x2212),  # minus
]


def unicodes():
    cps = set()
    for lo, hi in RANGES:
        cps.update(range(lo, hi + 1))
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
        f"{FAMILY} is the Latin subset of Nowar Rounded CN, renamed as the SIL Open Font "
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
    # Kerning, tabular figures and what shaping needs; no small caps or
    # old-style figures, which the panel never asks for.
    opts.layout_features = ["kern", "tnum", "lnum", "pnum", "case", "ccmp", "locl", "mark", "mkmk"]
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
        out = OUT / f"GuardRounded-{style}.ttf"
        font.save(out)
        print(f"{out.relative_to(ROOT)}: {font['maxp'].numGlyphs} glyphs, {out.stat().st_size / 1e3:.0f} KB")


if __name__ == "__main__":
    main()
