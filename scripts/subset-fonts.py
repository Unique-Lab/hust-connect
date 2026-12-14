# SPDX-FileCopyrightText: 2026 hc authors
# SPDX-License-Identifier: AGPL-3.0-only
"""Refresh checked-in fonts with fontTools (and brotli for WOFF2).

Run from the repository root. Android extends the desktop fonts.
  python3 scripts/subset-fonts.py gui InterVariable.woff2 NotoSansSC_VF.ttf
  python3 scripts/subset-fonts.py android /usr/share/fonts/opentype/noto
"""

import sys
from pathlib import Path

from fontTools import subset
from fontTools.pens.cu2quPen import Cu2QuPen
from fontTools.pens.transformPen import TransformPen
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

GUI = Path("internal/gui")
FONTS = GUI / "fonts"
ANDROID = Path("android/app/src/main")


def characters(paths):
    return {ord(c) for p in paths for c in p.read_text(encoding="utf-8") if ord(c) > 255}


def add_glyphs(font, source, codes):
    glyphs = source.getGlyphSet()
    cmap = source.getBestCmap()
    scale = font["head"].unitsPerEm / source["head"].unitsPerEm
    for code in sorted(codes):
        glyph = cmap[code]
        key = f"uni{code:04X}"
        pen = TTGlyphPen(None)
        # Noto CJK collections use cubic outlines, unlike the desktop TTF.
        outline = pen if "glyf" in source else Cu2QuPen(pen, 1, reverse_direction=True)
        glyphs[glyph].draw(TransformPen(outline, (scale, 0, 0, scale, 0, -32)))
        font["glyf"][key] = pen.glyph()
        font["hmtx"][key] = tuple(round(v * scale) for v in source["hmtx"][glyph])
        for table in font["cmap"].tables:
            if table.isUnicode():
                table.cmap[code] = key


def load_subset(path, weight, codes):
    font = TTFont(path, recalcTimestamp=False)
    font.flavor = None
    sub = subset.Subsetter()
    sub.populate(unicodes=codes)
    sub.subset(font)
    axes = {a.axisTag: a.defaultValue for a in font["fvar"].axes}
    axes["wght"] = weight
    instantiateVariableFont(font, axes, inplace=True)
    return font


def desktop_fonts(inter, noto):
    chars = characters(p for p in GUI.glob("*.go") if not p.name.endswith("_test.go"))
    latin = set(range(32, 256)) | {0x2026, 0x203A, 0x2014, 0x2013, 0x2018, 0x2019, 0x2022, 0xFFFD}
    for weight, name in [(400, "Regular"), (650, "Semibold")]:
        font = load_subset(inter, weight, latin)
        cjk = load_subset(noto, weight, chars - font.getBestCmap().keys())
        add_glyphs(font, cjk, cjk.getBestCmap())
        family = "HC Connect"
        full = f"{family} {name}"
        names = {1: family, 2: name, 3: full, 4: full, 6: f"HCConnect-{name}", 16: family, 17: name}
        for record in font["name"].names:
            if record.nameID in names:
                record.string = names[record.nameID].encode(record.getEncoding())
        font.save(FONTS / f"Connect-{name}.ttf")


def android_fonts(directory):
    chars = characters(p for p in ANDROID.rglob("*") if p.suffix in (".java", ".xml"))
    (ANDROID / "assets/OFL.txt").write_bytes((FONTS / "OFL.txt").read_bytes())
    for name, weight in [("Regular", "Regular"), ("Semibold", "Bold")]:
        font = TTFont(FONTS / f"Connect-{name}.ttf", recalcTimestamp=False)
        source = TTFont(directory / f"NotoSansCJK-{weight}.ttc", fontNumber=2)
        assert source["name"].getDebugName(1) == "Noto Sans CJK SC"
        add_glyphs(font, source, chars - font.getBestCmap().keys())
        font.save(ANDROID / f"res/font/connect_{name.lower()}.ttf")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "gui":
        desktop_fonts(*sys.argv[2:])
    elif len(sys.argv) == 3 and sys.argv[1] == "android":
        android_fonts(Path(sys.argv[2]))
    else:
        sys.exit(__doc__)
