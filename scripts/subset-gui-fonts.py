# SPDX-FileCopyrightText: 2026 hc authors
# SPDX-License-Identifier: AGPL-3.0-only
"""Refresh bundled UI fonts from the repository root after adding new Chinese text.

python3 scripts/subset-gui-fonts.py InterVariable.woff2 NotoSansSC_VF.ttf
Requires fontTools and brotli. Desktop builds use the checked-in TTFs.
"""

from fontTools.ttLib import TTFont
from fontTools import subset
from fontTools.varLib.instancer import instantiateVariableFont
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.pens.transformPen import TransformPen
from pathlib import Path
import sys

inter, noto = sys.argv[1:]
chars = set(
    "".join(
        p.read_text() for p in Path("internal/gui").glob("*.go") if "test" not in p.name
    )
)
for weight, name in [(400, "Regular"), (650, "Semibold")]:

    def load(p, codepoints):
        f = TTFont(p, recalcTimestamp=False)
        f.flavor = None
        sub = subset.Subsetter()
        sub.populate(unicodes=codepoints)
        sub.subset(f)
        instantiateVariableFont(
            f,
            {
                a.axisTag: (weight if a.axisTag == "wght" else a.defaultValue)
                for a in f["fvar"].axes
            },
            inplace=True,
        )
        return f

    f = load(
        inter,
        set(range(32, 256))
        | {0x2026, 0x203A, 0x2014, 0x2013, 0x2018, 0x2019, 0x2022, 0xFFFD},
    )
    cjk = load(
        noto, {ord(c) for c in chars if ord(c) > 255 and ord(c) not in f.getBestCmap()}
    )
    glyphs = cjk.getGlyphSet()
    scale = f["head"].unitsPerEm / cjk["head"].unitsPerEm
    for u, g in sorted(cjk.getBestCmap().items()):
        key = "uni%04X" % u
        pen = TTGlyphPen(None)
        glyphs[g].draw(TransformPen(pen, (scale, 0, 0, scale, 0, -32)))
        f["glyf"][key] = pen.glyph()
        f["hmtx"][key] = tuple(round(v * scale) for v in cjk["hmtx"][g])
        for t in f["cmap"].tables:
            if t.isUnicode():
                t.cmap[u] = key
    for n in f["name"].names:
        if n.nameID in (1, 2, 3, 4, 6, 16, 17):
            n.string = (
                {
                    1: "HC Connect",
                    2: name,
                    3: "HC Connect " + name,
                    4: "HC Connect " + name,
                    6: "HCConnect-" + name,
                    16: "HC Connect",
                    17: name,
                }[n.nameID]
            ).encode(n.getEncoding())
    f.save("internal/gui/fonts/Connect-" + name + ".ttf")
