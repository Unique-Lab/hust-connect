# SPDX-FileCopyrightText: 2026 hc authors
# SPDX-License-Identifier: AGPL-3.0-only
"""Build Android's Inter + Noto Sans SC subsets from the desktop UI fonts.

Run from the repository root with fontTools and the Noto Sans CJK TTCs:
python3 scripts/subset-android-fonts.py /usr/share/fonts/opentype/noto
"""

from pathlib import Path
import sys

from fontTools.pens.cu2quPen import Cu2QuPen
from fontTools.pens.transformPen import TransformPen
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.ttLib import TTFont

android = Path("android/app/src/main")
desktop = Path("internal/gui/fonts")
chars = {
    ord(c)
    for path in android.rglob("*")
    if path.suffix in (".java", ".xml")
    for c in path.read_text(encoding="utf-8")
    if ord(c) > 255
}
(android / "assets/OFL.txt").write_bytes((desktop / "OFL.txt").read_bytes())

for name, weight in [("Regular", "Regular"), ("Semibold", "Bold")]:
    font = TTFont(desktop / f"Connect-{name}.ttf", recalcTimestamp=False)
    # Face 2 in the Noto CJK collection is Simplified Chinese.
    source = Path(sys.argv[1]) / f"NotoSansCJK-{weight}.ttc"
    noto = TTFont(source, fontNumber=2)
    assert noto["name"].getDebugName(1) == "Noto Sans CJK SC"
    glyphs = noto.getGlyphSet()
    scale = font["head"].unitsPerEm / noto["head"].unitsPerEm
    for code in sorted(chars - font.getBestCmap().keys()):
        glyph = noto.getBestCmap()[code]
        key = f"uni{code:04X}"
        pen = TTGlyphPen(None)
        quadratic = Cu2QuPen(pen, 1, reverse_direction=True)
        glyphs[glyph].draw(TransformPen(quadratic, (scale, 0, 0, scale, 0, -32)))
        font["glyf"][key] = pen.glyph()
        font["hmtx"][key] = tuple(round(v * scale) for v in noto["hmtx"][glyph])
        for table in font["cmap"].tables:
            if table.isUnicode():
                table.cmap[code] = key
    font.save(android / f"res/font/connect_{name.lower()}.ttf")
