"""Make the Chinese font of the XP client: Noto Sans SC with TrueType outlines.

XP brings no Chinese font in most languages. Needs the Python package fonttools. Noto Sans
SC is under the SIL Open Font License, which asks for another name after a change.
"""
import hashlib
import pathlib

from fontTools.pens.cu2quPen import Cu2QuPen
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.ttLib import TTFont, newTable

ROOT = pathlib.Path(__file__).resolve().parents[2]
font = TTFont(ROOT / "Fonts/NotoSansSC.otf", recalcTimestamp=False)
unit = font["head"].unitsPerEm
order, source = font.getGlyphOrder(), font.getGlyphSet()
glyphs = {}
for name in order:
    pen = TTGlyphPen(None)
    source[name].draw(Cu2QuPen(pen, unit / 1000, reverse_direction=True))
    glyphs[name] = pen.glyph()
font["loca"], font["glyf"] = newTable("loca"), newTable("glyf")
font["glyf"].glyphOrder, font["glyf"].glyphs = order, glyphs
for name in order:
    glyphs[name].recalcBounds(font["glyf"])
    font["hmtx"][name] = (font["hmtx"][name][0], getattr(glyphs[name], "xMin", 0))
top = font["maxp"]
top.tableVersion = 0x00010000
for field in ("maxTwilightPoints", "maxStorage", "maxFunctionDefs", "maxInstructionDefs", "maxStackElements",
              "maxSizeOfInstructions", "maxComponentElements", "maxComponentDepth", "maxPoints", "maxContours",
              "maxCompositePoints", "maxCompositeContours"):
    setattr(top, field, 0)
top.maxZones = 1
for table in set(font.keys()) - set("GlyphOrder head hhea hmtx maxp cmap glyf loca name post OS/2".split()):
    del font[table]
up, down = round(1.079 * unit), round(0.251 * unit)
font["hhea"].ascent, font["hhea"].descent, font["hhea"].lineGap = up, -down, 0
metrics = font["OS/2"]
metrics.sTypoAscender, metrics.sTypoDescender, metrics.sTypoLineGap = up, -down, 0
metrics.usWinAscent, metrics.usWinDescent = up, down
font["gasp"] = newTable("gasp")
font["gasp"].version, font["gasp"].gaspRange = 0, {0xFFFF: 2}  # smooth at every size
font["cmap"].tables = [t for t in font["cmap"].tables if t.platformID == 3 and t.format in (4, 12)]
font["post"].formatType = 3.0
font.sfntVersion = "\0\1\0\0"
names = font["name"]
names.names = [n for n in names.names if n.nameID in (0, 13, 14) and n.platformID == 3 and n.langID == 0x409]
for number, text in ((1, "hahascale XP"), (2, "Regular"), (3, "hahascale XP 1"), (4, "hahascale XP"),
                     (5, "Version 1.000"), (6, "hahascale-XP")):
    names.setName(text, number, 3, 1, 0x409)
target = ROOT / ".tools/windows/native-net/hahascale-xp.ttf"
font.save(target)
print(target, target.stat().st_size, len(font.getBestCmap()), hashlib.sha256(target.read_bytes()).hexdigest())
