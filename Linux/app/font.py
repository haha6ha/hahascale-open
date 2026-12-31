"""Make the font of the window: Noto Sans SC with the line height of Windows.

Every desktop brings other fonts, so lines would be higher or lower than in the
Windows edition. Needs the Python package fonttools. Noto Sans SC is under the SIL Open
Font License, which asks for another name after a change.
"""
import hashlib
import pathlib

from fontTools.pens.t2CharStringPen import T2CharStringPen
from fontTools.ttLib import TTFont

SOURCE = pathlib.Path(__file__).resolve().parents[2] / "Fonts/NotoSansSC-Subset.otf"
TARGET = pathlib.Path(__file__).resolve().parent / "target/hahascale-ui.otf"

font = TTFont(SOURCE, recalcTimestamp=False)
unit = font["head"].unitsPerEm
up, down = round(1.079 * unit), round(0.251 * unit)
font["hhea"].ascent, font["hhea"].descent, font["hhea"].lineGap = up, -down, 0
metrics = font["OS/2"]
metrics.sTypoAscender, metrics.sTypoDescender, metrics.sTypoLineGap = up, -down, 0
metrics.usWinAscent, metrics.usWinDescent = up, down
# The dot between two words and the one before a state are a whole character wide in
# Chinese fonts, but not on Windows.
table, cff = font.getBestCmap(), font["CFF "].cff
cff.fontNames[0] = "hahascale-UI"
top = cff.topDictIndex[0]
for mark, wide, half, y in ((0xB7, 0.217, 0.055, 0.36), (0x25CF, 0.6, 0.21, 0.33)):
    old = top.CharStrings[table[mark]]
    wide, half, x, y = round(wide * unit), round(half * unit), round(wide / 2 * unit), round(y * unit)
    pen, k = T2CharStringPen(wide, font.getGlyphSet()), round(half * 0.5523)
    pen.moveTo((x + half, y))
    pen.curveTo((x + half, y + k), (x + k, y + half), (x, y + half))
    pen.curveTo((x - k, y + half), (x - half, y + k), (x - half, y))
    pen.curveTo((x - half, y - k), (x - k, y - half), (x, y - half))
    pen.curveTo((x + k, y - half), (x + half, y - k), (x + half, y))
    pen.closePath()
    top.CharStrings[table[mark]] = pen.getCharString(old.private, old.globalSubrs)
    font["hmtx"][table[mark]] = (wide, x - half)
for record in list(font["name"].names):
    if record.nameID in (1, 4, 16):
        record.string = "hahascale UI"
    elif record.nameID in (3, 6):
        record.string = "hahascale-UI"
    elif record.nameID in (17, 21, 22, 25):
        font["name"].names.remove(record)
for key in ("FullName", "FamilyName"):
    if hasattr(top, key):
        setattr(top, key, "hahascale UI")
TARGET.parent.mkdir(exist_ok=True)
font.save(TARGET)
data = TARGET.read_bytes()
print(TARGET.name, len(data), hashlib.sha256(data).hexdigest())
