"""Draw the whymycmd tray/app icon. Self-contained: no external artwork."""
from pathlib import Path
from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parent.parent / "whymycmd-gui" / "assets"
OUT.mkdir(parents=True, exist_ok=True)
S = 512
TEAL = (20, 227, 168, 255)
BLUE = (34, 211, 238, 255)
NAVY = (10, 18, 32, 255)
PANEL = (18, 29, 46, 255)

img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
d = ImageDraw.Draw(img)
d.rounded_rectangle((16, 16, S - 16, S - 16), radius=96, fill=NAVY,
                    outline=(38, 58, 82, 255), width=8)

# Subtle circuit traces suggesting ancestry.
for y, x0 in ((380, 60), (420, 110), (340, 70)):
    d.line((x0, y, x0 + 110, y), fill=(28, 90, 104, 255), width=6)
    d.ellipse((x0 + 104, y - 8, x0 + 120, y + 8), fill=TEAL)

# Terminal window.
d.rounded_rectangle((70, 92, 442, 384), radius=32, fill=PANEL, outline=TEAL, width=10)
d.line((70, 152, 442, 152), fill=(38, 58, 82, 255), width=8)
for x, color in ((110, (255, 99, 132, 255)), (146, (255, 199, 92, 255)), (182, TEAL)):
    d.ellipse((x - 9, 113, x + 9, 131), fill=color)

# Prompt arrow.
d.line((112, 224, 146, 252, 112, 280), fill=TEAL, width=16, joint="curve")

# Magnifying glass forming a question mark.
d.arc((196, 190, 348, 342), start=200, end=80, fill=BLUE, width=26)
d.arc((222, 214, 324, 316), start=90, end=210, fill=BLUE, width=18)
d.line((320, 316, 372, 368), fill=BLUE, width=26)
d.ellipse((292, 338, 320, 366), fill=TEAL)

img.save(OUT / "whymycmd-icon.png")
ico = img.resize((256, 256), Image.LANCZOS)
ico.save(OUT / "whymycmd.ico", sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
print(f"wrote {OUT / 'whymycmd-icon.png'} and {OUT / 'whymycmd.ico'}")
