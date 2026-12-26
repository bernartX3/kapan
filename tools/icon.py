"""assets/kapan.png ve assets/kapan.ico dosyalarını üretir (Pillow gerekir)."""
import math
from pathlib import Path
from PIL import Image, ImageDraw

S = 1024
img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
d = ImageDraw.Draw(img)
d.rounded_rectangle((0, 0, S - 1, S - 1), radius=220, fill=(12, 84, 84, 255))
c, outer, inner = S / 2, 370, 285
jaw = (236, 243, 242, 255)
# Açık kapan: içe bakan dişleri olan iki yarım çene.
for start in (-72, 108):
    d.arc((c - outer, c - outer, c + outer, c + outer), start, start + 144, fill=jaw, width=outer - inner)
    for i in range(5):
        a = math.radians(start + 14 + i * 29)
        half = math.radians(9.5)
        d.polygon(
            [(c + inner * math.cos(a + s * half) * 1.02, c + inner * math.sin(a + s * half) * 1.02) for s in (-1, 1)]
            + [(c + (inner - 105) * math.cos(a), c + (inner - 105) * math.sin(a))],
            fill=jaw,
        )
d.ellipse((c - 74, c - 74, c + 74, c + 74), fill=(240, 160, 60, 255))
out = Path(__file__).parent.parent / "assets"
img.resize((256, 256), Image.LANCZOS).save(out / "kapan.png")
img.save(out / "kapan.ico", sizes=[(n, n) for n in (16, 20, 24, 32, 48, 64, 256)])
