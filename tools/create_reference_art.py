import os
from PIL import Image, ImageDraw, ImageFilter

W, H = 1787, 880
img = Image.new("RGBA", (W, H), (5, 10, 18, 255))
d = ImageDraw.Draw(img)

# soft background gradient
for y in range(H):
    t = y / H
    r = int(5 + 18 * t)
    g = int(10 + 28 * t)
    b = int(18 + 30 * t)
    for x in range(W):
        img.putpixel((x, y), (r, g, b, 255))

# glow center
for x in range(W):
    for y in range(H):
        dist = ((x - W * 0.52) ** 2 + (y - H * 0.46) ** 2) / (1500 ** 2)
        a = max(0.0, 1.0 - dist)
        if a > 0:
            val = int(120 * a)
            r, g, b, _ = img.getpixel((x, y))
            img.putpixel((x, y), (min(255, r + val), min(255, g + val), min(255, b + val), 255))

# top dark panel
for x in range(220, 1560):
    for y in range(200, 640):
        if ((x - 850) ** 2 / (1300 ** 2)) + ((y - 420) ** 2 / (250 ** 2)) < 1:
            if (x - 850) ** 2 + (y - 420) ** 2 > 120000:
                img.putpixel((x, y), (8, 12, 20, 255))

# lower purple panel
for x in range(230, 1565):
    for y in range(520, 775):
        if ((x - 850) ** 2 / (1320 ** 2)) + ((y - 650) ** 2 / (180 ** 2)) < 1:
            amp = max(0, 1 - (((x - 850) ** 2 / (1320 ** 2)) + ((y - 650) ** 2 / (180 ** 2))))
            px = 11 + int(30 * amp)
            py = 16 + int(52 * amp)
            pz = 32 + int(90 * amp)
            img.putpixel((x, y), (px, py, pz, 255))

# outline strokes
for x in range(220, 1560):
    for y in range(200, 640):
        if abs(((x - 850) ** 2 / (1300 ** 2)) + ((y - 420) ** 2 / (250 ** 2)) - 1) < 0.004:
            img.putpixel((x, y), (160, 170, 182, 255))
        if abs(((x - 850) ** 2 / (1320 ** 2)) + ((y - 650) ** 2 / (180 ** 2)) - 1) < 0.003:
            img.putpixel((x, y), (210, 155, 255, 255))

# grid
for x in range(0, W, 110):
    d.line((x, 0, x, H), fill=(30, 42, 60, 80), width=1)
for y in range(0, H, 110):
    d.line((0, y, W, y), fill=(30, 42, 60, 80), width=1)

# orbit rings
for cx, cy, r in [(750, 430, 120), (995, 430, 120), (840, 650, 120), (1020, 650, 120)]:
    d.ellipse((cx - r, cy - r, cx + r, cy + r), outline=(90, 110, 155, 120), width=2)
    d.ellipse((cx - r // 2, cy - r // 2, cx + r // 2, cy + r // 2), outline=(120, 150, 210, 120), width=1)

# connector arcs
for start, end in [((530, 610), (1270, 610)), ((600, 365), (1180, 365)), ((710, 570), (710, 720)), ((1090, 570), (1090, 720))]:
    d.line((start[0], start[1], end[0], end[1]), fill=(146, 98, 255, 200), width=3)

# accent arcs
for box in [
    (540, 355, 760, 505),
    (1028, 355, 1248, 505),
]:
    d.arc(box, 180, 360, fill=(140, 170, 255, 150), width=2)

# central glow
for rad in range(220, 450, 18):
    alpha = max(0, 80 - (rad - 220) / 2)
    d.ellipse((850 - rad, 400 - rad, 850 + rad, 400 + rad), outline=(125, 150, 255, int(alpha)), width=1)

# vignette
for x in range(W):
    for y in range(H):
        r, g, b, a = img.getpixel((x, y))
        if a > 0:
            dist = max(0.0, 1.0 - (((x - W / 2) ** 2 + (y - H / 2) ** 2) / ((max(W, H) * 0.9) ** 2)))
            img.putpixel((x, y), (max(0, r - int(12 * dist)), max(0, g - int(12 * dist)), max(0, b - int(10 * dist)), a))

img = img.filter(ImageFilter.GaussianBlur(radius=0.4))
output_dir = os.path.join("..", "frontend", "public")
os.makedirs(output_dir, exist_ok=True)
output = os.path.join(output_dir, "cyco-login-reference.png")
img.save(output)
print("created", output, img.size)
