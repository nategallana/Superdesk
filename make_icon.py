"""Generates icon.ico for the build."""
from PIL import Image, ImageDraw

size = 256
img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
d = ImageDraw.Draw(img)
d.rounded_rectangle((8, 8, 248, 248), radius=48, fill=(239, 68, 59, 255))
d.rounded_rectangle((44, 60, 212, 170), radius=12, fill=(255, 255, 255, 255))
d.rectangle((56, 72, 200, 158), fill=(239, 68, 59, 255))
d.rectangle((112, 170, 144, 196), fill=(255, 255, 255, 255))
d.rounded_rectangle((80, 192, 176, 208), radius=6, fill=(255, 255, 255, 255))
img.save("icon.ico", sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
print("icon.ico written")
