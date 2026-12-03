import io
from pathlib import Path

import qrcode
from PIL import Image
from PIL.PngImagePlugin import PngInfo

# Writes into athena-ai/samples (one folder above backend/)
OUT = Path(__file__).resolve().parent.parent / "samples"
OUT.mkdir(exist_ok=True)


def png_bytes(img, **kw) -> bytes:
    buf = io.BytesIO()
    img.save(buf, format="PNG", **kw)
    return buf.getvalue()


plain = Image.new("RGB", (400, 200), "white")

# 1) a QR code that hides a phishing link (the image has no readable text)
qrcode.make("http://paypa1-secure-login.com/verify").save(OUT / "qr_phish.png")

# 2) a normal-looking image with a ZIP archive appended after its end
(OUT / "appended.png").write_bytes(png_bytes(plain) + b"PK\x03\x04" + b"A" * 300)

# 3) an image with script-like text and a URL hidden in its metadata
meta = PngInfo()
meta.add_text("Comment", "<script>fetch('http://evil-site.net/x')</script>")
(OUT / "script_meta.png").write_bytes(png_bytes(plain, pnginfo=meta))

print("Samples written to", OUT)