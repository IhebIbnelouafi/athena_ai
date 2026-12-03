import io

import pytest
from PIL import Image
from PIL.PngImagePlugin import PngInfo

from app.image_tools import inspect_image


def png(**kw) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (64, 64), "white").save(buf, format="PNG", **kw)
    return buf.getvalue()


def jpeg() -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (64, 64), "white").save(buf, format="JPEG")
    return buf.getvalue()


def tools(scan) -> dict:
    # {"image_qr": "low", ...}: tool name -> severity
    return {f.tool: f.severity for f in scan.findings}


# ---------- data appended after the image ----------
def test_clean_png_has_no_trailing_data():
    assert "image_trailing_data" not in tools(inspect_image(png()))


def test_a_few_padding_bytes_are_ignored():
    assert "image_trailing_data" not in tools(inspect_image(png() + b"\x00" * 10))


def test_appended_zip_is_high():
    scan = inspect_image(png() + b"PK\x03\x04" + b"A" * 100)
    assert tools(scan)["image_trailing_data"] == "high"


def test_appended_unknown_bytes_are_medium():
    assert tools(inspect_image(png() + b"A" * 200))["image_trailing_data"] == "medium"


def test_jpeg_with_appended_executable_is_high():
    scan = inspect_image(jpeg() + b"MZ" + b"\x00" * 100)
    assert tools(scan)["image_trailing_data"] == "high"


# ---------- metadata ----------
def test_script_in_metadata_is_high():
    meta = PngInfo()
    meta.add_text("Comment", "<script>alert(1)</script>")
    assert tools(inspect_image(png(pnginfo=meta)))["image_metadata"] == "high"


def test_xmp_namespace_urls_are_ignored():
    meta = PngInfo()
    meta.add_text("XML:com.adobe.xmp", "<x:xmpmeta xmlns:x='http://ns.adobe.com/xap/1.0/'/>")
    assert "image_metadata" not in tools(inspect_image(png(pnginfo=meta)))


# ---------- QR codes ----------
def test_qr_url_is_extracted_and_flagged():
    qrcode = pytest.importorskip("qrcode")
    buf = io.BytesIO()
    qrcode.make("http://paypa1-secure-login.com/verify").save(buf, format="PNG")
    scan = inspect_image(buf.getvalue())
    assert "http://paypa1-secure-login.com/verify" in scan.links
    assert tools(scan)["image_qr"] == "low"


# ---------- robustness ----------
def test_broken_data_does_not_crash():
    assert tools(inspect_image(b"this is not an image"))["image_scan"] == "low"


def test_oversize_image_is_rejected(monkeypatch):
    from app import extractors

    monkeypatch.setattr(extractors, "MAX_PIXELS", 100)
    with pytest.raises(ValueError):
        extractors.extract_image(png())          # 64 x 64 = 4096 pixels, more than 100