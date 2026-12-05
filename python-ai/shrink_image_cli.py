"""Shrink an image to fit an upload size limit.

Reads one JSON request from stdin: {"image": "<base64>", "maxBytes": 480000}
Writes: {"status": "ok", "image": "<base64 JPEG>", "bytes": 123456}
The image is rotated upright, converted to RGB, and re-encoded as JPEG at
decreasing size and quality until it fits. Nothing is logged except errors.
"""
import base64
import io
import json
import sys

from PIL import Image, ImageOps

Image.MAX_IMAGE_PIXELS = 16_000_000
MAX_INPUT = 15_000_000


def shrink(raw, max_bytes):
    with Image.open(io.BytesIO(raw)) as original:
        image = ImageOps.exif_transpose(original).convert("RGB")
    for side in (1600, 1280, 1024, 800, 640, 480):
        candidate = image.copy()
        candidate.thumbnail((side, side))
        for quality in (88, 80, 72, 64, 56):
            out = io.BytesIO()
            candidate.save(out, "JPEG", quality=quality, optimize=True)
            data = out.getvalue()
            if len(data) <= max_bytes:
                return data
    raise ValueError("image could not be reduced below the size limit")


def main():
    try:
        raw_input = sys.stdin.read(MAX_INPUT + 1)
        if len(raw_input) > MAX_INPUT:
            raise ValueError("request too large")
        payload = json.loads(raw_input)
        max_bytes = int(payload.get("maxBytes", 480_000))
        if not 50_000 <= max_bytes <= 5_000_000:
            raise ValueError("maxBytes out of range")
        data = shrink(base64.b64decode(payload["image"], validate=True), max_bytes)
        print(json.dumps({"status": "ok", "image": base64.b64encode(data).decode(), "bytes": len(data)}))
    except Exception as exc:
        print(f"[shrink-image] error={type(exc).__name__}", file=sys.stderr, flush=True)
        print(json.dumps({"status": "error"}))


if __name__ == "__main__":
    main()
