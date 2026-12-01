import base64
import io
import json
import sys
from pathlib import Path

import cv2
import numpy as np
from PIL import Image, ImageOps

MODELS = Path(__file__).resolve().parent / "models"

Image.MAX_IMAGE_PIXELS = 16_000_000
cv2.setNumThreads(1)

# One shared detector and threshold are used by inspection, liveness and SFace
# feature extraction. A frame must not pass inspection at one threshold and
# then be rejected by a stricter, separately-created detector.
DETECTION_SCORE_THRESHOLD = 0.85
DETECTION_NMS_THRESHOLD = 0.3
DETECTION_TOP_K = 5000

detector = cv2.FaceDetectorYN.create(
    str(MODELS / "face_detection_yunet_2023mar.onnx"),
    "",
    (320, 320),
    DETECTION_SCORE_THRESHOLD,
    DETECTION_NMS_THRESHOLD,
    DETECTION_TOP_K
)

def decode_image(encoded):
    raw = base64.b64decode(encoded, validate=True)

    if len(raw) > 5 * 1024 * 1024:
        raise ValueError("Image exceeds 5 MB")

    with Image.open(io.BytesIO(raw)) as image:
        image = ImageOps.exif_transpose(image)

        if image.width * image.height > 16_000_000:
            raise ValueError("Image dimensions too large")

        image = image.convert("RGB")
        image.thumbnail((1280, 1280))

        return cv2.cvtColor(
            np.array(image),
            cv2.COLOR_RGB2BGR
        )

def inspect_image(image):
    h, w = image.shape[:2]

    detector.setInputSize((w, h))
    _, faces = detector.detect(image)

    count = 0 if faces is None else len(faces)

    if count != 1:
        return {
            "status": "failed",
            "faceCount": count,
            "reason": "Exactly one visible face is required"
        }

    x, y, fw, fh = map(int, faces[0][:4])

    if min(fw, fh) < 100:
        return {
            "status": "failed",
            "faceCount": count,
            "reason": "Move closer to the camera"
        }

    crop = image[
        max(0, y):min(h, y + fh),
        max(0, x):min(w, x + fw)
    ]

    gray = cv2.cvtColor(crop, cv2.COLOR_BGR2GRAY)

    brightness = float(gray.mean())
    sharpness = float(cv2.Laplacian(
        gray, cv2.CV_64F
    ).var())

    if brightness < 40 or brightness > 225:
        return {
            "status": "failed",
            "reason": "Improve the lighting"
        }

    if sharpness < 35:
        return {
            "status": "failed",
            "reason": "Image is too blurry"
        }

    return {
        "status": "passed",
        "faceCount": count,
        "brightness": round(brightness, 2),
        "sharpness": round(sharpness, 2),
        "reason": "Image quality check passed"
    }

def main():
    raw = sys.stdin.read(13_000_001)

    if len(raw) > 13_000_000:
        raise ValueError("Request too large")

    payload = json.loads(raw)

    if payload.get("mode") == "liveness":
        from liveness_engine import assess_sequence
        print(json.dumps(assess_sequence(payload["frames"])))
        return

    if payload.get("mode") != "inspect":
        raise ValueError("Unsupported operation")

    image = decode_image(payload["image"])
    print(json.dumps(inspect_image(image)))

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Internal diagnostic only; never log image bytes or face data.
        detail = str(exc).replace("\\n", " ")[:240]
        print(
            f"[biometric-inspection] error={type(exc).__name__}: {detail}",
            file=sys.stderr,
            flush=True,
        )
        print(json.dumps({
            "status": "inconclusive",
            "reason": "Image processing failed"
        }))
