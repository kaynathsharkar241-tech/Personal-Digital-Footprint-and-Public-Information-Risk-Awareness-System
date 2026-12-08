"""Local face search: does the reference face appear in any candidate image?

Reads one JSON request from stdin:
  {"reference": "<base64 image>", "candidates": [{"id": "c1", "image": "<base64>"}, ...]}

The reference is a vault photo already verified as the account owner's face.
It may show several people: when the enrolled selfie is supplied ("enrolled"),
the face in the vault photo closest to it is used; otherwise the photo must
contain exactly one face. Candidate images come from public web image
search and may contain zero, one or many faces; each face is compared and the
best cosine similarity is reported. Everything runs locally with the same
YuNet detector and SFace model used for identity verification. No image or
embedding leaves the server, and none is logged.

Writes one JSON object to stdout:
  {"status": "ok", "results": [{"id": "c1", "faces": 2, "bestSimilarity": 0.41}, ...]}
"""
import json
import sys

import cv2
import numpy as np

from face_engine import decode_image, detector
from face_matcher import RECOGNITION_MODEL, _extract_feature, all_face_features, best_matching_feature

MAX_INPUT = 30_000_000
MAX_CANDIDATES = 12
# Web photos are often small or show several people, so candidate faces may be
# smaller than the 100 px required for identity verification.
MIN_CANDIDATE_FACE_PX = 40


def _log(message):
    print(f"[face-search] {message}"[:300], file=sys.stderr, flush=True)


def _candidate_features(image, recognizer):
    height, width = image.shape[:2]
    detector.setInputSize((width, height))
    _, faces = detector.detect(image)
    if faces is None:
        return []
    features = []
    for face in faces:
        if min(float(face[2]), float(face[3])) < MIN_CANDIDATE_FACE_PX:
            continue
        aligned = recognizer.alignCrop(image, face)
        if aligned is None or aligned.size == 0:
            continue
        feature = recognizer.feature(aligned)
        if feature is not None and np.isfinite(feature).all():
            features.append(feature)
    return features


def search(payload):
    reference_b64 = payload.get("reference")
    candidates = payload.get("candidates")
    if not isinstance(reference_b64, str) or not reference_b64:
        raise ValueError("missing reference image")
    if not isinstance(candidates, list) or not 1 <= len(candidates) <= MAX_CANDIDATES:
        raise ValueError(f"one to {MAX_CANDIDATES} candidates are required")

    recognizer = cv2.FaceRecognizerSF.create(RECOGNITION_MODEL, "")
    reference = decode_image(reference_b64)
    enrolled_b64 = payload.get("enrolled")
    if isinstance(enrolled_b64, str) and enrolled_b64:
        enrolled_feature = _extract_feature(decode_image(enrolled_b64), "enrollment image", recognizer)
        reference_feature, _ = best_matching_feature(
            enrolled_feature, all_face_features(reference, recognizer), recognizer
        )
        if reference_feature is None:
            raise ValueError("no usable face in the reference photo")
    else:
        reference_feature = _extract_feature(reference, "reference photo", recognizer)

    results = []
    for index, item in enumerate(candidates):
        cid = item.get("id") if isinstance(item, dict) else None
        cid = cid if isinstance(cid, str) and cid else f"c{index}"
        try:
            image = decode_image(item.get("image", ""))
            features = _candidate_features(image, recognizer)
            best = None
            for feature in features:
                score = float(recognizer.match(reference_feature, feature, cv2.FaceRecognizerSF_FR_COSINE))
                if not np.isfinite(score):
                    continue
                score = max(-1.0, min(1.0, score))
                best = score if best is None else max(best, score)
            results.append({
                "id": cid,
                "faces": len(features),
                "bestSimilarity": None if best is None else round(best, 6),
            })
        except Exception as exc:  # One unreadable web image must not stop the batch.
            _log(f"candidate {index} skipped: {type(exc).__name__}")
            results.append({"id": cid, "faces": 0, "bestSimilarity": None})
    return {"status": "ok", "method": "opencv_sface", "results": results}


def main():
    try:
        raw = sys.stdin.read(MAX_INPUT + 1)
        if len(raw) > MAX_INPUT:
            raise ValueError("request exceeds the input limit")
        print(json.dumps(search(json.loads(raw)), allow_nan=False))
    except Exception as exc:
        _log(f"error={type(exc).__name__}: {str(exc)[:200]}")
        print(json.dumps({"status": "inconclusive", "message": "Face search comparison could not be completed."}))


if __name__ == "__main__":
    main()
