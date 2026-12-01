"""Local YuNet/SFace comparison helpers.

The same YuNet detector instance and confidence threshold used by face_engine.py
are reused here. This avoids loading a second detector and keeps image
inspection and SFace feature extraction consistent.
"""
import sys
from pathlib import Path

import cv2
import numpy as np

from face_engine import decode_image, detector

cv2.setNumThreads(1)

MODELS = Path(__file__).resolve().parent / "models"
RECOGNITION_MODEL = str(
    MODELS / "face_recognition_sface_2021dec.onnx"
)


def _log_failure(stage: str, exc: Exception) -> None:
    # Internal server diagnostics only. Never log image bytes or embeddings.
    detail = str(exc).replace("\\n", " ")[:240]
    print(
        f"[biometric-sface] stage={stage} "
        f"error={type(exc).__name__}: {detail}",
        file=sys.stderr,
        flush=True,
    )


def _extract_feature(image, label, recognizer):
    height, width = image.shape[:2]
    detector.setInputSize((width, height))
    _, faces = detector.detect(image)

    if faces is None or len(faces) != 1:
        count = 0 if faces is None else len(faces)
        raise ValueError(f"{label}: expected one face, detected {count}")

    face = faces[0]
    if min(float(face[2]), float(face[3])) < 100:
        raise ValueError(f"{label}: detected face is smaller than 100 pixels")

    aligned = recognizer.alignCrop(image, face)
    if aligned is None or aligned.size == 0:
        raise ValueError(f"{label}: face alignment returned an empty crop")

    feature = recognizer.feature(aligned)
    if feature is None or not np.isfinite(feature).all():
        raise ValueError(f"{label}: SFace feature extraction returned invalid data")

    return feature


def compare_face_sequence(enrolled_image, camera_images):
    """Compare one enrolled image against one or more camera frames."""
    stage = "validate_input"
    try:
        if not isinstance(camera_images, list) or not 1 <= len(camera_images) <= 3:
            raise ValueError("one to three camera frames are required")

        stage = "decode_enrollment"
        enrolled = decode_image(enrolled_image)

        stage = "load_sface"
        recognizer = cv2.FaceRecognizerSF.create(
            RECOGNITION_MODEL, ""
        )

        stage = "extract_enrollment_features"
        enrolled_feature = _extract_feature(
            enrolled, "enrollment image", recognizer
        )

        similarities = []
        for index, encoded in enumerate(camera_images, start=1):
            stage = f"decode_camera_frame_{index}"
            camera = decode_image(encoded)

            stage = f"extract_camera_frame_{index}_features"
            camera_feature = _extract_feature(
                camera, f"camera frame {index}", recognizer
            )

            stage = f"compare_camera_frame_{index}"
            similarity = float(recognizer.match(
                enrolled_feature,
                camera_feature,
                cv2.FaceRecognizerSF_FR_COSINE
            ))

            # OpenCV's floating-point cosine result can exceed +/-1 by a
            # few machine-precision units (for example 1.00000009 on an
            # identical image). Accept only tiny numerical drift, then clamp.
            if (
                not np.isfinite(similarity)
                or similarity < -1.00001
                or similarity > 1.00001
            ):
                raise ValueError(f"camera frame {index}: invalid cosine similarity")

            similarity = max(-1.0, min(1.0, similarity))
            similarities.append(round(similarity, 6))

        if len(similarities) == 1:
            return {
                "status": "compared",
                "cosineSimilarity": similarities[0],
                "method": "opencv_sface",
            }

        return {
            "status": "compared",
            "cosineSimilarities": similarities,
            "method": "opencv_sface",
        }

    except Exception as exc:
        _log_failure(stage, exc)
        return {
            "status": "inconclusive",
            "message": "Facial comparison could not be completed.",
            "reasonCode": "face_comparison_inconclusive",
        }


def compare_faces(enrolled_image, camera_image):
    """Backward-compatible single-frame comparison API."""
    return compare_face_sequence(enrolled_image, [camera_image])
