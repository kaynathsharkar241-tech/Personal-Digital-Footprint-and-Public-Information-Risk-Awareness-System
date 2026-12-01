import unittest
import subprocess
import json
import sys
import base64
from pathlib import Path

import cv2
import numpy as np

CLI = Path(__file__).resolve().parent / "face_match_cli.py"

def compare(payload):
    result = subprocess.run(
        [sys.executable, str(CLI)],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        timeout=30
    )
    return json.loads(result.stdout)

class FaceMatcherTests(unittest.TestCase):

    def test_invalid_images(self):
        result = compare({
            "enrolled": "invalid",
            "camera": "invalid"
        })
        self.assertEqual(result["status"], "inconclusive")

    def test_empty_images(self):
        result = compare({
            "enrolled": "",
            "camera": ""
        })
        self.assertEqual(result["status"], "inconclusive")

    def test_missing_reference(self):
        result = compare({
            "camera": "invalid"
        })
        self.assertEqual(result["status"], "inconclusive")

    def test_sequence_requires_exactly_three_frames(self):
        result = compare({
            "enrolled": "aGVsbG8=",
            "cameras": ["aGVsbG8=", "aGVsbG8="]
        })
        self.assertEqual(result["status"], "inconclusive")
        self.assertEqual(result.get("reasonCode"), "invalid_comparison_request")

    def test_sequence_with_no_detectable_face_is_inconclusive(self):
        image = np.zeros((480, 640, 3), dtype=np.uint8)
        success, encoded = cv2.imencode(".jpg", image)
        self.assertTrue(success)
        image_b64 = base64.b64encode(encoded).decode("ascii")

        result = compare({
            "enrolled": image_b64,
            "cameras": [image_b64, image_b64, image_b64]
        })
        self.assertEqual(result["status"], "inconclusive")
        self.assertEqual(result.get("reasonCode"), "face_comparison_inconclusive")

    def test_matcher_reuses_the_shared_yunet_detector(self):
        import face_engine
        import face_matcher

        self.assertIs(
            face_matcher.detector,
            face_engine.detector,
            "SFace feature extraction must reuse the inspection/liveness YuNet detector"
        )

if __name__ == "__main__":
    unittest.main(verbosity=2)
