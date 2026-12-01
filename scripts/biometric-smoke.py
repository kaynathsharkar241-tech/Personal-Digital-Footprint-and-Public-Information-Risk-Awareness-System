"""Reproducible YuNet+SFace model smoke test; not an accuracy/FAR/FRR study.

Usage (consented/authorized photo):
    python scripts/biometric-smoke.py --image /path/to/authorized_photo.jpg

Optional public-domain NASA sample (requires scikit-image):
    python scripts/biometric-smoke.py --nasa-sample

The script never uploads photos and prints only comparison results, not source images.
"""
import argparse
import base64
import json
import sys
from pathlib import Path

import cv2
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'python-ai'))
from face_matcher import compare_faces, compare_face_sequence  # noqa: E402


def to_b64(image: np.ndarray, quality: int = 92) -> str:
    success, jpg = cv2.imencode('.jpg', image, [cv2.IMWRITE_JPEG_QUALITY, quality])
    if not success:
        raise RuntimeError('Could not JPEG encode the photo')
    return base64.b64encode(jpg).decode('ascii')


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--image', type=Path, help='Consented or authorized local face image')
    source.add_argument('--nasa-sample', action='store_true', help='Public NASA astronaut sample from scikit-image')
    parser.add_argument('--threshold', type=float, default=0.363, help='Provisional OpenCV benchmark only')
    args = parser.parse_args()

    if args.nasa_sample:
        try:
            from skimage import data
        except ImportError:
            print('BLOCKED: scikit-image not installed; use --image', file=sys.stderr)
            return 2
        image = cv2.cvtColor(data.astronaut(), cv2.COLOR_RGB2BGR)
        image = cv2.resize(image, (768, 768), interpolation=cv2.INTER_CUBIC)
        source_label = 'public-domain NASA scikit-image astronaut sample'
    else:
        if not args.image.is_file():
            print('BLOCKED: image not found', file=sys.stderr)
            return 2
        image = cv2.imread(str(args.image))
        if image is None:
            print('BLOCKED: image could not be decoded', file=sys.stderr)
            return 2
        source_label = 'authorized local input'

    h, w = image.shape[:2]
    rotated = cv2.warpAffine(image, cv2.getRotationMatrix2D((w/2, h/2), 10, 1), (w, h),
                             flags=cv2.INTER_LINEAR, borderMode=cv2.BORDER_REFLECT)
    cases = {
        'reencoded': image,
        'brightness_plus_40': cv2.convertScaleAbs(image.astype(np.int16).clip(0,255).astype(np.uint8), alpha=1, beta=40),
        'brightness_minus_40': np.clip(image.astype(np.int16) - 40, 0, 255).astype(np.uint8),
        'gaussian_blur': cv2.GaussianBlur(image, (5, 5), 0),
        'downscale_85_percent': cv2.resize(image, (int(w * .85), int(h * .85))),
        'jpeg_quality_20': cv2.imdecode(cv2.imencode('.jpg', image, [cv2.IMWRITE_JPEG_QUALITY, 20])[1], cv2.IMREAD_COLOR),
        'rotate_10_degrees': rotated,
        'mirror': cv2.flip(image, 1),
    }
    reference = to_b64(image)
    outcomes = {}
    for name, candidate in cases.items():
        result = compare_faces(reference, to_b64(candidate))
        similarity = result.get('cosineSimilarity')
        outcomes[name] = {'status': result.get('status'), 'cosineSimilarity': similarity,
                          'aboveProvisionalBenchmark': similarity >= args.threshold if similarity is not None else None}
    blank = np.zeros_like(image)
    no_face = compare_faces(reference, to_b64(blank))
    outcomes['blank_no_face'] = {'status': no_face.get('status')}
    batch = compare_face_sequence(reference, [reference, reference, reference])
    batch_scores = batch.get('cosineSimilarities')
    batch_pass = (
        batch.get('status') == 'compared'
        and isinstance(batch_scores, list)
        and len(batch_scores) == 3
        and all(isinstance(score, (int, float)) and score >= args.threshold for score in batch_scores)
    )
    outcomes['three_frame_batch_same_subject'] = {
        'status': batch.get('status'),
        'cosineSimilarities': batch_scores,
        'allFramesAboveProvisionalBenchmark': batch_pass,
    }
    distinct_public_sample_count = 0
    different_public_sample_pass = True
    if args.nasa_sample:
        try:
            from matplotlib.cbook import get_sample_data
            other_image = cv2.imread(str(get_sample_data('grace_hopper.jpg', asfileobj=False)))
            if other_image is not None:
                different = compare_faces(reference, to_b64(other_image))
                score = different.get('cosineSimilarity')
                outcomes['different_public_sample'] = {
                    'status': different.get('status'),
                    'cosineSimilarity': score,
                    'belowProvisionalBenchmark': score < args.threshold if score is not None else None,
                }
                distinct_public_sample_count = int(different.get('status') == 'compared')
                different_public_sample_pass = bool(score is not None and score < args.threshold)
        except (ImportError, OSError):
            outcomes['different_public_sample'] = {'status': 'not_run_optional_sample_missing'}
    report = {'source': source_label, 'model': 'OpenCV YuNet + SFace',
              'provisionalBenchmark': args.threshold, 'accuracyStudy': False,
              'impostorComparisons': distinct_public_sample_count,
              'results': outcomes}
    print(json.dumps(report, indent=2))
    successful = sum(outcomes[name].get('status') == 'compared' for name in cases)
    return 0 if successful == 8 and no_face.get('status') == 'inconclusive' and different_public_sample_pass and batch_pass else 1


if __name__ == '__main__':
    raise SystemExit(main())
