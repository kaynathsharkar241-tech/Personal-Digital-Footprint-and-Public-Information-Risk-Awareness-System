import json
import sys

from face_matcher import compare_faces, compare_face_sequence, compare_vault_photo

MAX_INPUT = 18_000_000


def main():
    try:
        raw = sys.stdin.read(MAX_INPUT + 1)
        if len(raw) > MAX_INPUT:
            raise ValueError("comparison request exceeds the input limit")

        payload = json.loads(raw)
        enrolled = payload.get("enrolled")
        if not isinstance(enrolled, str) or not enrolled:
            raise ValueError("missing enrolled image")

        cameras = payload.get("cameras")
        if payload.get("mode") == "vault":
            photo = payload.get("photo")
            if not isinstance(photo, str) or not photo:
                raise ValueError("missing vault photo")
            result = compare_vault_photo(enrolled, photo)
        elif cameras is not None:
            if (
                not isinstance(cameras, list)
                or len(cameras) != 3
                or any(not isinstance(frame, str) or not frame for frame in cameras)
            ):
                raise ValueError("exactly three camera frames are required")
            result = compare_face_sequence(enrolled, cameras)
        else:
            camera = payload.get("camera")
            if not isinstance(camera, str) or not camera:
                raise ValueError("missing camera image")
            result = compare_faces(enrolled, camera)

        print(json.dumps(result, allow_nan=False))

    except Exception as exc:
        detail = str(exc).replace("\\n", " ")[:240]
        print(
            f"[biometric-cli] error={type(exc).__name__}: {detail}",
            file=sys.stderr,
            flush=True,
        )
        print(json.dumps({
            "status": "inconclusive",
            "message": "Facial comparison could not be completed.",
            "reasonCode": "invalid_comparison_request",
        }))


if __name__ == "__main__":
    main()
