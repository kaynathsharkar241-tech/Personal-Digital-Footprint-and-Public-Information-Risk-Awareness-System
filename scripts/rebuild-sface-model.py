#!/usr/bin/env python3
"""Rebuild the SFace ONNX model when using the two-part project ZIP."""
from pathlib import Path
import hashlib
import sys

ROOT = Path(__file__).resolve().parents[1]
MODEL = ROOT / "python-ai/models/face_recognition_sface_2021dec.onnx"
PART1 = MODEL.with_name(MODEL.name + ".part1")
PART2 = MODEL.with_name(MODEL.name + ".part2")
EXPECTED_SIZE = 38_696_353
EXPECTED_SHA256 = "0ba9fbfa01b5270c96627c4ef784da859931e02f04419c829e83484087c34e79"

def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()

if MODEL.exists():
    if MODEL.stat().st_size == EXPECTED_SIZE and sha256(MODEL) == EXPECTED_SHA256:
        print("SFace model already exists and SHA-256 is valid.")
        sys.exit(0)
    sys.exit("An SFace model exists but its checksum is not valid. Back it up; refusing to overwrite.")

missing = [str(p) for p in (PART1, PART2) if not p.is_file()]
if missing:
    sys.exit("Missing model part(s): " + ", ".join(missing) + ". Extract BOTH ZIP parts into the same project folder.")

temporary = MODEL.with_suffix(MODEL.suffix + ".rebuilding")
digest = hashlib.sha256()
total = 0
MODEL.parent.mkdir(parents=True, exist_ok=True)
try:
    with temporary.open("wb") as output:
        for part in (PART1, PART2):
            with part.open("rb") as source:
                for block in iter(lambda: source.read(1024 * 1024), b""):
                    output.write(block)
                    digest.update(block)
                    total += len(block)
    if total != EXPECTED_SIZE or digest.hexdigest() != EXPECTED_SHA256:
        raise RuntimeError("Reconstructed SFace model failed size/SHA-256 validation.")
    temporary.replace(MODEL)
    print("SFace model reconstructed successfully.")
    print(f"Size: {total:,} bytes")
    print(f"SHA-256: {EXPECTED_SHA256}")
    print("Model integrity: PASS")
except Exception:
    if temporary.exists():
        temporary.unlink()
    raise
