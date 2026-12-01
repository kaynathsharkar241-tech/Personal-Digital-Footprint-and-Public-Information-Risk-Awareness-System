import argparse
import base64
import csv
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "python-ai"))

from face_matcher import compare_faces

parser = argparse.ArgumentParser(
    description="Evaluate SFace using real, consented photo pairs."
)
parser.add_argument(
    "manifest",
    type=Path,
    help="CSV with photo_a,photo_b,same_person columns"
)
args = parser.parse_args()

if not args.manifest.is_file():
    parser.error("Manifest CSV not found.")

genuine = []
impostor = []
errors = []

with args.manifest.open(newline="") as f:
    reader = csv.DictReader(f)

    required = {"photo_a", "photo_b", "same_person"}

    if not required.issubset(set(reader.fieldnames or [])):
        parser.error(
            "CSV must contain photo_a,photo_b,same_person"
        )

    for row_number, row in enumerate(reader, 2):
        try:
            label = row["same_person"].strip().lower()

            if label not in {"true", "false"}:
                raise ValueError(
                    "same_person must be true or false"
                )

            paths = [
                Path(row[key]).expanduser().resolve()
                for key in ("photo_a", "photo_b")
            ]

            if paths[0] == paths[1]:
                raise ValueError(
                    "Comparing a photograph with itself is not allowed"
                )

            encoded = [
                base64.b64encode(
                    path.read_bytes()
                ).decode("ascii")
                for path in paths
            ]

            result = compare_faces(*encoded)

            if result.get("status") != "compared":
                raise ValueError(
                    result.get("message", "Comparison unavailable")
                )

            score = float(result["cosineSimilarity"])

            if label == "true":
                genuine.append(score)
            else:
                impostor.append(score)

            print(
                f"Pair {row_number - 1}: "
                f"{label}, score={score:.6f}"
            )

        except Exception as exc:
            errors.append(row_number)
            print(
                f"Pair {row_number - 1}: "
                f"INCONCLUSIVE ({type(exc).__name__}: {exc})"
            )

print("\n=== REAL SFace CALIBRATION SUMMARY ===")
print("Genuine pairs:", len(genuine))
print("Impostor pairs:", len(impostor))
print("Inconclusive pairs:", len(errors))

for name, values in [
    ("Genuine", genuine),
    ("Impostor", impostor)
]:
    if values:
        print(
            f"{name} scores: "
            f"min={min(values):.6f}, "
            f"median={statistics.median(values):.6f}, "
            f"max={max(values):.6f}"
        )

if genuine and impostor:
    print("\nThreshold | False matches | False nonmatches")

    for threshold in [
        0.30, 0.35, 0.40, 0.45,
        0.50, 0.55, 0.60, 0.65, 0.70
    ]:
        false_matches = sum(
            x >= threshold for x in impostor
        )
        false_nonmatches = sum(
            x < threshold for x in genuine
        )
        print(
            f"{threshold:.2f}      | "
            f"{false_matches}/{len(impostor)}"
            f"             | "
            f"{false_nonmatches}/{len(genuine)}"
        )

print("\nNo production threshold has been selected.")
print("Scores are not identity probabilities.")
print("Use independent validation data before deployment.")


# OpenCV SFace LFW benchmark evaluation
BENCHMARK = 0.363

print("\n=== OPENCV SFace BENCHMARK EVALUATION ===")
print("Cosine threshold:", BENCHMARK)

genuine_pass = sum(score >= BENCHMARK for score in genuine)
false_nonmatches = sum(score < BENCHMARK for score in genuine)
false_matches = sum(score >= BENCHMARK for score in impostor)
impostor_rejections = sum(score < BENCHMARK for score in impostor)

print("Genuine matches accepted:", genuine_pass, "/", len(genuine))
print("False nonmatches:", false_nonmatches, "/", len(genuine))
print("Correct impostor rejections:", impostor_rejections, "/", len(impostor))
print("False matches:", false_matches, "/", len(impostor))
print("Inconclusive comparisons:", len(errors))

if not genuine or not impostor:
    print("CALIBRATION INCOMPLETE: Both pair categories are required.")
else:
    print("Exploratory benchmark evaluation completed.")
    print("Independent, larger-scale validation is still required.")

print("Production threshold remains unchanged.")
