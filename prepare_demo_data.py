#!/usr/bin/env python3

"""
Prepare synthetic runtime inputs for the MK-IPSE
cryptographic research benchmark.

No AWS credentials, real patient records, or
private cryptographic keys are required.
"""

from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parent

FILES = {
    "examples/synthetic_medical_keywords.json":
        "Data/Keywords/synthetic_keywords.json",

    "examples/synthetic_healthcare_attributes.json":
        "Data/AccessControl/synthetic_attributes.json",
}

def main():

    print("=" * 65)
    print("SYNTHETIC BENCHMARK INPUT PREPARATION")
    print("=" * 65)

    for source, destination in FILES.items():

        src = ROOT / source
        dst = ROOT / destination

        if not src.is_file():
            raise FileNotFoundError(src)

        dst.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        if dst.exists():

            if src.read_bytes() == dst.read_bytes():
                print("ALREADY PREPARED:", destination)
                continue

            raise FileExistsError(
                f"Refusing to overwrite: {destination}"
            )

        shutil.copy2(src, dst)

        print("PREPARED:", destination)

    print("\nSynthetic benchmark inputs ready.")
    print("Actual patient records required: NO")
    print("AWS credentials required: NO")

if __name__ == "__main__":
    main()
