#!/usr/bin/env python3

import json
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = (
    SCRIPT_DIR.parent
    if SCRIPT_DIR.name.lower() == "src"
    else SCRIPT_DIR
)

DATA_DIR = PROJECT_ROOT / "Data"
ENCRYPTED_DIR = DATA_DIR / "Encrypted"


def resolve_patient_identity(short_patient_id):
    """
    Resolve the project's short patient identifier to the
    full FHIR/HealthLake patient reference stored in the
    encrypted EMR metadata.

    Example:
        00000000
            ->
        00000000-0000-4000-8000-000000000001
    """

    short_patient_id = str(
        short_patient_id
    ).strip()

    if not short_patient_id:
        raise ValueError(
            "Patient ID cannot be empty."
        )

    encrypted_path = (
        ENCRYPTED_DIR
        / f"patient_{short_patient_id}_encrypted.json"
    )

    if not encrypted_path.exists():
        raise FileNotFoundError(
            f"Encrypted EMR not found: {encrypted_path}"
        )

    document = json.loads(
        encrypted_path.read_text(
            encoding="utf-8"
        )
    )

    full_reference = str(
        document.get(
            "patient_reference",
            ""
        )
    ).strip()

    if not full_reference:
        raise ValueError(
            "Encrypted EMR does not contain "
            "'patient_reference'."
        )

    # Defensive binding check:
    # the stored full reference must correspond
    # to the requested short patient identifier.
    if not full_reference.startswith(
        short_patient_id
    ):
        raise ValueError(
            "Patient identity binding failed: "
            "stored full patient reference does "
            "not match requested short ID."
        )

    return {
        "short_patient_id": short_patient_id,
        "full_patient_reference": full_reference,
        "encrypted_path": encrypted_path,
    }


if __name__ == "__main__":

    TEST_ID = "00000000"

    result = resolve_patient_identity(
        TEST_ID
    )

    print("=" * 76)
    print("PATIENT IDENTITY RESOLUTION")
    print("=" * 76)

    print(
        "Short project ID       :",
        result["short_patient_id"]
    )

    print(
        "Full FHIR reference    :",
        result["full_patient_reference"]
    )

    print(
        "Encrypted EMR          :",
        result["encrypted_path"]
    )

    print("-" * 76)
    print(
        "PATIENT IDENTITY STATUS: PASS"
    )
