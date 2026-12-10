#!/usr/bin/env python3
"""
secure_access_flow.py
=====================

Integrated research prototype:

Doctor
  ↓
Credential verification
  ↓
RBAC + ABAC
  ↓
Distributed Key Committee
  ↓
DKG + VSS
  ↓
3-of-5 threshold authorization
  ↓
MK-IPSE centralized-TA baseline
  ↓
Encrypted keyword search

IMPORTANT RESEARCH LIMITATION
-----------------------------
This file DOES NOT yet make MK-IPSE KeyGen fully distributed.

What it does:
- Uses Credential Issuers for identity/attribute verification.
- Uses DKG/VSS/threshold signatures as an authorization gate.
- Only after threshold approval does it run the existing MK-IPSE baseline.

The original MK-IPSE Setup/KeyGen mathematics still use the centralized
baseline implementation in mk_ipse.py. Replacing those master-secret-dependent
operations with distributed/MPC operations is a later research stage.

Expected project structure:

Data_privacy/
├── src/
│   ├── secure_access_flow.py
│   ├── access_control.py
│   ├── mk_ipse.py
│   ├── threshold_crypto.py
│   └── ...
├── Credentials/
├── Data/
└── Logs/
"""

import json
import logging
from datetime import datetime, timezone
from pathlib import Path

try:
    from access_control import (
        get_credentials,
        verify_credential,
    )
except ImportError as error:
    print("\nERROR: Could not import access_control.py")
    print(error)
    raise SystemExit(1)

try:
    from mk_ipse import (
        load_keywords,
        run_baseline,
    )
except ImportError as error:
    print("\nERROR: Could not import mk_ipse.py")
    print(error)
    raise SystemExit(1)

try:
    from threshold_crypto import (
        NODES,
        THRESHOLD,
        run_dkg_with_vss,
        create_partial_signature,
        verify_partial_signature,
        combine_partial_signatures,
        verify_combined_signature,
    )
except ImportError as error:
    print("\nERROR: Could not import threshold_crypto.py")
    print(error)
    raise SystemExit(1)


# ============================================================
# 1. PROJECT PATHS
# ============================================================

SCRIPT_DIR = Path(__file__).resolve().parent

if SCRIPT_DIR.name.lower() == "src":
    PROJECT_ROOT = SCRIPT_DIR.parent
else:
    PROJECT_ROOT = SCRIPT_DIR

DATA_DIR = PROJECT_ROOT / "Data"
KEYWORDS_DIR = DATA_DIR / "Keywords"
OUT_DIR = DATA_DIR / "SecureAccess"
LOGS_DIR = PROJECT_ROOT / "Logs"

OUT_DIR.mkdir(parents=True, exist_ok=True)
LOGS_DIR.mkdir(parents=True, exist_ok=True)

LOG_FILE = LOGS_DIR / "secure_access_flow.log"

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)

logger = logging.getLogger(__name__)


# ============================================================
# 2. HELPERS
# ============================================================

def save_json(path, data):
    path.write_text(
        json.dumps(
            data,
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )


def ask(label, default):
    value = input(
        f"{label} [{default}]: "
    ).strip()

    return value or default


def combine_verified_claims(
    verification_results,
):
    claims = {}

    for result in verification_results:
        if result["valid"]:
            claims.update(
                result.get(
                    "claims",
                    {}
                )
            )

    return claims


def all_required_credentials_valid(
    verification_results,
):
    required_types = {
        "medical_license",
        "hospital_employment",
        "specialty",
    }

    valid_types = {
        result["credential_type"]
        for result
        in verification_results
        if result["valid"]
    }

    return required_types.issubset(
        valid_types
    )


def evaluate_policy(
    doctor_profile,
    required_profile,
):
    return {
        "role": (
            doctor_profile.get("role")
            == required_profile["role"]
        ),
        "specialty": (
            doctor_profile.get("specialty")
            == required_profile["specialty"]
        ),
        "license_status": (
            doctor_profile.get("license_status")
            == required_profile["license_status"]
        ),
        "hospital": (
            doctor_profile.get("hospital")
            == required_profile["hospital"]
        ),
    }


# ============================================================
# 3. THRESHOLD AUTHORIZATION GATE
# ============================================================

def run_threshold_authorization(
    doctor_id,
    patient_reference,
    action,
):
    """
    Run a fresh DKG/VSS experiment and create partial signatures
    from the committee.

    For the current prototype we automatically select the first
    THRESHOLD valid committee signatures.

    Later this can be replaced by real distributed services/nodes.
    """

    dkg = run_dkg_with_vss()

    if not dkg["all_vss_checks_pass"]:
        return {
            "approved": False,
            "reason": "VSS verification failed.",
            "selected_nodes": [],
        }

    message = (
        f"doctor={doctor_id}|"
        f"patient={patient_reference}|"
        f"action={action}"
    )

    valid_partials = {}

    for node_id in NODES:
        partial_signature = (
            create_partial_signature(
                message,
                dkg["final_shares"][
                    node_id
                ],
            )
        )

        valid = (
            verify_partial_signature(
                message,
                partial_signature,
                dkg[
                    "public_key_shares"
                ][node_id],
            )
        )

        if valid:
            valid_partials[
                node_id
            ] = partial_signature

    if len(valid_partials) < THRESHOLD:
        return {
            "approved": False,
            "reason": (
                "Not enough valid committee "
                "partial signatures."
            ),
            "selected_nodes": [],
            "authorization_message": message,
        }

    selected = dict(
        list(
            valid_partials.items()
        )[:THRESHOLD]
    )

    combined_signature, selected_ids = (
        combine_partial_signatures(
            selected
        )
    )

    combined_valid = (
        verify_combined_signature(
            message,
            combined_signature,
            dkg["group_public_key"],
        )
    )

    return {
        "approved": combined_valid,
        "reason": (
            "3-of-5 threshold authorization valid."
            if combined_valid
            else "Combined threshold signature invalid."
        ),
        "selected_nodes": [
            NODES[node_id]
            for node_id
            in selected_ids
        ],
        "authorization_message": message,
        "vss_pass": (
            dkg[
                "all_vss_checks_pass"
            ]
        ),
        "valid_partial_signatures": (
            len(valid_partials)
        ),
    }


# ============================================================
# 4. MAIN FLOW
# ============================================================

def main():

    print("\n====================================================")
    print("SECURE DOCTOR ACCESS FLOW")
    print("Credentials -> RBAC/ABAC -> DKC -> MK-IPSE")
    print("====================================================")

    # --------------------------------------------------------
    # STEP 1: Doctor identity
    # --------------------------------------------------------

    doctor_id = input(
        "\nDoctor ID [D001]: "
    ).strip() or "D001"

    credentials = get_credentials(
        doctor_id
    )

    if not credentials:
        print("\nACCESS DENIED")
        print("No credentials found.")
        return

    # --------------------------------------------------------
    # STEP 2: Credential verification
    # --------------------------------------------------------

    print("\nSTEP 1 - Credential verification")

    verification_results = []

    for credential in credentials:
        result = verify_credential(
            credential,
            doctor_id,
        )

        verification_results.append(
            result
        )

        print(
            f"{result['credential_type']}: "
            f"{'VALID' if result['valid'] else 'INVALID'}"
        )

        for reason in result["reasons"]:
            print(
                f"  Reason: {reason}"
            )

    if not all_required_credentials_valid(
        verification_results
    ):
        print("\nACCESS DENIED")
        print(
            "Required signed credentials "
            "are missing or invalid."
        )
        return

    verified_claims = (
        combine_verified_claims(
            verification_results
        )
    )

    doctor_profile = {
        "role": verified_claims.get(
            "role"
        ),
        "specialty": verified_claims.get(
            "specialty"
        ),
        "license_status": verified_claims.get(
            "license_status"
        ),
        "hospital": verified_claims.get(
            "hospital"
        ),
    }

    print("\nVerified doctor profile:")
    for key, value in doctor_profile.items():
        print(
            f"{key}: {value}"
        )

    # --------------------------------------------------------
    # STEP 3: Select patient first
    # --------------------------------------------------------

    print("\nSTEP 2 - Select patient keyword file")

    keyword_filename = input(
        "Patient keyword filename "
        "(example: patient_1402cab0_keywords.json): "
    ).strip()

    if not keyword_filename.lower().endswith(
        ".json"
    ):
        keyword_filename += ".json"

    keyword_path = (
        KEYWORDS_DIR
        / keyword_filename
    )

    if not keyword_path.exists():
        print("\nERROR: Keyword file not found:")
        print(keyword_path)

        print("\nAvailable keyword files:")
        files = sorted(
            KEYWORDS_DIR.glob("*.json")
        )

        if files:
            for file in files:
                print(
                    f"  {file.name}"
                )
        else:
            print(
                "  No keyword files found."
            )

        return

    keyword_document, keywords = (
        load_keywords(
            keyword_path
        )
    )

    if not keywords:
        print(
            "\nERROR: No keywords "
            "found in selected file."
        )
        return

    patient_id = str(
        keyword_document.get(
            "patient_id"
        )
        or keyword_path.stem
    )

    print(
        f"Patient reference: {patient_id}"
    )

    # --------------------------------------------------------
    # STEP 4: Patient policy
    # --------------------------------------------------------

    print("\nSTEP 3 - Patient access policy")

    required_profile = {
        "role": ask(
            "Required role",
            "Doctor",
        ),
        "specialty": ask(
            "Required specialty",
            "Infectious Disease",
        ),
        "license_status": ask(
            "Required license status",
            "Active",
        ),
        "hospital": ask(
            "Required hospital",
            "Hospital-A",
        ),
    }

    policy_checks = evaluate_policy(
        doctor_profile,
        required_profile,
    )

    print("\nRBAC / ABAC:")
    for key, passed in policy_checks.items():
        print(
            f"{key}: "
            f"{'PASS' if passed else 'FAIL'}"
        )

    if not all(
        policy_checks.values()
    ):
        print("\nACCESS DENIED")
        print(
            "Doctor failed RBAC/ABAC."
        )
        return

    # --------------------------------------------------------
    # STEP 5: Threshold authorization
    # --------------------------------------------------------

    print("\nSTEP 4 - Distributed Key Committee authorization")

    threshold_result = (
        run_threshold_authorization(
            doctor_id=doctor_id,
            patient_reference=patient_id,
            action=(
                "AUTHORIZE_MKIPSE_KEY_OPERATION"
            ),
        )
    )

    print(
        "VSS:",
        (
            "PASS"
            if threshold_result.get(
                "vss_pass"
            )
            else "FAIL"
        ),
    )

    print(
        "Threshold authorization:",
        (
            "PASS"
            if threshold_result[
                "approved"
            ]
            else "FAIL"
        ),
    )

    if threshold_result.get(
        "selected_nodes"
    ):
        print(
            "Approving committee nodes:"
        )

        for node in threshold_result[
            "selected_nodes"
        ]:
            print(
                f"  - {node}"
            )

    if not threshold_result[
        "approved"
    ]:
        print("\nACCESS DENIED")
        print(
            threshold_result[
                "reason"
            ]
        )
        return

    # --------------------------------------------------------
    # STEP 6: Search query
    # --------------------------------------------------------

    print("\nSTEP 5 - MK-IPSE search")

    print("\nIndexed concepts:")
    for keyword in keywords[:10]:
        print(
            f"  - {keyword}"
        )

    query_text = input(
        "\nEnter keyword(s), comma separated: "
    ).strip()

    queries = [
        item.strip()
        for item in query_text.split(",")
        if item.strip()
    ]

    if not queries:
        print(
            "ERROR: Enter at least "
            "one search keyword."
        )
        return

    # --------------------------------------------------------
    # STEP 7: Run existing MK-IPSE baseline
    # --------------------------------------------------------

    print("\nRunning MK-IPSE baseline...")
    print(
        "NOTE: DKC has authorized the operation, "
        "but Setup/KeyGen inside mk_ipse.py are "
        "still the centralized research baseline."
    )

    mkipse_result = (
        run_baseline(
            words=keywords,
            queries=queries,
            required=required_profile,
            doctor=doctor_profile,
        )
    )

    # --------------------------------------------------------
    # Final result
    # --------------------------------------------------------

    print("\n====================================================")
    print("FINAL SECURE ACCESS RESULT")
    print("====================================================")
    print("Credential verification: PASS")
    print("RBAC / ABAC: PASS")
    print("DKC 3-of-5 authorization: PASS")

    for result in mkipse_result[
        "query_results"
    ]:
        print(
            f"\nQuery: {result['query']}"
        )
        print(
            "MK-IPSE search:",
            (
                "MATCH"
                if result["match"]
                else "NO MATCH"
            ),
        )

        if result["match"]:
            print(
                "MK-IPSE Dec():",
                (
                    "PASS"
                    if result[
                        "decryption_verified"
                    ]
                    else "FAIL"
                ),
            )

    print(
        "\nFINAL RESULT:"
    )
    print(
        mkipse_result["final"]
    )

    # --------------------------------------------------------
    # Save integrated report
    # --------------------------------------------------------

    report = {
        "timestamp_utc": (
            datetime.now(
                timezone.utc
            ).isoformat()
        ),
        "doctor_id": doctor_id,
        "patient_reference": patient_id,
        "credential_verification": (
            verification_results
        ),
        "verified_doctor_profile": (
            doctor_profile
        ),
        "required_policy": (
            required_profile
        ),
        "policy_checks": (
            policy_checks
        ),
        "threshold_authorization": (
            threshold_result
        ),
        "mkipse_query_results": (
            mkipse_result[
                "query_results"
            ]
        ),
        "mkipse_final_result": (
            mkipse_result[
                "final"
            ]
        ),
        "research_status": {
            "identity_authority": (
                "Credential Issuers"
            ),
            "authorization_gate": (
                "DKC 3-of-5 threshold simulator"
            ),
            "mkipse_setup_keygen": (
                "Centralized TA baseline - "
                "not yet distributed"
            ),
        },
    }

    report_path = (
        OUT_DIR
        / (
            f"{doctor_id}_"
            f"{patient_id[:8]}_"
            f"secure_access_result.json"
        )
    )

    save_json(
        report_path,
        report,
    )

    print("\nReport saved:")
    print(
        report_path
    )

    print("\n====================================================")
    print("NEXT RESEARCH IMPLEMENTATION")
    print("====================================================")
    print(
        "1. Replace MK-IPSE master-secret operations "
        "with distributed/MPC operations."
    )
    print(
        "2. Protect the AES data-encryption key."
    )
    print(
        "3. Store encrypted EMR in Amazon S3."
    )
    print(
        "4. Anchor hash/index/audit evidence in "
        "Hyperledger Fabric."
    )

    logger.info(
        "doctor=%s patient=%s threshold=%s mkipse=%s",
        doctor_id,
        patient_id,
        threshold_result["approved"],
        mkipse_result["final"],
    )


if __name__ == "__main__":
    main()
