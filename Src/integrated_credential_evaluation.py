#!/usr/bin/env python3
"""
integrated_credential_evaluation.py
===================================

Runs credential + RBAC/ABAC tests using the REAL project credential system:

    Credentials/IssuerKeys
    Credentials/Issued
    Credentials/Revocation

and the EXISTING access_control.py verification functions.

Run generate_test_doctors.py first.

Outputs:
    Data/AccessControl/IntegratedCredentialEvaluation/
"""

import copy
import csv
import json
from datetime import datetime, timezone
from pathlib import Path

import access_control as ac


SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent if SCRIPT_DIR.name.lower() == "src" else SCRIPT_DIR

RESULT_DIR = (
    PROJECT_ROOT
    / "Data"
    / "AccessControl"
    / "IntegratedCredentialEvaluation"
)
RESULT_DIR.mkdir(parents=True, exist_ok=True)


POLICIES = {
    "INF_A": {
        "role": "Doctor",
        "specialty": "Infectious Disease",
        "license_status": "Active",
        "hospital": "Hospital-A",
    },
    "CARD_A": {
        "role": "Doctor",
        "specialty": "Cardiology",
        "license_status": "Active",
        "hospital": "Hospital-A",
    },
    "INF_B": {
        "role": "Doctor",
        "specialty": "Infectious Disease",
        "license_status": "Active",
        "hospital": "Hospital-B",
    },
    "ALLERGY_A": {
        "role": "Doctor",
        "specialty": "Allergy and Immunology",
        "license_status": "Active",
        "hospital": "Hospital-A",
    },
    "PRIMARY_C": {
        "role": "Doctor",
        "specialty": "Primary Care",
        "license_status": "Active",
        "hospital": "Hospital-C",
    },
    "PULM_D": {
        "role": "Doctor",
        "specialty": "Pulmonology",
        "license_status": "Active",
        "hospital": "Hospital-D",
    },
    "INF_E": {
        "role": "Doctor",
        "specialty": "Infectious Disease",
        "license_status": "Active",
        "hospital": "Hospital-E",
    },
}


SCENARIOS = [
    ("D001 matching Infectious Disease Hospital-A", "D001", "INF_A", "ALLOW"),
    ("D002 wrong specialty for Infectious Disease policy", "D002", "INF_A", "DENY"),
    ("D002 matching Cardiology policy", "D002", "CARD_A", "ALLOW"),
    ("D003 wrong hospital for Hospital-A policy", "D003", "INF_A", "DENY"),
    ("D003 matching Hospital-B policy", "D003", "INF_B", "ALLOW"),
    ("D004 expired medical license", "D004", "INF_A", "DENY"),
    ("D005 wrong role Nurse", "D005", "INF_A", "DENY"),
    ("D006 matching Allergy and Immunology policy", "D006", "ALLERGY_A", "ALLOW"),
    ("D007 matching Primary Care Hospital-C policy", "D007", "PRIMARY_C", "ALLOW"),
    ("D008 matching Pulmonology Hospital-D policy", "D008", "PULM_D", "ALLOW"),
    ("D009 revoked medical license", "D009", "INF_A", "DENY"),
    ("D010 wrong hospital for Hospital-A policy", "D010", "INF_A", "DENY"),
    ("D010 matching Hospital-E policy", "D010", "INF_E", "ALLOW"),
]


def evaluate(doctor_id, required):
    credentials = ac.get_credentials(doctor_id)

    results = [
        ac.verify_credential(credential, doctor_id)
        for credential in credentials
    ]

    valid_results = [
        result
        for result in results
        if result["valid"]
    ]

    claims = {}

    for result in valid_results:
        claims.update(result["claims"])

    checks = {
        "role": claims.get("role") == required["role"],
        "specialty": (
            claims.get("specialty")
            == required["specialty"]
        ),
        "license_status": (
            claims.get("license_status")
            == required["license_status"]
        ),
        "hospital": (
            claims.get("hospital")
            == required["hospital"]
        ),
    }

    required_types = {
        "medical_license",
        "hospital_employment",
        "specialty",
    }

    valid_types = {
        result["credential_type"]
        for result in valid_results
    }

    all_required = required_types.issubset(
        valid_types
    )

    allowed = all_required and all(checks.values())

    return {
        "credentials": results,
        "verified_claims": claims,
        "policy_checks": checks,
        "all_required_credentials_valid": all_required,
        "decision": "ALLOW" if allowed else "DENY",
    }


def tampered_signature_test():
    credentials = ac.get_credentials("D001")

    specialty = next(
        (
            credential
            for credential in credentials
            if credential.get("credential_type") == "specialty"
        ),
        None,
    )

    if specialty is None:
        return {
            "scenario": "Tampered D001 specialty credential",
            "expected": "DENY",
            "actual": "ERROR",
            "test_result": "FAIL",
            "details": "D001 specialty credential not found.",
        }

    tampered = copy.deepcopy(specialty)
    tampered["claims"]["specialty"] = "Cardiology"

    result = ac.verify_credential(
        tampered,
        "D001",
    )

    actual = "DENY" if not result["valid"] else "ALLOW"

    return {
        "scenario": "Tampered D001 specialty credential",
        "expected": "DENY",
        "actual": actual,
        "test_result": (
            "PASS" if actual == "DENY" else "FAIL"
        ),
        "details": result,
    }


def subject_mismatch_test():
    credentials = ac.get_credentials("D001")

    if not credentials:
        return {
            "scenario": "D001 credential presented as D002",
            "expected": "DENY",
            "actual": "ERROR",
            "test_result": "FAIL",
            "details": "D001 credentials not found.",
        }

    result = ac.verify_credential(
        credentials[0],
        "D002",
    )

    actual = "DENY" if not result["valid"] else "ALLOW"

    return {
        "scenario": "D001 credential presented as D002",
        "expected": "DENY",
        "actual": actual,
        "test_result": (
            "PASS" if actual == "DENY" else "FAIL"
        ),
        "details": result,
    }


def main():
    print()
    print("====================================================")
    print("INTEGRATED CREDENTIAL + RBAC/ABAC EVALUATION")
    print("Uses existing access_control.py + Credentials folder")
    print("====================================================")

    results = []

    for name, doctor_id, policy_name, expected in SCENARIOS:
        evaluation = evaluate(
            doctor_id,
            POLICIES[policy_name],
        )

        actual = evaluation["decision"]

        result = {
            "scenario": name,
            "doctor_id": doctor_id,
            "policy": policy_name,
            "expected": expected,
            "actual": actual,
            "test_result": (
                "PASS" if actual == expected else "FAIL"
            ),
            "details": evaluation,
        }

        results.append(result)

        print()
        print(name)
        print(f"  Expected: {expected}")
        print(f"  Actual:   {actual}")
        print(f"  Test:     {result['test_result']}")

    for extra in (
        tampered_signature_test(),
        subject_mismatch_test(),
    ):
        results.append(extra)

        print()
        print(extra["scenario"])
        print(f"  Expected: {extra['expected']}")
        print(f"  Actual:   {extra['actual']}")
        print(f"  Test:     {extra['test_result']}")

    passed = sum(
        1 for item in results
        if item["test_result"] == "PASS"
    )
    failed = len(results) - passed

    timestamp = datetime.now().strftime(
        "%Y%m%d_%H%M%S"
    )

    json_path = (
        RESULT_DIR
        / f"integrated_credential_evaluation_{timestamp}.json"
    )

    csv_path = (
        RESULT_DIR
        / f"integrated_credential_evaluation_{timestamp}.csv"
    )

    json_path.write_text(
        json.dumps(
            {
                "created_at_utc": datetime.now(
                    timezone.utc
                ).isoformat(),
                "total_tests": len(results),
                "passed": passed,
                "failed": failed,
                "results": results,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    with csv_path.open(
        "w",
        newline="",
        encoding="utf-8",
    ) as handle:
        fields = [
            "scenario",
            "doctor_id",
            "policy",
            "expected",
            "actual",
            "test_result",
        ]

        writer = csv.DictWriter(
            handle,
            fieldnames=fields,
        )

        writer.writeheader()

        for item in results:
            writer.writerow(
                {
                    field: item.get(field, "")
                    for field in fields
                }
            )

    print()
    print("====================================================")
    print("EVALUATION SUMMARY")
    print("====================================================")
    print(f"Total tests: {len(results)}")
    print(f"Passed:      {passed}")
    print(f"Failed:      {failed}")
    print()
    print(f"CSV:  {csv_path}")
    print(f"JSON: {json_path}")
    print()

    if failed == 0:
        print("FINAL RESULT: PASS")
    else:
        print(
            f"FINAL RESULT: FAIL "
            f"({failed} test(s) failed)"
        )


if __name__ == "__main__":
    main()
