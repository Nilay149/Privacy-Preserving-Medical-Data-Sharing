#!/usr/bin/env python3
"""
batch_access_evaluation.py
==========================
Reusable authorization evaluation for 50 / 100 / 150 / 200 patients.

Uses the REAL project credential system through access_control.py:
    Credentials/IssuerKeys
    Credentials/Issued
    Credentials/Revocation

For every selected patient, one deterministic synthetic RBAC/ABAC policy is
assigned. D001-D010 are then tested against that policy.

Examples:
    python batch_access_evaluation.py --count 50
    python batch_access_evaluation.py --count 100
    python batch_access_evaluation.py --count 150
    python batch_access_evaluation.py --count 200
"""

import argparse
import csv
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import access_control as ac

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent if SCRIPT_DIR.name.lower() == "src" else SCRIPT_DIR
DATA_DIR = PROJECT_ROOT / "Data"
RAW_DIR = DATA_DIR / "Raw"
RESULT_DIR = DATA_DIR / "BatchResults" / "AccessEvaluation"
RESULT_DIR.mkdir(parents=True, exist_ok=True)

DOCTOR_IDS = [f"D{i:03d}" for i in range(1, 11)]

# Only valid doctors are used as intended matching doctors.
POLICY_TEMPLATES = [
    ("P-INF-A", "D001", {"role": "Doctor", "specialty": "Infectious Disease", "license_status": "Active", "hospital": "Hospital-A"}),
    ("P-CARD-A", "D002", {"role": "Doctor", "specialty": "Cardiology", "license_status": "Active", "hospital": "Hospital-A"}),
    ("P-INF-B", "D003", {"role": "Doctor", "specialty": "Infectious Disease", "license_status": "Active", "hospital": "Hospital-B"}),
    ("P-ALLERGY-A", "D006", {"role": "Doctor", "specialty": "Allergy and Immunology", "license_status": "Active", "hospital": "Hospital-A"}),
    ("P-PRIMARY-C", "D007", {"role": "Doctor", "specialty": "Primary Care", "license_status": "Active", "hospital": "Hospital-C"}),
    ("P-PULM-D", "D008", {"role": "Doctor", "specialty": "Pulmonology", "license_status": "Active", "hospital": "Hospital-D"}),
    ("P-INF-E", "D010", {"role": "Doctor", "specialty": "Infectious Disease", "license_status": "Active", "hospital": "Hospital-E"}),
]


def load_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def patient_id_from_raw(path):
    data = load_json(path)
    if data.get("resourceType") == "Patient":
        return data.get("id")
    if data.get("resourceType") == "Bundle":
        for entry in data.get("entry", []) or []:
            resource = entry.get("resource") or {}
            if resource.get("resourceType") == "Patient" and resource.get("id"):
                return resource["id"]
    return None


def select_patients(count):
    patients = []
    seen = set()
    for path in sorted(RAW_DIR.glob("*.json"), key=lambda p: p.name.lower()):
        try:
            patient_id = patient_id_from_raw(path)
        except Exception:
            continue
        if patient_id and patient_id not in seen:
            seen.add(patient_id)
            patients.append((patient_id, path))
        if len(patients) >= count:
            break
    if len(patients) < count:
        raise ValueError(
            f"Requested {count} unique patients, but only {len(patients)} were found in {RAW_DIR}."
        )
    return patients


def evaluate_doctor(doctor_id, required):
    credentials = ac.get_credentials(doctor_id)
    results = [ac.verify_credential(c, doctor_id) for c in credentials]
    valid_results = [r for r in results if r["valid"]]

    claims = {}
    for result in valid_results:
        claims.update(result["claims"])

    checks = {
        "role": claims.get("role") == required["role"],
        "specialty": claims.get("specialty") == required["specialty"],
        "license_status": claims.get("license_status") == required["license_status"],
        "hospital": claims.get("hospital") == required["hospital"],
    }

    required_types = {"medical_license", "hospital_employment", "specialty"}
    valid_types = {r["credential_type"] for r in valid_results}
    all_required = required_types.issubset(valid_types)
    allowed = all_required and all(checks.values())

    return {
        "decision": "ALLOW" if allowed else "DENY",
        "all_required_credentials_valid": all_required,
        "verified_claims": claims,
        "policy_checks": checks,
        "credential_verification": results,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Run real-credential RBAC/ABAC authorization matrix at scale."
    )
    parser.add_argument("--count", type=int, default=50, help="Patients: 50/100/150/200.")
    args = parser.parse_args()

    patients = select_patients(args.count)

    # Confirm all 10 users are present before a large matrix run.
    missing = [doctor_id for doctor_id in DOCTOR_IDS if not ac.get_credentials(doctor_id)]
    if missing:
        raise SystemExit(
            "Missing credentials for: " + ", ".join(missing) +
            ". Run generate_test_doctors.py first."
        )

    print("\n====================================================")
    print("BATCH CREDENTIAL + RBAC/ABAC ACCESS EVALUATION")
    print("Uses real Credentials folder and access_control.py")
    print("====================================================")
    print(f"Patients: {len(patients)}")
    print(f"Users:    {len(DOCTOR_IDS)}")
    print(f"Decisions expected: {len(patients) * len(DOCTOR_IDS)}")

    rows = []
    policy_manifest = []
    run_started = time.perf_counter()

    for p_index, (patient_id, raw_path) in enumerate(patients, 1):
        policy_id, expected_doctor, policy = POLICY_TEMPLATES[(p_index - 1) % len(POLICY_TEMPLATES)]
        policy_manifest.append(
            {
                "patient_index": p_index,
                "patient_id": patient_id,
                "raw_file": raw_path.name,
                "policy_id": policy_id,
                "expected_authorized_doctor": expected_doctor,
                "policy": policy,
            }
        )

        print(
            f"[{p_index}/{len(patients)}] {patient_id[:8]}... "
            f"policy={policy_id} expected={expected_doctor}"
        )

        for doctor_id in DOCTOR_IDS:
            started = time.perf_counter()
            evaluation = evaluate_doctor(doctor_id, policy)
            elapsed_ms = round((time.perf_counter() - started) * 1000, 4)

            expected = "ALLOW" if doctor_id == expected_doctor else "DENY"
            actual = evaluation["decision"]
            test_result = "PASS" if actual == expected else "FAIL"

            rows.append(
                {
                    "patient_index": p_index,
                    "patient_id": patient_id,
                    "policy_id": policy_id,
                    "expected_authorized_doctor": expected_doctor,
                    "doctor_id": doctor_id,
                    "expected": expected,
                    "actual": actual,
                    "test_result": test_result,
                    "elapsed_ms": elapsed_ms,
                    "details": evaluation,
                }
            )

    elapsed = time.perf_counter() - run_started
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    policy_path = RESULT_DIR / f"patient_policies_{len(patients)}_{timestamp}.json"
    csv_path = RESULT_DIR / f"access_matrix_{len(patients)}_{timestamp}.csv"
    json_path = RESULT_DIR / f"access_matrix_{len(patients)}_{timestamp}.json"

    policy_path.write_text(
        json.dumps(
            {
                "created_at_utc": datetime.now(timezone.utc).isoformat(),
                "note": (
                    "Controlled synthetic authorization policies for evaluation; "
                    "they are not inferred clinical treatment recommendations."
                ),
                "patients": policy_manifest,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    fields = [
        "patient_index", "patient_id", "policy_id", "expected_authorized_doctor",
        "doctor_id", "expected", "actual", "test_result", "elapsed_ms"
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow({field: row.get(field, "") for field in fields})

    correct = sum(1 for row in rows if row["test_result"] == "PASS")
    incorrect = len(rows) - correct
    expected_allow = sum(1 for row in rows if row["expected"] == "ALLOW")
    actual_allow = sum(1 for row in rows if row["actual"] == "ALLOW")
    expected_deny = len(rows) - expected_allow
    actual_deny = len(rows) - actual_allow
    average_ms = round(sum(row["elapsed_ms"] for row in rows) / len(rows), 4)

    summary = {
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "patient_count": len(patients),
        "doctor_count": len(DOCTOR_IDS),
        "total_access_decisions": len(rows),
        "expected_allow": expected_allow,
        "actual_allow": actual_allow,
        "expected_deny": expected_deny,
        "actual_deny": actual_deny,
        "correct_decisions": correct,
        "incorrect_decisions": incorrect,
        "decision_accuracy_percent": round(correct / len(rows) * 100, 4),
        "average_authorization_time_ms": average_ms,
        "total_elapsed_seconds": round(elapsed, 4),
    }

    json_path.write_text(
        json.dumps({"summary": summary, "results": rows}, indent=2),
        encoding="utf-8",
    )

    print("\n====================================================")
    print("ACCESS EVALUATION SUMMARY")
    print("====================================================")
    print(f"Patients:                {len(patients)}")
    print(f"Users:                   {len(DOCTOR_IDS)}")
    print(f"Total decisions:         {len(rows)}")
    print(f"Expected ALLOW:          {expected_allow}")
    print(f"Actual ALLOW:            {actual_allow}")
    print(f"Expected DENY:           {expected_deny}")
    print(f"Actual DENY:             {actual_deny}")
    print(f"Correct decisions:       {correct}")
    print(f"Incorrect decisions:     {incorrect}")
    print(f"Decision accuracy:       {summary['decision_accuracy_percent']:.2f}%")
    print(f"Average decision time:   {average_ms:.4f} ms")
    print(f"Policy manifest:         {policy_path}")
    print(f"CSV:                     {csv_path}")
    print(f"JSON:                    {json_path}")
    print("FINAL RESULT:", "PASS" if incorrect == 0 else f"FAIL ({incorrect} incorrect)")


if __name__ == "__main__":
    main()
