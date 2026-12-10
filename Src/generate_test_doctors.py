#!/usr/bin/env python3
"""
generate_test_doctors.py
========================

Integrates D002-D010 into the project's EXISTING credential system.

Uses the existing:
    credential_manager.py
    access_control.py

Therefore it reuses:
    Credentials/IssuerKeys/
    Credentials/Issued/
    Credentials/Revocation/revoked_credentials.json

D001 is NEVER modified by this script.

Synthetic test profiles
-----------------------
D002  Doctor | Cardiology             | Hospital-A | valid
D003  Doctor | Infectious Disease     | Hospital-B | valid
D004  Doctor | Infectious Disease     | Hospital-A | EXPIRED medical license
D005  Nurse  | Infectious Disease     | Hospital-A | valid credentials, wrong role
D006  Doctor | Allergy and Immunology | Hospital-A | valid
D007  Doctor | Primary Care           | Hospital-C | valid
D008  Doctor | Pulmonology            | Hospital-D | valid
D009  Doctor | Infectious Disease     | Hospital-A | REVOKED medical license
D010  Doctor | Infectious Disease     | Hospital-E | valid

Notes
-----
- D004 uses a correctly signed medical-license credential whose expiration
  date is already in the past. This isolates the expiration check.
- D009 uses a correctly signed active medical-license credential and then
  adds that credential ID to the existing revocation list. This isolates
  the revocation check.
- If D002-D010 already exist, the script asks before replacing them.
  Existing test credentials are backed up first.
"""

import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

import credential_manager as cm
import access_control as ac


SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent if SCRIPT_DIR.name.lower() == "src" else SCRIPT_DIR

REPORT_DIR = PROJECT_ROOT / "Data" / "AccessControl" / "TestDoctors"
BACKUP_ROOT = PROJECT_ROOT / "Credentials" / "TestBackups"

REPORT_DIR.mkdir(parents=True, exist_ok=True)
BACKUP_ROOT.mkdir(parents=True, exist_ok=True)

TEST_IDS = [f"D{i:03d}" for i in range(2, 11)]


PROFILES = {
    "D002": {
        "role": "Doctor",
        "hospital": "Hospital-A",
        "specialty": "Cardiology",
        "license_status": "Active",
        "condition": "VALID",
    },
    "D003": {
        "role": "Doctor",
        "hospital": "Hospital-B",
        "specialty": "Infectious Disease",
        "license_status": "Active",
        "condition": "VALID",
    },
    "D004": {
        "role": "Doctor",
        "hospital": "Hospital-A",
        "specialty": "Infectious Disease",
        "license_status": "Active",
        "condition": "EXPIRED_LICENSE",
    },
    "D005": {
        "role": "Nurse",
        "hospital": "Hospital-A",
        "specialty": "Infectious Disease",
        "license_status": "Active",
        "condition": "VALID_WRONG_ROLE",
    },
    "D006": {
        "role": "Doctor",
        "hospital": "Hospital-A",
        "specialty": "Allergy and Immunology",
        "license_status": "Active",
        "condition": "VALID",
    },
    "D007": {
        "role": "Doctor",
        "hospital": "Hospital-C",
        "specialty": "Primary Care",
        "license_status": "Active",
        "condition": "VALID",
    },
    "D008": {
        "role": "Doctor",
        "hospital": "Hospital-D",
        "specialty": "Pulmonology",
        "license_status": "Active",
        "condition": "VALID",
    },
    "D009": {
        "role": "Doctor",
        "hospital": "Hospital-A",
        "specialty": "Infectious Disease",
        "license_status": "Active",
        "condition": "REVOKED_LICENSE",
    },
    "D010": {
        "role": "Doctor",
        "hospital": "Hospital-E",
        "specialty": "Infectious Disease",
        "license_status": "Active",
        "condition": "VALID",
    },
}


def load_json(path, default):
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def save_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(data, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def credential_files_for_test_doctors():
    found = []

    for path in sorted(cm.ISSUED.glob("*.json")):
        try:
            credential = load_json(path, {})
            doctor_id = credential.get("subject", {}).get("doctor_id")
        except Exception:
            continue

        if doctor_id in TEST_IDS:
            found.append((path, credential))

    return found


def backup_and_remove_existing_test_credentials(found):
    """
    Back up any existing D002-D010 credentials and the revocation list,
    then remove only those test-doctor credentials from the live Issued folder.
    D001 and all non-test doctors remain untouched.
    """
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_dir = BACKUP_ROOT / timestamp
    backup_dir.mkdir(parents=True, exist_ok=True)

    old_ids = {
        credential.get("credential_id")
        for _, credential in found
        if credential.get("credential_id")
    }

    if cm.REVOCATION_FILE.exists():
        shutil.copy2(
            cm.REVOCATION_FILE,
            backup_dir / "revoked_credentials_before_replace.json",
        )

    for path, _credential in found:
        shutil.copy2(path, backup_dir / path.name)
        path.unlink()

    revocation = load_json(
        cm.REVOCATION_FILE,
        {"revoked_credentials": []},
    )

    revocation["revoked_credentials"] = [
        entry
        for entry in revocation.get("revoked_credentials", [])
        if entry.get("credential_id") not in old_ids
    ]

    save_json(cm.REVOCATION_FILE, revocation)

    return backup_dir


def add_revocation(credential_id, reason):
    data = load_json(
        cm.REVOCATION_FILE,
        {"revoked_credentials": []},
    )

    if not any(
        item.get("credential_id") == credential_id
        for item in data.get("revoked_credentials", [])
    ):
        data.setdefault("revoked_credentials", []).append(
            {
                "credential_id": credential_id,
                "reason": reason,
                "revoked_at": datetime.now(timezone.utc).isoformat(),
            }
        )

    save_json(cm.REVOCATION_FILE, data)


def issue_profile(doctor_id, profile):
    """
    Use the existing credential_manager.issue() function so the generated
    JSON schema and signatures exactly match the existing project.
    """
    condition = profile["condition"]

    # D004: the license is validly signed but already expired.
    license_days = -1 if condition == "EXPIRED_LICENSE" else 365

    medical_license, medical_path = cm.issue(
        "medical_board",
        doctor_id,
        "medical_license",
        {"license_status": profile["license_status"]},
        license_days,
    )

    employment, employment_path = cm.issue(
        "hospital_hr",
        doctor_id,
        "hospital_employment",
        {
            "role": profile["role"],
            "hospital": profile["hospital"],
            "employment_status": "Active",
        },
        365,
    )

    specialty, specialty_path = cm.issue(
        "specialty_department",
        doctor_id,
        "specialty",
        {"specialty": profile["specialty"]},
        365,
    )

    # D009: issue a good credential first, then revoke by credential ID
    # using the existing revocation file.
    if condition == "REVOKED_LICENSE":
        add_revocation(
            medical_license["credential_id"],
            "Synthetic evaluation revocation for D009 medical license",
        )

    return {
        "medical_license": {
            "credential": medical_license,
            "path": str(medical_path),
        },
        "hospital_employment": {
            "credential": employment,
            "path": str(employment_path),
        },
        "specialty": {
            "credential": specialty,
            "path": str(specialty_path),
        },
    }


def verify_generated_doctor(doctor_id):
    credentials = ac.get_credentials(doctor_id)
    results = [
        ac.verify_credential(credential, doctor_id)
        for credential in credentials
    ]

    by_type = {
        result["credential_type"]: result
        for result in results
    }

    return results, by_type


def expected_generation_result(doctor_id, by_type):
    """
    Validate that the integrated access-control verifier sees exactly the
    intended security condition.
    """
    if doctor_id == "D004":
        license_result = by_type.get("medical_license", {})
        return (
            license_result.get("valid") is False
            and "Credential expired." in license_result.get("reasons", [])
            and by_type.get("hospital_employment", {}).get("valid") is True
            and by_type.get("specialty", {}).get("valid") is True
        )

    if doctor_id == "D009":
        license_result = by_type.get("medical_license", {})
        return (
            license_result.get("valid") is False
            and "Credential revoked." in license_result.get("reasons", [])
            and by_type.get("hospital_employment", {}).get("valid") is True
            and by_type.get("specialty", {}).get("valid") is True
        )

    required = {
        "medical_license",
        "hospital_employment",
        "specialty",
    }

    return (
        required.issubset(set(by_type))
        and all(by_type[name]["valid"] for name in required)
    )


def main():
    print()
    print("====================================================")
    print("INTEGRATED TEST-DOCTOR CREDENTIAL GENERATOR")
    print("Uses existing credential_manager.py + access_control.py")
    print("====================================================")

    print()
    print("Credential system:")
    print(f"Issuer keys: {cm.KEYS}")
    print(f"Issued:      {cm.ISSUED}")
    print(f"Revocation:  {cm.REVOCATION_FILE}")

    cm.ensure_issuer_keys()

    # Never modify D001.
    d001 = ac.get_credentials("D001")
    print()
    print(f"D001 existing credentials: {len(d001)}")
    print("D001 will NOT be changed.")

    existing = credential_files_for_test_doctors()

    backup_dir = None

    if existing:
        print()
        print(
            f"Found {len(existing)} existing credential file(s) "
            "for D002-D010."
        )

        answer = input(
            "Replace D002-D010 test credentials? "
            "Existing files will be backed up first. [y/N]: "
        ).strip().lower()

        if answer not in {"y", "yes"}:
            print("Cancelled. No credentials were changed.")
            return

        backup_dir = backup_and_remove_existing_test_credentials(
            existing
        )

        print(f"Backup created: {backup_dir}")

    generated = {}

    print()
    print("Generating D002-D010...")

    for doctor_id in TEST_IDS:
        profile = PROFILES[doctor_id]
        generated[doctor_id] = issue_profile(
            doctor_id,
            profile,
        )

        print(
            f"{doctor_id}: "
            f"{profile['role']} | "
            f"{profile['specialty']} | "
            f"{profile['hospital']} | "
            f"{profile['condition']}"
        )

    print()
    print("Verifying with EXISTING access_control.py...")

    report_doctors = []
    passed = 0
    failed = 0

    for doctor_id in TEST_IDS:
        results, by_type = verify_generated_doctor(
            doctor_id
        )

        test_pass = expected_generation_result(
            doctor_id,
            by_type,
        )

        if test_pass:
            passed += 1
        else:
            failed += 1

        print()
        print(
            f"{doctor_id}: "
            f"{'PASS' if test_pass else 'FAIL'}"
        )

        for result in results:
            status = "VALID" if result["valid"] else "INVALID"
            print(
                f"  {result['credential_type']}: {status}"
            )

            for reason in result["reasons"]:
                print(f"    Reason: {reason}")

        report_doctors.append(
            {
                "doctor_id": doctor_id,
                "profile": PROFILES[doctor_id],
                "verification": results,
                "generation_test": (
                    "PASS" if test_pass else "FAIL"
                ),
            }
        )

    report = {
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "d001_modified": False,
        "d001_existing_credential_count": len(d001),
        "test_doctors": TEST_IDS,
        "passed": passed,
        "failed": failed,
        "backup_directory": (
            str(backup_dir) if backup_dir else None
        ),
        "doctors": report_doctors,
    }

    report_path = (
        REPORT_DIR
        / "generate_test_doctors_result.json"
    )

    save_json(report_path, report)

    print()
    print("====================================================")
    print("GENERATION SUMMARY")
    print("====================================================")
    print(f"Test doctors:  {len(TEST_IDS)}")
    print(f"Passed:        {passed}")
    print(f"Failed:        {failed}")
    print(f"Report:        {report_path}")
    print()

    if failed == 0:
        print("FINAL RESULT: PASS")
    else:
        print(
            f"FINAL RESULT: FAIL "
            f"({failed} doctor setup test(s) failed)"
        )


if __name__ == "__main__":
    main()
