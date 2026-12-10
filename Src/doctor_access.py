#!/usr/bin/env python3
"""
doctor_access.py
Integrated doctor access flow:
Signed credentials -> RBAC/ABAC -> MK-IPSE baseline.

Requires access_control.py and mk_ipse.py in the same src folder.
The MK-IPSE stage still uses the temporary centralized TA baseline.
"""

import json
import logging
from pathlib import Path

try:
    from access_control import get_credentials, verify_credential
except ImportError as e:
    print("ERROR: access_control.py could not be imported.")
    print("Keep doctor_access.py and access_control.py in the same src folder.")
    raise SystemExit(e)

try:
    from mk_ipse import load_keywords, run_baseline
except ImportError as e:
    print("ERROR: mk_ipse.py could not be imported.")
    print("Keep doctor_access.py and mk_ipse.py in the same src folder.")
    raise SystemExit(e)

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent if SCRIPT_DIR.name.lower() == "src" else SCRIPT_DIR
DATA_DIR = PROJECT_ROOT / "Data"
KEYWORDS_DIR = DATA_DIR / "Keywords"
OUT_DIR = DATA_DIR / "DoctorAccess"
LOGS_DIR = PROJECT_ROOT / "Logs"
OUT_DIR.mkdir(parents=True, exist_ok=True)
LOGS_DIR.mkdir(parents=True, exist_ok=True)

LOG_FILE = LOGS_DIR / "doctor_access.log"
logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)


def save_json(path, data):
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def ask(label, default):
    value = input(f"{label} [{default}]: ").strip()
    return value or default


def combine_verified_claims(results):
    claims = {}
    for result in results:
        if result["valid"]:
            claims.update(result.get("claims", {}))
    return claims


def required_credentials_valid(results):
    required = {"medical_license", "hospital_employment", "specialty"}
    valid = {
        result["credential_type"]
        for result in results
        if result["valid"]
    }
    return required.issubset(valid)


def evaluate_policy(claims, required):
    return {
        "role": claims.get("role") == required["role"],
        "specialty": claims.get("specialty") == required["specialty"],
        "license_status": claims.get("license_status") == required["license_status"],
        "hospital": claims.get("hospital") == required["hospital"],
    }


def main():
    print("\n====================================================")
    print("INTEGRATED DOCTOR ACCESS")
    print("Credentials -> RBAC/ABAC -> MK-IPSE")
    print("====================================================")

    doctor_id = input("\nDoctor ID [D001]: ").strip() or "D001"

    # STEP 1: Load doctor credentials
    print("\nSTEP 1 - Loading signed credentials...")
    credentials = get_credentials(doctor_id)

    if not credentials:
        print("\nACCESS DENIED: No credentials found for this doctor.")
        logging.warning("doctor=%s denied=no_credentials", doctor_id)
        return

    print(f"Credentials found: {len(credentials)}")

    # STEP 2: Verify signatures, expiry, revocation, subject
    print("\nSTEP 2 - Verifying credentials...")
    verification_results = []

    for credential in credentials:
        result = verify_credential(credential, doctor_id)
        verification_results.append(result)
        print(f"\n{result['credential_type']}: {'VALID' if result['valid'] else 'INVALID'}")
        print(f"Issuer: {result['issuer']}")
        for reason in result["reasons"]:
            print(f"Reason: {reason}")

    if not required_credentials_valid(verification_results):
        print("\nACCESS DENIED: Required signed credentials are missing or invalid.")
        logging.warning("doctor=%s denied=credential_validation", doctor_id)
        return

    # STEP 3: Build doctor profile only from VERIFIED credentials
    verified_claims = combine_verified_claims(verification_results)
    doctor_profile = {
        "role": verified_claims.get("role"),
        "specialty": verified_claims.get("specialty"),
        "license_status": verified_claims.get("license_status"),
        "hospital": verified_claims.get("hospital"),
    }

    print("\nSTEP 3 - Verified Doctor Profile")
    print(f"Role: {doctor_profile['role']}")
    print(f"Specialty: {doctor_profile['specialty']}")
    print(f"License: {doctor_profile['license_status']}")
    print(f"Hospital: {doctor_profile['hospital']}")

    # STEP 4: Patient policy
    print("\nSTEP 4 - Patient Access Policy")
    required_profile = {
        "role": ask("Required role", "Doctor"),
        "specialty": ask("Required specialty", "Infectious Disease"),
        "license_status": ask("Required license status", "Active"),
        "hospital": ask("Required hospital", "Hospital-A"),
    }

    checks = evaluate_policy(doctor_profile, required_profile)

    print("\nRBAC / ABAC CHECKS")
    print("Role (RBAC):", "PASS" if checks["role"] else "FAIL")
    print("Specialty (ABAC):", "PASS" if checks["specialty"] else "FAIL")
    print("License (ABAC):", "PASS" if checks["license_status"] else "FAIL")
    print("Hospital (ABAC):", "PASS" if checks["hospital"] else "FAIL")

    if not all(checks.values()):
        print("\n====================================================")
        print("ACCESS DENIED")
        print("MK-IPSE search was NOT executed.")
        print("====================================================")

        report = {
            "doctor_id": doctor_id,
            "credential_verification": verification_results,
            "verified_profile": doctor_profile,
            "required_policy": required_profile,
            "policy_checks": checks,
            "mkipse_executed": False,
            "final_result": "ACCESS DENIED",
        }
        save_json(OUT_DIR / f"{doctor_id}_doctor_access_result.json", report)
        logging.warning("doctor=%s denied=rbac_abac", doctor_id)
        return

    print("\nACCESS CONTROL: PASS")
    print("Doctor may continue to MK-IPSE.")

    # STEP 5: Select patient keyword file
    print("\nSTEP 5 - Select Patient Keyword File")
    keyword_filename = input(
        "Patient keyword filename (example: patient_1402cab0_keywords.json): "
    ).strip()

    if not keyword_filename.lower().endswith(".json"):
        keyword_filename += ".json"

    keyword_path = KEYWORDS_DIR / keyword_filename

    if not keyword_path.exists():
        print("\nERROR: Keyword file not found:")
        print(keyword_path)
        print("\nAvailable files:")
        files = sorted(KEYWORDS_DIR.glob("*.json"))
        if files:
            for path in files:
                print(" ", path.name)
        else:
            print("  No keyword JSON files found.")
        return

    keyword_document, keywords = load_keywords(keyword_path)
    if not keywords:
        print("ERROR: No keywords found in this file.")
        return

    patient_id = str(keyword_document.get("patient_id") or keyword_path.stem)
    print(f"\nPatient reference: {patient_id}")
    print(f"Keywords loaded: {len(keywords)}")
    print("Examples:")
    for word in keywords[:10]:
        print(" -", word)

    # STEP 6: Query
    query_text = input("\nEnter keyword(s), comma separated: ").strip()
    queries = [item.strip() for item in query_text.split(",") if item.strip()]
    if not queries:
        print("ERROR: Enter at least one search keyword.")
        return

    # STEP 7: Run existing MK-IPSE baseline
    print("\nSTEP 6 - Running MK-IPSE baseline")
    print("Setup -> KeyGen -> Enc -> Trapdoor -> Search -> Dec")
    print("NOTE: MK-IPSE Setup/KeyGen still use the temporary centralized TA.")

    result = run_baseline(
        words=keywords,
        queries=queries,
        required=required_profile,
        doctor=doctor_profile,
    )

    print("\n====================================================")
    print("INTEGRATED ACCESS RESULT")
    print("====================================================")
    print("Credential Verification: PASS")
    print("RBAC / ABAC: PASS")

    for item in result["query_results"]:
        print(f"\nQuery: {item['query']}")
        print("MK-IPSE Search:", "MATCH" if item["match"] else "NO MATCH")
        if item["match"]:
            print("MK-IPSE Dec():", "PASS" if item["decryption_verified"] else "FAIL")

    print("\nFINAL RESULT:")
    print(result["final"])

    report = {
        "doctor_id": doctor_id,
        "patient_reference": patient_id,
        "credential_verification": verification_results,
        "verified_doctor_profile": doctor_profile,
        "required_policy": required_profile,
        "policy_checks": checks,
        "mkipse_executed": True,
        "mkipse_query_results": result["query_results"],
        "mkipse_final_result": result["final"],
        "current_key_authority": "Centralized TA baseline; DKG replacement not yet implemented",
    }

    report_path = OUT_DIR / f"{doctor_id}_{patient_id[:8]}_doctor_access_result.json"
    save_json(report_path, report)

    print("\nIntegrated report saved:")
    print(report_path)

    print("\nNEXT IMPLEMENTATION:")
    print("Distributed Key Committee -> Shamir -> DKG -> Threshold Authorization")

    logging.info(
        "doctor=%s patient=%s result=%s",
        doctor_id,
        patient_id,
        result["final"],
    )


if __name__ == "__main__":
    main()
