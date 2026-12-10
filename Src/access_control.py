#!/usr/bin/env python3
import base64, json
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent if SCRIPT_DIR.name.lower() == "src" else SCRIPT_DIR

BASE = PROJECT_ROOT / "Credentials"
KEYS = BASE / "IssuerKeys"
ISSUED = BASE / "Issued"
REVOCATION_FILE = BASE / "Revocation" / "revoked_credentials.json"

ACCESS_DIR = PROJECT_ROOT / "Data" / "AccessControl"
ACCESS_DIR.mkdir(parents=True, exist_ok=True)

TRUSTED = {
    "medical_board": KEYS / "medical_board_public.pem",
    "hospital_hr": KEYS / "hospital_hr_public.pem",
    "specialty_department": KEYS / "specialty_department_public.pem",
}

def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def load_json(path, default=None):
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))

def save_json(path, data):
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")

def revoked_ids():
    data = load_json(REVOCATION_FILE, {"revoked_credentials": []})
    return {x["credential_id"] for x in data["revoked_credentials"]}

def verify_credential(c, doctor_id):
    reasons = []

    if c.get("subject", {}).get("doctor_id") != doctor_id:
        reasons.append("Credential belongs to another doctor.")

    issuer = c.get("issuer")
    if issuer not in TRUSTED:
        reasons.append("Untrusted issuer.")

    if c.get("credential_id") in revoked_ids():
        reasons.append("Credential revoked.")

    try:
        expiry = datetime.fromisoformat(c["expires_at"].replace("Z", "+00:00"))
        if expiry <= datetime.now(timezone.utc):
            reasons.append("Credential expired.")
    except Exception:
        reasons.append("Invalid expiration time.")

    try:
        public_key = serialization.load_pem_public_key(TRUSTED[issuer].read_bytes())
        payload = {k: v for k, v in c.items()
                   if k not in {"signature_algorithm", "signature_base64"}}
        signature = base64.b64decode(c["signature_base64"])
        public_key.verify(signature, canonical(payload).encode("utf-8"))
    except InvalidSignature:
        reasons.append("Digital signature invalid.")
    except Exception as e:
        reasons.append(f"Signature verification error: {e}")

    return {
        "credential_id": c.get("credential_id"),
        "credential_type": c.get("credential_type"),
        "issuer": issuer,
        "valid": not reasons,
        "reasons": reasons,
        "claims": c.get("claims", {}),
    }

def get_credentials(doctor_id):
    result = []
    for path in sorted(ISSUED.glob("*.json")):
        c = load_json(path, {})
        if c.get("subject", {}).get("doctor_id") == doctor_id:
            result.append(c)
    return result

def ask(label, default):
    return input(f"{label} [{default}]: ").strip() or default

def main():
    print("\n=== DOCTOR ACCESS CONTROL ===")
    print("Credential verification + RBAC + ABAC")

    doctor_id = input("Doctor ID [D001]: ").strip() or "D001"
    credentials = get_credentials(doctor_id)

    if not credentials:
        print("ACCESS DENIED: no credentials found.")
        return

    results = [verify_credential(c, doctor_id) for c in credentials]

    print(f"\nCredentials found: {len(results)}")
    for r in results:
        print(f"- {r['credential_type']}: {'VALID' if r['valid'] else 'INVALID'}")
        for reason in r["reasons"]:
            print(f"  Reason: {reason}")

    valid_results = [r for r in results if r["valid"]]
    claims = {}
    for r in valid_results:
        claims.update(r["claims"])

    print("\nVerified claims:")
    for key in ("role", "hospital", "specialty", "license_status", "employment_status"):
        print(f"{key}: {claims.get(key)}")

    print("\n--- PATIENT ACCESS POLICY ---")
    required = {
        "role": ask("Required role", "Doctor"),
        "specialty": ask("Required specialty", "Infectious Disease"),
        "license_status": ask("Required license status", "Active"),
        "hospital": ask("Required hospital", "Hospital-A"),
    }

    checks = {
        "role": claims.get("role") == required["role"],
        "specialty": claims.get("specialty") == required["specialty"],
        "license_status": claims.get("license_status") == required["license_status"],
        "hospital": claims.get("hospital") == required["hospital"],
    }

    print("\nRBAC / ABAC checks:")
    for k, v in checks.items():
        print(f"{k}: {'PASS' if v else 'FAIL'}")

    required_types = {"medical_license", "hospital_employment", "specialty"}
    valid_types = {r["credential_type"] for r in valid_results}
    all_required_credentials = required_types.issubset(valid_types)

    allowed = all_required_credentials and all(checks.values())
    final = "ACCESS ALLOWED - PROCEED TO MK-IPSE/DKC" if allowed else "ACCESS DENIED"

    print("\nFINAL RESULT:")
    print(final)

    report = {
        "doctor_id": doctor_id,
        "credential_verification": results,
        "verified_claims": claims,
        "required_policy": required,
        "policy_checks": checks,
        "all_required_credentials_valid": all_required_credentials,
        "final_result": final,
    }

    report_path = ACCESS_DIR / f"{doctor_id}_access_control_result.json"
    save_json(report_path, report)

    print("\nReport saved:")
    print(report_path)

if __name__ == "__main__":
    main()
