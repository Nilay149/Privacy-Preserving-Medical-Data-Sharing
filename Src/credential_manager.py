#!/usr/bin/env python3
import base64, json, os, secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent if SCRIPT_DIR.name.lower() == "src" else SCRIPT_DIR

BASE = PROJECT_ROOT / "Credentials"
KEYS = BASE / "IssuerKeys"
ISSUED = BASE / "Issued"
REVOKE = BASE / "Revocation"
for d in (KEYS, ISSUED, REVOKE):
    d.mkdir(parents=True, exist_ok=True)

REVOCATION_FILE = REVOKE / "revoked_credentials.json"

ISSUERS = {
    "medical_board": "Medical Licensing Board",
    "hospital_hr": "Hospital HR",
    "specialty_department": "Specialty Department",
}

def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def save_json(path, data):
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")

def issuer_paths(key):
    return (
        KEYS / f"{key}_private.pem",
        KEYS / f"{key}_public.pem"
    )

def ensure_issuer_keys():
    for key, name in ISSUERS.items():
        priv_path, pub_path = issuer_paths(key)
        if priv_path.exists() and pub_path.exists():
            continue

        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key()

        priv_path.write_bytes(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        pub_path.write_bytes(
            public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        try:
            os.chmod(priv_path, 0o600)
        except OSError:
            pass

    if not REVOCATION_FILE.exists():
        save_json(REVOCATION_FILE, {"revoked_credentials": []})

def load_private_key(issuer):
    priv_path, _ = issuer_paths(issuer)
    return serialization.load_pem_private_key(priv_path.read_bytes(), password=None)

def issue(issuer, doctor_id, credential_type, claims, days):
    now = datetime.now(timezone.utc)
    credential_id = f"{issuer.upper()}-{secrets.token_hex(6)}"

    payload = {
        "credential_id": credential_id,
        "credential_type": credential_type,
        "issuer": issuer,
        "issuer_name": ISSUERS[issuer],
        "subject": {"doctor_id": doctor_id},
        "claims": claims,
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(days=days)).isoformat(),
    }

    signature = load_private_key(issuer).sign(canonical(payload).encode("utf-8"))
    credential = {
        **payload,
        "signature_algorithm": "Ed25519",
        "signature_base64": base64.b64encode(signature).decode("utf-8"),
    }

    path = ISSUED / f"{doctor_id}_{credential_type}_{credential_id}.json"
    save_json(path, credential)
    return credential, path

def issue_doctor():
    ensure_issuer_keys()

    print("\n=== ISSUE DOCTOR CREDENTIALS ===")
    doctor_id = input("Doctor ID [D001]: ").strip() or "D001"
    role = input("Role [Doctor]: ").strip() or "Doctor"
    hospital = input("Hospital [Hospital-A]: ").strip() or "Hospital-A"
    specialty = input("Specialty [Infectious Disease]: ").strip() or "Infectious Disease"
    license_status = input("License status [Active]: ").strip() or "Active"
    days = int(input("Validity days [365]: ").strip() or "365")

    creds = [
        issue("medical_board", doctor_id, "medical_license",
              {"license_status": license_status}, days),
        issue("hospital_hr", doctor_id, "hospital_employment",
              {"role": role, "hospital": hospital, "employment_status": "Active"}, days),
        issue("specialty_department", doctor_id, "specialty",
              {"specialty": specialty}, days),
    ]

    print("\nIssued successfully:")
    for cred, path in creds:
        print(f"- {cred['issuer_name']}: {cred['credential_id']}")
        print(f"  {path}")

def revoke():
    ensure_issuer_keys()
    credential_id = input("Credential ID to revoke: ").strip()
    reason = input("Reason [Administrative revocation]: ").strip() or "Administrative revocation"

    data = json.loads(REVOCATION_FILE.read_text(encoding="utf-8"))
    if any(x["credential_id"] == credential_id for x in data["revoked_credentials"]):
        print("Already revoked.")
        return

    data["revoked_credentials"].append({
        "credential_id": credential_id,
        "reason": reason,
        "revoked_at": datetime.now(timezone.utc).isoformat(),
    })
    save_json(REVOCATION_FILE, data)
    print("Credential revoked.")

def list_credentials():
    files = sorted(ISSUED.glob("*.json"))
    if not files:
        print("No credentials found.")
        return
    for path in files:
        c = json.loads(path.read_text(encoding="utf-8"))
        print(f"{c['subject']['doctor_id']} | {c['credential_type']} | {c['credential_id']}")

def main():
    print("\n=== CREDENTIAL ISSUER PROTOTYPE ===")
    print("1. Setup issuer keys")
    print("2. Issue doctor credentials")
    print("3. Revoke credential")
    print("4. List credentials")
    choice = input("Choose [2]: ").strip() or "2"

    if choice == "1":
        ensure_issuer_keys()
        print("Issuer keys ready.")
    elif choice == "2":
        issue_doctor()
    elif choice == "3":
        revoke()
    elif choice == "4":
        list_credentials()
    else:
        print("Invalid choice.")

if __name__ == "__main__":
    main()
