#!/usr/bin/env python3
"""
full_secure_emr_access.py
=========================

End-to-end research prototype:

Doctor
  ↓
Signed Credential Verification
  ↓
RBAC + ABAC
  ↓
3-of-5 DKC Authorization
  ↓
Distributed MK-IPSE Setup + KeyGen
  ↓
Trapdoor -> Encrypted Search -> MK-IPSE Dec()
  ↓
If AUTHORIZED + MATCH:
  ↓
Recover AES-256 DEK from 3 encrypted hospital shares
  ↓
Decrypt AES-GCM EMR
  ↓
Verify SHA-256 integrity
  ↓
Authorized EMR access

Prerequisites
-------------
1. distributed_mkipse.py has passed.
2. distributed_secure_access_flow.py has passed.
3. aes_key_protection.py option 1 has protected the patient's AES key.
4. The encrypted EMR from aes_crypto.py exists under Data/Encrypted.

IMPORTANT
---------
This is still a research prototype. The five hospitals are logical nodes on one
machine. DKG/MK-IPSE are algebraic simulators. The recovered AES key exists only
in memory during decryption and is never printed.
"""

import base64
import hashlib
import json
import logging
import re
import time
import argparse
from datetime import datetime, timezone
from pathlib import Path

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.exceptions import InvalidTag
except ImportError:
    print("ERROR: install cryptography with: pip install cryptography")
    raise SystemExit(1)

try:
    from access_control import get_credentials, verify_credential
except ImportError as error:
    print("ERROR importing access_control.py:", error)
    raise SystemExit(1)

try:
    from distributed_mkipse import authorize_keygen, distributed_setup, distributed_keygen
except ImportError as error:
    print("ERROR importing distributed_mkipse.py:", error)
    raise SystemExit(1)

try:
    from distributed_secure_access_flow import (
        load_keyword_file,
        make_policy_and_doctor_vectors,
        mkipse_encrypt_index,
        mkipse_trapdoor,
        mkipse_search,
        mkipse_dec,
        normalize_keyword,
    )
except ImportError as error:
    print("ERROR importing distributed_secure_access_flow.py:", error)
    raise SystemExit(1)

try:
    from aes_key_protection import (
        NODES,
        THRESHOLD,
        KEY_LENGTH,
        WRAPPED_DIR,
        SHARES_DIR,
        safe_patient_name,
        load_json,
        decrypt_share,
        lagrange_reconstruct,
        node_directory,
    )
except ImportError as error:
    print("ERROR importing aes_key_protection.py:", error)
    raise SystemExit(1)


SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent if SCRIPT_DIR.name.lower() == "src" else SCRIPT_DIR

DATA_DIR = PROJECT_ROOT / "Data"
KEYWORDS_DIR = DATA_DIR / "Keywords"
ENCRYPTED_DIR = DATA_DIR / "Encrypted"
DECRYPTED_DIR = DATA_DIR / "Decrypted"
HASHES_DIR = DATA_DIR / "Hashes"
OUT_DIR = DATA_DIR / "FullSecureAccess"
LOGS_DIR = PROJECT_ROOT / "Logs"

for directory in (DECRYPTED_DIR, OUT_DIR, LOGS_DIR):
    directory.mkdir(parents=True, exist_ok=True)

logging.basicConfig(
    filename=LOGS_DIR / "full_secure_emr_access.log",
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)
logger = logging.getLogger(__name__)


def save_json(path, data):
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def ask(label, default):
    value = input(f"{label} [{default}]: ").strip()
    return value or default


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def canonical_json_bytes(obj):
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def combine_verified_claims(results):
    claims = {}
    for result in results:
        if result["valid"]:
            claims.update(result.get("claims", {}))
    return claims


def required_credentials_present(results):
    required = {"medical_license", "hospital_employment", "specialty"}
    valid = {
        result["credential_type"]
        for result in results
        if result["valid"]
    }
    return required.issubset(valid)


def evaluate_policy(doctor_profile, required_profile):
    return {
        "role": doctor_profile.get("role") == required_profile["role"],
        "specialty": doctor_profile.get("specialty") == required_profile["specialty"],
        "license_status": (
            doctor_profile.get("license_status")
            == required_profile["license_status"]
        ),
        "hospital": doctor_profile.get("hospital") == required_profile["hospital"],
    }


def recover_threshold_aes_key(doctor_id, patient_reference):
    patient_safe = safe_patient_name(patient_reference)
    metadata_path = WRAPPED_DIR / f"{patient_safe}_aes_dek_metadata.json"

    if not metadata_path.exists():
        raise FileNotFoundError(
            f"Protected AES metadata not found: {metadata_path}\n"
            "Run aes_key_protection.py option 1 first."
        )

    metadata = load_json(metadata_path)

    authorization = authorize_keygen(doctor_id, patient_reference)

    if not authorization["approved"]:
        raise PermissionError("3-of-5 DKC authorization failed for AES DEK recovery.")

    name_to_id = {name: node_id for node_id, name in NODES.items()}

    selected_ids = [
        name_to_id[name]
        for name in authorization.get("selected_nodes", [])
        if name in name_to_id
    ]

    if len(selected_ids) < THRESHOLD:
        selected_ids = list(NODES.keys())[:THRESHOLD]

    selected_ids = selected_ids[:THRESHOLD]
    decrypted_shares = {}

    for node_id in selected_ids:
        node_name = NODES[node_id]
        share_path = (
            node_directory(SHARES_DIR, node_name)
            / f"{patient_safe}_aes_dek_share.json"
        )

        if not share_path.exists():
            raise FileNotFoundError(
                f"Missing encrypted AES share for {node_name}: {share_path}"
            )

        package = load_json(share_path)

        try:
            decrypted_shares[node_id] = decrypt_share(patient_reference, package)
        except InvalidTag as error:
            raise ValueError(
                f"AES-GCM authentication failed for {node_name} key share."
            ) from error

    secret_integer = lagrange_reconstruct(
        decrypted_shares,
        threshold=THRESHOLD,
    )

    recovered_key = secret_integer.to_bytes(KEY_LENGTH, "big")

    expected_fingerprint = metadata["dek_sha256_fingerprint"]
    recovered_fingerprint = sha256_hex(recovered_key)

    if recovered_fingerprint != expected_fingerprint:
        raise ValueError(
            "Recovered AES DEK fingerprint does not match protected metadata."
        )

    return {
        "key": recovered_key,
        "selected_nodes": [NODES[node_id] for node_id in selected_ids],
        "fingerprint_pass": True,
    }


def decode_blob(value):
    if isinstance(value, bytes):
        return value

    if not isinstance(value, str):
        raise ValueError("Encrypted field must be text or bytes.")

    text = value.strip()

    try:
        return base64.b64decode(text, validate=True)
    except Exception:
        pass

    try:
        return bytes.fromhex(text)
    except ValueError:
        pass

    raise ValueError("Could not decode encrypted field as base64 or hex.")


def first_present(document, names):
    for name in names:
        if name in document and document[name] not in (None, ""):
            return document[name]
    return None


def resolve_encrypted_payload(document, patient_reference):
    if not isinstance(document, dict):
        raise ValueError("Encrypted EMR JSON must be an object.")

    nonce_value = first_present(
        document,
        ("nonce_base64", "nonce_b64", "nonce", "iv_b64", "iv"),
    )

    ciphertext_value = first_present(
        document,
        (
            "ciphertext_base64",
            "ciphertext_b64",
            "ciphertext",
            "encrypted_data",
            "encrypted_emr",
            "ct",
        ),
    )

    if nonce_value is None:
        raise ValueError("Could not find nonce/IV field in encrypted EMR JSON.")

    if ciphertext_value is None:
        raise ValueError("Could not find ciphertext field in encrypted EMR JSON.")

    nonce = decode_blob(nonce_value)
    ciphertext = decode_blob(ciphertext_value)

    # Current aes_crypto.py stores AAD as Base64.
    aad_base64 = document.get("aad_base64")

    if aad_base64 not in (None, ""):
        try:
            aad = base64.b64decode(
                str(aad_base64).strip(),
                validate=True,
            )
        except Exception as error:
            raise ValueError(
                "Could not decode 'aad_base64' as valid Base64."
            ) from error
    else:
        aad_value = first_present(
            document,
            ("aad", "associated_data", "patient_id", "patient_reference"),
        )

        if aad_value is None:
            aad_value = patient_reference

        if isinstance(aad_value, str):
            aad = aad_value.encode("utf-8")
        elif isinstance(aad_value, bytes):
            aad = aad_value
        else:
            aad = str(aad_value).encode("utf-8")

    stored_patient_reference = document.get("patient_reference")
    if (
        stored_patient_reference
        and str(stored_patient_reference).strip() != str(patient_reference).strip()
    ):
        raise ValueError(
            "Patient reference mismatch: encrypted EMR belongs to a different patient."
        )

    return {
        "nonce": nonce,
        "ciphertext": ciphertext,
        "aad": aad,
        "aad_display": aad.decode("utf-8", errors="replace"),
    }


def find_expected_hash(document, patient_reference):
    if isinstance(document, dict):
        for key in (
            "original_canonical_sha256",
            "plaintext_sha256",
            "original_sha256",
            "canonical_sha256",
            "sha256",
            "record_hash",
        ):
            value = document.get(key)

            if (
                isinstance(value, str)
                and re.fullmatch(r"[0-9a-fA-F]{64}", value.strip())
            ):
                return value.strip().lower(), f"encrypted JSON field '{key}'"

    if HASHES_DIR.exists():
        short = patient_reference[:8].lower()

        candidates = sorted(
            path
            for path in HASHES_DIR.glob("*")
            if path.is_file() and short in path.name.lower()
        )

        for path in candidates:
            text = path.read_text(encoding="utf-8", errors="ignore")
            match = re.search(r"\b[0-9a-fA-F]{64}\b", text)

            if match:
                return match.group(0).lower(), str(path)

    return None, None


def decrypt_real_emr(aes_key, encrypted_path, patient_reference):
    document = load_json(encrypted_path)
    payload = resolve_encrypted_payload(document, patient_reference)

    try:
        plaintext = AESGCM(aes_key).decrypt(
            payload["nonce"],
            payload["ciphertext"],
            payload["aad"],
        )
    except InvalidTag as error:
        raise ValueError(
            "AES-GCM authentication failed. Possible causes: wrong AES key, "
            "wrong patient/AAD, or modified ciphertext/nonce."
        ) from error

    try:
        plaintext_json = json.loads(plaintext.decode("utf-8"))
        canonical = canonical_json_bytes(plaintext_json)
        calculated_hash = sha256_hex(canonical)

        return {
            "plaintext_json": plaintext_json,
            "plaintext_bytes": plaintext,
            "calculated_hash": calculated_hash,
            "aad": payload["aad_display"],
            "encrypted_document": document,
        }

    except (UnicodeDecodeError, json.JSONDecodeError):
        return {
            "plaintext_json": None,
            "plaintext_bytes": plaintext,
            "calculated_hash": sha256_hex(plaintext),
            "aad": payload["aad_display"],
            "encrypted_document": document,
        }

def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--benchmark",
        action="store_true",
        help="Run automatically without interactive input.",
    )

    args = parser.parse_args()

    application_wall_start = time.perf_counter_ns()

    timings = {}

    timings = {}

    print("\n====================================================")
    print("FULL PRIVACY-PRESERVING EMR ACCESS")
    print("Credentials -> DKC -> Distributed MK-IPSE -> AES EMR")
    print("====================================================")

    if args.benchmark:
        doctor_id = "D001"
    else:
        doctor_id = input(
            "\nDoctor ID [D001]: "
        ).strip() or "D001"

    print("\nSTEP 1 - Signed credential verification")
    t0 = time.perf_counter_ns()
    credentials = get_credentials(doctor_id)

    if not credentials:
        print("ACCESS DENIED: no doctor credentials found.")
        return

    verification_results = []

    for credential in credentials:
        result = verify_credential(credential, doctor_id)
        verification_results.append(result)

        print(
            f"{result['credential_type']}: "
            f"{'VALID' if result['valid'] else 'INVALID'}"
        )

    if not required_credentials_present(verification_results):
        print("ACCESS DENIED: required credentials are missing or invalid.")
        return

    claims = combine_verified_claims(verification_results)

    doctor_profile = {
        "role": claims.get("role"),
        "specialty": claims.get("specialty"),
        "license_status": claims.get("license_status"),
        "hospital": claims.get("hospital"),
    }

    print("\nVerified profile:")
    for key, value in doctor_profile.items():
        print(f"  {key}: {value}")
    timings["credential_verification_ms"] = (
        time.perf_counter_ns() - t0
    ) / 1_000_000.0

    print("\nSTEP 2 - Patient encrypted-search source")


    print("\nSTEP 2 - Patient encrypted-search source")

    if args.benchmark:
        keyword_filename = "patient_1e07ac38_keywords.json"
    else:
        keyword_filename = input(
            "Keyword filename [patient_00000000_keywords.json]: "
        ).strip() or "patient_00000000_keywords.json"

    if not keyword_filename.lower().endswith(".json"):
        keyword_filename += ".json"

    keyword_path = KEYWORDS_DIR / keyword_filename

    if not keyword_path.exists():
        print("ERROR: keyword file not found:")
        print(keyword_path)
        return

    keyword_document, keywords = load_keyword_file(keyword_path)

    if not keywords:
        print("ERROR: no keywords found.")
        return

    patient_reference = ""

    if isinstance(keyword_document, dict):
        patient_reference = str(
            keyword_document.get("patient_id", "")
        ).strip()

    if not patient_reference:
        if args.benchmark:
            patient_reference = "00000000-0000-4000-8000-000000000001"
        else:
            patient_reference = input(
                "Full patient reference/ID [00000000]: "
            ).strip() or "00000000"

    print(f"Patient reference: {patient_reference}")
    print(f"Keywords loaded: {len(keywords)}")

    print("\nSTEP 3 - Patient access policy")

    if args.benchmark:
        required_profile = {
            "role": "Doctor",
            "specialty": "Infectious Disease",
            "license_status": "Active",
            "hospital": "Hospital-A",
        }
    else:
        required_profile = {
            "role": ask("Required role", "Doctor"),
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

    t0 = time.perf_counter_ns()
    policy_checks = evaluate_policy(doctor_profile, required_profile)

    for key, passed in policy_checks.items():
        print(f"{key}: {'PASS' if passed else 'FAIL'}")

    if not all(policy_checks.values()):
        print("ACCESS DENIED: RBAC/ABAC policy failed.")
        return

    x, y, inner_product = make_policy_and_doctor_vectors(
        required_profile,
        doctor_profile,
    )
    timings["rbac_abac_ms"] = (
        time.perf_counter_ns() - t0
    ) / 1_000_000.0

    if inner_product != 0:
        print("ACCESS DENIED: MK-IPSE access vector failed.")
        return

    print("\nSTEP 4 - Distributed MK-IPSE")
    t0 = time.perf_counter_ns()

    authorization = authorize_keygen(doctor_id, patient_reference)

    print(
        "DKC threshold authorization:",
        "PASS" if authorization["approved"] else "FAIL",
    )

    if not authorization["approved"]:
        print("ACCESS DENIED.")
        return

    timings["dkc_authorization_ms"] = (
        time.perf_counter_ns() - t0
    ) / 1_000_000.0

    t0 = time.perf_counter_ns()

    setup_state = distributed_setup()

    timings["distributed_setup_ms"] = (
        time.perf_counter_ns() - t0
    ) / 1_000_000.0

    print(
        "Distributed Setup:",
        "PASS" if setup_state["vss_pass"] else "FAIL",
    )

    if not setup_state["vss_pass"]:
        return

    t0 = time.perf_counter_ns()

    keygen_state = distributed_keygen(
        setup_state,
        doctor_profile,
    )

    timings["distributed_keygen_ms"] = (
        time.perf_counter_ns() - t0
    ) / 1_000_000.0

    keygen_pass = (
        keygen_state["beta_inverse_check"]
        and keygen_state["mpc_vss_pass"]
    )

    print(
        "Distributed KeyGen:",
        "PASS" if keygen_pass else "FAIL",
    )

    if not keygen_pass:
        return

    enc_start = time.perf_counter_ns()

    ciphertext_index = mkipse_encrypt_index(
        setup_state,
        keywords,
        x,
        patient_reference,
    )

    enc_end = time.perf_counter_ns()

    timings["mkipse_enc_ms"] = (
        enc_end - enc_start
    ) / 1_000_000.0

    print("\nIndexed concepts:")
    for keyword in keywords[:10]:
        print(f"  - {keyword}")

    if args.benchmark:
        query_text = "body height"
    else:
        query_text = input(
            "\nEnter keyword(s), comma separated: "
        ).strip()

    query_words = [
        normalize_keyword(item)
        for item in query_text.split(",")
        if normalize_keyword(item)
    ]

    if not query_words:
        print("ERROR: at least one keyword is required.")
        return

    trapdoor_start = time.perf_counter_ns()

    trapdoor = mkipse_trapdoor(
        keygen_state["key"],
        query_words,
        y,
    )

    trapdoor_end = time.perf_counter_ns()

    timings["mkipse_trapdoor_ms"] = (
        trapdoor_end - trapdoor_start
    ) / 1_000_000.0

    search_start = time.perf_counter_ns()

    search_result = mkipse_search(
        ciphertext_index,
        trapdoor,
    )

    search_end = time.perf_counter_ns()

    timings["mkipse_search_ms"] = (
        search_end - search_start
    ) / 1_000_000.0

    print(
        "Encrypted search:",
        "MATCH" if search_result["match"] else "NO MATCH",
    )

    if not search_result["match"]:
        print("\nFINAL RESULT: AUTHORIZED + NO MATCH")
        return
    t0 = time.perf_counter_ns()

    dec_result = mkipse_dec(
        ciphertext_index,
        search_result,
        keygen_state["key"],
    )

    print(
        "MK-IPSE Dec():",
        "PASS" if dec_result["success"] else "FAIL",
    )

    if not dec_result["success"]:
        print("STOP: MK-IPSE correctness check failed.")
        return

    print("\nSTEP 5 - Recover AES-256 DEK after authorization")

    try:
        t0 = time.perf_counter_ns()

        dek_result = recover_threshold_aes_key(
            doctor_id,
            patient_reference,
        )

        timings["aes_dek_recovery_ms"] = (
            time.perf_counter_ns() - t0
        ) / 1_000_000.0
    except Exception as error:
        print("AES DEK RECOVERY FAILED:")
        print(error)
        return

    print("AES DEK fingerprint: PASS")
    print("Shares used:")
    for node in dek_result["selected_nodes"]:
        print(f"  - {node}")

    aes_key = dek_result["key"]

    print("\nSTEP 6 - Decrypt AES-GCM EMR")

    if args.benchmark:
        encrypted_filename = "patient_1e07ac38_encrypted.json"
    else:
        encrypted_filename = input(
            "Encrypted EMR filename (from Data/Encrypted): "
        ).strip()

    if not encrypted_filename:
        print("ERROR: encrypted EMR filename is required.")
        aes_key = None
        return

    encrypted_path = ENCRYPTED_DIR / encrypted_filename

    if not encrypted_path.exists():
        print("ERROR: encrypted EMR not found:")
        print(encrypted_path)

        available = sorted(ENCRYPTED_DIR.glob("*.json"))

        if available:
            print("\nAvailable encrypted files:")
            for item in available:
                print(f"  - {item.name}")

        aes_key = None
        return

    try:
        t0 = time.perf_counter_ns()

        decrypted = decrypt_real_emr(
            aes_key,
            encrypted_path,
            patient_reference,
        )

        timings["aes_emr_decryption_ms"] = (
            time.perf_counter_ns() - t0
        ) / 1_000_000.0
    except Exception as error:
        print("EMR DECRYPTION FAILED:")
        print(error)
        aes_key = None
        return

    print("AES-GCM authentication/decryption: PASS")

    print("\nSTEP 7 - SHA-256 integrity verification")

    expected_hash, hash_source = find_expected_hash(
        decrypted["encrypted_document"],
        patient_reference,
    )

    if expected_hash:
        integrity_pass = decrypted["calculated_hash"] == expected_hash

        print(
            "SHA-256 comparison:",
            "PASS" if integrity_pass else "FAIL",
        )
        print(f"Expected hash source: {hash_source}")
    else:
        integrity_pass = None
        print("No parser/original hash was automatically found.")
        print("Calculated decrypted SHA-256:")
        print(decrypted["calculated_hash"])

    patient_safe = safe_patient_name(patient_reference)

    if decrypted["plaintext_json"] is not None:
        output_path = (
            DECRYPTED_DIR
            / f"{patient_safe}_authorized_decrypted_emr.json"
        )
        save_json(output_path, decrypted["plaintext_json"])
    else:
        output_path = (
            DECRYPTED_DIR
            / f"{patient_safe}_authorized_decrypted_emr.bin"
        )
        output_path.write_bytes(decrypted["plaintext_bytes"])

    aes_key = None

    final_pass = (
        search_result["match"]
        and dec_result["success"]
        and dek_result["fingerprint_pass"]
        and (integrity_pass is not False)
    )

    report = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "doctor_id": doctor_id,
        "patient_reference_hash": sha256_hex(
            patient_reference.encode("utf-8")
        ),
        "credential_verification": "PASS",
        "rbac_abac": "PASS",
        "dkg_threshold_authorization": "PASS",
        "distributed_mkipse_setup": "PASS",
        "distributed_mkipse_keygen": "PASS",
        "centralized_mkipse_keygen_used": False,
        "mkipse_search": "MATCH",
        "mkipse_dec": "PASS",
        "aes_dek_threshold_recovery": "PASS",
        "aes_dek_nodes": dek_result["selected_nodes"],
        "aes_gcm_decryption": "PASS",
        "sha256_integrity": (
            "PASS"
            if integrity_pass is True
            else (
                "FAIL"
                if integrity_pass is False
                else "CALCULATED_NO_REFERENCE"
            )
        ),
        "decrypted_output": str(
            output_path.relative_to(PROJECT_ROOT)
        ),
        "final_result": (
            "AUTHORIZED + SEARCH MATCH + EMR DECRYPTED"
            if final_pass
            else "FAIL"
        ),
        "security_note": (
            "AES plaintext key was recovered only in memory and never printed."
        ),
    }

    report_path = (
        OUT_DIR
        / f"{doctor_id}_{patient_safe}_full_access_result.json"
    )

    save_json(report_path, report)

    print("\n====================================================")
    print("FINAL END-TO-END RESULT")
    print("====================================================")
    print("Credentials: PASS")
    print("RBAC / ABAC: PASS")
    print("DKC 3-of-5: PASS")
    print("Distributed MK-IPSE Setup: PASS")
    print("Distributed MK-IPSE KeyGen: PASS")
    print("Centralized MK-IPSE KeyGen used: NO")
    print("Encrypted Search: MATCH")
    print("MK-IPSE Dec(): PASS")
    print("Threshold AES DEK Recovery: PASS")
    print("AES-GCM EMR Decryption: PASS")

    if integrity_pass is True:
        print("SHA-256 Integrity: PASS")
    elif integrity_pass is False:
        print("SHA-256 Integrity: FAIL")
    else:
        print("SHA-256 Integrity: calculated; no reference hash found")

    print("\nFINAL RESULT:")
    print(report["final_result"])

    print("\nDecrypted EMR saved:")
    print(output_path)

    print("\nAudit report saved:")
    print(report_path)
    application_wall_end = time.perf_counter_ns()

    total_wall_ms = (
        application_wall_end - application_wall_start
    ) / 1_000_000.0

    total_compute_ms = sum(timings.values())

    print()
    print("=" * 72)
    print("FULL APPLICATION PERFORMANCE REPORT")
    print("=" * 72)

    print(
        f"Credential Verification      : "
        f"{timings.get('credential_verification_ms', 0):.3f} ms"
    )

    print(
        f"RBAC / ABAC                 : "
        f"{timings.get('rbac_abac_ms', 0):.3f} ms"
    )

    print(
        f"DKC Authorization           : "
        f"{timings.get('dkc_authorization_ms', 0):.3f} ms"
    )

    print(
        f"Distributed Setup           : "
        f"{timings.get('distributed_setup_ms', 0):.3f} ms"
    )

    print(
        f"Distributed KeyGen          : "
        f"{timings.get('distributed_keygen_ms', 0):.3f} ms"
    )

    print("-" * 72)

    print(
        f"MK-IPSE Encryption          : "
        f"{timings.get('mkipse_enc_ms', 0):.3f} ms"
    )

    print(
        f"MK-IPSE Trapdoor            : "
        f"{timings.get('mkipse_trapdoor_ms', 0):.3f} ms"
    )

    print(
        f"MK-IPSE Search              : "
        f"{timings.get('mkipse_search_ms', 0):.3f} ms"
    )

    print(
        f"MK-IPSE Dec                 : "
        f"{timings.get('mkipse_dec_ms', 0):.3f} ms"
    )

    print("-" * 72)

    print(
        f"Threshold AES DEK Recovery  : "
        f"{timings.get('aes_dek_recovery_ms', 0):.3f} ms"
    )

    print(
        f"AES-GCM EMR Decryption      : "
        f"{timings.get('aes_emr_decryption_ms', 0):.3f} ms"
    )

    print("=" * 72)

    print(
        f"TOTAL COMPUTATION TIME      : "
        f"{total_compute_ms:.3f} ms"
    )

    print(
        f"TOTAL WALL-CLOCK TIME       : "
        f"{total_wall_ms:.3f} ms"
    )

    print("=" * 72)

if __name__ == "__main__":
    main()
