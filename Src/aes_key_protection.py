#!/usr/bin/env python3
"""
aes_key_protection.py
=====================

Threshold-protected AES-256 data-encryption key (DEK) prototype.

This file:
1. Reads an existing 32-byte AES-256 patient DEK.
2. Splits it into 5 Shamir shares with a 3-of-5 threshold.
3. Encrypts each share with a node-specific AES-256-GCM KEK.
4. Requires the existing 3-of-5 DKC authorization before recovery.
5. Reconstructs the AES key only in memory.
6. Tests 3-share recovery, 2-share rejection, and tampered-share rejection.

IMPORTANT:
This is still a single-machine research prototype. In production, each
hospital's KEK should live in that hospital's own HSM/KMS/secure enclave.
"""

import base64
import hashlib
import json
import logging
import secrets
from datetime import datetime, timezone
from pathlib import Path

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.exceptions import InvalidTag
except ImportError:
    print("\nERROR: Python package 'cryptography' is required.")
    print("Install it with: pip install cryptography")
    raise SystemExit(1)

try:
    from threshold_crypto import NODES, THRESHOLD
except ImportError as error:
    print("\nERROR: Could not import threshold_crypto.py")
    print(error)
    raise SystemExit(1)

try:
    from distributed_mkipse import authorize_keygen
except ImportError as error:
    print("\nERROR: Could not import distributed_mkipse.py")
    print(error)
    raise SystemExit(1)

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent if SCRIPT_DIR.name.lower() == "src" else SCRIPT_DIR

DATA_DIR = PROJECT_ROOT / "Data"
KEYS_DIR = DATA_DIR / "Keys"
WRAPPED_DIR = DATA_DIR / "WrappedKeys"
SHARES_DIR = DATA_DIR / "KeyShares"
NODE_KEYSTORE_DIR = DATA_DIR / "NodeKeyStore"
LOGS_DIR = PROJECT_ROOT / "Logs"

for directory in (KEYS_DIR, WRAPPED_DIR, SHARES_DIR, NODE_KEYSTORE_DIR, LOGS_DIR):
    directory.mkdir(parents=True, exist_ok=True)

logging.basicConfig(
    filename=LOGS_DIR / "aes_key_protection.log",
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)
logger = logging.getLogger(__name__)

TOTAL_NODES = len(NODES)
if TOTAL_NODES != 5 or THRESHOLD != 3:
    raise RuntimeError("This prototype expects 5 nodes with a 3-of-5 threshold.")

FIELD_PRIME = (1 << 521) - 1
KEY_LENGTH = 32
NONCE_LENGTH = 12


def mod(value):
    return value % FIELD_PRIME


def mod_inverse(value):
    value = mod(value)
    if value == 0:
        raise ValueError("Cannot invert zero.")
    return pow(value, FIELD_PRIME - 2, FIELD_PRIME)


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def b64e(data):
    return base64.b64encode(data).decode("ascii")


def b64d(text):
    return base64.b64decode(text.encode("ascii"))


def save_json(path, data):
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def load_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def safe_patient_name(patient_reference):
    return hashlib.sha256(patient_reference.encode("utf-8")).hexdigest()[:12]


def normalize_aes_key_file(path):
    raw = path.read_bytes()
    if len(raw) == KEY_LENGTH:
        return raw

    text = raw.decode("utf-8", errors="ignore").strip()

    if len(text) == 64:
        try:
            decoded = bytes.fromhex(text)
            if len(decoded) == KEY_LENGTH:
                return decoded
        except ValueError:
            pass

    try:
        decoded = base64.b64decode(text, validate=True)
        if len(decoded) == KEY_LENGTH:
            return decoded
    except Exception:
        pass

    raise ValueError(
        f"Unsupported AES key format in {path.name}. "
        "Expected raw 32 bytes, 64 hex characters, or base64 for 32 bytes."
    )


def evaluate_polynomial(coefficients, x):
    result = 0
    x_power = 1
    for coefficient in coefficients:
        result = mod(result + coefficient * x_power)
        x_power = mod(x_power * x)
    return result


def shamir_split_secret(secret_integer, total_nodes=TOTAL_NODES, threshold=THRESHOLD):
    coefficients = [secret_integer] + [
        secrets.randbelow(FIELD_PRIME) for _ in range(threshold - 1)
    ]
    return {
        node_id: evaluate_polynomial(coefficients, node_id)
        for node_id in range(1, total_nodes + 1)
    }


def lagrange_reconstruct(shares, threshold=THRESHOLD):
    if len(shares) < threshold:
        raise ValueError(f"Insufficient shares: need {threshold}, got {len(shares)}.")

    selected = dict(list(shares.items())[:threshold])
    secret = 0

    for x_i, y_i in selected.items():
        numerator = 1
        denominator = 1

        for x_j in selected:
            if x_i == x_j:
                continue
            numerator = mod(numerator * (-x_j))
            denominator = mod(denominator * (x_i - x_j))

        coefficient = mod(numerator * mod_inverse(denominator))
        secret = mod(secret + y_i * coefficient)

    return secret


def node_directory(base, node_name):
    directory = base / node_name
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def get_or_create_node_kek(node_name):
    directory = node_directory(NODE_KEYSTORE_DIR, node_name)
    key_path = directory / "node_kek_aes256.bin"

    if key_path.exists():
        key = key_path.read_bytes()
        if len(key) != KEY_LENGTH:
            raise ValueError(f"Invalid node KEK length for {node_name}.")
        return key

    key = AESGCM.generate_key(bit_length=256)
    key_path.write_bytes(key)
    logger.info("Created prototype node KEK node=%s", node_name)
    return key


def share_aad(patient_reference, node_id, node_name):
    return (
        f"patient={patient_reference}|node_id={node_id}|node={node_name}|"
        f"purpose=AES_DEK_SHARE|version=1"
    ).encode("utf-8")


def encrypt_share(patient_reference, node_id, node_name, share_value):
    kek = get_or_create_node_kek(node_name)
    nonce = secrets.token_bytes(NONCE_LENGTH)
    aad = share_aad(patient_reference, node_id, node_name)

    payload = json.dumps(
        {"node_id": node_id, "share": str(share_value)},
        separators=(",", ":"),
    ).encode("utf-8")

    ciphertext = AESGCM(kek).encrypt(nonce, payload, aad)

    return {
        "version": 1,
        "patient_reference_hash": sha256_hex(patient_reference.encode("utf-8")),
        "node_id": node_id,
        "node_name": node_name,
        "nonce_b64": b64e(nonce),
        "ciphertext_b64": b64e(ciphertext),
        "aad_sha256": sha256_hex(aad),
    }


def decrypt_share(patient_reference, package):
    node_id = int(package["node_id"])
    node_name = package["node_name"]
    kek = get_or_create_node_kek(node_name)
    aad = share_aad(patient_reference, node_id, node_name)

    plaintext = AESGCM(kek).decrypt(
        b64d(package["nonce_b64"]),
        b64d(package["ciphertext_b64"]),
        aad,
    )

    payload = json.loads(plaintext.decode("utf-8"))
    if int(payload["node_id"]) != node_id:
        raise ValueError("Node ID mismatch after share decryption.")

    return int(payload["share"])



# ============================================================
# REUSABLE / BATCH KEY-PROTECTION API
# ============================================================

def protect_key_for_patient(
    key_path,
    patient_reference,
    validate=True,
    overwrite=False,
    verbose=True,
):
    """
    Protect one existing AES-256 DEK with the same 5-node / 3-of-5
    Shamir + encrypted-share logic used by the interactive prototype.

    This function does NOT perform doctor authorization. It prepares the
    threshold-protected DEK. Authorization is required later when recovering
    the DEK during the distributed access flow.
    """
    import time

    started = time.perf_counter()
    key_path = Path(key_path)

    if not key_path.exists():
        raise FileNotFoundError(f"AES key not found: {key_path}")

    aes_key = normalize_aes_key_file(key_path)
    patient_safe = safe_patient_name(patient_reference)
    metadata_path = WRAPPED_DIR / f"{patient_safe}_aes_dek_metadata.json"

    if not overwrite and metadata_path.exists():
        existing = load_json(metadata_path)
        elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
        return {
            "status": "SKIPPED",
            "patient_reference": patient_reference,
            "metadata_path": str(metadata_path),
            "processing_time_ms": elapsed_ms,
            "validation_tests": existing.get("validation_tests", {}),
        }

    fingerprint = sha256_hex(aes_key)
    secret_integer = int.from_bytes(aes_key, "big")
    shares = shamir_split_secret(secret_integer)

    share_files = []

    for node_id, node_name in NODES.items():
        package = encrypt_share(
            patient_reference,
            node_id,
            node_name,
            shares[node_id],
        )

        directory = node_directory(
            SHARES_DIR,
            node_name,
        )

        share_path = (
            directory
            / f"{patient_safe}_aes_dek_share.json"
        )

        save_json(share_path, package)

        share_files.append(
            {
                "node_id": node_id,
                "node_name": node_name,
                "relative_path": str(
                    share_path.relative_to(PROJECT_ROOT)
                ),
            }
        )

    metadata = {
        "version": 1,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "patient_reference_hash": sha256_hex(
            patient_reference.encode("utf-8")
        ),
        "aes_algorithm": "AES-256-GCM",
        "dek_length_bits": 256,
        "threshold": THRESHOLD,
        "total_nodes": TOTAL_NODES,
        "dek_sha256_fingerprint": fingerprint,
        "shares": share_files,
        "plaintext_key_file": key_path.name,
        "plaintext_key_removed": False,
    }

    recovery_pass = None
    two_share_pass = None
    tamper_pass = None

    if validate:
        recovered_shares = {}

        for node_id in (1, 2, 3):
            node_name = NODES[node_id]

            package_path = (
                node_directory(SHARES_DIR, node_name)
                / f"{patient_safe}_aes_dek_share.json"
            )

            recovered_shares[node_id] = decrypt_share(
                patient_reference,
                load_json(package_path),
            )

        recovered_integer = lagrange_reconstruct(
            recovered_shares
        )

        recovered_key = recovered_integer.to_bytes(
            KEY_LENGTH,
            "big",
        )

        recovery_pass = recovered_key == aes_key

        try:
            lagrange_reconstruct(
                {
                    1: recovered_shares[1],
                    2: recovered_shares[2],
                }
            )
            two_share_pass = False
        except ValueError:
            two_share_pass = True

        test_path = (
            node_directory(SHARES_DIR, NODES[1])
            / f"{patient_safe}_aes_dek_share.json"
        )

        original_package = load_json(test_path)
        tampered_package = dict(original_package)

        tampered_bytes = bytearray(
            b64d(tampered_package["ciphertext_b64"])
        )

        tampered_bytes[0] ^= 0x01

        tampered_package["ciphertext_b64"] = b64e(
            bytes(tampered_bytes)
        )

        try:
            decrypt_share(
                patient_reference,
                tampered_package,
            )
            tamper_pass = False
        except InvalidTag:
            tamper_pass = True

        metadata["validation_tests"] = {
            "three_of_five_recovery": (
                "PASS" if recovery_pass else "FAIL"
            ),
            "two_of_five_rejected": (
                "PASS" if two_share_pass else "FAIL"
            ),
            "tampered_share_rejected": (
                "PASS" if tamper_pass else "FAIL"
            ),
        }

        final_pass = (
            recovery_pass
            and two_share_pass
            and tamper_pass
        )
    else:
        metadata["validation_tests"] = {}
        final_pass = True

    metadata["final_validation"] = (
        "PASS" if final_pass else "FAIL"
    )

    save_json(metadata_path, metadata)

    elapsed_ms = round(
        (time.perf_counter() - started) * 1000,
        3,
    )

    result = {
        "status": "PASS" if final_pass else "FAIL",
        "patient_reference": patient_reference,
        "metadata_path": str(metadata_path),
        "share_count": len(share_files),
        "threshold": THRESHOLD,
        "validation_tests": metadata["validation_tests"],
        "processing_time_ms": elapsed_ms,
    }

    if verbose:
        print(
            f"DEK {result['status']} | "
            f"patient={patient_reference} | "
            f"{elapsed_ms} ms"
        )

    return result


def protect_key():
    print("\n====================================================")
    print("PROTECT AES-256 DATA-ENCRYPTION KEY")
    print("5 encrypted shares | threshold 3-of-5")
    print("====================================================")

    filename = input(
        "\nAES key filename (example: patient_1402cab0_aes256.key): "
    ).strip()

    if not filename:
        print("ERROR: key filename is required.")
        return

    key_path = KEYS_DIR / filename

    if not key_path.exists():
        print("\nERROR: AES key file not found:")
        print(key_path)
        available = sorted(KEYS_DIR.glob("*"))
        if available:
            print("\nAvailable files:")
            for item in available:
                if item.is_file():
                    print(f"  - {item.name}")
        return

    patient_reference = input("Patient reference [1402cab0]: ").strip() or "1402cab0"

    aes_key = normalize_aes_key_file(key_path)
    fingerprint = sha256_hex(aes_key)
    secret_integer = int.from_bytes(aes_key, "big")
    shares = shamir_split_secret(secret_integer)
    patient_safe = safe_patient_name(patient_reference)

    share_files = []

    print("\nCreating encrypted hospital shares...")

    for node_id, node_name in NODES.items():
        package = encrypt_share(
            patient_reference,
            node_id,
            node_name,
            shares[node_id],
        )

        directory = node_directory(SHARES_DIR, node_name)
        share_path = directory / f"{patient_safe}_aes_dek_share.json"
        save_json(share_path, package)

        share_files.append(
            {
                "node_id": node_id,
                "node_name": node_name,
                "relative_path": str(share_path.relative_to(PROJECT_ROOT)),
            }
        )

        print(f"{node_name}: encrypted share saved")

    metadata = {
        "version": 1,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "patient_reference_hash": sha256_hex(patient_reference.encode("utf-8")),
        "aes_algorithm": "AES-256-GCM",
        "dek_length_bits": 256,
        "threshold": THRESHOLD,
        "total_nodes": TOTAL_NODES,
        "dek_sha256_fingerprint": fingerprint,
        "shares": share_files,
        "plaintext_key_file": key_path.name,
        "plaintext_key_removed": False,
    }

    metadata_path = WRAPPED_DIR / f"{patient_safe}_aes_dek_metadata.json"
    save_json(metadata_path, metadata)

    print("\nSTEP 1 - 3-of-5 reconstruction test")

    recovered_shares = {}

    for node_id in (1, 2, 3):
        node_name = NODES[node_id]
        package_path = (
            node_directory(SHARES_DIR, node_name)
            / f"{patient_safe}_aes_dek_share.json"
        )
        recovered_shares[node_id] = decrypt_share(
            patient_reference,
            load_json(package_path),
        )

    recovered_integer = lagrange_reconstruct(recovered_shares)
    recovered_key = recovered_integer.to_bytes(KEY_LENGTH, "big")
    recovery_pass = recovered_key == aes_key

    print("3-share AES key recovery:", "PASS" if recovery_pass else "FAIL")

    print("\nSTEP 2 - 2-of-5 rejection test")

    two_share_pass = False
    try:
        lagrange_reconstruct({1: recovered_shares[1], 2: recovered_shares[2]})
    except ValueError:
        two_share_pass = True

    print("2-share recovery rejected:", "PASS" if two_share_pass else "FAIL")

    print("\nSTEP 3 - Encrypted-share tamper test")

    test_path = (
        node_directory(SHARES_DIR, NODES[1])
        / f"{patient_safe}_aes_dek_share.json"
    )
    original_package = load_json(test_path)
    tampered_package = dict(original_package)

    tampered_bytes = bytearray(
        b64d(tampered_package["ciphertext_b64"])
    )
    tampered_bytes[0] ^= 0x01
    tampered_package["ciphertext_b64"] = b64e(bytes(tampered_bytes))

    tamper_pass = False
    try:
        decrypt_share(patient_reference, tampered_package)
    except InvalidTag:
        tamper_pass = True

    print(
        "Tampered encrypted share rejected:",
        "PASS" if tamper_pass else "FAIL",
    )

    final_pass = recovery_pass and two_share_pass and tamper_pass

    metadata["validation_tests"] = {
        "three_of_five_recovery": "PASS" if recovery_pass else "FAIL",
        "two_of_five_rejected": "PASS" if two_share_pass else "FAIL",
        "tampered_share_rejected": "PASS" if tamper_pass else "FAIL",
    }
    metadata["final_validation"] = "PASS" if final_pass else "FAIL"
    save_json(metadata_path, metadata)

    print("\n====================================================")
    print("KEY PROTECTION RESULT")
    print("====================================================")
    print("FINAL RESULT:", "PASS" if final_pass else "FAIL")
    print("\nMetadata saved:")
    print(metadata_path)

    if final_pass:
        print("\nIMPORTANT:")
        print("The original plaintext AES key was NOT deleted automatically.")
        print(
            "After verifying recovery on a second run, archive/delete the "
            "plaintext prototype key manually."
        )


def recover_key():
    print("\n====================================================")
    print("AUTHORIZED AES-256 KEY RECOVERY")
    print("3-of-5 DKC gate -> encrypted shares -> memory only")
    print("====================================================")

    patient_reference = input("\nPatient reference [1402cab0]: ").strip() or "1402cab0"
    doctor_id = input("Doctor ID [D001]: ").strip() or "D001"
    patient_safe = safe_patient_name(patient_reference)

    metadata_path = WRAPPED_DIR / f"{patient_safe}_aes_dek_metadata.json"

    if not metadata_path.exists():
        print("\nERROR: metadata not found:")
        print(metadata_path)
        print("Run option 1 first.")
        return

    metadata = load_json(metadata_path)

    print("\nSTEP 1 - DKC threshold authorization")
    authorization = authorize_keygen(doctor_id, patient_reference)

    print(
        "Threshold authorization:",
        "PASS" if authorization["approved"] else "FAIL",
    )

    if authorization.get("selected_nodes"):
        print("Approving nodes:")
        for node in authorization["selected_nodes"]:
            print(f"  - {node}")

    if not authorization["approved"]:
        print("\nKEY RECOVERY DENIED.")
        return

    print("\nSTEP 2 - Decrypt 3 hospital shares")

    decrypted_shares = {}

    for node_id in (1, 2, 3):
        node_name = NODES[node_id]
        share_path = (
            node_directory(SHARES_DIR, node_name)
            / f"{patient_safe}_aes_dek_share.json"
        )

        if not share_path.exists():
            print(f"ERROR: missing share for {node_name}")
            return

        try:
            decrypted_shares[node_id] = decrypt_share(
                patient_reference,
                load_json(share_path),
            )
        except InvalidTag:
            print(f"ERROR: AES-GCM authentication failed for {node_name} share.")
            return

        print(f"{node_name}: share authenticated")

    print("\nSTEP 3 - Reconstruct AES DEK in memory")

    recovered_integer = lagrange_reconstruct(decrypted_shares)
    recovered_key = recovered_integer.to_bytes(KEY_LENGTH, "big")
    recovered_fingerprint = sha256_hex(recovered_key)

    fingerprint_pass = (
        recovered_fingerprint == metadata["dek_sha256_fingerprint"]
    )

    print(
        "AES DEK fingerprint verification:",
        "PASS" if fingerprint_pass else "FAIL",
    )

    if not fingerprint_pass:
        print("\nKEY RECOVERY FAILED.")
        return

    print("\nAUTHORIZED KEY RECOVERY: PASS")
    print("Recovered AES key length: 256 bits")
    print("Recovered key kept in memory only.")
    print("Plaintext key value intentionally not printed.")

    recovered_key = None


def main():
    print("\n====================================================")
    print("AES DATA-KEY PROTECTION PROTOTYPE")
    print("====================================================")
    print("1. Protect existing AES-256 patient key")
    print("2. Recover AES key after 3-of-5 authorization")

    choice = input("\nChoose option [1]: ").strip() or "1"

    if choice == "1":
        protect_key()
    elif choice == "2":
        recover_key()
    else:
        print("Invalid option.")


if __name__ == "__main__":
    main()