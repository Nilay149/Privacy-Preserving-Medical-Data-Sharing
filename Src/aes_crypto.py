#!/usr/bin/env python3
import base64
import hashlib
import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    print("\nERROR: Install the required package first:")
    print("pip install cryptography")
    raise SystemExit(1)

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent if SCRIPT_DIR.name.lower() == "src" else SCRIPT_DIR
DATA_DIR = PROJECT_ROOT / "Data"

FOLDERS = {
    "normalized": DATA_DIR / "Normalized",
    "hashes": DATA_DIR / "Hashes",
    "keys": DATA_DIR / "Keys",
    "encrypted": DATA_DIR / "Encrypted",
    "decrypted": DATA_DIR / "Decrypted",
    "logs": PROJECT_ROOT / "Logs",
}

for folder in FOLDERS.values():
    folder.mkdir(parents=True, exist_ok=True)

LOG_FILE = FOLDERS["logs"] / "aes_crypto.log"
logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)
logger = logging.getLogger(__name__)


def canonical_json(data):
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_json(path):
    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def save_json(path, data):
    with path.open("w", encoding="utf-8") as file:
        json.dump(data, file, indent=2, ensure_ascii=False)


def b64e(value):
    return base64.b64encode(value).decode("utf-8")


def get_patient_id(normalized):
    return normalized.get("patient", {}).get("patient_id")



# ============================================================
# REUSABLE / BATCH PROCESSING API
# ============================================================

def process_normalized_file(input_path, overwrite=False, verbose=True):
    """
    Encrypt one normalized EMR using the same AES-256-GCM logic as main().

    Returns paths, verification results, and timing for scalable experiments.
    """
    import time

    started = time.perf_counter()
    input_path = Path(input_path)

    if not input_path.exists():
        raise FileNotFoundError(f"Normalized EMR not found: {input_path}")

    normalized = load_json(input_path)
    patient_id = get_patient_id(normalized)

    if not patient_id:
        raise ValueError("Normalized EMR does not contain patient.patient_id.")

    short_id = patient_id[:8]

    key_path = FOLDERS["keys"] / f"patient_{short_id}_aes256.key"
    encrypted_path = FOLDERS["encrypted"] / f"patient_{short_id}_encrypted.json"
    decrypted_path = FOLDERS["decrypted"] / f"patient_{short_id}_decrypted.json"

    if (
        not overwrite
        and key_path.exists()
        and encrypted_path.exists()
        and decrypted_path.exists()
    ):
        encrypted_document = load_json(encrypted_path)
        elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
        return {
            "status": "SKIPPED",
            "patient_id": patient_id,
            "short_patient_id": short_id,
            "key_path": str(key_path),
            "encrypted_path": str(encrypted_path),
            "decrypted_path": str(decrypted_path),
            "original_hash": encrypted_document.get("original_canonical_sha256"),
            "roundtrip_pass": True,
            "parser_hash_pass": None,
            "processing_time_ms": elapsed_ms,
        }

    original_canonical = canonical_json(normalized)
    original_hash = sha256_text(original_canonical)

    parser_hash_path = (
        FOLDERS["hashes"] / f"patient_{short_id}_sha256.txt"
    )

    parser_hash = (
        parser_hash_path.read_text(encoding="utf-8").strip()
        if parser_hash_path.exists()
        else None
    )

    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    aad = patient_id.encode("utf-8")

    aesgcm = AESGCM(key)

    ciphertext = aesgcm.encrypt(
        nonce,
        original_canonical.encode("utf-8"),
        aad,
    )

    key_path.write_bytes(key)

    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass

    encrypted_document = {
        "format_version": "1.0",
        "algorithm": "AES-256-GCM",
        "patient_reference": patient_id,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "nonce_base64": b64e(nonce),
        "aad_base64": b64e(aad),
        "ciphertext_base64": b64e(ciphertext),
        "original_canonical_sha256": original_hash,
        "note": (
            "The AES key is stored separately only for local prototype "
            "testing. Threshold protection is applied by "
            "aes_key_protection.py."
        ),
    }

    save_json(encrypted_path, encrypted_document)

    decrypted_bytes = aesgcm.decrypt(
        nonce,
        ciphertext,
        aad,
    )

    decrypted = json.loads(decrypted_bytes.decode("utf-8"))
    save_json(decrypted_path, decrypted)

    decrypted_hash = sha256_text(canonical_json(decrypted))

    roundtrip_pass = original_hash == decrypted_hash
    parser_hash_pass = (
        parser_hash == original_hash
        if parser_hash is not None
        else None
    )

    status = (
        "PASS"
        if roundtrip_pass and parser_hash_pass is not False
        else "FAIL"
    )

    elapsed_ms = round((time.perf_counter() - started) * 1000, 3)

    result = {
        "status": status,
        "patient_id": patient_id,
        "short_patient_id": short_id,
        "key_path": str(key_path),
        "encrypted_path": str(encrypted_path),
        "decrypted_path": str(decrypted_path),
        "original_hash": original_hash,
        "decrypted_hash": decrypted_hash,
        "roundtrip_pass": roundtrip_pass,
        "parser_hash_pass": parser_hash_pass,
        "processing_time_ms": elapsed_ms,
    }

    if verbose:
        print(
            f"AES {status} | patient={patient_id} | "
            f"{elapsed_ms} ms"
        )

    logger.info(
        "batch AES | patient=%s | status=%s | roundtrip=%s | parser_hash=%s",
        patient_id,
        status,
        roundtrip_pass,
        parser_hash_pass,
    )

    return result


def main():
    print("\n========================================")
    print("AES-256-GCM EMR ENCRYPTION / DECRYPTION")
    print("========================================")

    filename = input(
        "\nEnter normalized EMR filename "
        "(example: patient_05016305_normalized.json): "
    ).strip()

    if not filename.lower().endswith(".json"):
        filename += ".json"

    input_path = FOLDERS["normalized"] / filename

    if not input_path.exists():
        print("\nERROR: Normalized EMR file not found.")
        print("Expected location:")
        print(input_path)
        print("\nAvailable normalized files:")
        files = sorted(FOLDERS["normalized"].glob("*.json"))
        if files:
            for file in files:
                print(f"  {file.name}")
        else:
            print("  No normalized JSON files found.")
        return

    try:
        normalized = load_json(input_path)
        patient_id = get_patient_id(normalized)
        short_id = patient_id[:8] if patient_id else "unknown"

        original_canonical = canonical_json(normalized)
        original_hash = sha256_text(original_canonical)

        parser_hash_path = (
            FOLDERS["hashes"] / f"patient_{short_id}_sha256.txt"
        )
        parser_hash = None
        if parser_hash_path.exists():
            parser_hash = parser_hash_path.read_text(
                encoding="utf-8"
            ).strip()

        # AES-256 key = 32 bytes
        key = AESGCM.generate_key(bit_length=256)

        # GCM recommended nonce length = 12 bytes / 96 bits
        nonce = os.urandom(12)

        # Bind the encrypted record to its patient reference using AAD
        aad = (
            patient_id.encode("utf-8")
            if patient_id
            else b"unknown-patient"
        )

        aesgcm = AESGCM(key)
        ciphertext = aesgcm.encrypt(
            nonce,
            original_canonical.encode("utf-8"),
            aad,
        )

        # Save plaintext key only for LOCAL PROTOTYPE TESTING
        key_path = (
            FOLDERS["keys"] / f"patient_{short_id}_aes256.key"
        )
        with key_path.open("wb") as file:
            file.write(key)

        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass

        encrypted_path = (
            FOLDERS["encrypted"]
            / f"patient_{short_id}_encrypted.json"
        )

        encrypted_document = {
            "format_version": "1.0",
            "algorithm": "AES-256-GCM",
            "patient_reference": patient_id,
            "created_at_utc": datetime.now(
                timezone.utc
            ).isoformat(),
            "nonce_base64": b64e(nonce),
            "aad_base64": b64e(aad),
            "ciphertext_base64": b64e(ciphertext),
            "original_canonical_sha256": original_hash,
            "note": (
                "The AES key is stored separately only for "
                "local prototype testing. In the final design "
                "it must be protected by the authorization/"
                "MK-IPSE/DKG workflow."
            ),
        }
        save_json(encrypted_path, encrypted_document)

        # Immediate decryption test
        decrypted_bytes = aesgcm.decrypt(
            nonce,
            ciphertext,
            aad,
        )
        decrypted = json.loads(
            decrypted_bytes.decode("utf-8")
        )

        decrypted_path = (
            FOLDERS["decrypted"]
            / f"patient_{short_id}_decrypted.json"
        )
        save_json(decrypted_path, decrypted)

        decrypted_hash = sha256_text(
            canonical_json(decrypted)
        )

        roundtrip_pass = original_hash == decrypted_hash
        parser_hash_pass = (
            parser_hash == original_hash
            if parser_hash is not None
            else None
        )

        print("\n========================================")
        print("ENCRYPTION COMPLETED")
        print("========================================")
        print(f"Patient ID: {patient_id}")
        print("Algorithm: AES-256-GCM")
        print(f"Key size: {len(key) * 8} bits")
        print(f"Nonce size: {len(nonce) * 8} bits")

        print("\nOriginal SHA-256:")
        print(original_hash)

        print("\nDecrypted SHA-256:")
        print(decrypted_hash)

        print("\n----------------------------------------")
        print(
            "Encryption / Decryption Verification:",
            "PASS" if roundtrip_pass else "FAIL",
        )

        if parser_hash is None:
            print(
                "Parser Hash Verification: "
                "SKIPPED (hash file not found)"
            )
        else:
            print(
                "Parser Hash Verification:",
                "PASS" if parser_hash_pass else "FAIL",
            )

        print("----------------------------------------")

        print("\nFiles created:")
        print(f"Key:       {key_path}")
        print(f"Encrypted: {encrypted_path}")
        print(f"Decrypted: {decrypted_path}")
        print(f"Log:       {LOG_FILE}")

        print("\n========================================")
        print(
            "FINAL RESULT:",
            "PASS" if roundtrip_pass else "FAIL"
        )
        print("========================================\n")

        logger.info(
            "AES complete | patient=%s | roundtrip=%s | parser_hash=%s",
            patient_id,
            roundtrip_pass,
            parser_hash_pass,
        )

    except json.JSONDecodeError as error:
        print("\nERROR: Input file is not valid JSON.")
        print(error)
        logger.exception("Invalid JSON.")

    except InvalidTag:
        print("\nSECURITY ERROR: AES-GCM authentication failed.")
        print(
            "The ciphertext, key, nonce, or AAD may have "
            "been modified."
        )
        logger.exception("AES-GCM authentication failure.")

    except Exception as error:
        print("\nERROR during AES processing:")
        print(error)
        logger.exception("AES processing failed.")


if __name__ == "__main__":
    main()
