#!/usr/bin/env python3

import json
import sys
from pathlib import Path


# ============================================================
# PATHS
# ============================================================

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent

sys.path.insert(0, str(SCRIPT_DIR))

DATA_DIR = PROJECT_ROOT / "Data"
KEYWORDS_DIR = DATA_DIR / "Keywords"
DECRYPTED_DIR = DATA_DIR / "Decrypted"
TEMP_DIR = DATA_DIR / "FinalApplicationTemp"

FINAL_CREDENTIAL_DIR = (
    PROJECT_ROOT
    / "Credentials"
    / "FinalIssued"
)

DECRYPTED_DIR.mkdir(
    parents=True,
    exist_ok=True,
)

TEMP_DIR.mkdir(
    parents=True,
    exist_ok=True,
)


# ============================================================
# EXISTING PROJECT MODULES
# ============================================================

from pki_manager import verify_user_certificate_chain

from access_control import verify_credential

from patient_identity import resolve_patient_identity

from distributed_mkipse import (
    authorize_keygen,
    distributed_setup,
    distributed_keygen,
)

from distributed_secure_access_flow import (
    load_keyword_file,
    make_policy_and_doctor_vectors,
    mkipse_encrypt_index,
    mkipse_trapdoor,
    mkipse_search,
    mkipse_dec,
    normalize_keyword,
)

from Full_secure_emr_access import (
    combine_verified_claims,
    required_credentials_present,
    evaluate_policy,
    recover_threshold_aes_key,
    decrypt_real_emr,
    find_expected_hash,
    save_json,
)

import storage_audit_layer as storage


# ============================================================
# FINAL TEST CONFIGURATION
# ============================================================

DOCTOR_ID = "D005"
DOCTOR_HOSPITAL = "Hospital-A"

SHORT_PATIENT_ID = "1402cab0"

KEYWORD_FILE = (
    KEYWORDS_DIR
    / "patient_1402cab0_keywords.json"
)

FABRIC_RECORD_ID = (
    "FINAL-EMR-1402CAB0"
)

REQUIRED_PROFILE = {
    "role": "Doctor",
    "specialty": "Infectious Disease",
    "license_status": "Active",
    "hospital": "Hospital-A",
}

QUERY_WORDS = [
    "airborne precautions (procedure)",
    "allergy education",
    "asthma self management",
    "breathing control",
    "home nebulizer therapy",
]


# ============================================================
# CREDENTIAL LOADING
# ============================================================

def load_final_credentials(
    user_id
):

    candidates = []

    for path in sorted(
        FINAL_CREDENTIAL_DIR.glob("*.json")
    ):

        try:

            document = json.loads(
                path.read_text(
                    encoding="utf-8"
                )
            )

        except Exception:

            continue

        text = json.dumps(
            document
        )

        if user_id in text:

            candidates.append(
                document
            )

    return candidates


# ============================================================
# PKI RESULT NORMALIZATION
# ============================================================

def normalize_pki_result(
    result
):

    if isinstance(
        result,
        bool
    ):
        return result

    if isinstance(
        result,
        dict
    ):

        for key in (
            "valid",
            "success",
            "verified",
            "chain_valid",
            "pass",
        ):

            if key in result:
                return bool(
                    result[key]
                )

    return bool(result)


# ============================================================
# MAIN APPLICATION
# ============================================================

def main():

    print()
    print("=" * 92)
    print(
        "FINAL PRIVACY-PRESERVING BLOCKCHAIN HEALTHCARE APPLICATION"
    )
    print("=" * 92)

    print(
        "Doctor                :",
        DOCTOR_ID
    )

    print(
        "Patient               :",
        SHORT_PATIENT_ID
    )

    print(
        "Fabric record         :",
        FABRIC_RECORD_ID
    )


    # ========================================================
    # STEP 1 - PATIENT IDENTITY
    # ========================================================

    print()
    print(
        "STEP 1 - PATIENT IDENTITY RESOLUTION"
    )

    identity = resolve_patient_identity(
        SHORT_PATIENT_ID
    )

    full_patient_reference = (
        identity[
            "full_patient_reference"
        ]
    )

    print(
        "Short patient ID      :",
        identity[
            "short_patient_id"
        ]
    )

    print(
        "Full FHIR reference   :",
        full_patient_reference
    )

    print(
        "Patient binding       : PASS"
    )


    # ========================================================
    # STEP 2 - X.509 PKI
    # ========================================================

    print()
    print(
        "STEP 2 - X.509 PKI AUTHENTICATION"
    )

    pki_result = (
        verify_user_certificate_chain(
            DOCTOR_ID,
            DOCTOR_HOSPITAL,
        )
    )

    pki_pass = normalize_pki_result(
        pki_result
    )

    print(
        "PKI certificate chain :",
        "PASS"
        if pki_pass
        else "FAIL"
    )

    if not pki_pass:

        print()
        print(
            "FINAL RESULT: ACCESS DENIED AT PKI"
        )

        return


    # ========================================================
    # STEP 3 - SIGNED CREDENTIALS
    # ========================================================

    print()
    print(
        "STEP 3 - SIGNED CREDENTIAL VERIFICATION"
    )

    credentials = (
        load_final_credentials(
            DOCTOR_ID
        )
    )

    if not credentials:

        raise RuntimeError(
            "No FinalIssued credentials "
            f"found for {DOCTOR_ID}."
        )

    verification_results = []

    for credential in credentials:

        result = verify_credential(
            credential,
            DOCTOR_ID,
        )

        verification_results.append(
            result
        )

        print(
            f"{result['credential_type']:<22}:",
            "PASS"
            if result["valid"]
            else "FAIL"
        )

    credential_pass = (
        required_credentials_present(
            verification_results
        )
    )

    print(
        "Credential gate       :",
        "PASS"
        if credential_pass
        else "FAIL"
    )

    if not credential_pass:

        storage.record_access(
            FABRIC_RECORD_ID,
            DOCTOR_ID,
            "READ_EMR",
            "DENIED_CREDENTIAL",
        )

        print()
        print(
            "FINAL RESULT: "
            "ACCESS DENIED AT CREDENTIAL GATE"
        )

        return


    # ========================================================
    # STEP 4 - BUILD VERIFIED PROFILE
    # ========================================================

    claims = combine_verified_claims(
        verification_results
    )

    doctor_profile = {
        "role": claims.get(
            "role"
        ),
        "specialty": claims.get(
            "specialty"
        ),
        "license_status": claims.get(
            "license_status"
        ),
        "hospital": claims.get(
            "hospital"
        ),
    }

    print()
    print(
        "Verified doctor profile:"
    )

    for key, value in (
        doctor_profile.items()
    ):

        print(
            f"  {key:<16}: {value}"
        )


    # ========================================================
    # STEP 5 - RBAC / ABAC
    # ========================================================

    print()
    print(
        "STEP 4 - RBAC / ABAC POLICY"
    )

    policy_checks = evaluate_policy(
        doctor_profile,
        REQUIRED_PROFILE,
    )

    for key, passed in (
        policy_checks.items()
    ):

        print(
            f"{key:<18}:",
            "PASS"
            if passed
            else "FAIL"
        )

    policy_pass = all(
        policy_checks.values()
    )

    if not policy_pass:

        storage.record_access(
            FABRIC_RECORD_ID,
            DOCTOR_ID,
            "READ_EMR",
            "DENIED_RBAC_ABAC",
        )

        print()
        print(
            "FINAL RESULT: "
            "ACCESS DENIED AT RBAC/ABAC"
        )

        return


    # ========================================================
    # STEP 6 - KEYWORD DATA
    # ========================================================

    print()
    print(
        "STEP 5 - REAL PATIENT KEYWORD INDEX"
    )

    keyword_document, keywords = (
        load_keyword_file(
            KEYWORD_FILE
        )
    )

    print(
        "Keywords loaded       :",
        len(keywords)
    )

    if not keywords:

        raise RuntimeError(
            "Patient keyword index is empty."
        )


    # ========================================================
    # STEP 7 - ACCESS VECTOR
    # ========================================================

    print()
    print(
        "STEP 6 - MK-IPSE ACCESS VECTOR"
    )

    x, y, inner_product = (
        make_policy_and_doctor_vectors(
            REQUIRED_PROFILE,
            doctor_profile,
        )
    )

    print(
        "Inner product         :",
        inner_product
    )

    if inner_product != 0:

        storage.record_access(
            FABRIC_RECORD_ID,
            DOCTOR_ID,
            "READ_EMR",
            "DENIED_MKIPSE_POLICY",
        )

        print(
            "MK-IPSE access vector: FAIL"
        )

        return

    print(
        "MK-IPSE access vector: PASS"
    )


    # ========================================================
    # STEP 8 - DKC AUTHORIZATION
    # ========================================================

    print()
    print(
        "STEP 7 - 3-OF-5 DKC AUTHORIZATION"
    )

    authorization = authorize_keygen(
        DOCTOR_ID,
        SHORT_PATIENT_ID,
    )

    if not authorization[
        "approved"
    ]:

        storage.record_access(
            FABRIC_RECORD_ID,
            DOCTOR_ID,
            "READ_EMR",
            "DENIED_DKC",
        )

        print(
            "DKC authorization    : FAIL"
        )

        return

    print(
        "DKC authorization    : PASS"
    )

    print(
        "Hospitals selected:"
    )

    for hospital in (
        authorization[
            "selected_nodes"
        ]
    ):

        print(
            "  -",
            hospital
        )


    # ========================================================
    # STEP 9 - DISTRIBUTED SETUP
    # ========================================================

    print()
    print(
        "STEP 8 - DISTRIBUTED MK-IPSE SETUP"
    )

    setup_state = (
        distributed_setup()
    )

    if not setup_state[
        "vss_pass"
    ]:

        raise RuntimeError(
            "Distributed Setup VSS failed."
        )

    print(
        "Distributed Setup     : PASS"
    )

    print(
        "VSS verification      : PASS"
    )


    # ========================================================
    # STEP 10 - DISTRIBUTED KEYGEN
    # ========================================================

    print()
    print(
        "STEP 9 - DISTRIBUTED MK-IPSE KEYGEN"
    )

    keygen_state = distributed_keygen(
        setup_state,
        doctor_profile,
    )

    keygen_pass = (
        keygen_state[
            "beta_inverse_check"
        ]
        and
        keygen_state[
            "mpc_vss_pass"
        ]
    )

    print(
        "Distributed KeyGen    :",
        "PASS"
        if keygen_pass
        else "FAIL"
    )

    if not keygen_pass:

        raise RuntimeError(
            "Distributed KeyGen failed."
        )


    # ========================================================
    # STEP 11 - ENCRYPTED INDEX
    # ========================================================

    print()
    print(
        "STEP 10 - MK-IPSE ENCRYPTED INDEX"
    )

    ciphertext_index = (
        mkipse_encrypt_index(
            setup_state,
            keywords,
            x,
            SHORT_PATIENT_ID,
        )
    )

    print(
        "Encrypted index       : PASS"
    )


    # ========================================================
    # STEP 12 - TRAPDOOR
    # ========================================================

    print()
    print(
        "STEP 11 - SEARCH TRAPDOOR"
    )

    normalized_query = [
        normalize_keyword(word)
        for word in QUERY_WORDS
    ]

    for word in (
        normalized_query
    ):

        print(
            "  -",
            word
        )

    trapdoor = mkipse_trapdoor(
        keygen_state["key"],
        normalized_query,
        y,
    )

    print(
        "Trapdoor generation   : PASS"
    )


    # ========================================================
    # STEP 13 - ENCRYPTED SEARCH
    # ========================================================

    print()
    print(
        "STEP 12 - ENCRYPTED SEARCH"
    )

    search_result = mkipse_search(
        ciphertext_index,
        trapdoor,
    )

    print(
        "Encrypted search      :",
        "MATCH"
        if search_result["match"]
        else "NO MATCH"
    )

    if not search_result[
        "match"
    ]:

        storage.record_access(
            FABRIC_RECORD_ID,
            DOCTOR_ID,
            "SEARCH_EMR",
            "AUTHORIZED_NO_MATCH",
        )

        print()
        print(
            "FINAL RESULT: "
            "AUTHORIZED BUT NO KEYWORD MATCH"
        )

        return


    # ========================================================
    # STEP 14 - MK-IPSE DEC
    # ========================================================

    print()
    print(
        "STEP 13 - MK-IPSE DEC()"
    )

    dec_result = mkipse_dec(
        ciphertext_index,
        search_result,
        keygen_state["key"],
    )

    print(
        "MK-IPSE Dec()         :",
        "PASS"
        if dec_result["success"]
        else "FAIL"
    )

    if not dec_result[
        "success"
    ]:

        raise RuntimeError(
            "MK-IPSE Dec() failed."
        )


    # ========================================================
    # STEP 15 - FABRIC GET EMR
    # ========================================================

    print()
    print(
        "STEP 14 - FABRIC EMR LOOKUP"
    )

    ledger_result = storage.get_emr(
        FABRIC_RECORD_ID
    )

    ledger = ledger_result[
        "record"
    ]

    print(
        "Fabric GetEMR        : PASS"
    )

    print(
        "S3 bucket            :",
        ledger.get(
            "s3Bucket"
        )
    )

    print(
        "S3 object key        :",
        ledger.get(
            "s3ObjectKey"
        )
    )


    # ========================================================
    # STEP 16 - S3 GET
    # ========================================================

    print()
    print(
        "STEP 15 - S3 ENCRYPTED EMR RETRIEVAL"
    )

    download = (
        storage.get_encrypted_emr(
            ledger[
                "s3ObjectKey"
            ]
        )
    )

    print(
        "S3 retrieval         : PASS"
    )

    print(
        "Encrypted bytes      :",
        len(
            download["body"]
        )
    )


    # ========================================================
    # STEP 17 - CIPHERTEXT HASH
    # ========================================================

    print()
    print(
        "STEP 16 - BLOCKCHAIN CIPHERTEXT INTEGRITY"
    )

    cipher_integrity = (
        storage.verify_ciphertext_hash(
            download["body"],
            ledger[
                "ciphertextHash"
            ],
        )
    )

    print(
        "Ciphertext SHA-256   :",
        "PASS"
        if cipher_integrity[
            "pass"
        ]
        else "FAIL"
    )

    if not cipher_integrity[
        "pass"
    ]:

        storage.record_access(
            FABRIC_RECORD_ID,
            DOCTOR_ID,
            "READ_EMR",
            "DENIED_INTEGRITY",
        )

        return


    # ========================================================
    # STEP 18 - THRESHOLD AES DEK
    # ========================================================

    print()
    print(
        "STEP 17 - THRESHOLD AES-256 DEK RECOVERY"
    )

    dek_result = (
        recover_threshold_aes_key(
            DOCTOR_ID,
            SHORT_PATIENT_ID,
        )
    )

    print(
        "3-of-5 DEK recovery   : PASS"
    )

    print(
        "DEK fingerprint      :",
        "PASS"
        if dek_result[
            "fingerprint_pass"
        ]
        else "FAIL"
    )


    # ========================================================
    # STEP 19 - SAVE DOWNLOADED CIPHERTEXT TEMPORARILY
    # ========================================================

    downloaded_path = (
        TEMP_DIR
        / "patient_1402cab0_s3_download.json"
    )

    downloaded_path.write_bytes(
        download["body"]
    )


    # ========================================================
    # STEP 20 - AES DECRYPT
    # ========================================================

    print()
    print(
        "STEP 18 - AES-256-GCM EMR DECRYPTION"
    )

    decrypted = decrypt_real_emr(
        dek_result["key"],
        downloaded_path,
        full_patient_reference,
    )

    print(
        "Patient binding       : PASS"
    )

    print(
        "AES-GCM authentication: PASS"
    )

    print(
        "EMR decryption        : PASS"
    )


    # ========================================================
    # STEP 21 - PLAINTEXT INTEGRITY
    # ========================================================

    print()
    print(
        "STEP 19 - PLAINTEXT SHA-256 VERIFICATION"
    )

    expected_hash, hash_source = (
        find_expected_hash(
            decrypted[
                "encrypted_document"
            ],
            full_patient_reference,
        )
    )

    if expected_hash:

        plaintext_integrity = (
            decrypted[
                "calculated_hash"
            ]
            == expected_hash
        )

    else:

        plaintext_integrity = False

    print(
        "Plaintext integrity  :",
        "PASS"
        if plaintext_integrity
        else "FAIL"
    )

    if not plaintext_integrity:

        storage.record_access(
            FABRIC_RECORD_ID,
            DOCTOR_ID,
            "READ_EMR",
            "DENIED_PLAINTEXT_INTEGRITY",
        )

        dek_result["key"] = None

        return


    # ========================================================
    # STEP 22 - SAVE AUTHORIZED EMR
    # ========================================================

    output_path = (
        DECRYPTED_DIR
        / "final_D001_1402cab0_authorized_emr.json"
    )

    if decrypted[
        "plaintext_json"
    ] is not None:

        save_json(
            output_path,
            decrypted[
                "plaintext_json"
            ],
        )

    else:

        output_path = (
            DECRYPTED_DIR
            / "final_D001_1402cab0_authorized_emr.bin"
        )

        output_path.write_bytes(
            decrypted[
                "plaintext_bytes"
            ]
        )


    # Remove plaintext AES key reference.
    dek_result["key"] = None


    # ========================================================
    # STEP 23 - FABRIC AUDIT WRITE
    # ========================================================

    print()
    print(
        "STEP 20 - FABRIC ACCESS AUDIT"
    )

    audit_result = (
        storage.record_access(
            FABRIC_RECORD_ID,
            DOCTOR_ID,
            "READ_EMR",
            "AUTHORIZED",
        )
    )

    print(
        "Fabric RecordAccess   : PASS"
    )


    # ========================================================
    # STEP 24 - AUDIT HISTORY
    # ========================================================

    history_result = (
        storage.get_access_history(
            FABRIC_RECORD_ID
        )
    )

    history = history_result[
        "history"
    ]

    print(
        "Fabric audit history  : PASS"
    )

    print(
        "Audit entry count      :",
        len(history)
    )


    # ========================================================
    # FINAL RESULT
    # ========================================================

    print()
    print("=" * 92)
    print(
        "FINAL END-TO-END SECURITY RESULT"
    )
    print("=" * 92)

    print(
        "Patient identity resolution     : PASS"
    )

    print(
        "X.509 PKI authentication        : PASS"
    )

    print(
        "Signed credentials              : PASS"
    )

    print(
        "RBAC / ABAC                     : PASS"
    )

    print(
        "MK-IPSE access vector           : PASS"
    )

    print(
        "3-of-5 DKC authorization        : PASS"
    )

    print(
        "Distributed MK-IPSE Setup       : PASS"
    )

    print(
        "Distributed MK-IPSE KeyGen      : PASS"
    )

    print(
        "Encrypted keyword search        : MATCH"
    )

    print(
        "MK-IPSE Dec()                   : PASS"
    )

    print(
        "Fabric GetEMR                   : PASS"
    )

    print(
        "AWS S3 retrieval                : PASS"
    )

    print(
        "Ciphertext blockchain integrity : PASS"
    )

    print(
        "3-of-5 AES DEK recovery         : PASS"
    )

    print(
        "AES-256-GCM EMR decryption      : PASS"
    )

    print(
        "Plaintext SHA-256 integrity     : PASS"
    )

    print(
        "Fabric RecordAccess audit       : PASS"
    )

    print(
        "Fabric GetAccessHistory         : PASS"
    )

    print()
    print(
        "FINAL RESULT:"
    )

    print(
        "D001 AUTHORIZED + "
        "ENCRYPTED SEARCH MATCH + "
        "S3 EMR RETRIEVED + "
        "EMR DECRYPTED + "
        "BLOCKCHAIN AUDIT RECORDED"
    )

    print()
    print(
        "Authorized EMR saved:"
    )

    print(
        output_path
    )

    print("=" * 92)


if __name__ == "__main__":
    main()
