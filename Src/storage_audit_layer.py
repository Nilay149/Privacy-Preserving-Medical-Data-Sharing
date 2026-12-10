#!/usr/bin/env python3

import hashlib
import json
import os
import subprocess
import time
from pathlib import Path

import boto3


# ============================================================
# PROJECT / FABRIC CONFIGURATION
# ============================================================

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = (
    SCRIPT_DIR.parent
    if SCRIPT_DIR.name.lower() == "src"
    else SCRIPT_DIR
)

BUCKET = "nilay-healthcare-emr-132597214675-2026"
REGION = "us-east-2"
S3_PREFIX = "final-healthcare-system"

CHANNEL = "mychannel"
CHAINCODE = "emr-registry"

TEST_NETWORK = (
    Path.home()
    / "blockchain"
    / "fabric-samples"
    / "test-network"
)

FABRIC_BIN = (
    Path.home()
    / "blockchain"
    / "fabric-samples"
    / "bin"
)

FABRIC_CONFIG = (
    Path.home()
    / "blockchain"
    / "fabric-samples"
    / "config"
)


# ============================================================
# COMMON HELPERS
# ============================================================

def tick_ns():
    return time.perf_counter_ns()


def elapsed_ms(start):
    return (
        time.perf_counter_ns() - start
    ) / 1_000_000.0


def sha256_bytes(data):
    return hashlib.sha256(
        data
    ).hexdigest()


def sha256_text(text):
    return hashlib.sha256(
        text.encode("utf-8")
    ).hexdigest()


# ============================================================
# FABRIC ENVIRONMENT
# ============================================================

def fabric_env():

    env = os.environ.copy()

    env["PATH"] = (
        f"{FABRIC_BIN}:"
        f"{env.get('PATH', '')}"
    )

    env["FABRIC_CFG_PATH"] = str(
        FABRIC_CONFIG
    )

    env["CORE_PEER_TLS_ENABLED"] = "true"

    env["CORE_PEER_LOCALMSPID"] = (
        "Org1MSP"
    )

    env[
        "CORE_PEER_TLS_ROOTCERT_FILE"
    ] = str(
        TEST_NETWORK
        / "organizations"
        / "peerOrganizations"
        / "org1.example.com"
        / "peers"
        / "peer0.org1.example.com"
        / "tls"
        / "ca.crt"
    )

    env[
        "CORE_PEER_MSPCONFIGPATH"
    ] = str(
        TEST_NETWORK
        / "organizations"
        / "peerOrganizations"
        / "org1.example.com"
        / "users"
        / "Admin@org1.example.com"
        / "msp"
    )

    env["CORE_PEER_ADDRESS"] = (
        "localhost:7051"
    )

    return env


def run_cmd(command):

    result = subprocess.run(
        command,
        cwd=TEST_NETWORK,
        env=fabric_env(),
        capture_output=True,
        text=True,
    )

    if result.returncode != 0:

        raise RuntimeError(
            "Fabric command failed:\n"
            + " ".join(command)
            + "\n\nSTDOUT:\n"
            + result.stdout
            + "\nSTDERR:\n"
            + result.stderr
        )

    return result


def timed_cmd(command):

    start = tick_ns()

    result = run_cmd(
        command
    )

    return (
        result,
        elapsed_ms(start),
    )


# ============================================================
# TLS PATHS
# ============================================================

def tls_paths():

    orderer = (
        TEST_NETWORK
        / "organizations"
        / "ordererOrganizations"
        / "example.com"
        / "orderers"
        / "orderer.example.com"
        / "msp"
        / "tlscacerts"
        / "tlsca.example.com-cert.pem"
    )

    org1 = (
        TEST_NETWORK
        / "organizations"
        / "peerOrganizations"
        / "org1.example.com"
        / "peers"
        / "peer0.org1.example.com"
        / "tls"
        / "ca.crt"
    )

    org2 = (
        TEST_NETWORK
        / "organizations"
        / "peerOrganizations"
        / "org2.example.com"
        / "peers"
        / "peer0.org2.example.com"
        / "tls"
        / "ca.crt"
    )

    return orderer, org1, org2


# ============================================================
# FABRIC - REGISTER EMR
# ============================================================

def register_emr(
    record_id,
    patient_reference,
    object_key,
    ciphertext_hash,
):

    patient_hash = sha256_text(
        patient_reference
    )

    payload = json.dumps(
        {
            "function": "RegisterEMR",
            "Args": [
                record_id,
                patient_hash,
                BUCKET,
                object_key,
                ciphertext_hash,
            ],
        }
    )

    orderer, org1, org2 = tls_paths()

    command = [
        "peer",
        "chaincode",
        "invoke",

        "-o",
        "localhost:7050",

        "--ordererTLSHostnameOverride",
        "orderer.example.com",

        "--tls",

        "--cafile",
        str(orderer),

        "-C",
        CHANNEL,

        "-n",
        CHAINCODE,

        "--peerAddresses",
        "localhost:7051",

        "--tlsRootCertFiles",
        str(org1),

        "--peerAddresses",
        "localhost:9051",

        "--tlsRootCertFiles",
        str(org2),

        "-c",
        payload,

        "--waitForEvent",

        "--waitForEventTimeout",
        "30s",
    ]

    result, ms = timed_cmd(
        command
    )

    return {
        "success": True,
        "record_id": record_id,
        "patient_hash": patient_hash,
        "bucket": BUCKET,
        "object_key": object_key,
        "ciphertext_hash": ciphertext_hash,
        "time_ms": ms,
        "stdout": result.stdout.strip(),
    }


# ============================================================
# FABRIC - GET EMR
# ============================================================

def get_emr(record_id):

    payload = json.dumps(
        {
            "Args": [
                "GetEMR",
                record_id,
            ]
        }
    )

    command = [
        "peer",
        "chaincode",
        "query",

        "-C",
        CHANNEL,

        "-n",
        CHAINCODE,

        "-c",
        payload,
    ]

    last_error = None

    for attempt in range(5):

        try:

            result, ms = timed_cmd(
                command
            )

            data = json.loads(
                result.stdout.strip()
            )

            return {
                "success": True,
                "record": data,
                "time_ms": ms,
            }

        except Exception as error:

            last_error = error

            if attempt < 4:
                time.sleep(0.5)

    raise last_error


# ============================================================
# FABRIC - RECORD ACCESS
# ============================================================

def record_access(
    record_id,
    user_id,
    action="READ_EMR",
    decision="AUTHORIZED",
):

    payload = json.dumps(
        {
            "function": "RecordAccess",
            "Args": [
                record_id,
                user_id,
                action,
                decision,
            ],
        }
    )

    orderer, org1, org2 = tls_paths()

    command = [
        "peer",
        "chaincode",
        "invoke",

        "-o",
        "localhost:7050",

        "--ordererTLSHostnameOverride",
        "orderer.example.com",

        "--tls",

        "--cafile",
        str(orderer),

        "-C",
        CHANNEL,

        "-n",
        CHAINCODE,

        "--peerAddresses",
        "localhost:7051",

        "--tlsRootCertFiles",
        str(org1),

        "--peerAddresses",
        "localhost:9051",

        "--tlsRootCertFiles",
        str(org2),

        "-c",
        payload,

        "--waitForEvent",

        "--waitForEventTimeout",
        "30s",
    ]

    result, ms = timed_cmd(
        command
    )

    return {
        "success": True,
        "record_id": record_id,
        "user_id": user_id,
        "action": action,
        "decision": decision,
        "time_ms": ms,
        "stdout": result.stdout.strip(),
    }


# ============================================================
# FABRIC - ACCESS HISTORY
# ============================================================

def get_access_history(
    record_id
):

    payload = json.dumps(
        {
            "Args": [
                "GetAccessHistory",
                record_id,
            ]
        }
    )

    command = [
        "peer",
        "chaincode",
        "query",

        "-C",
        CHANNEL,

        "-n",
        CHAINCODE,

        "-c",
        payload,
    ]

    result, ms = timed_cmd(
        command
    )

    history = json.loads(
        result.stdout.strip()
    )

    return {
        "success": True,
        "history": history,
        "time_ms": ms,
    }


# ============================================================
# S3 CLIENT
# ============================================================

def create_s3_client():

    return boto3.Session(
        region_name=REGION
    ).client(
        "s3"
    )


# ============================================================
# S3 - STORE ENCRYPTED EMR
# ============================================================

def put_encrypted_emr(
    encrypted_path,
    object_key=None,
):

    encrypted_path = Path(
        encrypted_path
    )

    if not encrypted_path.exists():

        raise FileNotFoundError(
            f"Encrypted EMR not found: "
            f"{encrypted_path}"
        )

    body = encrypted_path.read_bytes()

    if object_key is None:

        object_key = (
            f"{S3_PREFIX}/"
            f"{encrypted_path.name}"
        )

    s3 = create_s3_client()

    start = tick_ns()

    s3.put_object(
        Bucket=BUCKET,
        Key=object_key,
        Body=body,
        ContentType="application/json",

        # S3 server-side encryption
        ServerSideEncryption="AES256",
    )

    ms = elapsed_ms(
        start
    )

    return {
        "success": True,
        "bucket": BUCKET,
        "object_key": object_key,
        "bytes": len(body),
        "ciphertext_hash": sha256_bytes(
            body
        ),
        "time_ms": ms,
    }


# ============================================================
# S3 - RETRIEVE ENCRYPTED EMR
# ============================================================

def get_encrypted_emr(
    object_key
):

    s3 = create_s3_client()

    start = tick_ns()

    response = s3.get_object(
        Bucket=BUCKET,
        Key=object_key,
    )

    body = response[
        "Body"
    ].read()

    ms = elapsed_ms(
        start
    )

    return {
        "success": True,
        "bucket": BUCKET,
        "object_key": object_key,
        "body": body,
        "ciphertext_hash": sha256_bytes(
            body
        ),
        "time_ms": ms,
    }


# ============================================================
# CIPHERTEXT INTEGRITY
# ============================================================

def verify_ciphertext_hash(
    ciphertext,
    expected_hash,
):

    calculated_hash = (
        sha256_bytes(
            ciphertext
        )
    )

    return {
        "pass": (
            calculated_hash
            == expected_hash
        ),
        "calculated_hash": (
            calculated_hash
        ),
        "expected_hash": (
            expected_hash
        ),
    }


# ============================================================
# STORAGE + FABRIC PREFLIGHT
# ============================================================

def preflight():

    print("=" * 80)
    print(
        "STORAGE + BLOCKCHAIN PREFLIGHT"
    )
    print("=" * 80)

    # --------------------------------------------------------
    # Docker / Fabric
    # --------------------------------------------------------

    result = subprocess.run(
        [
            "docker",
            "ps",
            "--format",
            "{{.Names}}",
        ],
        capture_output=True,
        text=True,
    )

    running = set(
        result.stdout.splitlines()
    )

    required = {
        "peer0.org1.example.com",
        "peer0.org2.example.com",
        "orderer.example.com",
    }

    missing = (
        required - running
    )

    if missing:

        raise RuntimeError(
            "Fabric containers missing: "
            + ", ".join(
                sorted(missing)
            )
        )

    print(
        "Fabric containers       : PASS"
    )

    # --------------------------------------------------------
    # S3
    # --------------------------------------------------------

    s3 = create_s3_client()

    s3.head_bucket(
        Bucket=BUCKET
    )

    print(
        "AWS S3 bucket           : PASS"
    )

    # --------------------------------------------------------
    # Fabric chaincode
    # --------------------------------------------------------

    test = get_emr(
        "EMR-001"
    )

    if not test["success"]:

        raise RuntimeError(
            "Fabric chaincode test failed."
        )

    print(
        "Fabric channel          :",
        CHANNEL
    )

    print(
        "Fabric chaincode        :",
        CHAINCODE
    )

    print(
        "emr-registry query      : PASS"
    )

    print("-" * 80)

    print(
        "STORAGE + AUDIT PREFLIGHT: PASS"
    )

    return True


# ============================================================
# DIRECT TEST
# ============================================================

if __name__ == "__main__":

    preflight()
