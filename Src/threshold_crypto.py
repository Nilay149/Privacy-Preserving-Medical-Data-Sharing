#!/usr/bin/env python3
"""
threshold_crypto.py
===================

Research prototype for the next stage of the privacy-preserving EMR project.

Implements an ALGEBRAIC SIMULATOR for:

1. 5-node Distributed Key Committee
2. Dealerless DKG-style key generation
3. Feldman-style VSS share verification
4. 3-of-5 threshold authorization
5. Threshold-BLS-style partial signatures
6. Partial-signature verification
7. Combined threshold-signature verification
8. Tampered-share and tampered-signature tests

IMPORTANT
---------
This is NOT production cryptography.

It represents group elements by their hidden exponents so the equations can be
validated without a real bilinear-pairing library.

The purpose is to verify the protocol logic before implementing a production
pairing-based threshold cryptosystem or integrating it with distributed
MK-IPSE KeyGen.

Expected project structure:

Data_privacy/
│
├── src/
│   ├── threshold_crypto.py
│   ├── dkg.py
│   ├── doctor_access.py
│   ├── access_control.py
│   └── mk_ipse.py
│
├── Data/
│   └── ThresholdCrypto/
└── Logs/
"""

import hashlib
import json
import logging
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path


# ============================================================
# 1. PROJECT PATHS
# ============================================================

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = (
    SCRIPT_DIR.parent
    if SCRIPT_DIR.name.lower() == "src"
    else SCRIPT_DIR
)

DATA_DIR = PROJECT_ROOT / "Data"
OUT_DIR = DATA_DIR / "ThresholdCrypto"
LOGS_DIR = PROJECT_ROOT / "Logs"

OUT_DIR.mkdir(parents=True, exist_ok=True)
LOGS_DIR.mkdir(parents=True, exist_ok=True)

LOG_FILE = LOGS_DIR / "threshold_crypto.log"

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)

logger = logging.getLogger(__name__)


# ============================================================
# 2. COMMITTEE CONFIGURATION
# ============================================================

NODES = {
    1: "Hospital-A",
    2: "Hospital-B",
    3: "Hospital-C",
    4: "Hospital-D",
    5: "Hospital-E",
}

TOTAL_NODES = 5
THRESHOLD = 3

# BLS12-381 scalar-field order.
Q = (
    52435875175126190479447740508185965837690552500527637822603658699938581184513
)


# ============================================================
# 3. FIELD / GROUP SIMULATOR
# ============================================================

def mod(value):
    return value % Q


def random_scalar(nonzero=True):
    while True:
        value = secrets.randbelow(Q)

        if not nonzero or value != 0:
            return value


def mod_inverse(value):
    value = mod(value)

    if value == 0:
        raise ValueError(
            "Cannot invert zero modulo Q."
        )

    return pow(
        value,
        Q - 2,
        Q,
    )


@dataclass(frozen=True)
class G:
    """
    Simulated source-group element g^exp.
    """
    exp: int

    def __post_init__(self):
        object.__setattr__(
            self,
            "exp",
            mod(self.exp),
        )

    def __mul__(self, other):
        return G(
            self.exp + other.exp
        )

    def __pow__(self, scalar):
        return G(
            self.exp * mod(scalar)
        )


@dataclass(frozen=True)
class GT:
    """
    Simulated target-group element GT^exp.
    """
    exp: int

    def __post_init__(self):
        object.__setattr__(
            self,
            "exp",
            mod(self.exp),
        )


GENERATOR = G(1)


def pairing(left, right):
    """
    e(g^a, g^b) = GT^(a*b)
    """
    return GT(
        left.exp * right.exp
    )


def hash_to_scalar(message):
    digest = hashlib.sha256(
        message.encode("utf-8")
    ).digest()

    return int.from_bytes(
        digest,
        "big",
    ) % Q


def hash_to_group(message):
    return G(
        hash_to_scalar(message)
    )


# ============================================================
# 4. POLYNOMIAL / LAGRANGE HELPERS
# ============================================================

def create_polynomial(threshold):
    """
    Each committee node independently creates:

        f_i(x) = a_i0 + a_i1*x + ... + a_i(t-1)*x^(t-1)

    a_i0 is that node's private DKG contribution.
    """
    return [
        random_scalar()
        for _ in range(threshold)
    ]


def evaluate_polynomial(
    coefficients,
    x,
):
    result = 0
    x_power = 1

    for coefficient in coefficients:

        result = mod(
            result
            + coefficient * x_power
        )

        x_power = mod(
            x_power * x
        )

    return result


def lagrange_coefficient_at_zero(
    selected_ids,
    node_id,
):
    """
    λ_i = product_{j != i} (-j)/(i-j)
    """
    numerator = 1
    denominator = 1

    for other_id in selected_ids:

        if other_id == node_id:
            continue

        numerator = mod(
            numerator
            * (-other_id)
        )

        denominator = mod(
            denominator
            * (node_id - other_id)
        )

    return mod(
        numerator
        * mod_inverse(
            denominator
        )
    )


# ============================================================
# 5. VSS COMMITMENTS
# ============================================================

def make_commitments(
    coefficients,
):
    """
    Feldman-style commitment simulator:

        C_k = g^(a_k)

    Real cryptography hides a_k through discrete-log hardness.
    In this algebraic simulator exponents are visible internally.
    """
    return [
        GENERATOR ** coefficient
        for coefficient
        in coefficients
    ]


def verify_share(
    receiver_id,
    share_value,
    commitments,
):
    """
    Verify:

        g^(share)
            ==
        product_k C_k^(receiver_id^k)
    """

    left = (
        GENERATOR
        ** share_value
    )

    right = G(0)
    x_power = 1

    for commitment in commitments:

        right = (
            right
            * (
                commitment
                ** x_power
            )
        )

        x_power = mod(
            x_power
            * receiver_id
        )

    return (
        left.exp
        == right.exp
    )


# ============================================================
# 6. DKG + VSS
# ============================================================

def run_dkg_with_vss():
    """
    Dealerless DKG-style simulation with VSS checks.

    Every Hospital:
      - creates its own polynomial
      - publishes coefficient commitments
      - privately sends f_i(j) to Hospital j

    Hospital j verifies each incoming share and then computes:

        final_share_j = sum_i f_i(j)

    Group secret conceptually equals:

        s = sum_i f_i(0)

    Group public key is:

        PK = g^s

    No single committee member creates s.
    """

    node_polynomials = {}
    node_commitments = {}

    # Every node independently creates its contribution.
    for sender_id in NODES:

        polynomial = (
            create_polynomial(
                THRESHOLD
            )
        )

        node_polynomials[
            sender_id
        ] = polynomial

        node_commitments[
            sender_id
        ] = make_commitments(
            polynomial
        )

    # Each receiver gets one contribution from every sender.
    received = {
        receiver_id: []
        for receiver_id
        in NODES
    }

    all_vss_checks_pass = True

    for sender_id in NODES:

        polynomial = (
            node_polynomials[
                sender_id
            ]
        )

        commitments = (
            node_commitments[
                sender_id
            ]
        )

        for receiver_id in NODES:

            share = (
                evaluate_polynomial(
                    polynomial,
                    receiver_id,
                )
            )

            valid = verify_share(
                receiver_id,
                share,
                commitments,
            )

            if not valid:
                all_vss_checks_pass = False

            received[
                receiver_id
            ].append(
                {
                    "from_node": sender_id,
                    "share": share,
                    "valid": valid,
                }
            )

    # Build each node's final distributed key share.
    final_shares = {}

    for receiver_id in NODES:

        contributions = [
            item["share"]
            for item
            in received[
                receiver_id
            ]
            if item["valid"]
        ]

        final_shares[
            receiver_id
        ] = mod(
            sum(
                contributions
            )
        )

    # Aggregate the constant-term commitments:
    # product_i g^(a_i0) = g^(sum_i a_i0)
    group_public_key = G(0)

    for sender_id in NODES:

        group_public_key = (
            group_public_key
            * node_commitments[
                sender_id
            ][0]
        )

    # Public key corresponding to each final private share.
    public_key_shares = {
        node_id: (
            GENERATOR
            ** final_shares[
                node_id
            ]
        )
        for node_id
        in NODES
    }

    return {
        "node_polynomials": (
            node_polynomials
        ),
        "node_commitments": (
            node_commitments
        ),
        "received": received,
        "final_shares": (
            final_shares
        ),
        "group_public_key": (
            group_public_key
        ),
        "public_key_shares": (
            public_key_shares
        ),
        "all_vss_checks_pass": (
            all_vss_checks_pass
        ),
    }


# ============================================================
# 7. THRESHOLD-BLS-STYLE SIGNATURES
# ============================================================

def create_partial_signature(
    message,
    secret_share,
):
    """
    sigma_i = H(m)^(share_i)
    """

    return (
        hash_to_group(
            message
        )
        ** secret_share
    )


def verify_partial_signature(
    message,
    partial_signature,
    public_key_share,
):
    """
    BLS-style check:

        e(sigma_i, g)
            ==
        e(H(m), pk_i)
    """

    left = pairing(
        partial_signature,
        GENERATOR,
    )

    right = pairing(
        hash_to_group(
            message
        ),
        public_key_share,
    )

    return (
        left.exp
        == right.exp
    )


def combine_partial_signatures(
    partial_signatures,
):
    """
    Combine at least THRESHOLD partial signatures using
    Lagrange interpolation at zero.

    partial_signatures:
        {node_id: G(signature)}
    """

    if len(
        partial_signatures
    ) < THRESHOLD:

        raise ValueError(
            f"At least {THRESHOLD} "
            "partial signatures are required."
        )

    selected_ids = list(
        partial_signatures.keys()
    )[:THRESHOLD]

    combined = G(0)

    for node_id in selected_ids:

        coefficient = (
            lagrange_coefficient_at_zero(
                selected_ids,
                node_id,
            )
        )

        combined = (
            combined
            * (
                partial_signatures[
                    node_id
                ]
                ** coefficient
            )
        )

    return (
        combined,
        selected_ids,
    )


def verify_combined_signature(
    message,
    combined_signature,
    group_public_key,
):
    """
    Final BLS-style verification:

        e(sigma, g)
            ==
        e(H(m), PK)
    """

    left = pairing(
        combined_signature,
        GENERATOR,
    )

    right = pairing(
        hash_to_group(
            message
        ),
        group_public_key,
    )

    return (
        left.exp
        == right.exp
    )


# ============================================================
# 8. SECURITY TESTS
# ============================================================

def run_all_tests():

    print(
        "\n===================================================="
    )
    print(
        "DKG + VSS + THRESHOLD CRYPTOGRAPHY"
    )
    print(
        "===================================================="
    )
    print(
        "Committee: 5 hospitals"
    )
    print(
        "Threshold: 3-of-5"
    )
    print(
        "Trusted dealer: NONE"
    )
    print(
        "Mode: algebraic research simulator"
    )

    # --------------------------------------------------------
    # DKG / VSS setup
    # --------------------------------------------------------

    print(
        "\nSTEP 1 - Running distributed key generation..."
    )

    dkg = run_dkg_with_vss()

    print(
        "All honest VSS share checks:",
        (
            "PASS"
            if dkg[
                "all_vss_checks_pass"
            ]
            else "FAIL"
        ),
    )

    print(
        "\nFinal committee key shares:"
    )

    for node_id in NODES:

        value = (
            dkg[
                "final_shares"
            ][node_id]
        )

        print(
            f"{NODES[node_id]} -> "
            f"{str(value)[:18]}..."
        )

    # --------------------------------------------------------
    # Tampered share test
    # --------------------------------------------------------

    print(
        "\nSTEP 2 - Tampered-share detection"
    )

    sender_id = 1
    receiver_id = 2

    honest_share = (
        evaluate_polynomial(
            dkg[
                "node_polynomials"
            ][sender_id],
            receiver_id,
        )
    )

    tampered_share = mod(
        honest_share + 1
    )

    honest_share_valid = verify_share(
        receiver_id,
        honest_share,
        dkg[
            "node_commitments"
        ][sender_id],
    )

    tampered_share_valid = verify_share(
        receiver_id,
        tampered_share,
        dkg[
            "node_commitments"
        ][sender_id],
    )

    print(
        "Honest share verification:",
        (
            "PASS"
            if honest_share_valid
            else "FAIL"
        ),
    )

    print(
        "Tampered share rejected:",
        (
            "PASS"
            if not tampered_share_valid
            else "FAIL"
        ),
    )

    # --------------------------------------------------------
    # Threshold signing request
    # --------------------------------------------------------

    print(
        "\nSTEP 3 - Threshold authorization"
    )

    doctor_id = input(
        "\nDoctor ID [D001]: "
    ).strip() or "D001"

    patient_reference = input(
        "Patient reference [patient-demo]: "
    ).strip() or "patient-demo"

    action = input(
        "Requested action "
        "[AUTHORIZE_MKIPSE_KEY_OPERATION]: "
    ).strip() or "AUTHORIZE_MKIPSE_KEY_OPERATION"

    message = (
        f"doctor={doctor_id}|"
        f"patient={patient_reference}|"
        f"action={action}"
    )

    print(
        "\nAuthorization message:"
    )
    print(
        message
    )

    partial_signatures = {}
    partial_verification = {}

    for node_id in NODES:

        signature = (
            create_partial_signature(
                message,
                dkg[
                    "final_shares"
                ][node_id],
            )
        )

        valid = (
            verify_partial_signature(
                message,
                signature,
                dkg[
                    "public_key_shares"
                ][node_id],
            )
        )

        partial_signatures[
            node_id
        ] = signature

        partial_verification[
            node_id
        ] = valid

        print(
            f"{NODES[node_id]} "
            f"partial signature: "
            f"{'VALID' if valid else 'INVALID'}"
        )

    # --------------------------------------------------------
    # 3-of-5 combination
    # --------------------------------------------------------

    print(
        "\nSTEP 4 - Combine 3-of-5 signatures"
    )

    selected_three = {
        1: partial_signatures[1],
        2: partial_signatures[2],
        3: partial_signatures[3],
    }

    combined_signature, selected_ids = (
        combine_partial_signatures(
            selected_three
        )
    )

    combined_valid = (
        verify_combined_signature(
            message,
            combined_signature,
            dkg[
                "group_public_key"
            ],
        )
    )

    print(
        "Selected nodes:",
        ", ".join(
            NODES[
                node_id
            ]
            for node_id
            in selected_ids
        ),
    )

    print(
        "Combined threshold signature:",
        (
            "VALID"
            if combined_valid
            else "INVALID"
        ),
    )

    # --------------------------------------------------------
    # 2-of-5 test
    # --------------------------------------------------------

    print(
        "\nSTEP 5 - Attempt with only 2 signatures"
    )

    two_signature_test = "PASS"

    try:

        combine_partial_signatures(
            {
                1: partial_signatures[1],
                2: partial_signatures[2],
            }
        )

        two_signature_test = "FAIL"

    except ValueError:

        two_signature_test = "PASS"

    print(
        "Insufficient threshold rejected:",
        two_signature_test,
    )

    # --------------------------------------------------------
    # Tampered partial-signature test
    # --------------------------------------------------------

    print(
        "\nSTEP 6 - Tampered partial signature"
    )

    tampered_partial = G(
        partial_signatures[
            1
        ].exp + 1
    )

    tampered_partial_valid = (
        verify_partial_signature(
            message,
            tampered_partial,
            dkg[
                "public_key_shares"
            ][1],
        )
    )

    print(
        "Tampered signature rejected:",
        (
            "PASS"
            if not tampered_partial_valid
            else "FAIL"
        ),
    )

    # --------------------------------------------------------
    # Wrong-message verification
    # --------------------------------------------------------

    print(
        "\nSTEP 7 - Wrong-message verification"
    )

    wrong_message_valid = (
        verify_combined_signature(
            message
            + "|modified",
            combined_signature,
            dkg[
                "group_public_key"
            ],
        )
    )

    print(
        "Modified authorization message rejected:",
        (
            "PASS"
            if not wrong_message_valid
            else "FAIL"
        ),
    )

    # --------------------------------------------------------
    # Final result
    # --------------------------------------------------------

    tests = {
        "honest_vss": (
            dkg[
                "all_vss_checks_pass"
            ]
        ),
        "tampered_share_rejected": (
            not tampered_share_valid
        ),
        "all_partial_signatures_valid": (
            all(
                partial_verification.values()
            )
        ),
        "three_of_five_signature_valid": (
            combined_valid
        ),
        "two_of_five_rejected": (
            two_signature_test
            == "PASS"
        ),
        "tampered_partial_signature_rejected": (
            not tampered_partial_valid
        ),
        "modified_message_rejected": (
            not wrong_message_valid
        ),
    }

    final_pass = all(
        tests.values()
    )

    print(
        "\n===================================================="
    )
    print(
        "FINAL SECURITY TEST RESULTS"
    )
    print(
        "===================================================="
    )

    for name, passed in tests.items():

        print(
            f"{name}: "
            f"{'PASS' if passed else 'FAIL'}"
        )

    print(
        "\nFINAL RESULT:",
        (
            "PASS"
            if final_pass
            else "FAIL"
        ),
    )

    # --------------------------------------------------------
    # Save report
    # --------------------------------------------------------

    report = {
        "timestamp_utc": (
            datetime.now(
                timezone.utc
            ).isoformat()
        ),
        "stage": (
            "DKG + VSS + "
            "Threshold-BLS-style simulator"
        ),
        "committee": {
            str(node_id): name
            for node_id, name
            in NODES.items()
        },
        "threshold": THRESHOLD,
        "doctor_id": doctor_id,
        "patient_reference": (
            patient_reference
        ),
        "requested_action": action,
        "authorization_message": (
            message
        ),
        "tests": {
            key: (
                "PASS"
                if value
                else "FAIL"
            )
            for key, value
            in tests.items()
        },
        "final_result": (
            "PASS"
            if final_pass
            else "FAIL"
        ),
        "important_limitations": [
            (
                "This is an algebraic simulator, "
                "not production cryptography."
            ),
            (
                "Group elements are represented "
                "internally by exponents."
            ),
            (
                "It is not yet the complete Groth "
                "DKG protocol."
            ),
            (
                "It does not yet implement "
                "asynchronous Byzantine-fault handling."
            ),
            (
                "It does not yet replace the "
                "master-secret-dependent operations "
                "inside MK-IPSE KeyGen."
            ),
        ],
    }

    report_path = (
        OUT_DIR
        / "threshold_crypto_result.json"
    )

    report_path.write_text(
        json.dumps(
            report,
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    logger.info(
        "Threshold crypto final=%s doctor=%s patient=%s",
        report["final_result"],
        doctor_id,
        patient_reference,
    )

    print(
        "\nReport saved:"
    )
    print(
        report_path
    )

    print(
        "\n===================================================="
    )
    print(
        "NEXT IMPLEMENTATION"
    )
    print(
        "===================================================="
    )
    print(
        "Credential/RBAC/ABAC PASS"
    )
    print(
        "      ↓"
    )
    print(
        "DKC threshold authorization PASS"
    )
    print(
        "      ↓"
    )
    print(
        "Connect threshold approval to MK-IPSE "
        "key-generation operation"
    )
    print(
        "      ↓"
    )
    print(
        "Then protect the AES data key "
        "and move encrypted EMR to S3"
    )


def main():
    run_all_tests()


if __name__ == "__main__":
    main()
