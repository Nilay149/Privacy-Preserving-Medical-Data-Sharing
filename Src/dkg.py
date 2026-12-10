#!/usr/bin/env python3
"""
dkg.py
======

Distributed Key Committee prototype for the privacy-preserving EMR project.

Current stages implemented:
1. Shamir Secret Sharing demo
2. 5-node / 3-of-5 threshold committee demo
3. Dealerless DKG-style simulator

IMPORTANT
---------
This is a RESEARCH / EDUCATIONAL PROTOTYPE.

- Stage 1 intentionally uses one dealer to split a secret so the threshold
  concept can be tested.
- Stage 3 removes that dealer: every committee node contributes its own random
  polynomial and the final shares are formed by summing all contributions.
- The orchestrating Python process can still calculate the final secret only
  for validation of the experiment. In a real distributed deployment, no
  central process should learn all private contributions.
- This file does NOT yet implement VSS commitments, Byzantine fault handling,
  Groth's full protocol, asynchronous DKG, or threshold BLS.

Expected project structure:

Data_privacy/
│
├── src/
│   ├── dkg.py
│   ├── doctor_access.py
│   ├── access_control.py
│   └── mk_ipse.py
│
├── Data/
│   └── DKG/
└── Logs/
"""

import hashlib
import json
import logging
import secrets
from pathlib import Path


# ============================================================
# 1. PROJECT PATHS
# ============================================================

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent if SCRIPT_DIR.name.lower() == "src" else SCRIPT_DIR

DATA_DIR = PROJECT_ROOT / "Data"
DKG_DIR = DATA_DIR / "DKG"
LOGS_DIR = PROJECT_ROOT / "Logs"

DKG_DIR.mkdir(parents=True, exist_ok=True)
LOGS_DIR.mkdir(parents=True, exist_ok=True)

LOG_FILE = LOGS_DIR / "dkg.log"

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)

logger = logging.getLogger(__name__)


# ============================================================
# 2. FIELD / COMMITTEE CONFIGURATION
# ============================================================

# Large prime scalar field modulus.
P = 52435875175126190479447740508185965837690552500527637822603658699938581184513

NODES = {
    1: "Hospital-A",
    2: "Hospital-B",
    3: "Hospital-C",
    4: "Hospital-D",
    5: "Hospital-E",
}

DEFAULT_THRESHOLD = 3


def mod(x):
    return x % P


def random_scalar(nonzero=True):
    while True:
        x = secrets.randbelow(P)
        if not nonzero or x != 0:
            return x


def mod_inverse(x):
    x %= P
    if x == 0:
        raise ValueError("Cannot invert zero modulo P.")
    return pow(x, P - 2, P)


# ============================================================
# 3. POLYNOMIAL / SHAMIR HELPERS
# ============================================================

def evaluate_polynomial(coefficients, x):
    """
    f(x) = a0 + a1*x + a2*x^2 + ...
    """
    result = 0
    power = 1

    for coefficient in coefficients:
        result = mod(
            result + coefficient * power
        )
        power = mod(power * x)

    return result


def create_polynomial(secret, threshold):
    """
    Create a random polynomial of degree threshold-1
    with f(0) = secret.
    """
    if threshold < 2:
        raise ValueError("Threshold must be at least 2.")

    coefficients = [mod(secret)]

    for _ in range(threshold - 1):
        coefficients.append(
            random_scalar(nonzero=False)
        )

    return coefficients


def shamir_split(secret, total_nodes=5, threshold=3):
    """
    Split secret into n Shamir shares.
    """
    if threshold > total_nodes:
        raise ValueError("Threshold cannot exceed number of nodes.")

    polynomial = create_polynomial(
        secret,
        threshold,
    )

    shares = []

    for node_id in range(1, total_nodes + 1):
        share_value = evaluate_polynomial(
            polynomial,
            node_id,
        )

        shares.append(
            (node_id, share_value)
        )

    return shares


def lagrange_reconstruct(shares, threshold):
    """
    Reconstruct f(0) using at least threshold shares.

    We explicitly reject fewer than threshold shares rather than interpolating
    a lower-degree polynomial, because fewer than threshold shares do not
    uniquely determine the original secret.
    """
    if len(shares) < threshold:
        raise ValueError(
            f"Insufficient shares: need at least {threshold}, got {len(shares)}."
        )

    selected = shares[:threshold]
    secret = 0

    for i, (x_i, y_i) in enumerate(selected):
        numerator = 1
        denominator = 1

        for j, (x_j, _) in enumerate(selected):
            if i == j:
                continue

            numerator = mod(
                numerator * (-x_j)
            )

            denominator = mod(
                denominator * (x_i - x_j)
            )

        lagrange_coefficient = mod(
            numerator * mod_inverse(denominator)
        )

        secret = mod(
            secret + y_i * lagrange_coefficient
        )

    return secret


# ============================================================
# 4. STAGE 1 - SHAMIR DEMO
# ============================================================

def run_shamir_demo():
    print("\n==============================================")
    print("STAGE 1 - SHAMIR SECRET SHARING")
    print("==============================================")
    print("Committee: 5 hospitals")
    print("Threshold: 3-of-5")

    secret = random_scalar()
    shares = shamir_split(
        secret,
        total_nodes=5,
        threshold=DEFAULT_THRESHOLD,
    )

    print("\nGenerated committee shares:")

    for node_id, share_value in shares:
        print(
            f"{NODES[node_id]} -> Share {node_id}: "
            f"{str(share_value)[:18]}..."
        )

    three_shares = [
        shares[0],
        shares[1],
        shares[2],
    ]

    recovered = lagrange_reconstruct(
        three_shares,
        DEFAULT_THRESHOLD,
    )

    print("\nTEST 1: 3 shares")
    print(
        "Reconstruction:",
        "PASS"
        if recovered == secret
        else "FAIL",
    )

    print("\nTEST 2: 2 shares")

    try:
        lagrange_reconstruct(
            shares[:2],
            DEFAULT_THRESHOLD,
        )
        two_share_result = "FAIL"
    except ValueError:
        two_share_result = "PASS"

    print(
        "Insufficient-share protection:",
        two_share_result,
    )

    report = {
        "stage": "Shamir Secret Sharing",
        "nodes": NODES,
        "threshold": DEFAULT_THRESHOLD,
        "three_share_test": (
            "PASS"
            if recovered == secret
            else "FAIL"
        ),
        "two_share_test": two_share_result,
        "note": (
            "Stage 1 uses a dealer and is only for validating "
            "threshold reconstruction. It is not true DKG."
        ),
    }

    report_path = (
        DKG_DIR
        / "shamir_stage1_result.json"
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
        "Shamir demo three_share=%s two_share=%s",
        report["three_share_test"],
        report["two_share_test"],
    )

    print("\nReport saved:")
    print(report_path)


# ============================================================
# 5. STAGE 2/3 - DEALERLESS DKG-STYLE SIMULATOR
# ============================================================

def run_dkg_simulation():
    """
    Dealerless DKG-style construction:

    Each node i:
      1. chooses a private random constant contribution s_i
      2. builds a random polynomial f_i(x), degree t-1
      3. sends f_i(j) privately to node j

    Node j computes:
        final_share_j = sum_i f_i(j)

    Conceptually:
        global_secret = sum_i s_i

    No single committee node creates the global secret.

    NOTE:
    This simulator's central Python process can see all contributions for
    validation. That visibility must disappear in a real distributed system.
    """
    print("\n==============================================")
    print("STAGE 2/3 - DISTRIBUTED KEY GENERATION")
    print("==============================================")
    print("Committee: 5 hospitals")
    print("Threshold: 3-of-5")
    print("Trusted dealer: NONE")

    threshold = DEFAULT_THRESHOLD

    # Private polynomial generated independently by each node.
    node_polynomials = {}
    private_constant_contributions = {}

    for node_id in NODES:
        private_contribution = random_scalar()

        polynomial = create_polynomial(
            private_contribution,
            threshold,
        )

        node_polynomials[node_id] = polynomial
        private_constant_contributions[node_id] = (
            private_contribution
        )

    # Each receiving node gets one share contribution from every other node.
    received_contributions = {
        node_id: []
        for node_id in NODES
    }

    for sender_id, polynomial in node_polynomials.items():
        for receiver_id in NODES:
            partial_share = evaluate_polynomial(
                polynomial,
                receiver_id,
            )

            received_contributions[
                receiver_id
            ].append(
                {
                    "from_node": sender_id,
                    "value": partial_share,
                }
            )

    # Final distributed share of each node.
    final_shares = []

    for receiver_id in NODES:
        final_share_value = mod(
            sum(
                item["value"]
                for item
                in received_contributions[
                    receiver_id
                ]
            )
        )

        final_shares.append(
            (
                receiver_id,
                final_share_value,
            )
        )

    # Validation only: central simulator computes expected combined secret.
    expected_secret_for_validation = mod(
        sum(
            private_constant_contributions.values()
        )
    )

    reconstructed = lagrange_reconstruct(
        final_shares[:threshold],
        threshold,
    )

    dkg_pass = (
        reconstructed
        == expected_secret_for_validation
    )

    print("\nFinal distributed shares:")

    for node_id, share_value in final_shares:
        print(
            f"{NODES[node_id]} -> Final Share {node_id}: "
            f"{str(share_value)[:18]}..."
        )

    print("\nTEST 1: Reconstruct with 3 final shares")
    print(
        "Result:",
        "PASS"
        if dkg_pass
        else "FAIL",
    )

    print("\nTEST 2: Attempt with only 2 final shares")

    try:
        lagrange_reconstruct(
            final_shares[:2],
            threshold,
        )
        insufficient_test = "FAIL"
    except ValueError:
        insufficient_test = "PASS"

    print(
        "Result:",
        insufficient_test,
    )

    # Public identifier for experiment tracking.
    # This is NOT a real DKG public key.
    public_key_identifier = hashlib.sha256(
        str(
            expected_secret_for_validation
        ).encode("utf-8")
    ).hexdigest()

    report = {
        "stage": "Dealerless DKG-style simulator",
        "committee": {
            str(node_id): name
            for node_id, name in NODES.items()
        },
        "threshold": threshold,
        "trusted_dealer": False,
        "three_share_reconstruction_test": (
            "PASS"
            if dkg_pass
            else "FAIL"
        ),
        "two_share_test": insufficient_test,
        "public_key_identifier_demo_only": (
            public_key_identifier
        ),
        "final_shares": {
            NODES[node_id]: str(value)
            for node_id, value
            in final_shares
        },
        "important_limitations": [
            (
                "The central simulator sees all node contributions "
                "for validation."
            ),
            (
                "No verifiable secret sharing commitments are "
                "implemented yet."
            ),
            (
                "No Byzantine/adversarial node handling is "
                "implemented yet."
            ),
            (
                "This is not yet Groth's full DKG protocol."
            ),
            (
                "Threshold BLS and distributed MK-IPSE KeyGen "
                "are future stages."
            ),
        ],
    }

    report_path = (
        DKG_DIR
        / "dkg_stage2_result.json"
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
        "DKG simulation reconstruction=%s insufficient=%s",
        report["three_share_reconstruction_test"],
        report["two_share_test"],
    )

    print("\nReport saved:")
    print(report_path)

    print("\n==============================================")
    print("WHAT THIS PROVES")
    print("==============================================")
    print(
        "No single hospital created the final secret."
    )
    print(
        "Each hospital contributed randomness."
    )
    print(
        "Any 3 final shares can reconstruct for testing."
    )
    print(
        "Only 2 shares are rejected by the threshold API."
    )

    print("\nNEXT CRYPTOGRAPHIC STEP:")
    print(
        "VSS / share verification -> threshold signatures "
        "-> connect DKC to MK-IPSE key operations."
    )


# ============================================================
# 6. MAIN MENU
# ============================================================

def main():
    print("\n==============================================")
    print("DISTRIBUTED KEY COMMITTEE PROTOTYPE")
    print("==============================================")
    print("1. Shamir Secret Sharing test")
    print("2. Dealerless DKG-style simulation")
    print("3. Run both")

    choice = input(
        "\nChoose option [3]: "
    ).strip() or "3"

    if choice == "1":
        run_shamir_demo()

    elif choice == "2":
        run_dkg_simulation()

    elif choice == "3":
        run_shamir_demo()
        run_dkg_simulation()

    else:
        print("Invalid option.")


if __name__ == "__main__":
    main()
