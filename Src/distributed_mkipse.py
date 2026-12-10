#!/usr/bin/env python3
"""
distributed_mkipse.py
=====================

Research prototype for DISTRIBUTED MK-IPSE Setup/KeyGen.

Goal
----
Replace the remaining centralized MK-IPSE master-secret operations with a
5-hospital, 3-of-5 distributed computation prototype.

This file implements:

1. Dealerless DKG-style sharing of MK-IPSE master values:
       alpha, beta, s[0], s[1]

2. Feldman-style VSS checks for every DKG contribution.

3. Existing 3-of-5 DKC threshold authorization BEFORE doctor KeyGen.

4. A Shamir-share multiplication protocol with degree reduction.
   With n=5 and threshold t=3, multiplying two degree-2 sharings creates
   degree 4. All 5 nodes then perform distributed re-sharing/degree reduction
   back to degree 2.

5. A masked distributed inversion prototype for beta:
       [beta] and random [r]
       [u] = [beta] * [r]
       reveal u = beta*r
       [1/beta] = [r] * u^(-1)

   Because r is random and secret-shared, the revealed value beta*r masks beta
   in the intended semi-honest algebraic model.

6. Distributed construction of the MK-IPSE doctor key exponents:

       sk1 = g^((alpha + mu)/beta)
       sk2 = g^(1/beta)
       sk3 = g^theta
       sky = g^((mu - theta*<s,y>)/beta)

7. Formula-equivalence validation against the centralized MK-IPSE equations.
   The validation harness reconstructs secrets ONLY to confirm correctness.
   That reconstruction is NOT part of the intended distributed protocol.

IMPORTANT LIMITATIONS
---------------------
- This is an algebraic research simulator, NOT production cryptography.
- All five logical hospitals run inside one Python process.
- The code models DKG/VSS/MPC arithmetic but does not provide real network
  isolation, authenticated channels, asynchronous Byzantine-fault tolerance,
  side-channel resistance, or a formal security proof.
- The threshold-signature layer imported from threshold_crypto.py is also an
  algebraic simulator.
- This prototype does NOT prove that the full TA-free MK-IPSE construction
  inherits the IND-CKA proof of the original paper.
- Do not describe this as a production-ready or formally proven distributed
  MK-IPSE implementation.

Expected project structure:

Data_privacy/
├── src/
│   ├── distributed_mkipse.py
│   ├── threshold_crypto.py
│   ├── secure_access_flow.py
│   ├── mk_ipse.py
│   └── ...
├── Data/
│   └── DistributedMKIPSE/
└── Logs/
"""

import hashlib
import json
import logging
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

try:
    from threshold_crypto import (
        NODES,
        THRESHOLD,
        run_dkg_with_vss,
        create_partial_signature,
        verify_partial_signature,
        combine_partial_signatures,
        verify_combined_signature,
    )
except ImportError as error:
    print("\nERROR: Could not import threshold_crypto.py")
    print("Place distributed_mkipse.py and threshold_crypto.py in the same src folder.")
    print(error)
    raise SystemExit(1)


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
OUT_DIR = DATA_DIR / "DistributedMKIPSE"
LOGS_DIR = PROJECT_ROOT / "Logs"

OUT_DIR.mkdir(parents=True, exist_ok=True)
LOGS_DIR.mkdir(parents=True, exist_ok=True)

LOG_FILE = LOGS_DIR / "distributed_mkipse.log"

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)

logger = logging.getLogger(__name__)


# ============================================================
# 2. FIELD / GROUP SIMULATOR
# ============================================================

# Same BLS12-381 scalar-field order used by the previous simulators.
P = (
    52435875175126190479447740508185965837690552500527637822603658699938581184513
)

TOTAL_NODES = len(NODES)

if TOTAL_NODES != 5 or THRESHOLD != 3:
    raise RuntimeError(
        "This prototype currently expects exactly 5 nodes and threshold 3."
    )

# For threshold=3, Shamir polynomials have degree 2.
# A product has degree 4, so n=5 is exactly enough to reconstruct/degree-reduce it.
if TOTAL_NODES < (2 * THRESHOLD - 1):
    raise RuntimeError(
        "Secure multiplication requires n >= 2t-1 for this prototype."
    )


def mod(value):
    return value % P


def rnd(nonzero=True):
    while True:
        value = secrets.randbelow(P)
        if not nonzero or value != 0:
            return value


def inv(value):
    value = mod(value)

    if value == 0:
        raise ValueError("Cannot invert zero.")

    return pow(value, P - 2, P)


def H(text):
    return int.from_bytes(
        hashlib.sha256(
            text.strip().lower().encode("utf-8")
        ).digest(),
        "big",
    ) % P


@dataclass(frozen=True)
class G:
    """
    Simulated source-group element g^e.

    WARNING:
    In this simulator the exponent is visible internally.
    A real elliptic-curve group element would not reveal its discrete log.
    """
    e: int

    def __post_init__(self):
        object.__setattr__(
            self,
            "e",
            mod(self.e),
        )

    def __mul__(self, other):
        return G(
            self.e + other.e
        )

    def __pow__(self, scalar):
        return G(
            self.e * mod(scalar)
        )


GENERATOR = G(1)


# ============================================================
# 3. SHAMIR / POLYNOMIAL HELPERS
# ============================================================

def evaluate_polynomial(coefficients, x):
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


def random_polynomial(constant, degree):
    return [
        mod(constant)
    ] + [
        rnd(nonzero=False)
        for _ in range(degree)
    ]


def lagrange_coefficient_at_zero(selected_ids, node_id):
    numerator = 1
    denominator = 1

    for other_id in selected_ids:
        if other_id == node_id:
            continue

        numerator = mod(
            numerator * (-other_id)
        )
        denominator = mod(
            denominator * (node_id - other_id)
        )

    return mod(
        numerator * inv(denominator)
    )


def reconstruct(shares, minimum=THRESHOLD):
    """
    Reconstruct a degree-(minimum-1) Shamir secret from at least minimum shares.
    """
    if len(shares) < minimum:
        raise ValueError(
            f"Need at least {minimum} shares; got {len(shares)}."
        )

    selected_ids = list(shares.keys())[:minimum]

    secret = 0

    for node_id in selected_ids:
        coefficient = lagrange_coefficient_at_zero(
            selected_ids,
            node_id,
        )

        secret = mod(
            secret
            + shares[node_id] * coefficient
        )

    return secret


def add_shared(a, b):
    return {
        node_id: mod(
            a[node_id] + b[node_id]
        )
        for node_id in NODES
    }


def sub_shared(a, b):
    return {
        node_id: mod(
            a[node_id] - b[node_id]
        )
        for node_id in NODES
    }


def scale_shared(shares, public_scalar):
    return {
        node_id: mod(
            shares[node_id]
            * public_scalar
        )
        for node_id in NODES
    }


# ============================================================
# 4. FELDMAN-STYLE VSS HELPERS
# ============================================================

def commitments_for_polynomial(coefficients):
    return [
        GENERATOR ** coefficient
        for coefficient in coefficients
    ]


def verify_share(receiver_id, share_value, commitments):
    """
    Verify:
        g^share == product_k C_k^(receiver_id^k)
    """
    left = GENERATOR ** share_value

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

    return left.e == right.e


# ============================================================
# 5. DEALERLESS SHARED-SCALAR GENERATION
# ============================================================

def dkg_shared_scalar(label):
    """
    Every hospital contributes its own degree-(t-1) polynomial.

    The final share at node j is:
        share_j = sum_i f_i(j)

    The conceptual shared secret is:
        secret = sum_i f_i(0)

    No one hospital chooses the complete secret.
    """

    degree = THRESHOLD - 1

    polynomials = {}
    commitments = {}
    received = {
        node_id: []
        for node_id in NODES
    }

    all_vss_pass = True

    for sender_id in NODES:
        contribution = rnd()
        polynomial = random_polynomial(
            contribution,
            degree,
        )

        sender_commitments = (
            commitments_for_polynomial(
                polynomial
            )
        )

        polynomials[sender_id] = polynomial
        commitments[sender_id] = sender_commitments

        for receiver_id in NODES:
            share = evaluate_polynomial(
                polynomial,
                receiver_id,
            )

            valid = verify_share(
                receiver_id,
                share,
                sender_commitments,
            )

            all_vss_pass = (
                all_vss_pass
                and valid
            )

            received[receiver_id].append(
                {
                    "from": sender_id,
                    "share": share,
                    "valid": valid,
                }
            )

    final_shares = {}

    for receiver_id in NODES:
        final_shares[receiver_id] = mod(
            sum(
                item["share"]
                for item
                in received[receiver_id]
                if item["valid"]
            )
        )

    # Public group element g^secret from constant-term commitments.
    public_group_element = G(0)

    for sender_id in NODES:
        public_group_element = (
            public_group_element
            * commitments[sender_id][0]
        )

    logger.info(
        "DKG scalar label=%s vss=%s",
        label,
        all_vss_pass,
    )

    return {
        "label": label,
        "shares": final_shares,
        "public_group_element": public_group_element,
        "vss_pass": all_vss_pass,
    }


# ============================================================
# 6. DISTRIBUTED MULTIPLICATION WITH DEGREE REDUCTION
# ============================================================

def multiply_shared(a, b, label):
    """
    Multiply two degree-2 Shamir sharings without reconstructing a or b.

    Local products:
        p_i = a_i * b_i

    These p_i are points on a degree-4 polynomial h(x) with h(0)=ab.

    Because n=5, all 5 local products can reconstruct h(0). Instead of
    centrally reconstructing ab, each node i re-shares:

        lambda_i * p_i

    using a fresh degree-2 polynomial. Every recipient sums the resulting
    sub-shares. The new degree-2 sharing has constant term:

        sum_i lambda_i p_i = ab

    This models a standard Shamir degree-reduction idea.
    """

    full_ids = list(NODES.keys())

    # Lagrange coefficients for the degree-4 product polynomial using all 5 nodes.
    full_lambdas = {
        node_id: lagrange_coefficient_at_zero(
            full_ids,
            node_id,
        )
        for node_id in full_ids
    }

    recipient_subshares = {
        receiver_id: []
        for receiver_id in NODES
    }

    all_vss_pass = True

    for dealer_id in NODES:
        local_product = mod(
            a[dealer_id]
            * b[dealer_id]
        )

        weighted_product = mod(
            full_lambdas[dealer_id]
            * local_product
        )

        polynomial = random_polynomial(
            weighted_product,
            THRESHOLD - 1,
        )

        commitments = (
            commitments_for_polynomial(
                polynomial
            )
        )

        for receiver_id in NODES:
            subshare = evaluate_polynomial(
                polynomial,
                receiver_id,
            )

            valid = verify_share(
                receiver_id,
                subshare,
                commitments,
            )

            all_vss_pass = (
                all_vss_pass
                and valid
            )

            recipient_subshares[
                receiver_id
            ].append(
                subshare
            )

    product_shares = {
        receiver_id: mod(
            sum(
                recipient_subshares[
                    receiver_id
                ]
            )
        )
        for receiver_id in NODES
    }

    logger.info(
        "MPC multiply label=%s vss=%s",
        label,
        all_vss_pass,
    )

    return (
        product_shares,
        all_vss_pass,
    )


# ============================================================
# 7. MASKED DISTRIBUTED INVERSION
# ============================================================

def inverse_shared(beta_shares):
    """
    Prototype shared inversion:

        [r] <- random nonzero shared mask
        [u] <- [beta] * [r]
        u   <- reconstruct [u]          # u is masked
        [beta^-1] <- [r] * u^-1

    Since:
        r * (beta*r)^-1 = beta^-1

    Only the masked product u is opened in the protocol path.

    NOTE:
    This models the algebraic semi-honest idea. A production protocol still
    needs stronger adversarial protections and a formal security analysis.
    """

    for attempt in range(1, 6):
        r_state = dkg_shared_scalar(
            f"beta_inverse_mask_r_attempt_{attempt}"
        )

        if not r_state["vss_pass"]:
            continue

        u_shares, mult_vss = multiply_shared(
            beta_shares,
            r_state["shares"],
            "masked_beta_times_r",
        )

        if not mult_vss:
            continue

        masked_u = reconstruct(
            u_shares,
            THRESHOLD,
        )

        if masked_u == 0:
            continue

        masked_u_inverse = inv(
            masked_u
        )

        beta_inverse_shares = scale_shared(
            r_state["shares"],
            masked_u_inverse,
        )

        # Public correctness check: [beta] * [beta^-1] should reconstruct to 1.
        check_shares, check_vss = multiply_shared(
            beta_shares,
            beta_inverse_shares,
            "beta_inverse_correctness_check",
        )

        check_value = reconstruct(
            check_shares,
            THRESHOLD,
        )

        return {
            "shares": beta_inverse_shares,
            "masked_value_opened": masked_u,
            "correctness_pass": (
                check_vss
                and check_value == 1
            ),
        }

    raise RuntimeError(
        "Unable to generate a nonzero masked beta inversion."
    )


# ============================================================
# 8. THRESHOLD GROUP OUTPUT
# ============================================================

def group_from_shared_exponent(shares, selected_ids=None):
    """
    Compute g^secret from Shamir shares without reconstructing the scalar secret.

    Each selected node provides:
        g^(share_i)

    The combiner raises each partial group element to the appropriate
    Lagrange coefficient and multiplies them.
    """

    if selected_ids is None:
        selected_ids = list(NODES.keys())[
            :THRESHOLD
        ]

    if len(selected_ids) < THRESHOLD:
        raise ValueError(
            f"Need at least {THRESHOLD} nodes for threshold group output."
        )

    selected_ids = selected_ids[
        :THRESHOLD
    ]

    result = G(0)

    for node_id in selected_ids:
        coefficient = (
            lagrange_coefficient_at_zero(
                selected_ids,
                node_id,
            )
        )

        partial = (
            GENERATOR
            ** shares[node_id]
        )

        result = (
            result
            * (
                partial
                ** coefficient
            )
        )

    return result


def group_fingerprint(group_element):
    """
    Avoid writing simulator exponents to reports.
    """
    return hashlib.sha256(
        (
            "SIMULATED_G1|"
            + str(group_element.e)
        ).encode("utf-8")
    ).hexdigest()


# ============================================================
# 9. DOCTOR ATTRIBUTE VECTOR
# ============================================================

def profile_scalar(
    role,
    specialty,
    license_status,
    hospital,
):
    return H(
        "|".join(
            [
                role.strip().lower(),
                specialty.strip().lower(),
                license_status.strip().lower(),
                hospital.strip().lower(),
            ]
        )
    )


def doctor_vector(profile):
    """
    Matches the 2-dimensional prototype convention used by mk_ipse.py:
        y = [1, doctor_profile_scalar]
    """
    return [
        1,
        profile_scalar(
            profile["role"],
            profile["specialty"],
            profile["license_status"],
            profile["hospital"],
        ),
    ]


# ============================================================
# 10. DKC THRESHOLD AUTHORIZATION
# ============================================================

def authorize_keygen(
    doctor_id,
    patient_reference,
):
    """
    Reuse the already tested DKG/VSS/threshold-signature simulator to gate
    distributed MK-IPSE KeyGen.
    """

    action = (
        "AUTHORIZE_DISTRIBUTED_MKIPSE_KEYGEN"
    )

    message = (
        f"doctor={doctor_id}|"
        f"patient={patient_reference}|"
        f"action={action}"
    )

    auth_dkg = run_dkg_with_vss()

    if not auth_dkg[
        "all_vss_checks_pass"
    ]:
        return {
            "approved": False,
            "reason": "Authorization DKG/VSS failed.",
            "message": message,
            "selected_nodes": [],
        }

    valid_partials = {}

    for node_id in NODES:
        partial = create_partial_signature(
            message,
            auth_dkg[
                "final_shares"
            ][node_id],
        )

        if verify_partial_signature(
            message,
            partial,
            auth_dkg[
                "public_key_shares"
            ][node_id],
        ):
            valid_partials[
                node_id
            ] = partial

    if len(
        valid_partials
    ) < THRESHOLD:
        return {
            "approved": False,
            "reason": "Fewer than 3 valid committee approvals.",
            "message": message,
            "selected_nodes": [],
        }

    selected = dict(
        list(
            valid_partials.items()
        )[:THRESHOLD]
    )

    combined, selected_ids = (
        combine_partial_signatures(
            selected
        )
    )

    valid = verify_combined_signature(
        message,
        combined,
        auth_dkg[
            "group_public_key"
        ],
    )

    return {
        "approved": valid,
        "reason": (
            "3-of-5 threshold authorization valid."
            if valid
            else "Combined threshold signature invalid."
        ),
        "message": message,
        "selected_nodes": [
            NODES[node_id]
            for node_id
            in selected_ids
        ],
        "valid_partial_count": len(
            valid_partials
        ),
    }


# ============================================================
# 11. DISTRIBUTED MK-IPSE SETUP
# ============================================================

def distributed_setup():
    """
    Distributed generation of:
        alpha
        beta
        s = (s0, s1)

    Public parameters are constructed as group elements:
        g^alpha
        h = g^beta
        h_i = g^s_i

    The scalar master values remain Shamir-shared.
    """

    alpha = dkg_shared_scalar(
        "alpha"
    )

    beta = dkg_shared_scalar(
        "beta"
    )

    s0 = dkg_shared_scalar(
        "s0"
    )

    s1 = dkg_shared_scalar(
        "s1"
    )

    vss_pass = all(
        state["vss_pass"]
        for state in (
            alpha,
            beta,
            s0,
            s1,
        )
    )

    return {
        "alpha_shares": alpha["shares"],
        "beta_shares": beta["shares"],
        "s_shares": [
            s0["shares"],
            s1["shares"],
        ],
        "public_parameters": {
            "g_alpha": alpha[
                "public_group_element"
            ],
            "h": beta[
                "public_group_element"
            ],
            "hi": [
                s0[
                    "public_group_element"
                ],
                s1[
                    "public_group_element"
                ],
            ],
        },
        "vss_pass": vss_pass,
    }


# ============================================================
# 12. DISTRIBUTED MK-IPSE KEYGEN
# ============================================================

def distributed_keygen(
    setup_state,
    doctor_profile,
):
    """
    Distributed version of the four doctor-key exponent calculations.

    Central baseline equations:

        sk1 = g^((alpha + mu)/beta)
        sk2 = g^(1/beta)
        sk3 = g^theta
        sky = g^((mu - theta*<s,y>)/beta)

    Here alpha, beta, s, mu, theta are maintained as Shamir sharings.
    """

    y = doctor_vector(
        doctor_profile
    )

    alpha = setup_state[
        "alpha_shares"
    ]

    beta = setup_state[
        "beta_shares"
    ]

    s0 = setup_state[
        "s_shares"
    ][0]

    s1 = setup_state[
        "s_shares"
    ][1]

    # Per-doctor randomness jointly generated by the committee.
    mu_state = dkg_shared_scalar(
        "doctor_mu"
    )

    theta_state = dkg_shared_scalar(
        "doctor_theta"
    )

    if not (
        mu_state["vss_pass"]
        and theta_state["vss_pass"]
    ):
        raise RuntimeError(
            "VSS failed while generating per-doctor randomness."
        )

    mu = mu_state[
        "shares"
    ]

    theta = theta_state[
        "shares"
    ]

    # <s,y> = s0*y0 + s1*y1
    sy = add_shared(
        scale_shared(
            s0,
            y[0],
        ),
        scale_shared(
            s1,
            y[1],
        ),
    )

    # Securely obtain [1/beta].
    beta_inverse = inverse_shared(
        beta
    )

    if not beta_inverse[
        "correctness_pass"
    ]:
        raise RuntimeError(
            "Distributed beta inversion correctness test failed."
        )

    beta_inv = beta_inverse[
        "shares"
    ]

    # sk1 exponent = (alpha + mu) * beta^-1
    alpha_plus_mu = add_shared(
        alpha,
        mu,
    )

    sk1_exp, sk1_vss = multiply_shared(
        alpha_plus_mu,
        beta_inv,
        "sk1_exponent",
    )

    # sk2 exponent = beta^-1
    sk2_exp = beta_inv

    # sk3 exponent = theta
    sk3_exp = theta

    # sky exponent = (mu - theta*<s,y>) * beta^-1
    theta_sy, theta_sy_vss = multiply_shared(
        theta,
        sy,
        "theta_times_inner_product",
    )

    mu_minus_theta_sy = sub_shared(
        mu,
        theta_sy,
    )

    sky_exp, sky_vss = multiply_shared(
        mu_minus_theta_sy,
        beta_inv,
        "sky_exponent",
    )

    all_mpc_vss_pass = all(
        [
            sk1_vss,
            theta_sy_vss,
            sky_vss,
        ]
    )

    # Threshold group outputs.
    sk = {
        "sk1": group_from_shared_exponent(
            sk1_exp
        ),
        "sk2": group_from_shared_exponent(
            sk2_exp
        ),
        "sk3": group_from_shared_exponent(
            sk3_exp
        ),
        "sky": group_from_shared_exponent(
            sky_exp
        ),
    }

    return {
        "doctor_vector": y,
        "key": sk,
        "key_exponent_shares": {
            "sk1": sk1_exp,
            "sk2": sk2_exp,
            "sk3": sk3_exp,
            "sky": sky_exp,
        },
        "mu_shares": mu,
        "theta_shares": theta,
        "beta_inverse_shares": (
            beta_inv
        ),
        "masked_beta_value_opened": (
            beta_inverse[
                "masked_value_opened"
            ]
        ),
        "beta_inverse_check": (
            beta_inverse[
                "correctness_pass"
            ]
        ),
        "mpc_vss_pass": (
            all_mpc_vss_pass
        ),
    }


# ============================================================
# 13. CENTRALIZED-FORMULA VALIDATION HARNESS
# ============================================================

def validate_equivalence(
    setup_state,
    keygen_state,
):
    """
    TEST HARNESS ONLY.

    Reconstructs hidden scalars to verify that the distributed outputs match
    the centralized MK-IPSE equations exactly.

    This reconstruction must NOT be interpreted as part of the target protocol.
    """

    alpha = reconstruct(
        setup_state[
            "alpha_shares"
        ]
    )

    beta = reconstruct(
        setup_state[
            "beta_shares"
        ]
    )

    s = [
        reconstruct(
            shares
        )
        for shares
        in setup_state[
            "s_shares"
        ]
    ]

    mu = reconstruct(
        keygen_state[
            "mu_shares"
        ]
    )

    theta = reconstruct(
        keygen_state[
            "theta_shares"
        ]
    )

    y = keygen_state[
        "doctor_vector"
    ]

    sy = mod(
        s[0] * y[0]
        + s[1] * y[1]
    )

    beta_inv = inv(
        beta
    )

    expected = {
        "sk1": G(
            (alpha + mu)
            * beta_inv
        ),
        "sk2": G(
            beta_inv
        ),
        "sk3": G(
            theta
        ),
        "sky": G(
            (
                mu
                - theta * sy
            )
            * beta_inv
        ),
    }

    actual = keygen_state[
        "key"
    ]

    tests = {
        name: (
            actual[name].e
            == expected[name].e
        )
        for name
        in expected
    }

    # Also check public parameters.
    public = setup_state[
        "public_parameters"
    ]

    tests[
        "public_g_alpha"
    ] = (
        public["g_alpha"].e
        == alpha
    )

    tests[
        "public_h_beta"
    ] = (
        public["h"].e
        == beta
    )

    tests[
        "public_h0"
    ] = (
        public["hi"][0].e
        == s[0]
    )

    tests[
        "public_h1"
    ] = (
        public["hi"][1].e
        == s[1]
    )

    return tests


# ============================================================
# 14. MAIN DEMO
# ============================================================

def main():

    print("\n====================================================")
    print("DISTRIBUTED MK-IPSE SETUP + KEYGEN")
    print("5 Hospitals | 3-of-5 Threshold | Research Simulator")
    print("====================================================")

    print(
        "\nThis stage targets the remaining centralized "
        "MK-IPSE Setup/KeyGen dependency."
    )

    doctor_id = input(
        "\nDoctor ID [D001]: "
    ).strip() or "D001"

    patient_reference = input(
        "Patient reference [1402cab0]: "
    ).strip() or "1402cab0"

    doctor_profile = {
        "role": (
            input(
                "Role [Doctor]: "
            ).strip()
            or "Doctor"
        ),
        "specialty": (
            input(
                "Specialty [Infectious Disease]: "
            ).strip()
            or "Infectious Disease"
        ),
        "license_status": (
            input(
                "License status [Active]: "
            ).strip()
            or "Active"
        ),
        "hospital": (
            input(
                "Hospital [Hospital-A]: "
            ).strip()
            or "Hospital-A"
        ),
    }

    # --------------------------------------------------------
    # STEP 1: Threshold authorization
    # --------------------------------------------------------

    print("\nSTEP 1 - DKC threshold authorization")

    authorization = authorize_keygen(
        doctor_id,
        patient_reference,
    )

    print(
        "Authorization:",
        (
            "PASS"
            if authorization[
                "approved"
            ]
            else "FAIL"
        ),
    )

    if authorization[
        "selected_nodes"
    ]:
        print(
            "Approving nodes:"
        )

        for node in authorization[
            "selected_nodes"
        ]:
            print(
                f"  - {node}"
            )

    if not authorization[
        "approved"
    ]:
        print(
            "\nKEYGEN DENIED - threshold authorization failed."
        )
        return

    # --------------------------------------------------------
    # STEP 2: Distributed Setup
    # --------------------------------------------------------

    print("\nSTEP 2 - Distributed MK-IPSE Setup")
    print(
        "Generating shared alpha, beta, s0 and s1..."
    )

    setup_state = distributed_setup()

    print(
        "Setup VSS checks:",
        (
            "PASS"
            if setup_state[
                "vss_pass"
            ]
            else "FAIL"
        ),
    )

    if not setup_state[
        "vss_pass"
    ]:
        print(
            "SETUP FAILED - invalid distributed share detected."
        )
        return

    print(
        "No single hospital selected the complete alpha/beta/s values."
    )

    # --------------------------------------------------------
    # STEP 3: Distributed KeyGen
    # --------------------------------------------------------

    print("\nSTEP 3 - Distributed doctor KeyGen")
    print(
        "Generating committee-shared mu and theta..."
    )
    print(
        "Computing shared 1/beta using masked inversion..."
    )
    print(
        "Computing sk1, sk2, sk3 and sky with MPC-style share arithmetic..."
    )

    keygen_state = distributed_keygen(
        setup_state,
        doctor_profile,
    )

    print(
        "Masked beta inversion:",
        (
            "PASS"
            if keygen_state[
                "beta_inverse_check"
            ]
            else "FAIL"
        ),
    )

    print(
        "MPC/VSS arithmetic:",
        (
            "PASS"
            if keygen_state[
                "mpc_vss_pass"
            ]
            else "FAIL"
        ),
    )

    # --------------------------------------------------------
    # STEP 4: Threshold requirement test
    # --------------------------------------------------------

    print("\nSTEP 4 - Threshold output test")

    two_node_rejected = False

    try:
        group_from_shared_exponent(
            keygen_state[
                "key_exponent_shares"
            ]["sk1"],
            selected_ids=[
                1,
                2,
            ],
        )
    except ValueError:
        two_node_rejected = True

    print(
        "2-of-5 key output rejected:",
        (
            "PASS"
            if two_node_rejected
            else "FAIL"
        ),
    )

    # --------------------------------------------------------
    # STEP 5: Formula-equivalence validation
    # --------------------------------------------------------

    print("\nSTEP 5 - Compare with centralized MK-IPSE equations")
    print(
        "NOTE: secret reconstruction occurs here ONLY inside "
        "the validation harness."
    )

    equivalence = validate_equivalence(
        setup_state,
        keygen_state,
    )

    for name, passed in equivalence.items():
        print(
            f"{name}: "
            f"{'PASS' if passed else 'FAIL'}"
        )

    all_equivalence_pass = all(
        equivalence.values()
    )

    # --------------------------------------------------------
    # Final result
    # --------------------------------------------------------

    final_tests = {
        "threshold_authorization": (
            authorization[
                "approved"
            ]
        ),
        "distributed_setup_vss": (
            setup_state[
                "vss_pass"
            ]
        ),
        "masked_beta_inverse": (
            keygen_state[
                "beta_inverse_check"
            ]
        ),
        "distributed_mpc_vss": (
            keygen_state[
                "mpc_vss_pass"
            ]
        ),
        "two_of_five_rejected": (
            two_node_rejected
        ),
        "central_formula_equivalence": (
            all_equivalence_pass
        ),
    }

    final_pass = all(
        final_tests.values()
    )

    print("\n====================================================")
    print("DISTRIBUTED MK-IPSE TEST RESULTS")
    print("====================================================")

    for name, passed in final_tests.items():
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

    print(
        "\nGenerated doctor key components "
        "(fingerprints only):"
    )

    for name, group_element in keygen_state[
        "key"
    ].items():
        print(
            f"{name}: "
            f"{group_fingerprint(group_element)[:24]}..."
        )

    # --------------------------------------------------------
    # Save safe report (no raw master secrets / shares)
    # --------------------------------------------------------

    report = {
        "timestamp_utc": (
            datetime.now(
                timezone.utc
            ).isoformat()
        ),
        "stage": (
            "Distributed MK-IPSE Setup/KeyGen "
            "research prototype"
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
        "doctor_profile": (
            doctor_profile
        ),
        "authorization": {
            "approved": (
                authorization[
                    "approved"
                ]
            ),
            "selected_nodes": (
                authorization[
                    "selected_nodes"
                ]
            ),
            "valid_partial_count": (
                authorization.get(
                    "valid_partial_count",
                    0,
                )
            ),
        },
        "tests": {
            name: (
                "PASS"
                if passed
                else "FAIL"
            )
            for name, passed
            in final_tests.items()
        },
        "equation_tests": {
            name: (
                "PASS"
                if passed
                else "FAIL"
            )
            for name, passed
            in equivalence.items()
        },
        "doctor_key_fingerprints": {
            name: group_fingerprint(
                group_element
            )
            for name, group_element
            in keygen_state[
                "key"
            ].items()
        },
        "final_result": (
            "PASS"
            if final_pass
            else "FAIL"
        ),
        "security_note": (
            "Report intentionally excludes raw master secrets, "
            "per-node shares, mu, theta, and simulator exponents."
        ),
        "limitations": [
            (
                "Algebraic simulator only; not production cryptography."
            ),
            (
                "All logical hospitals execute in one Python process."
            ),
            (
                "Masked inversion is a research prototype and has not "
                "been formally proven here against malicious adversaries."
            ),
            (
                "No asynchronous Byzantine-fault-tolerant DKG protocol "
                "is implemented in this file."
            ),
            (
                "The original MK-IPSE IND-CKA proof does not automatically "
                "apply to this new distributed composition."
            ),
            (
                "Full Enc/Trapdoor/Search/Dec integration with the distributed "
                "key object is the next implementation step."
            ),
        ],
    }

    report_path = (
        OUT_DIR
        / (
            f"{doctor_id}_"
            f"{patient_reference[:8]}_"
            f"distributed_mkipse_keygen.json"
        )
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
        "Distributed MK-IPSE doctor=%s patient=%s final=%s",
        doctor_id,
        patient_reference,
        report["final_result"],
    )

    print("\nReport saved:")
    print(report_path)

    print("\n====================================================")
    print("WHAT IS IMPLEMENTED NOW")
    print("====================================================")
    print("Credential Issuers / RBAC / ABAC")
    print("        ↓")
    print("3-of-5 DKC authorization")
    print("        ↓")
    print("Distributed alpha / beta / s Setup")
    print("        ↓")
    print("Masked distributed beta inversion")
    print("        ↓")
    print("Distributed MK-IPSE doctor KeyGen prototype")
    print("        ↓")
    print("Threshold-generated doctor key components")

    print("\nNEXT:")
    print(
        "Integrate this distributed key object into "
        "Trapdoor/Search/Dec, then protect the AES data key."
    )


if __name__ == "__main__":
    main()
