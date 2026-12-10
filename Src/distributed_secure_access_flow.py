#!/usr/bin/env python3
"""
distributed_secure_access_flow.py
=================================

End-to-end research prototype that REMOVES the old centralized mk_ipse.py
KeyGen() from the doctor search path.

Flow
----
Doctor
  ↓
Signed Credential Verification
  ↓
RBAC + ABAC
  ↓
3-of-5 DKC Threshold Authorization
  ↓
Distributed MK-IPSE Setup
  ↓
Distributed MK-IPSE KeyGen
  ↓
Trapdoor from DISTRIBUTED doctor key
  ↓
Encrypted MK-IPSE Search
  ↓
Abstract MK-IPSE Dec() verification

IMPORTANT
---------
This is an ALGEBRAIC RESEARCH SIMULATOR.

It does NOT yet:
- use a production bilinear-pairing library,
- deploy the five hospitals on separate machines,
- provide a formal security proof for the new distributed composition,
- decrypt the real AES-GCM EMR inside MK-IPSE.

The full EMR remains protected by AES-256-GCM in your existing aes_crypto.py.
This file validates the searchable-encryption/access-control path with the
distributed MK-IPSE doctor key.

Expected project structure:

Data_privacy/
├── src/
│   ├── distributed_secure_access_flow.py
│   ├── distributed_mkipse.py
│   ├── threshold_crypto.py
│   ├── access_control.py
│   ├── credential_manager.py
│   ├── aes_crypto.py
│   └── ...
├── Credentials/
├── Data/
│   ├── Keywords/
│   └── DistributedSecureAccess/
└── Logs/
"""

import hashlib
import itertools
import json
import logging
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

# ============================================================
# 1. IMPORT EXISTING PROJECT MODULES
# ============================================================

try:
    from access_control import (
        get_credentials,
        verify_credential,
    )
except ImportError as error:
    print("\nERROR: Could not import access_control.py")
    print("Keep this file and access_control.py in the same src folder.")
    print(error)
    raise SystemExit(1)

try:
    from distributed_mkipse import (
        P,
        G,
        GENERATOR,
        H,
        authorize_keygen,
        distributed_setup,
        distributed_keygen,
        profile_scalar,
    )
except ImportError as error:
    print("\nERROR: Could not import distributed_mkipse.py")
    print("Keep this file and distributed_mkipse.py in the same src folder.")
    print(error)
    raise SystemExit(1)


# ============================================================
# 2. PROJECT PATHS
# ============================================================

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = (
    SCRIPT_DIR.parent
    if SCRIPT_DIR.name.lower() == "src"
    else SCRIPT_DIR
)

DATA_DIR = PROJECT_ROOT / "Data"
KEYWORDS_DIR = DATA_DIR / "Keywords"
OUT_DIR = DATA_DIR / "DistributedSecureAccess"
LOGS_DIR = PROJECT_ROOT / "Logs"

OUT_DIR.mkdir(parents=True, exist_ok=True)
LOGS_DIR.mkdir(parents=True, exist_ok=True)

LOG_FILE = LOGS_DIR / "distributed_secure_access.log"

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)

logger = logging.getLogger(__name__)


# ============================================================
# 3. TARGET-GROUP ALGEBRAIC SIMULATOR
# ============================================================

def mod(value):
    return value % P


@dataclass(frozen=True)
class GT:
    """
    Simulated target-group element.

    If source elements are:
        g^a and g^b

    then:
        e(g^a, g^b) = GT^(ab)

    The exponent is visible internally ONLY because this is a research
    simulator. Real pairing-group elements do not reveal discrete logs.
    """
    e: int

    def __post_init__(self):
        object.__setattr__(
            self,
            "e",
            mod(self.e),
        )

    def __mul__(self, other):
        return GT(
            self.e + other.e
        )

    def __truediv__(self, other):
        return GT(
            self.e - other.e
        )

    def __pow__(self, scalar):
        return GT(
            self.e * mod(scalar)
        )


def pairing(left, right):
    return GT(
        left.e * right.e
    )


def gt_fingerprint(element):
    return hashlib.sha256(
        (
            "SIMULATED_GT|"
            + str(element.e)
        ).encode("utf-8")
    ).hexdigest()


# ============================================================
# 4. GENERIC HELPERS
# ============================================================

def save_json(path, data):
    path.write_text(
        json.dumps(
            data,
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )


def ask(label, default):
    value = input(
        f"{label} [{default}]: "
    ).strip()

    return value or default


def normalize_keyword(value):
    return " ".join(
        str(value).strip().lower().split()
    )


def keyword_label(keyword):
    """
    Deterministic label for locating the simulated encrypted keyword component.

    NOTE:
    This label is an engineering convenience for the simulator. A production
    searchable-encryption construction must analyze leakage from deterministic
    labels carefully.
    """
    normalized = normalize_keyword(
        keyword
    )

    return hashlib.sha256(
        normalized.encode("utf-8")
    ).hexdigest()


def query_fingerprint(query_words):
    normalized = "|".join(
        normalize_keyword(word)
        for word in query_words
    )

    return hashlib.sha256(
        normalized.encode("utf-8")
    ).hexdigest()


# ============================================================
# 5. FLEXIBLE KEYWORD-FILE LOADER
# ============================================================

def _collect_keyword_strings(value):
    """
    Accept several likely parser-output shapes without requiring mk_ipse.py.

    Supported examples:
      ["asthma self management", ...]
      [{"keyword": "asthma self management"}, ...]
      {"keywords": [...]}
      {"candidate_keywords": [...]}
    """

    results = []

    if isinstance(value, str):
        text = normalize_keyword(
            value
        )
        if text:
            results.append(
                text
            )

    elif isinstance(value, list):
        for item in value:
            results.extend(
                _collect_keyword_strings(
                    item
                )
            )

    elif isinstance(value, dict):
        preferred_keys = (
            "keyword",
            "term",
            "text",
            "display",
            "concept",
            "name",
        )

        for key in preferred_keys:
            if key in value:
                results.extend(
                    _collect_keyword_strings(
                        value[key]
                    )
                )
                return results

        # For nested keyword containers.
        for key in (
            "keywords",
            "candidate_keywords",
            "medical_keywords",
            "search_keywords",
            "concepts",
        ):
            if key in value:
                results.extend(
                    _collect_keyword_strings(
                        value[key]
                    )
                )

    return results


def load_keyword_file(path):
    document = json.loads(
        path.read_text(
            encoding="utf-8"
        )
    )

    candidates = []

    if isinstance(
        document,
        dict,
    ):
        for key in (
            "keywords",
            "candidate_keywords",
            "medical_keywords",
            "search_keywords",
            "concepts",
        ):
            if key in document:
                candidates.extend(
                    _collect_keyword_strings(
                        document[key]
                    )
                )

        # Last-resort scan only if no explicit keyword container exists.
        if not candidates:
            candidates.extend(
                _collect_keyword_strings(
                    document
                )
            )

    elif isinstance(
        document,
        list,
    ):
        candidates.extend(
            _collect_keyword_strings(
                document
            )
        )

    # Remove duplicates while preserving order.
    seen = set()
    keywords = []

    for item in candidates:
        normalized = normalize_keyword(
            item
        )

        if (
            normalized
            and normalized not in seen
        ):
            seen.add(
                normalized
            )
            keywords.append(
                normalized
            )

    return (
        document,
        keywords,
    )


# ============================================================
# 6. CREDENTIAL / RBAC / ABAC HELPERS
# ============================================================

def combine_verified_claims(
    verification_results,
):
    claims = {}

    for result in verification_results:
        if result["valid"]:
            claims.update(
                result.get(
                    "claims",
                    {}
                )
            )

    return claims


def required_credentials_present(
    verification_results,
):
    required_types = {
        "medical_license",
        "hospital_employment",
        "specialty",
    }

    valid_types = {
        result["credential_type"]
        for result
        in verification_results
        if result["valid"]
    }

    return required_types.issubset(
        valid_types
    )


def evaluate_access_policy(
    doctor_profile,
    required_profile,
):
    return {
        "role": (
            doctor_profile.get(
                "role"
            )
            == required_profile[
                "role"
            ]
        ),
        "specialty": (
            doctor_profile.get(
                "specialty"
            )
            == required_profile[
                "specialty"
            ]
        ),
        "license_status": (
            doctor_profile.get(
                "license_status"
            )
            == required_profile[
                "license_status"
            ]
        ),
        "hospital": (
            doctor_profile.get(
                "hospital"
            )
            == required_profile[
                "hospital"
            ]
        ),
    }


# ============================================================
# 7. MK-IPSE POLICY VECTORS
# ============================================================

def make_policy_and_doctor_vectors(
    required_profile,
    doctor_profile,
):
    """
    Same 2-dimensional prototype encoding used previously:

        doctor y = [1, doctor_profile_scalar]
        policy x = [-required_profile_scalar, 1]

    Thus:
        <x,y> = 0

    exactly when the profile scalar matches the required policy scalar.
    """

    required_scalar = profile_scalar(
        required_profile[
            "role"
        ],
        required_profile[
            "specialty"
        ],
        required_profile[
            "license_status"
        ],
        required_profile[
            "hospital"
        ],
    )

    doctor_scalar = profile_scalar(
        doctor_profile[
            "role"
        ],
        doctor_profile[
            "specialty"
        ],
        doctor_profile[
            "license_status"
        ],
        doctor_profile[
            "hospital"
        ],
    )

    x = [
        mod(
            -required_scalar
        ),
        1,
    ]

    y = [
        1,
        doctor_scalar,
    ]

    inner_product = mod(
        x[0] * y[0]
        + x[1] * y[1]
    )

    return (
        x,
        y,
        inner_product,
    )


# ============================================================
# 8. DISTRIBUTED-KEY MK-IPSE ENCRYPTION
# ============================================================

def mkipse_encrypt_index(
    setup_state,
    keywords,
    policy_vector,
    patient_reference,
):
    """
    Uses ONLY distributed Setup public parameters.

    No centralized master secret is reconstructed here.

    Public parameters used:
        g^alpha
        h = g^beta
        h_i = g^s_i

    For random t:

        ct*   = h^t
        ct_m  = M * e(g,g)^(alpha*t)
        ct_w  = e(g,g)^(alpha*t) * e(g^H(w), g^t)
        ct_i  = h_i^t * g^x_i

    M is an abstract target-group message token for MK-IPSE correctness.
    The actual large EMR remains AES-GCM encrypted separately.
    """

    public = setup_state[
        "public_parameters"
    ]

    t = secrets.randbelow(
        P - 1
    ) + 1

    # Abstract message token.
    # It represents a protected record handle / key token only for the
    # algebraic Dec() correctness test.
    message_token = GT(
        H(
            "abstract-emr-token|"
            + patient_reference
        )
    )

    # e(g^alpha, g^t) = e(g,g)^(alpha*t)
    alpha_t = pairing(
        public[
            "g_alpha"
        ],
        GENERATOR ** t,
    )

    ct_star = (
        public["h"]
        ** t
    )

    ct_m = (
        message_token
        * alpha_t
    )

    keyword_components = {}

    for keyword in keywords:
        normalized = normalize_keyword(
            keyword
        )

        hw = H(
            normalized
        )

        keyword_pairing = pairing(
            GENERATOR ** hw,
            GENERATOR ** t,
        )

        ct_w = (
            alpha_t
            * keyword_pairing
        )

        keyword_components[
            keyword_label(
                normalized
            )
        ] = ct_w

    attribute_components = []

    for index, x_i in enumerate(
        policy_vector
    ):
        hi = public[
            "hi"
        ][index]

        ct_i = (
            (hi ** t)
            * (
                GENERATOR
                ** x_i
            )
        )

        attribute_components.append(
            ct_i
        )

    return {
        "ct_star": ct_star,
        "ct_m": ct_m,
        "keyword_components": (
            keyword_components
        ),
        "attribute_components": (
            attribute_components
        ),
        "message_token": (
            message_token
        ),
        "keyword_count": len(
            keywords
        ),
    }


# ============================================================
# 9. TRAPDOOR FROM DISTRIBUTED DOCTOR KEY
# ============================================================

def mkipse_trapdoor(
    distributed_key,
    query_words,
    doctor_vector,
):
    """
    IMPORTANT:
    No centralized KeyGen occurs here.

    We use the distributed doctor-key components already produced:

        sk1 = g^((alpha+mu)/beta)
        sk2 = g^(1/beta)
        sk3 = g^theta
        sky = g^((mu-theta<s,y>)/beta)

    For d' query terms:

        T*  = sk1^d' * sk2^(sum H(w'))
        T_i = sk3^(y_i)
    """

    normalized_query = [
        normalize_keyword(
            word
        )
        for word in query_words
    ]

    normalized_query = [
        word
        for word in normalized_query
        if word
    ]

    if not normalized_query:
        raise ValueError(
            "At least one query keyword is required."
        )

    d_prime = len(
        normalized_query
    )

    sum_hashes = mod(
        sum(
            H(word)
            for word
            in normalized_query
        )
    )

    t_star = (
        (
            distributed_key[
                "sk1"
            ]
            ** d_prime
        )
        * (
            distributed_key[
                "sk2"
            ]
            ** sum_hashes
        )
    )

    t_i = [
        (
            distributed_key[
                "sk3"
            ]
            ** y_i
        )
        for y_i
        in doctor_vector
    ]

    return {
        "query_words": (
            normalized_query
        ),
        "d_prime": (
            d_prime
        ),
        "t_star": (
            t_star
        ),
        "t_i": (
            t_i
        ),
        "sky": (
            distributed_key[
                "sky"
            ]
        ),
    }


# ============================================================
# 10. MK-IPSE SEARCH
# ============================================================

def _compute_access_term(
    ciphertext,
    trapdoor,
):
    """
    B = e(ct*, sky) * product_i e(T_i, ct_i)

    If policy is satisfied:
        B = e(g,g)^(mu*t)
    """

    B = pairing(
        ciphertext[
            "ct_star"
        ],
        trapdoor[
            "sky"
        ],
    )

    for T_i, ct_i in zip(
        trapdoor[
            "t_i"
        ],
        ciphertext[
            "attribute_components"
        ],
    ):
        B = (
            B
            * pairing(
                T_i,
                ct_i,
            )
        )

    return B


def mkipse_search(
    ciphertext,
    trapdoor,
):
    """
    Search for ALL requested query terms.

    The simulator uses SHA-256 keyword labels to locate ciphertext components.
    The labels do not expose the plaintext keyword in the saved report.

    For d' terms:

        D  = e(ct*, T*) / B^d'
        D' = product_j ct_wj

    Match iff D == D'.
    """

    query_words = trapdoor[
        "query_words"
    ]

    labels = [
        keyword_label(
            word
        )
        for word in query_words
    ]

    # If any encrypted component is absent, the multi-keyword query is a NO MATCH.
    if any(
        label
        not in ciphertext[
            "keyword_components"
        ]
        for label
        in labels
    ):
        return {
            "match": False,
            "policy_search_computation_completed": (
                True
            ),
            "B": _compute_access_term(
                ciphertext,
                trapdoor,
            ),
            "reason": (
                "One or more encrypted keyword components "
                "were not present in the index."
            ),
        }

    B = _compute_access_term(
        ciphertext,
        trapdoor,
    )

    D = (
        pairing(
            ciphertext[
                "ct_star"
            ],
            trapdoor[
                "t_star"
            ],
        )
        / (
            B
            ** trapdoor[
                "d_prime"
            ]
        )
    )

    D_prime = GT(0)

    for label in labels:
        D_prime = (
            D_prime
            * ciphertext[
                "keyword_components"
            ][label]
        )

    match = (
        D.e
        == D_prime.e
    )

    return {
        "match": (
            match
        ),
        "policy_search_computation_completed": (
            True
        ),
        "B": B,
        "reason": (
            "Encrypted multi-keyword equation matched."
            if match
            else (
                "Encrypted search equation did not match; "
                "policy attributes or query terms do not satisfy the ciphertext."
            )
        ),
    }


# ============================================================
# 11. MK-IPSE DEC
# ============================================================

def mkipse_dec(
    ciphertext,
    search_result,
    distributed_key,
):
    """
    Original-style algebraic decryption:

        m = ct_m * B / e(ct*, sk1)

    because when the access policy is satisfied:

        ct_m = m * e(g,g)^(alpha*t)
        B    = e(g,g)^(mu*t)
        e(ct*,sk1) = e(g,g)^((alpha+mu)*t)
    """

    if not search_result[
        "match"
    ]:
        return {
            "success": False,
            "recovered": None,
        }

    numerator = (
        ciphertext[
            "ct_m"
        ]
        * search_result[
            "B"
        ]
    )

    denominator = pairing(
        ciphertext[
            "ct_star"
        ],
        distributed_key[
            "sk1"
        ],
    )

    recovered = (
        numerator
        / denominator
    )

    success = (
        recovered.e
        == ciphertext[
            "message_token"
        ].e
    )

    return {
        "success": (
            success
        ),
        "recovered": (
            recovered
        ),
    }


# ============================================================
# 12. MAIN END-TO-END FLOW
# ============================================================

def main():

    print("\n====================================================")
    print("DISTRIBUTED SECURE DOCTOR ACCESS")
    print("Credentials -> DKC -> Distributed MK-IPSE -> Search")
    print("====================================================")

    # --------------------------------------------------------
    # STEP 1: Doctor credential verification
    # --------------------------------------------------------

    doctor_id = input(
        "\nDoctor ID [D001]: "
    ).strip() or "D001"

    print(
        "\nSTEP 1 - Verify signed doctor credentials"
    )

    credentials = get_credentials(
        doctor_id
    )

    if not credentials:
        print(
            "\nACCESS DENIED: no credentials found."
        )
        return

    verification_results = []

    for credential in credentials:
        result = verify_credential(
            credential,
            doctor_id,
        )

        verification_results.append(
            result
        )

        print(
            f"{result['credential_type']}: "
            f"{'VALID' if result['valid'] else 'INVALID'}"
        )

        for reason in result.get(
            "reasons",
            [],
        ):
            print(
                f"  Reason: {reason}"
            )

    if not required_credentials_present(
        verification_results
    ):
        print(
            "\nACCESS DENIED: required signed credentials "
            "are missing or invalid."
        )
        return

    verified_claims = (
        combine_verified_claims(
            verification_results
        )
    )

    doctor_profile = {
        "role": verified_claims.get(
            "role"
        ),
        "specialty": verified_claims.get(
            "specialty"
        ),
        "license_status": verified_claims.get(
            "license_status"
        ),
        "hospital": verified_claims.get(
            "hospital"
        ),
    }

    print("\nVerified doctor profile:")
    for key, value in doctor_profile.items():
        print(
            f"  {key}: {value}"
        )

    # --------------------------------------------------------
    # STEP 2: Patient / keyword file
    # --------------------------------------------------------

    print(
        "\nSTEP 2 - Select patient keyword file"
    )

    filename = input(
        "Keyword filename "
        "[patient_1402cab0_keywords.json]: "
    ).strip() or "patient_1402cab0_keywords.json"

    if not filename.lower().endswith(
        ".json"
    ):
        filename += ".json"

    keyword_path = (
        KEYWORDS_DIR
        / filename
    )

    if not keyword_path.exists():
        print(
            "\nERROR: keyword file not found:"
        )
        print(
            keyword_path
        )

        available = sorted(
            KEYWORDS_DIR.glob(
                "*.json"
            )
        )

        if available:
            print(
                "\nAvailable keyword files:"
            )
            for item in available:
                print(
                    f"  - {item.name}"
                )

        return

    keyword_document, keywords = (
        load_keyword_file(
            keyword_path
        )
    )

    if not keywords:
        print(
            "\nERROR: no usable keywords were found in the selected file."
        )
        return

    patient_reference = str(
        keyword_document.get(
            "patient_id"
        )
        if isinstance(
            keyword_document,
            dict,
        )
        else ""
    ).strip()

    if not patient_reference:
        patient_reference = (
            keyword_path.stem
        )

    print(
        f"Patient reference: {patient_reference}"
    )
    print(
        f"Keywords loaded: {len(keywords)}"
    )

    print(
        "\nIndexed concepts:"
    )
    for keyword in keywords[:10]:
        print(
            f"  - {keyword}"
        )

    # --------------------------------------------------------
    # STEP 3: Access policy
    # --------------------------------------------------------

    print(
        "\nSTEP 3 - Define patient access policy"
    )

    required_profile = {
        "role": ask(
            "Required role",
            "Doctor",
        ),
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

    policy_checks = (
        evaluate_access_policy(
            doctor_profile,
            required_profile,
        )
    )

    print(
        "\nRBAC / ABAC results:"
    )

    for key, passed in policy_checks.items():
        print(
            f"  {key}: "
            f"{'PASS' if passed else 'FAIL'}"
        )

    if not all(
        policy_checks.values()
    ):
        print(
            "\nACCESS DENIED: RBAC/ABAC policy failed."
        )
        return

    x, y, inner_product = (
        make_policy_and_doctor_vectors(
            required_profile,
            doctor_profile,
        )
    )

    print(
        "  MK-IPSE inner product:",
        inner_product,
    )

    if inner_product != 0:
        print(
            "\nACCESS DENIED: MK-IPSE policy vector does not satisfy <x,y>=0."
        )
        return

    # --------------------------------------------------------
    # STEP 4: DKC authorization
    # --------------------------------------------------------

    print(
        "\nSTEP 4 - 3-of-5 DKC authorization for distributed KeyGen"
    )

    authorization = authorize_keygen(
        doctor_id,
        patient_reference,
    )

    print(
        "Threshold authorization:",
        (
            "PASS"
            if authorization[
                "approved"
            ]
            else "FAIL"
        ),
    )

    if authorization.get(
        "selected_nodes"
    ):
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
            "\nACCESS DENIED: DKC authorization failed."
        )
        return

    # --------------------------------------------------------
    # STEP 5: Distributed Setup
    # --------------------------------------------------------

    print(
        "\nSTEP 5 - Distributed MK-IPSE Setup"
    )

    setup_state = (
        distributed_setup()
    )

    print(
        "Distributed Setup VSS:",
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
            "\nSTOP: distributed Setup share verification failed."
        )
        return

    # --------------------------------------------------------
    # STEP 6: Distributed KeyGen
    # --------------------------------------------------------

    print(
        "\nSTEP 6 - Distributed MK-IPSE doctor KeyGen"
    )

    keygen_state = (
        distributed_keygen(
            setup_state,
            doctor_profile,
        )
    )

    print(
        "Masked beta inverse:",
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

    if not (
        keygen_state[
            "beta_inverse_check"
        ]
        and keygen_state[
            "mpc_vss_pass"
        ]
    ):
        print(
            "\nSTOP: distributed MK-IPSE KeyGen failed."
        )
        return

    distributed_doctor_key = (
        keygen_state[
            "key"
        ]
    )

    # --------------------------------------------------------
    # STEP 7: Encrypt searchable index
    # --------------------------------------------------------

    print(
        "\nSTEP 7 - Build MK-IPSE encrypted keyword index"
    )

    ciphertext = (
        mkipse_encrypt_index(
            setup_state=(
                setup_state
            ),
            keywords=keywords,
            policy_vector=x,
            patient_reference=(
                patient_reference
            ),
        )
    )

    print(
        f"Encrypted keyword components: "
        f"{ciphertext['keyword_count']}"
    )

    print(
        "Plaintext EMR is NOT stored in this MK-IPSE index."
    )

    # --------------------------------------------------------
    # STEP 8: Doctor query / trapdoor
    # --------------------------------------------------------

    print(
        "\nSTEP 8 - Generate trapdoor from DISTRIBUTED doctor key"
    )

    query_text = input(
        "Enter keyword(s), comma separated: "
    ).strip()

    query_words = [
        normalize_keyword(
            item
        )
        for item in query_text.split(
            ","
        )
        if normalize_keyword(
            item
        )
    ]

    if not query_words:
        print(
            "\nERROR: enter at least one search keyword."
        )
        return

    trapdoor = (
        mkipse_trapdoor(
            distributed_key=(
                distributed_doctor_key
            ),
            query_words=query_words,
            doctor_vector=y,
        )
    )

    print(
        "Trapdoor generation: PASS"
    )
    print(
        "Centralized mk_ipse.py KeyGen(): NOT USED"
    )

    # --------------------------------------------------------
    # STEP 9: Search
    # --------------------------------------------------------

    print(
        "\nSTEP 9 - Encrypted MK-IPSE search"
    )

    search_result = (
        mkipse_search(
            ciphertext,
            trapdoor,
        )
    )

    print(
        "Search result:",
        (
            "MATCH"
            if search_result[
                "match"
            ]
            else "NO MATCH"
        ),
    )

    # --------------------------------------------------------
    # STEP 10: Abstract MK-IPSE Dec
    # --------------------------------------------------------

    print(
        "\nSTEP 10 - MK-IPSE Dec() correctness test"
    )

    dec_result = (
        mkipse_dec(
            ciphertext,
            search_result,
            distributed_doctor_key,
        )
    )

    print(
        "Dec():",
        (
            "PASS"
            if dec_result[
                "success"
            ]
            else (
                "NOT EXECUTED / FAIL"
            )
        ),
    )

    # --------------------------------------------------------
    # FINAL RESULT
    # --------------------------------------------------------

    final_authorized_match = (
        all(
            policy_checks.values()
        )
        and authorization[
            "approved"
        ]
        and setup_state[
            "vss_pass"
        ]
        and keygen_state[
            "beta_inverse_check"
        ]
        and keygen_state[
            "mpc_vss_pass"
        ]
        and search_result[
            "match"
        ]
        and dec_result[
            "success"
        ]
    )

    final_result = (
        "AUTHORIZED + MATCH"
        if final_authorized_match
        else (
            "AUTHORIZED + NO MATCH"
            if (
                all(
                    policy_checks.values()
                )
                and authorization[
                    "approved"
                ]
                and not search_result[
                    "match"
                ]
            )
            else "ACCESS DENIED / CRYPTO FAILURE"
        )
    )

    print(
        "\n===================================================="
    )
    print(
        "FINAL DISTRIBUTED ACCESS RESULT"
    )
    print(
        "===================================================="
    )
    print(
        "Credential verification: PASS"
    )
    print(
        "RBAC / ABAC: PASS"
    )
    print(
        "DKC 3-of-5 authorization: PASS"
    )
    print(
        "Distributed Setup: PASS"
    )
    print(
        "Distributed KeyGen: PASS"
    )
    print(
        "Centralized MK-IPSE KeyGen used: NO"
    )
    print(
        "Encrypted search:",
        (
            "MATCH"
            if search_result[
                "match"
            ]
            else "NO MATCH"
        ),
    )
    print(
        "MK-IPSE Dec:",
        (
            "PASS"
            if dec_result[
                "success"
            ]
            else "N/A"
        ),
    )
    print(
        "\nFINAL RESULT:"
    )
    print(
        final_result
    )

    # --------------------------------------------------------
    # SAFE REPORT
    # --------------------------------------------------------

    report = {
        "timestamp_utc": (
            datetime.now(
                timezone.utc
            ).isoformat()
        ),
        "stage": (
            "End-to-end distributed MK-IPSE "
            "search research prototype"
        ),
        "doctor_id": (
            doctor_id
        ),
        "patient_reference": (
            patient_reference
        ),
        "credential_verification": (
            "PASS"
        ),
        "rbac_abac": {
            key: (
                "PASS"
                if value
                else "FAIL"
            )
            for key, value
            in policy_checks.items()
        },
        "mkipse_inner_product_zero": (
            inner_product == 0
        ),
        "threshold_authorization": {
            "result": (
                "PASS"
                if authorization[
                    "approved"
                ]
                else "FAIL"
            ),
            "selected_nodes": (
                authorization.get(
                    "selected_nodes",
                    [],
                )
            ),
        },
        "distributed_setup": (
            "PASS"
            if setup_state[
                "vss_pass"
            ]
            else "FAIL"
        ),
        "distributed_keygen": {
            "beta_inverse": (
                "PASS"
                if keygen_state[
                    "beta_inverse_check"
                ]
                else "FAIL"
            ),
            "mpc_vss": (
                "PASS"
                if keygen_state[
                    "mpc_vss_pass"
                ]
                else "FAIL"
            ),
            "centralized_keygen_used": (
                False
            ),
        },
        "search": {
            "query_count": (
                len(
                    query_words
                )
            ),
            "query_fingerprint": (
                query_fingerprint(
                    query_words
                )
            ),
            "result": (
                "MATCH"
                if search_result[
                    "match"
                ]
                else "NO_MATCH"
            ),
        },
        "abstract_mkipse_dec": (
            "PASS"
            if dec_result[
                "success"
            ]
            else "NOT_EXECUTED_OR_FAIL"
        ),
        "abstract_message_token_fingerprint": (
            gt_fingerprint(
                ciphertext[
                    "message_token"
                ]
            )
        ),
        "final_result": (
            final_result
        ),
        "security_notes": [
            (
                "Raw master secrets and per-node secret shares "
                "are not written to this report."
            ),
            (
                "Plaintext search keywords are not written to this report; "
                "only a query fingerprint is stored."
            ),
            (
                "MK-IPSE Dec() validates an abstract algebraic message token. "
                "The actual EMR remains protected by AES-256-GCM."
            ),
        ],
        "limitations": [
            (
                "Algebraic simulator; not production pairing cryptography."
            ),
            (
                "Five hospitals are logical nodes inside one Python process."
            ),
            (
                "No formal security proof is claimed for the distributed "
                "MK-IPSE composition."
            ),
            (
                "Deterministic SHA-256 labels are used to locate simulated "
                "encrypted keyword components and introduce equality leakage."
            ),
            (
                "S3, Hyperledger Fabric, AES DEK wrapping, and SIEM "
                "integration are future implementation stages."
            ),
        ],
    }

    safe_patient = hashlib.sha256(
        patient_reference.encode(
            "utf-8"
        )
    ).hexdigest()[:8]

    report_path = (
        OUT_DIR
        / (
            f"{doctor_id}_"
            f"{safe_patient}_"
            f"distributed_secure_access.json"
        )
    )

    save_json(
        report_path,
        report,
    )

    logger.info(
        "doctor=%s patient_hash=%s final=%s",
        doctor_id,
        safe_patient,
        final_result,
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
        "NEXT IMPLEMENTATION AFTER THIS PASSES"
    )
    print(
        "===================================================="
    )
    print(
        "1. Protect/wrap the AES-256 data-encryption key."
    )
    print(
        "2. Store only AES-GCM ciphertext in Amazon S3."
    )
    print(
        "3. Anchor ciphertext hash/reference/audit in Hyperledger Fabric."
    )
    print(
        "4. Emit structured security events for Splunk/Wazuh."
    )


if __name__ == "__main__":
    main()
