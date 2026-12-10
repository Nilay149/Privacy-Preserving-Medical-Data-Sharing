#!/usr/bin/env python3
"""
NEW SYSTEM - FAST PYTHON ENCRYPTION BENCHMARK

Python application code + compiled native BLS12-381 backend through
py_arkworks_bls12381.

This keeps the same experiment already validated:
  - real project keywords from Data/Keywords
  - real project access-control attributes
  - W = 20 fixed
  - attributes = 5,10,15,20,25,30
  - n real attributes -> n+1 policy-vector dimension
  - only Enc is timed
  - DKG/setup remains outside the timer
"""

import argparse
import csv
import hashlib
import json
import secrets
import statistics
import time
import random
from pathlib import Path

from py_arkworks_bls12381 import G1Point, G2Point, GT, Scalar

ATTR_COUNTS = [5, 10, 15, 20, 25, 30, 35, 40, 45, 50]
W = 20

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent if SCRIPT_DIR.name.lower() == "src" else SCRIPT_DIR
DATA_DIR = PROJECT_ROOT / "Data"
KEYWORDS_DIR = DATA_DIR / "Keywords"
RESULT_DIR = DATA_DIR / "PerformanceBenchmark"
RESULT_DIR.mkdir(parents=True, exist_ok=True)

SEARCH_DIRS = [
    PROJECT_ROOT / "Credentials",
    DATA_DIR / "Credentials",
    DATA_DIR / "AccessControl",
    DATA_DIR / "Policies",
    PROJECT_ROOT / "Policies",
]

ACCESS_KEYS = {
    "role","specialty","license_status","hospital","department","organization",
    "employment_status","credential_type","issuer","issuer_name","license_type",
    "board","medical_board","affiliation","position","job_title","facility",
    "clinic","care_team","clearance","access_level","employment_type",
    "credential_status","credential_expiration_status",
    "identity_assurance_level","authentication_assurance_level",
    "mfa_status","device_trust","network_zone","location_scope",
    "patient_relationship","purpose_of_use","consent_status","consent_scope",
    "emergency_access","break_glass_authorized",
    "data_sensitivity_clearance","record_scope","minimum_necessary_scope",
    "shift_status","training_status","hipaa_training_status",
    "security_training_status","background_check_status",
    "sanctions_check_status","npi_status","dea_status",
    "hospital_privileges","privilege_scope","revocation_status"
}


def norm(v):
    return " ".join(str(v).strip().split())


def kw_collect(v):
    out = []

    if isinstance(v, str):
        t = norm(v).lower()
        if t:
            out.append(t)

    elif isinstance(v, list):
        for x in v:
            out.extend(kw_collect(x))

    elif isinstance(v, dict):
        for k in ("keyword","term","text","display","concept","name"):
            if k in v:
                out.extend(kw_collect(v[k]))
                return out

        for k in (
            "keywords",
            "candidate_keywords",
            "medical_keywords",
            "search_keywords",
            "concepts",
        ):
            if k in v:
                out.extend(kw_collect(v[k]))

    return out


def load_keywords():
    vals = []
    prov = []
    seen = set()

    for p in sorted(KEYWORDS_DIR.glob("*.json")):
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue

        cand = []

        if isinstance(doc, dict):
            for k in (
                "keywords",
                "candidate_keywords",
                "medical_keywords",
                "search_keywords",
                "concepts",
            ):
                if k in doc:
                    cand.extend(kw_collect(doc[k]))

            if not cand:
                cand.extend(kw_collect(doc))

        elif isinstance(doc, list):
            cand.extend(kw_collect(doc))

        for x in cand:
            x = norm(x).lower()

            if x and x not in seen:
                seen.add(x)
                vals.append(x)
                prov.append((x, p.name))

    return vals, prov


def attr_collect(v, out=None):
    if out is None:
        out = []

    if isinstance(v, dict):
        for k, val in v.items():
            kn = str(k).strip().lower()

            if kn in ACCESS_KEYS:
                if isinstance(val, (str, int, float, bool)):
                    t = norm(val)
                    if t:
                        out.append(f"{kn}={t}")

                elif isinstance(val, list):
                    for item in val:
                        if isinstance(item, (str, int, float, bool)):
                            t = norm(item)
                            if t:
                                out.append(f"{kn}={t}")

            attr_collect(val, out)

    elif isinstance(v, list):
        for item in v:
            attr_collect(item, out)

    return out


def load_attributes():
    vals = []
    prov = []
    seen = set()

    baseline = [
        "role=Doctor",
        "specialty=Infectious Disease",
        "license_status=Active",
        "hospital=Hospital-A",
    ]

    for a in baseline:
        seen.add(a.lower())
        vals.append(a)
        prov.append((a, "existing application policy"))

    for d in SEARCH_DIRS:
        if not d.exists():
            continue

        for p in sorted(d.rglob("*.json")):
            try:
                doc = json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                continue

            for a in attr_collect(doc):
                if a.lower() not in seen:
                    seen.add(a.lower())
                    vals.append(a)

                    try:
                        src = str(p.relative_to(PROJECT_ROOT))
                    except Exception:
                        src = str(p)

                    prov.append((a, src))

    return vals, prov


def scalar_from_bytes(data: bytes) -> Scalar:
    return Scalar.from_be_bytes_mod_order(data)


def hash_scalar(text: str) -> Scalar:
    return scalar_from_bytes(
        hashlib.sha256(text.encode("utf-8")).digest()
    )


def random_scalar() -> Scalar:
    while True:
        s = scalar_from_bytes(secrets.token_bytes(32))
        if not s.is_zero():
            return s



def gt_pow(base, exponent):
    """
    GT exponentiation using square-and-multiply.

    Research benchmark implementation:
    does not expose master secret alpha to Enc.
    """
    if isinstance(exponent, Scalar):
        exponent = int.from_bytes(
            exponent.to_be_bytes(), "big"
        )

    if exponent < 0:
        raise ValueError("Negative exponent not supported")

    result = GT.one()

    while exponent > 0:
        if exponent & 1:
            result = result * base

        exponent >>= 1

        if exponent:
            base = base * base

    return result


def system_setup(n: int):
    """
    Shared MK-IPSE Setup for Enc, KeyGen, Trapdoor and Search.
    Setup is OUTSIDE all benchmark timers.
    """
    alpha = random_scalar()
    beta = random_scalar()

    g1 = G1Point()
    g2 = G2Point()

    # s_i values used by both ciphertext and doctor's key.
    s = [random_scalar() for _ in range(n + 1)]

    msk = {
        "alpha": alpha,
        "beta": beta,
        "s": s,
    }

    # Public encryption parameter:
    # Y = e(g1, g2)^alpha
    Y = GT.pairing(g1 * alpha, g2)

    pp = {
        "Y": Y,
        "h2": g2 * beta,
        "hi1": [g1 * si for si in s],
    }

    return msk, pp
def make_authorized_vectors(attrs):
    """
    Paper-style authorized x and y vectors.

    For this benchmark:
      - the selected doctor's n attributes form the policy
      - y_i = 1 because the doctor possesses each selected attribute
      - x_(n+1) is chosen so <x,y> = 0

    This guarantees an authorized doctor for the positive Search test.
    """
    n = len(attrs)

    # Random policy components for the n attributes.
    x_main = [random_scalar() for _ in range(n)]

    total = Scalar(0)
    for xi in x_main:
        total = total + xi

    # x_(n+1) = -sum(x_i)
    # Scalar arithmetic is modulo the BLS12-381 scalar field.
    minus_one = Scalar.from_be_bytes_mod_order(
        (2**256 - 1).to_bytes(32, "big")
    )

    # Safer modular negation using bytes of zero-total is awkward in wrapper;
    # calculate through scalar field bytes instead below.
    total_bytes = total.to_be_bytes()
    total_int = int.from_bytes(total_bytes, "big")

    # BLS12-381 scalar order
    R = 52435875175126190479447740508185965837690552500527637822603658699938581184513

    neg_total = scalar_from_bytes(
        ((R - total_int) % R).to_bytes(32, "big")
    )

    x = x_main + [neg_total]

    # Doctor owns all selected attributes.
    y = [Scalar(1) for _ in range(n)] + [Scalar(1)]

    return x, y

def keygen(msk, y):
    """
    Paper-style KeyGen adapted to asymmetric BLS12-381.

    sk1, sk2, sky are in G1.
    sk3 is in G2 so Ti can pair with ct_i in Search.
    """

    g1 = G1Point()
    g2 = G2Point()

    mu = random_scalar()
    theta = random_scalar()

    beta_inv = msk["beta"].inverse()

    # <s,y>
    sy = Scalar(0)
    for si, yi in zip(msk["s"], y):
        sy = sy + (si * yi)

    sk1 = g1 * ((msk["alpha"] + mu) * beta_inv)
    sk2 = g1 * beta_inv

    # Important: G2 for asymmetric pairing Search.
    sk3 = g2 * theta

    sky = g1 * ((mu - (theta * sy)) * beta_inv)

    return {
        "sk1": sk1,
        "sk2": sk2,
        "sk3": sk3,
        "sky": sky,
    }
def integrated_trapdoor(sk, query_keywords, y):
    """
    T0    = sk2^(sum H(w'_j))
    T*    = sk1^(d') * T0
    Ti    = sk3^(y_i)
    """

    keyword_sum = Scalar(0)

    for word in query_keywords:
        keyword_sum = keyword_sum + hash_scalar(word)

    d_prime = Scalar(len(query_keywords))

    T0 = sk["sk2"] * keyword_sum

    T_star = (sk["sk1"] * d_prime) + T0

    # G2 components
    T_i = [
        sk["sk3"] * yi
        for yi in y
    ]

    return {
        "T0": T0,
        "T_star": T_star,
        "T_i": T_i,
        "sky": sk["sky"],
        "d_prime": d_prime,
        "d_int": len(query_keywords),
    }

def integrated_search(ct_star, ct_w, ct_i, tk, query_indexes):
    """
    Paper Search:

        B = e(ct*, sky) * product e(Ti, cti)

        D = e(ct*, T*) / B^d'

    Instead of GT division/exponentiation, verify the equivalent:

        e(T*, ct*) == B^d' * D'

    Using bilinearity:
        e(A,B)^d = e(d*A, B)
    """

    # -------------------------------------------------
    # B^d' directly using bilinearity
    # -------------------------------------------------

    d = tk["d_prime"]

    # e(d' * sky, ct*)
    B_d = GT.pairing(
        tk["sky"] * d,
        ct_star
    )

    # product e(d' * ct_i, Ti)
    for cti, Ti in zip(ct_i, tk["T_i"]):
        term = GT.pairing(
            cti * d,
            Ti
        )
        B_d = B_d * term

    # -------------------------------------------------
    # Left side: e(T*, ct*)
    # -------------------------------------------------

    left = GT.pairing(
        tk["T_star"],
        ct_star
    )

    # -------------------------------------------------
    # D' = product of encrypted queried keywords
    # -------------------------------------------------

    selected = [ct_w[i] for i in query_indexes]

    if not selected:
        raise RuntimeError("No query keyword ciphertexts selected.")

    D_prime = selected[0]

    for item in selected[1:]:
        D_prime = D_prime * item

    # Equivalent to:
    # e(ct*,T*) / B^d == D'
    right = B_d * D_prime

    return left == right


def adaptive_search(ct_star, ct_w, ct_i, tk):
    """
    Paper-aligned adaptive keyword combination search.

    No matching keyword positions are supplied.

    Returns:
        matched: bool
        candidates_checked: int
    """
    from itertools import combinations

    query_count = tk["d_int"]
    d = tk["d_prime"]

    if query_count < 1 or query_count > len(ct_w):
        raise ValueError("Invalid query keyword count")

    if len(ct_i) != len(tk["T_i"]):
        raise ValueError("Attribute vector dimension mismatch")

    # Compute B^d using bilinearity.
    B_d = GT.pairing(
        tk["sky"] * d,
        ct_star,
    )

    for cti, Ti in zip(ct_i, tk["T_i"]):
        term = GT.pairing(
            cti * d,
            Ti,
        )

        B_d = B_d * term

    # Compute left side of equivalent search equation.
    left = GT.pairing(
        tk["T_star"],
        ct_star,
    )

    candidates_checked = 0

    # Independently discover the matching combination.
    for candidate in combinations(ct_w, query_count):

        candidates_checked += 1

        D_prime = GT.one()

        for item in candidate:
            D_prime = D_prime * item

        right = B_d * D_prime

        if left == right:
            return True, candidates_checked

    return False, candidates_checked

def policy_vector(attrs):
    # n real application attributes + 1 structural component.
    return [hash_scalar(a) for a in attrs] + [Scalar(1)]


def enc(pp, words, x):
    """
    Same Enc workload:
      ct*   = h^t
      ctm   = m * e(g,g)^(alpha*t)
      ctw_j = e(g,g)^(alpha*t) * e(g^H(w_j), g^t)
      ct_i  = h_i^t * g^x_i

    BLS12-381 is asymmetric, so:
      G1 x G2 -> GT
    """

    g1 = G1Point()
    g2 = G2Point()

    t = random_scalar()

    # ct* = h^t
    ct_star = pp["h2"] * t

    # Compute Y^t using public information only.
    # Master secret alpha is not available to Enc.
    alpha_mask = gt_pow(pp["Y"], t)

    # ctm = m * e(g,g)^(alpha*t)
    # GT() is the generator target-group element.
    message = GT()
    ct_m = message * alpha_mask

    # g^t
    gt2 = g2 * t

    # ctw_j for all 20 REAL EMR-derived keywords.
    ct_w = []

    for word in words:
        g_hw1 = g1 * hash_scalar(word)

        keyword_pair = GT.pairing(
            g_hw1,
            gt2,
        )

        ct_w.append(
            alpha_mask * keyword_pair
        )

    # ct_i for every policy-vector component.
    # EC additive notation realizes group multiplication.
    ct_i = []

    for hi, xi in zip(pp["hi1"], x):
        ct_i.append(
            (hi * t) + (g1 * xi)
        )

    return ct_star, ct_m, ct_w, ct_i


def bench(n, words, attrs, repeats, warmup):
    x = policy_vector(attrs[:n])

    if len(x) != n + 1:
        raise RuntimeError("Policy vector dimension must equal n+1.")

    # Represents existing DKG/setup output; deliberately outside Enc timing.
    msk, pp = system_setup(n)

    for _ in range(warmup):
        result = enc(pp, words, x)

        assert len(result[2]) == W
        assert len(result[3]) == n + 1

    times = []

    for _ in range(repeats):
        start = time.perf_counter_ns()

        result = enc(
            pp,
            words,
            x,
        )

        end = time.perf_counter_ns()

        assert len(result[2]) == W
        assert len(result[3]) == n + 1

        times.append(
            (end - start) / 1_000_000.0
        )

    return {
        "attributes": n,
        "vector_dimension": n + 1,
        "keywords_W": W,
        "repeats": repeats,
        "enc_mean_ms": statistics.mean(times),
        "enc_median_ms": statistics.median(times),
        "enc_min_ms": min(times),
        "enc_max_ms": max(times),
        "enc_stdev_ms": statistics.stdev(times) if len(times) > 1 else 0.0,
    }


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--repeats",
        type=int,
        default=5,
    )

    parser.add_argument(
        "--warmup",
        type=int,
        default=2,
    )

    args = parser.parse_args()

    keywords, keyword_prov = load_keywords()
    attrs, attr_prov = load_attributes()

    print("=" * 76)
    print("NEW SYSTEM - FAST PYTHON REAL-CRYPTO ENCRYPTION BENCHMARK (INTERLEAVED)")
    print("=" * 76)
    print("Backend                 : Python + py_arkworks_bls12381")
    print("Curve                   : BLS12-381")
    print("Real unique keywords    :", len(keywords))
    print("Real unique attributes  :", len(attrs))
    print("Benchmark attributes    :", ATTR_COUNTS)
    print("Fixed real keywords W   :", W)
    print("Repeats per point       :", args.repeats)
    print("Warm-up runs            :", args.warmup)
    print()

    if len(keywords) < W:
        raise SystemExit(
            f"STOP: only {len(keywords)} real keywords found; need {W}."
        )

    required_attrs = max(ATTR_COUNTS)

    if len(attrs) < required_attrs:
        raise SystemExit(
            f"STOP: only {len(attrs)} real access attributes found; need {required_attrs}."
        )

    words = keywords[:W]
    used_attrs = attrs[:required_attrs]

    audit = RESULT_DIR / "fast_python_real_enc_input_audit.txt"

    lines = [
        "REAL PROJECT DATA USED",
        "=" * 72,
        "",
        "20 REAL EMR KEYWORDS",
        "-" * 72,
    ]

    km = {k: s for k, s in keyword_prov}

    for i, k in enumerate(words, 1):
        lines.append(
            f"{i:02d}. {k} [{km.get(k, 'unknown')}]"
        )

    lines.extend([
        "",
        f"{required_attrs} REAL ACCESS ATTRIBUTES",
        "-" * 72,
    ])

    am = {a: s for a, s in attr_prov}

    for i, a in enumerate(used_attrs, 1):
        lines.append(
            f"{i:02d}. {a} [{am.get(a, 'unknown')}]"
        )

    audit.write_text(
        "\n".join(lines),
        encoding="utf-8",
    )

    print("Input audit:", audit)
    print()

    # ================================================================
    # INTEGRATED MK-IPSE CORRECTNESS TEST
    # Shared Setup -> KeyGen -> Enc -> Trapdoor -> Search
    # NOT included in benchmark timing.
    # ================================================================

    print("Integrated MK-IPSE correctness test...")

    test_n = 5

    # Use first 5 real access attributes.
    test_attrs = used_attrs[:test_n]

    # Create paper-style x and y satisfying <x,y> = 0.
    test_x, test_y = make_authorized_vectors(test_attrs)

    # One SHARED cryptographic setup.
    test_msk, test_pp = system_setup(test_n)

    # Doctor KeyGen from same shared setup.
    test_sk = keygen(
        test_msk,
        test_y,
    )

    # Encrypt using the same setup.
    test_ct_star, test_ct_m, test_ct_w, test_ct_i = enc(
        test_pp,
        words,
        test_x,
    )

    # Doctor searches for first 5 REAL HealthLake keywords.
    test_query_words = words[:5]

    test_tk = integrated_trapdoor(
        test_sk,
        test_query_words,
        test_y,
    )

    # Query keywords are positions 0..4 in encrypted keyword index.
    query_indexes = list(range(5))

    search_match = integrated_search(
        test_ct_star,
        test_ct_w,
        test_ct_i,
        test_tk,
        query_indexes,
    )

    print("  Attributes used :", test_n)
    print("  Query keywords  :", len(test_query_words))
    print("  Search match    :", search_match)

    if not search_match:
        raise RuntimeError(
            "Integrated MK-IPSE Search failed correctness test."
        )

    print("  STATUS          : PASS")
    print()

    # ================================================================
    # INTEGRATED ENC / TRAPDOOR / SEARCH BENCHMARK
    # ================================================================

    query_words = words[:5]
    query_indexes = list(range(5))

    prepared = {}

    for n in ATTR_COUNTS:
        selected_attrs = used_attrs[:n]

        x, y = make_authorized_vectors(selected_attrs)

        msk, pp = system_setup(n)

        sk = keygen(msk, y)

        prepared[n] = {
            "x": x,
            "y": y,
            "pp": pp,
            "sk": sk,
        }

    print("Warm-up phase...")

    for n in ATTR_COUNTS:
        item = prepared[n]

        for _ in range(args.warmup):

            ct_star, ct_m, ct_w, ct_i = enc(
                item["pp"],
                words,
                item["x"],
            )

            tk = integrated_trapdoor(
                item["sk"],
                query_words,
                item["y"],
            )

            matched = integrated_search(
                ct_star,
                ct_w,
                ct_i,
                tk,
                query_indexes,
            )

            assert matched is True

    enc_samples = {n: [] for n in ATTR_COUNTS}
    trapdoor_samples = {n: [] for n in ATTR_COUNTS}
    search_samples = {n: [] for n in ATTR_COUNTS}

    print()
    print(
        "Interleaved Enc / Trapdoor / Search measurement phase..."
    )

    rng = random.Random(20261022)

    for round_index in range(args.repeats):

        order = list(ATTR_COUNTS)
        rng.shuffle(order)

        for n in order:

            item = prepared[n]

            # Encryption timing
            start = time.perf_counter_ns()

            ct_star, ct_m, ct_w, ct_i = enc(
                item["pp"],
                words,
                item["x"],
            )

            end = time.perf_counter_ns()

            enc_samples[n].append(
                (end - start) / 1_000_000.0
            )

            # Trapdoor timing
            start = time.perf_counter_ns()

            tk = integrated_trapdoor(
                item["sk"],
                query_words,
                item["y"],
            )

            end = time.perf_counter_ns()

            trapdoor_samples[n].append(
                (end - start) / 1_000_000.0
            )

            # Search timing
            start = time.perf_counter_ns()

            matched = integrated_search(
                ct_star,
                ct_w,
                ct_i,
                tk,
                query_indexes,
            )

            end = time.perf_counter_ns()

            search_samples[n].append(
                (end - start) / 1_000_000.0
            )

            if not matched:
                raise RuntimeError(
                    f"Search failed for n={n}"
                )

        if (
            args.repeats >= 10
            and
            (round_index + 1) % max(
                1,
                args.repeats // 10
            ) == 0
        ):
            print(
                f"  completed "
                f"{round_index + 1}/"
                f"{args.repeats} rounds"
            )

    rows = []

    print()
    print(
        "ATTRIBUTES | ENC MEAN | "
        "TRAPDOOR MEAN | SEARCH MEAN"
    )

    for n in ATTR_COUNTS:

        enc_times = enc_samples[n]
        trap_times = trapdoor_samples[n]
        search_times = search_samples[n]

        row = {
            "attributes": n,
            "vector_dimension": n + 1,
            "keywords_W": W,
            "query_keywords_M": len(query_words),
            "repeats": args.repeats,

            "enc_mean_ms":
                statistics.mean(enc_times),

            "trapdoor_mean_ms":
                statistics.mean(trap_times),

            "search_mean_ms":
                statistics.mean(search_times),
        }

        rows.append(row)

        print(
            f"{n:2d} | "
            f"{row['enc_mean_ms']:.3f} ms | "
            f"{row['trapdoor_mean_ms']:.3f} ms | "
            f"{row['search_mean_ms']:.3f} ms"
        )

    out_csv = (
        RESULT_DIR
        / "paper_aligned_mkipse_enc_trapdoor_search_5_to_50.csv"
    )

    with out_csv.open(
        "w",
        newline="",
        encoding="utf-8",
    ) as f:

        writer = csv.DictWriter(
            f,
            fieldnames=list(rows[0].keys()),
        )

        writer.writeheader()
        writer.writerows(rows)

    print()
    print("=" * 76)
    print(
        "ENC / TRAPDOOR / SEARCH BENCHMARK COMPLETE"
    )
    print("=" * 76)
    print("CSV:", out_csv)

if __name__ == "__main__":
    main()
