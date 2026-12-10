#!/usr/bin/env python3

import csv
import json
from pathlib import Path

import final_paper_aligned_mkipse_benchmark as m

BASE_DIR = Path(__file__).resolve().parent.parent

PROFILE_FILE = (
    BASE_DIR
    / "src"
    / "extended_healthcare_access_attributes_50.json"
)

OUTPUT_DIR = BASE_DIR / "Data" / "PerformanceBenchmark"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

OUTPUT_CSV = (
    OUTPUT_DIR
    / "actual_trapdoor_storage_paper_aligned_5_to_50.csv"
)

ATTRIBUTE_COUNTS = [
    5, 10, 15, 20, 25,
    30, 35, 40, 45, 50
]

W = 20
M = 5

# ==================================================
# LOAD HEALTHCARE DATA AND DOCTOR PROFILE
# ==================================================

keywords, _ = m.load_keywords()

with PROFILE_FILE.open("r", encoding="utf-8") as f:
    profile = json.load(f)

attributes = [
    f"{name}={value}"
    for name, value in profile["attributes"].items()
]

assert len(keywords) >= W
assert len(attributes) >= max(ATTRIBUTE_COUNTS)

words = keywords[:W]
query_words = words[:M]

rows = []

print("=" * 75)
print("ACTUAL MK-IPSE TRAPDOOR STORAGE BENCHMARK")
print("=" * 75)

print("Curve              : BLS12-381")
print("Doctor profile     :", profile["profile_id"])
print("Encrypted keywords :", W)
print("Query keywords     :", M)
print("Attribute counts   :", ATTRIBUTE_COUNTS)

# ==================================================
# GENERATE AND SERIALIZE ACTUAL TRAPDOORS
# ==================================================

for n in ATTRIBUTE_COUNTS:

    selected_attrs = attributes[:n]

    # Corrected Setup.
    msk, pp = m.system_setup(n)

    assert "alpha" not in pp

    # Paper-style authorized vectors.
    x, y = m.make_authorized_vectors(selected_attrs)

    assert len(x) == n + 1
    assert len(y) == n + 1

    # Actual cryptographic key.
    sk = m.keygen(msk, y)

    # Actual ciphertext.
    ct_star, ct_m, ct_w, ct_i = m.enc(
        pp, words, x
    )

    # Actual cryptographic trapdoor.
    tk = m.integrated_trapdoor(
        sk, query_words, y
    )

    assert len(tk["T_i"]) == n + 1
    assert tk["d_int"] == M
    assert tk["d_prime"] == m.Scalar(M)

    # Validate trapdoor using adaptive Search.
    matched, checked = m.adaptive_search(
        ct_star,
        ct_w,
        ct_i,
        tk
    )

    assert matched is True

    # Serialize final transmitted components.
    t_star_raw = tk["T_star"].to_compressed_bytes()

    ti_raw = [
        point.to_compressed_bytes()
        for point in tk["T_i"]
    ]

    sky_raw = tk["sky"].to_compressed_bytes()

    d_prime_raw = tk["d_prime"].to_be_bytes()

    # Assemble fixed-width cryptographic payload.
    # T0 and duplicate d_int are deliberately excluded.
    payload = (
        t_star_raw
        + b"".join(ti_raw)
        + sky_raw
        + d_prime_raw
    )

    t_star_bytes = len(t_star_raw)
    ti_sizes = [len(item) for item in ti_raw]
    ti_total_bytes = sum(ti_sizes)
    sky_bytes = len(sky_raw)
    d_prime_bytes = len(d_prime_raw)

    total_bytes = len(payload)
    total_kib = total_bytes / 1024

    expected_bytes = 224 + 96 * n

    assert t_star_bytes == 48
    assert all(size == 96 for size in ti_sizes)
    assert sky_bytes == 48
    assert d_prime_bytes == 32
    assert total_bytes == expected_bytes

    rows.append({
        "profile_id": profile["profile_id"],
        "doctor_attributes": n,
        "vector_dimension": len(y),
        "query_keywords_M": M,
        "T_star_G1_bytes": t_star_bytes,
        "T_i_count": len(ti_sizes),
        "single_T_i_G2_bytes": ti_sizes[0],
        "T_i_total_bytes": ti_total_bytes,
        "sky_G1_bytes": sky_bytes,
        "d_prime_scalar_bytes": d_prime_bytes,
        "total_trapdoor_bytes": total_bytes,
        "total_trapdoor_KiB": total_kib,
        "expected_bytes": expected_bytes,
        "search_match": matched,
        "candidates_checked": checked
    })

    print()
    print("-" * 75)
    print("Doctor attributes       :", n)
    print("Vector dimension        :", len(y))
    print("T_star                  :", t_star_bytes, "bytes")
    print("T_i components          :", len(ti_sizes))
    print("T_i total               :", ti_total_bytes, "bytes")
    print("sky                     :", sky_bytes, "bytes")
    print("Query count scalar      :", d_prime_bytes, "bytes")
    print("Total actual trapdoor   :", total_bytes, "bytes")
    print("Expected storage        :", expected_bytes, "bytes")
    print("Adaptive Search         : PASS")
    print("Storage formula         : PASS")

# ==================================================
# SAVE RESULTS
# ==================================================

with OUTPUT_CSV.open(
    "x", newline="", encoding="utf-8"
) as f:

    writer = csv.DictWriter(
        f,
        fieldnames=list(rows[0].keys())
    )

    writer.writeheader()
    writer.writerows(rows)

print()
print("=" * 75)
print("FINAL TRAPDOOR STORAGE SUMMARY")
print("=" * 75)

print("ATTRIBUTES | VECTOR | TOTAL BYTES | TOTAL KiB")

for row in rows:

    print(
        f"{row['doctor_attributes']:10d} | "
        f"{row['vector_dimension']:6d} | "
        f"{row['total_trapdoor_bytes']:11d} | "
        f"{row['total_trapdoor_KiB']:9.6f}"
    )

print()
print("CSV saved to:")
print(OUTPUT_CSV)

print()
print("Measurement notes:")
print("- Actual generated BLS12-381 trapdoors.")
print("- G1 and G2 compressed serialization.")
print("- Query count encoded as a 32-byte scalar.")
print("- Intermediate T0 excluded.")
print("- Duplicate d_int excluded.")
print("- Protocol framing and metadata excluded.")
print("- Adaptive Search correctness verified.")
print("- Existing CSV files are not overwritten.")

print()
print("ALL TRAPDOOR STORAGE TESTS PASSED")
