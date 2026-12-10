#!/usr/bin/env python3

import argparse
import csv
import json
import math
import random
import statistics
import time

from datetime import datetime, timezone
from pathlib import Path

import final_paper_aligned_mkipse_benchmark as m

BASE = Path(__file__).resolve().parent.parent

COUNTS = list(range(5, 51, 5))
W = 20
M = 5

parser = argparse.ArgumentParser()
parser.add_argument("--repeats", type=int, default=5)
parser.add_argument("--warmup", type=int, default=2)
args = parser.parse_args()

assert args.repeats > 0
assert args.warmup >= 0

keywords, _ = m.load_keywords()

with (Path(__file__).resolve().parent /
      "extended_healthcare_access_attributes_50.json").open(
          encoding="utf-8"
      ) as f:
    profile = json.load(f)

attrs = [
    f"{k}={v}"
    for k, v in profile["attributes"].items()
]

assert len(keywords) >= W
assert len(attrs) >= 50

words = keywords[:W]
assert len(set(words)) == W

stamp = datetime.now(timezone.utc).strftime(
    "%Y%m%d_%H%M%S_%f"
)

out = (
    BASE / "Data" / "PerformanceBenchmark"
    / f"FinalSixMetrics_{stamp}"
)

out.mkdir(parents=True, exist_ok=False)

rng = random.Random(20261209)
order_rng = random.Random(20261210)

schedule = [
    sorted(rng.sample(range(W), M))
    for _ in range(args.warmup + args.repeats)
]

prepared = {}

samples = {
    n: {
        "enc": [],
        "trapdoor": [],
        "search": [],
        "candidates": []
    }
    for n in COUNTS
}

raw_rows = []
storage_rows = []

def gt_bytes(value):
    return len(bytes.fromhex(
        str(value).strip().removeprefix("0x")
    ))

def point_bytes(value):
    return len(value.to_compressed_bytes())

def timed(fn, *params):
    start = time.perf_counter_ns()
    result = fn(*params)
    elapsed = (
        time.perf_counter_ns() - start
    ) / 1_000_000
    return result, elapsed

def summarize(values):
    ordered = sorted(values)
    index = math.ceil(0.95 * len(ordered)) - 1

    return {
        "mean": statistics.mean(values),
        "median": statistics.median(values),
        "min": min(values),
        "max": max(values),
        "stdev": (
            statistics.stdev(values)
            if len(values) > 1 else 0
        ),
        "p95": ordered[index]
    }

def save_csv(name, rows):
    with (out / name).open(
        "x", newline="", encoding="utf-8"
    ) as f:
        writer = csv.DictWriter(
            f, fieldnames=list(rows[0].keys())
        )
        writer.writeheader()
        writer.writerows(rows)

print("=" * 75)
print("FINAL SIX-METRIC MK-IPSE BENCHMARK")
print("=" * 75)
print("Curve:", "BLS12-381")
print("Attributes:", COUNTS)
print("Encrypted keywords:", W)
print("Query keywords:", M)
print("Repetitions:", args.repeats)
print("Warmups:", args.warmup)
print("Output directory:", out)

# ==================================================
# PREPARE SETUP AND KEYGEN OUTSIDE COMPUTATION TIMERS
# ==================================================

for n in COUNTS:

    msk, pp = m.system_setup(n)

    assert "alpha" not in pp

    x, y = m.make_authorized_vectors(attrs[:n])
    sk = m.keygen(msk, y)

    assert len(x) == n + 1
    assert len(y) == n + 1

    prepared[n] = {
        "pp": pp,
        "x": x,
        "y": y,
        "sk": sk
    }

# ==================================================
# INTERLEAVED COMPUTATION BENCHMARK
# ==================================================

for r, positions in enumerate(schedule):

    warmup = r < args.warmup

    queries = [words[i] for i in positions]

    order = COUNTS.copy()
    order_rng.shuffle(order)

    for n in order:

        p = prepared[n]

        ciphertext, enc_ms = timed(
            m.enc,
            p["pp"],
            words,
            p["x"]
        )

        ct_star, ct_m, ct_w, ct_i = ciphertext

        tk, trapdoor_ms = timed(
            m.integrated_trapdoor,
            p["sk"],
            queries,
            p["y"]
        )

        result, search_ms = timed(
            m.adaptive_search,
            ct_star,
            ct_w,
            ct_i,
            tk
        )

        matched, checked = result

        assert matched is True, (
            f"Search failed: attrs={n}, round={r}"
        )

        if not warmup:

            samples[n]["enc"].append(enc_ms)
            samples[n]["trapdoor"].append(trapdoor_ms)
            samples[n]["search"].append(search_ms)
            samples[n]["candidates"].append(checked)

            raw_rows.append({
                "attributes": n,
                "vector_dimension": n + 1,
                "round": r - args.warmup + 1,
                "query_positions": ";".join(
                    map(str, positions)
                ),
                "enc_ms": enc_ms,
                "trapdoor_ms": trapdoor_ms,
                "search_ms": search_ms,
                "candidates_checked": checked,
                "search_match": matched
            })

    if warmup:
        print(
            f"Warmup {r+1}/{args.warmup}",
            flush=True
        )
    else:
        done = r - args.warmup + 1

        if (
            done == 1
            or done % max(1, args.repeats // 10) == 0
            or done == args.repeats
        ):
            print(
                f"Measured round {done}/{args.repeats}",
                flush=True
            )

# ==================================================
# COMPUTATION SUMMARY
# ==================================================

computation_rows = []

for n in COUNTS:

    row = {
        "attributes": n,
        "vector_dimension": n + 1,
        "encrypted_keywords_W": W,
        "query_keywords_M": M,
        "repeats": args.repeats,
        "warmups": args.warmup
    }

    for operation in ["enc", "trapdoor", "search"]:

        stats = summarize(samples[n][operation])

        for metric, value in stats.items():
            row[f"{operation}_{metric}_ms"] = value

    row["mean_candidates_checked"] = (
        statistics.mean(samples[n]["candidates"])
    )

    computation_rows.append(row)

save_csv("computation_raw.csv", raw_rows)
save_csv("computation_summary.csv", computation_rows)

# ==================================================
# ALL THREE STORAGE MEASUREMENTS
# ==================================================

for n in COUNTS:

    p = prepared[n]

    sk = p["sk"]

    ct_star, ct_m, ct_w, ct_i = m.enc(
        p["pp"], words, p["x"]
    )

    tk = m.integrated_trapdoor(
        sk, words[:M], p["y"]
    )

    keygen_size = sum(
        point_bytes(sk[k])
        for k in ["sk1", "sk2", "sk3", "sky"]
    )

    enc_size = (
        point_bytes(ct_star)
        + gt_bytes(ct_m)
        + sum(gt_bytes(v) for v in ct_w)
        + sum(point_bytes(v) for v in ct_i)
    )

    trapdoor_size = (
        point_bytes(tk["T_star"])
        + sum(point_bytes(v) for v in tk["T_i"])
        + point_bytes(tk["sky"])
        + len(tk["d_prime"].to_be_bytes())
    )

    assert keygen_size == 240
    assert enc_size == 12240 + 48 * n
    assert trapdoor_size == 224 + 96 * n

    storage_rows.append({
        "attributes": n,
        "vector_dimension": n + 1,
        "keygen_bytes": keygen_size,
        "enc_bytes": enc_size,
        "trapdoor_bytes": trapdoor_size,
        "keygen_KiB": keygen_size / 1024,
        "enc_KiB": enc_size / 1024,
        "trapdoor_KiB": trapdoor_size / 1024
    })

save_csv("storage_summary.csv", storage_rows)

# ==================================================
# EXPERIMENT METADATA
# ==================================================

metadata = {
    "curve": "BLS12-381",
    "profile": profile["profile_id"],
    "attributes": COUNTS,
    "W": W,
    "M": M,
    "repeats": args.repeats,
    "warmups": args.warmup,
    "query_seed": 20261209,
    "execution_order_seed": 20261210,
    "search": "adaptive deterministic combinations",
    "query_schedule": schedule,
    "setup_keygen_outside_timing": True,
    "gt_exponentiation": "square-and-multiply",
    "gt_storage": "decoded hexadecimal representation",
    "trapdoor_query_count_bytes": 32,
    "storage_excludes_protocol_framing": True,
    "ciphertext_shared_ct_star_count": 1,
    "attribute_configuration": "fully authorized binary vectors"
}

(out / "experiment_metadata.json").write_text(
    json.dumps(metadata, indent=2),
    encoding="utf-8"
)

# ==================================================
# FINAL OUTPUT
# ==================================================

print("\nCOMPUTATION COST SUMMARY")
print("-" * 75)
print("ATTRS | ENC ms | TRAPDOOR ms | SEARCH ms | CANDIDATES")

for row in computation_rows:

    print(
        f"{row['attributes']:5d} | "
        f"{row['enc_mean_ms']:8.3f} | "
        f"{row['trapdoor_mean_ms']:11.3f} | "
        f"{row['search_mean_ms']:9.3f} | "
        f"{row['mean_candidates_checked']:10.2f}"
    )

print("\nSTORAGE COST SUMMARY")
print("-" * 75)
print("ATTRS | KEYGEN B | ENC B | TRAPDOOR B")

for row in storage_rows:

    print(
        f"{row['attributes']:5d} | "
        f"{row['keygen_bytes']:8d} | "
        f"{row['enc_bytes']:5d} | "
        f"{row['trapdoor_bytes']:10d}"
    )

print("\nALL SIX BENCHMARK METRICS COMPLETED")
print("Results:", out)
