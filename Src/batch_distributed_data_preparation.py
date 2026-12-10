#!/usr/bin/env python3
"""
batch_distributed_data_preparation.py
=====================================

Scalable patient-data preparation for the PROPOSED distributed architecture.

NO CENTRAL TRUSTED AUTHORITY / NO CENTRALIZED MK-IPSE is used here.

Stages per patient:
1. FHIR normalize + data minimization
2. Keyword extraction + canonical JSON + SHA-256
3. AES-256-GCM encryption + round-trip/integrity verification
4. Threshold-protect AES DEK as 5 encrypted shares, threshold 3-of-5

The later access phase is:
Credential Issuers
-> RBAC/ABAC
-> 5-Hospital DKC
-> 3-of-5 authorization
-> Distributed MK-IPSE
-> encrypted search
-> threshold AES DEK recovery
-> AES-GCM EMR decryption
-> SHA-256 verification

Examples:
    python batch_distributed_data_preparation.py --count 50 --overwrite
    python batch_distributed_data_preparation.py --count 100 --overwrite
    python batch_distributed_data_preparation.py --count 150 --overwrite
    python batch_distributed_data_preparation.py --count 200 --overwrite
"""

import argparse
import csv
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import fhir_parser
import aes_crypto
import aes_key_protection


SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = (
    SCRIPT_DIR.parent
    if SCRIPT_DIR.name.lower() == "src"
    else SCRIPT_DIR
)

DATA_DIR = PROJECT_ROOT / "Data"
RAW_DIR = DATA_DIR / "Raw"
RESULT_DIR = (
    DATA_DIR
    / "BatchResults"
    / "DistributedDataPreparation"
)

RESULT_DIR.mkdir(
    parents=True,
    exist_ok=True,
)


def patient_id_from_bundle(path):
    data = json.loads(
        path.read_text(encoding="utf-8")
    )

    if data.get("resourceType") != "Bundle":
        return None

    for entry in data.get("entry", []) or []:
        resource = entry.get("resource") or {}

        if (
            resource.get("resourceType") == "Patient"
            and resource.get("id")
        ):
            return resource["id"]

    return None


def select_unique_raw_files(count):
    selected = []
    seen = set()

    for path in sorted(
        RAW_DIR.glob("*.json"),
        key=lambda p: p.name.lower(),
    ):
        try:
            patient_id = patient_id_from_bundle(path)
        except Exception:
            continue

        if not patient_id or patient_id in seen:
            continue

        seen.add(patient_id)
        selected.append(path)

        if len(selected) >= count:
            break

    if len(selected) < count:
        raise ValueError(
            f"Requested {count} patients but only "
            f"{len(selected)} unique FHIR bundles exist in {RAW_DIR}."
        )

    return selected


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Prepare 50/100/150/200 patients for the distributed "
            "healthcare privacy architecture."
        )
    )

    parser.add_argument(
        "--count",
        type=int,
        default=50,
    )

    parser.add_argument(
        "--overwrite",
        action="store_true",
        help=(
            "Regenerate outputs. Recommended for comparable "
            "research timing."
        ),
    )

    args = parser.parse_args()

    if args.count < 1:
        raise SystemExit("--count must be >= 1")

    files = select_unique_raw_files(
        args.count
    )

    print()
    print("====================================================")
    print("DISTRIBUTED ARCHITECTURE - DATA PREPARATION")
    print("FHIR -> AES-GCM -> Threshold-protected AES DEK")
    print("NO centralized TA / NO centralized MK-IPSE")
    print("====================================================")
    print(f"Patients selected: {len(files)}")
    print(
        f"Overwrite outputs: "
        f"{'YES' if args.overwrite else 'NO'}"
    )

    rows = []
    run_started = time.perf_counter()

    for index, raw_path in enumerate(
        files,
        start=1,
    ):
        print()
        print(
            f"[{index}/{len(files)}] "
            f"{raw_path.name}"
        )

        patient_started = time.perf_counter()

        row = {
            "index": index,
            "raw_file": raw_path.name,
            "patient_id": "",
            "resource_count": "",
            "keyword_count": "",
            "fhir_status": "NOT_RUN",
            "fhir_ms": "",
            "aes_status": "NOT_RUN",
            "aes_ms": "",
            "dek_status": "NOT_RUN",
            "dek_ms": "",
            "total_ms": "",
            "final_status": "FAIL",
            "error": "",
        }

        try:
            fhir_result = (
                fhir_parser.process_fhir_file(
                    raw_path,
                    overwrite=args.overwrite,
                    verbose=False,
                )
            )

            row["patient_id"] = (
                fhir_result["patient_id"]
            )
            row["resource_count"] = (
                fhir_result["resource_count"]
            )
            row["keyword_count"] = (
                fhir_result["keyword_count"]
            )
            row["fhir_status"] = (
                fhir_result["status"]
            )
            row["fhir_ms"] = (
                fhir_result["processing_time_ms"]
            )

            print(
                "  FHIR: "
                f"{row['fhir_status']} | "
                f"resources={row['resource_count']} | "
                f"keywords={row['keyword_count']} | "
                f"{row['fhir_ms']} ms"
            )

            aes_result = (
                aes_crypto.process_normalized_file(
                    Path(
                        fhir_result[
                            "normalized_path"
                        ]
                    ),
                    overwrite=args.overwrite,
                    verbose=False,
                )
            )

            row["aes_status"] = (
                aes_result["status"]
            )
            row["aes_ms"] = (
                aes_result["processing_time_ms"]
            )

            print(
                "  AES:  "
                f"{row['aes_status']} | "
                f"{row['aes_ms']} ms"
            )

            if aes_result["status"] == "FAIL":
                raise RuntimeError(
                    "AES verification failed."
                )

            dek_result = (
                aes_key_protection
                .protect_key_for_patient(
                    Path(aes_result["key_path"]),
                    row["patient_id"],
                    validate=True,
                    overwrite=args.overwrite,
                    verbose=False,
                )
            )

            row["dek_status"] = (
                dek_result["status"]
            )
            row["dek_ms"] = (
                dek_result["processing_time_ms"]
            )

            print(
                "  DEK:  "
                f"{row['dek_status']} | "
                f"{row['dek_ms']} ms"
            )

            if dek_result["status"] == "FAIL":
                raise RuntimeError(
                    "Threshold AES DEK "
                    "protection validation failed."
                )

            row["final_status"] = "PASS"

        except Exception as error:
            row["error"] = str(error)

            print(
                f"  FAIL: {error}"
            )

        row["total_ms"] = round(
            (
                time.perf_counter()
                - patient_started
            )
            * 1000,
            3,
        )

        rows.append(row)

    total_elapsed = (
        time.perf_counter()
        - run_started
    )

    timestamp = datetime.now(
        timezone.utc
    ).strftime("%Y%m%d_%H%M%S")

    csv_path = (
        RESULT_DIR
        / f"distributed_data_prep_{len(files)}_{timestamp}.csv"
    )

    json_path = (
        RESULT_DIR
        / f"distributed_data_prep_{len(files)}_{timestamp}.json"
    )

    fields = [
        "index",
        "raw_file",
        "patient_id",
        "resource_count",
        "keyword_count",
        "fhir_status",
        "fhir_ms",
        "aes_status",
        "aes_ms",
        "dek_status",
        "dek_ms",
        "total_ms",
        "final_status",
        "error",
    ]

    with csv_path.open(
        "w",
        newline="",
        encoding="utf-8",
    ) as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=fields,
        )
        writer.writeheader()
        writer.writerows(rows)

    passed = sum(
        1
        for row in rows
        if row["final_status"] == "PASS"
    )

    failed = len(rows) - passed

    def average(field):
        values = [
            float(row[field])
            for row in rows
            if row[field] not in ("", None)
        ]

        return (
            round(sum(values) / len(values), 3)
            if values
            else None
        )

    summary = {
        "created_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "architecture": (
            "Proposed distributed architecture - "
            "pre-access data preparation"
        ),
        "centralized_ta_used": False,
        "centralized_mkipse_used": False,
        "patient_count": len(rows),
        "passed": passed,
        "failed": failed,
        "total_fhir_resources": sum(
            int(row["resource_count"] or 0)
            for row in rows
        ),
        "total_keywords": sum(
            int(row["keyword_count"] or 0)
            for row in rows
        ),
        "average_fhir_ms": average("fhir_ms"),
        "average_aes_ms": average("aes_ms"),
        "average_dek_protection_ms": average(
            "dek_ms"
        ),
        "average_total_ms": average(
            "total_ms"
        ),
        "total_elapsed_seconds": round(
            total_elapsed,
            4,
        ),
    }

    json_path.write_text(
        json.dumps(
            {
                "summary": summary,
                "patients": rows,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    print()
    print("====================================================")
    print("DISTRIBUTED DATA PREPARATION SUMMARY")
    print("====================================================")
    print(f"Patients:                  {len(rows)}")
    print(f"Passed:                    {passed}")
    print(f"Failed:                    {failed}")
    print(
        "Centralized TA used:      NO"
    )
    print(
        "Centralized MK-IPSE used: NO"
    )
    print(
        f"Average FHIR time:         "
        f"{summary['average_fhir_ms']} ms"
    )
    print(
        f"Average AES time:          "
        f"{summary['average_aes_ms']} ms"
    )
    print(
        f"Average DEK protect time:  "
        f"{summary['average_dek_protection_ms']} ms"
    )
    print(
        f"Average total/patient:     "
        f"{summary['average_total_ms']} ms"
    )
    print(f"CSV:  {csv_path}")
    print(f"JSON: {json_path}")

    if failed == 0:
        print("FINAL RESULT: PASS")
    else:
        print(
            f"FINAL RESULT: PARTIAL "
            f"({failed} patient(s) failed)"
        )


if __name__ == "__main__":
    main()
