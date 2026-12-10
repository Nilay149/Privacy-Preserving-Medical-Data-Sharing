#!/usr/bin/env python3
"""
healthlake_batch_downloader_curl.py

Reliable AWS HealthLake batch downloader for the current Windows setup.

Why this version:
- Uses curl.exe --aws-sigv4, which has already returned HTTP 200 for the
  HealthLake $everything endpoint on this machine.
- Gets temporary credentials from the AWS CLI login session.
- Saves directly into Data/Raw.
- Scans Data/Raw and skips patient IDs already present.
- "Number of NEW patients" means exactly new/not-yet-downloaded patients.
- Follows FHIR pagination for Patient search and Patient/$everything.
"""

import csv
import json
import os
import shutil
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin

DEFAULT_REGION = "us-east-2"
DEFAULT_DATASTORE_ID = "f56d534e41b36ffccd8d7d9d680ab278"

SEARCH_COUNT = 100
EVERYTHING_COUNT = 100
TIMEOUT_SECONDS = 120
MAX_RETRIES = 3

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent if SCRIPT_DIR.name.lower() == "src" else SCRIPT_DIR

RAW_DIR = PROJECT_ROOT / "Data" / "Raw"
RESULTS_DIR = PROJECT_ROOT / "Data" / "BatchResults"

RAW_DIR.mkdir(parents=True, exist_ok=True)
RESULTS_DIR.mkdir(parents=True, exist_ok=True)


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def next_link(bundle):
    for link in bundle.get("link", []) or []:
        if link.get("relation") == "next" and link.get("url"):
            return link["url"]
    return None


def resource_identity(entry):
    resource = entry.get("resource") or {}

    if resource.get("resourceType") and resource.get("id"):
        return f"{resource['resourceType']}/{resource['id']}"

    if entry.get("fullUrl"):
        return entry["fullUrl"]

    return json.dumps(resource, sort_keys=True, separators=(",", ":"))


def extract_patient_ids_from_json(path):
    ids = set()

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return ids

    if not isinstance(data, dict):
        return ids

    if data.get("resourceType") == "Patient" and data.get("id"):
        ids.add(data["id"])

    if data.get("resourceType") == "Bundle":
        for entry in data.get("entry", []) or []:
            resource = entry.get("resource") or {}

            if (
                resource.get("resourceType") == "Patient"
                and resource.get("id")
            ):
                ids.add(resource["id"])

    return ids


def existing_patient_ids():
    ids = set()

    for path in RAW_DIR.rglob("*.json"):
        ids.update(extract_patient_ids_from_json(path))

    return ids


def get_cli_credentials():
    """
    Read temporary credentials from the active AWS CLI session.

    aws login users do NOT need to create root access keys.
    """
    aws_exe = shutil.which("aws")

    if not aws_exe:
        raise RuntimeError(
            "AWS CLI was not found in PATH. Run 'aws --version' first."
        )

    command = [
        aws_exe,
        "configure",
        "export-credentials",
        "--format",
        "process",
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=30,
    )

    if result.returncode != 0:
        raise RuntimeError(
            "Could not obtain AWS CLI credentials.\n"
            f"{result.stderr.strip()}\n"
            "Run 'aws login' and try again."
        )

    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError(
            "AWS CLI returned credentials in an unexpected format."
        ) from error

    required = ["AccessKeyId", "SecretAccessKey"]

    for key in required:
        if not data.get(key):
            raise RuntimeError(
                f"AWS CLI credential output is missing {key}."
            )

    return {
        "access_key": data["AccessKeyId"],
        "secret_key": data["SecretAccessKey"],
        "session_token": data.get("SessionToken", ""),
        "expiration": data.get("Expiration"),
    }


class HealthLakeCurlClient:
    def __init__(self, region, datastore_id):
        self.region = region
        self.datastore_id = datastore_id
        self.base_url = (
            f"https://healthlake.{region}.amazonaws.com/"
            f"datastore/{datastore_id}/r4/"
        )

        self.curl_exe = shutil.which("curl.exe") or shutil.which("curl")

        if not self.curl_exe:
            raise RuntimeError(
                "curl.exe was not found. Windows 10/11 normally includes it."
            )

        self.credentials = get_cli_credentials()

    def refresh_credentials(self):
        self.credentials = get_cli_credentials()

    def get_json(self, url):
        """
        Perform a signed GET using curl's built-in AWS SigV4 implementation.
        """
        last_error = None

        for attempt in range(1, MAX_RETRIES + 1):
            creds = self.credentials

            with tempfile.NamedTemporaryFile(
                suffix=".json",
                delete=False,
            ) as temp_file:
                temp_path = Path(temp_file.name)

            try:
                command = [
                    self.curl_exe,
                    "--silent",
                    "--show-error",
                    "--request",
                    "GET",
                    url,
                    "--aws-sigv4",
                    f"aws:amz:{self.region}:healthlake",
                    "--user",
                    f"{creds['access_key']}:{creds['secret_key']}",
                    "--header",
                    "Accept: application/fhir+json",
                    "--output",
                    str(temp_path),
                    "--write-out",
                    "%{http_code}",
                    "--max-time",
                    str(TIMEOUT_SECONDS),
                ]

                if creds.get("session_token"):
                    command.extend(
                        [
                            "--header",
                            f"x-amz-security-token:{creds['session_token']}",
                        ]
                    )

                result = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    timeout=TIMEOUT_SECONDS + 15,
                )

                status_text = (result.stdout or "").strip()

                try:
                    status = int(status_text[-3:])
                except Exception:
                    status = 0

                body_text = ""

                if temp_path.exists():
                    body_text = temp_path.read_text(
                        encoding="utf-8",
                        errors="replace",
                    )

                if result.returncode == 0 and status == 200:
                    try:
                        return json.loads(body_text)
                    except json.JSONDecodeError as error:
                        raise RuntimeError(
                            "HealthLake returned HTTP 200 but the body "
                            "was not valid JSON."
                        ) from error

                # A credential session may have expired during a long run.
                # Refresh once and retry.
                if status in (401, 403) and attempt < MAX_RETRIES:
                    print(
                        f"    HTTP {status}; refreshing AWS CLI credentials "
                        "and retrying..."
                    )
                    self.refresh_credentials()
                    time.sleep(1)
                    continue

                if status in (429, 500, 502, 503, 504) and attempt < MAX_RETRIES:
                    wait = 2 ** (attempt - 1)
                    print(
                        f"    HTTP {status}; retrying in {wait}s..."
                    )
                    time.sleep(wait)
                    continue

                try:
                    detail = json.loads(body_text)
                except Exception:
                    detail = body_text[:1000] or result.stderr.strip()

                raise RuntimeError(
                    f"HTTP {status}: {detail}"
                )

            except subprocess.TimeoutExpired:
                last_error = (
                    f"Request timed out after {TIMEOUT_SECONDS} seconds."
                )

                if attempt < MAX_RETRIES:
                    time.sleep(2 ** (attempt - 1))
                    continue

            finally:
                try:
                    temp_path.unlink(missing_ok=True)
                except Exception:
                    pass

        raise RuntimeError(
            last_error or "HealthLake request failed after retries."
        )

    def collect_new_patient_ids(self, number_needed, already_have):
        """
        Continue through Patient search pages until exactly number_needed
        patient IDs not already present in Data/Raw are found.
        """
        new_ids = []
        seen_search_ids = set()

        url = self.base_url + f"Patient?_count={SEARCH_COUNT}"
        page = 0

        while url and len(new_ids) < number_needed:
            page += 1

            print(
                f"Patient search page {page}: "
                f"new IDs found {len(new_ids)}/{number_needed}"
            )

            bundle = self.get_json(url)

            if bundle.get("resourceType") != "Bundle":
                raise RuntimeError(
                    "Patient search did not return a FHIR Bundle."
                )

            for entry in bundle.get("entry", []) or []:
                resource = entry.get("resource") or {}

                if resource.get("resourceType") != "Patient":
                    continue

                patient_id = resource.get("id")

                if not patient_id or patient_id in seen_search_ids:
                    continue

                seen_search_ids.add(patient_id)

                if patient_id in already_have:
                    continue

                new_ids.append(patient_id)

                if len(new_ids) >= number_needed:
                    break

            nxt = next_link(bundle)
            url = urljoin(self.base_url, nxt) if nxt else None

        return new_ids

    def get_patient_everything(self, patient_id):
        """
        Download and merge all Patient/$everything pages.
        """
        url = (
            self.base_url
            + f"Patient/{patient_id}/$everything"
            + f"?_count={EVERYTHING_COUNT}"
        )

        entries = []
        seen = set()
        page = 0

        while url:
            page += 1
            print(f"    Fetching $everything page {page}...")

            bundle = self.get_json(url)

            if bundle.get("resourceType") != "Bundle":
                raise RuntimeError(
                    "$everything did not return a FHIR Bundle."
                )

            current_entries = bundle.get("entry", []) or []

            print(
                f"    Page {page}: {len(current_entries)} resources"
            )

            for entry in current_entries:
                identity = resource_identity(entry)

                if identity not in seen:
                    seen.add(identity)
                    entries.append(entry)

            nxt = next_link(bundle)
            url = urljoin(self.base_url, nxt) if nxt else None

        return {
            "resourceType": "Bundle",
            "type": "searchset",
            "total": len(entries),
            "timestamp": now_iso(),
            "entry": entries,
        }, page


def save_manifest(run_name, rows, summary):
    csv_path = RESULTS_DIR / f"{run_name}_download_manifest.csv"
    json_path = RESULTS_DIR / f"{run_name}_download_manifest.json"

    fields = [
        "index",
        "patient_id",
        "status",
        "resource_count",
        "page_count",
        "elapsed_seconds",
        "file",
        "error",
    ]

    with csv_path.open(
        "w",
        newline="",
        encoding="utf-8",
    ) as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()

        for row in rows:
            writer.writerow(
                {field: row.get(field, "") for field in fields}
            )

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

    return csv_path, json_path


def main():
    print()
    print("====================================================")
    print("AWS HEALTHLAKE NEW-PATIENT BATCH DOWNLOADER")
    print("curl SigV4 -> Patient search -> $everything -> Data/Raw")
    print("====================================================")

    region = input(
        f"\nAWS region [{DEFAULT_REGION}]: "
    ).strip() or DEFAULT_REGION

    datastore_id = input(
        f"HealthLake datastore ID [{DEFAULT_DATASTORE_ID}]: "
    ).strip() or DEFAULT_DATASTORE_ID

    raw_number = input(
        "Number of NEW patients to download [10]: "
    ).strip() or "10"

    try:
        number_needed = int(raw_number)
    except ValueError:
        print("ERROR: Enter an integer.")
        return

    if number_needed < 1:
        print("ERROR: Number must be at least 1.")
        return

    existing = existing_patient_ids()

    print()
    print(f"Existing patient IDs found in Data/Raw: {len(existing)}")

    try:
        client = HealthLakeCurlClient(
            region,
            datastore_id,
        )
    except Exception as error:
        print("\nERROR:")
        print(error)
        return

    if client.credentials.get("expiration"):
        print(
            "AWS temporary credential expiration: "
            f"{client.credentials['expiration']}"
        )

    print()
    print("STEP 1 - Find patients not already present in Data/Raw")

    try:
        patient_ids = client.collect_new_patient_ids(
            number_needed,
            existing,
        )
    except Exception as error:
        print("\nERROR searching HealthLake:")
        print(error)
        return

    print()
    print(f"New unique patient IDs found: {len(patient_ids)}")

    if len(patient_ids) < number_needed:
        print(
            f"NOTE: Requested {number_needed}, but only "
            f"{len(patient_ids)} new patient IDs were found."
        )

    print()
    print("STEP 2 - Download each new Patient/$everything bundle")

    rows = []
    passed = 0
    failed = 0
    total_resources = 0
    start_all = time.perf_counter()

    for index, patient_id in enumerate(patient_ids, 1):
        print()
        print(f"[{index}/{len(patient_ids)}] {patient_id}")

        output_path = (
            RAW_DIR
            / f"patient_{patient_id}_everything.json"
        )

        started = time.perf_counter()

        try:
            bundle, page_count = client.get_patient_everything(
                patient_id
            )

            elapsed = time.perf_counter() - started
            resource_count = len(bundle.get("entry", []) or [])

            output_path.write_text(
                json.dumps(
                    bundle,
                    indent=2,
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )

            print(
                f"    PASS - {resource_count} resources, "
                f"{page_count} page(s), {elapsed:.3f}s"
            )

            rows.append(
                {
                    "index": index,
                    "patient_id": patient_id,
                    "status": "PASS",
                    "resource_count": resource_count,
                    "page_count": page_count,
                    "elapsed_seconds": f"{elapsed:.3f}",
                    "file": str(
                        output_path.relative_to(PROJECT_ROOT)
                    ),
                    "error": "",
                }
            )

            passed += 1
            total_resources += resource_count

        except Exception as error:
            elapsed = time.perf_counter() - started

            print(f"    FAIL - {error}")

            rows.append(
                {
                    "index": index,
                    "patient_id": patient_id,
                    "status": "FAIL",
                    "resource_count": 0,
                    "page_count": "",
                    "elapsed_seconds": f"{elapsed:.3f}",
                    "file": "",
                    "error": str(error),
                }
            )

            failed += 1

    total_elapsed = time.perf_counter() - start_all

    run_name = (
        f"healthlake_new_{len(patient_ids)}_"
        + datetime.now().strftime("%Y%m%d_%H%M%S")
    )

    summary = {
        "created_at_utc": now_iso(),
        "region": region,
        "datastore_id": datastore_id,
        "existing_patients_before_run": len(existing),
        "new_patients_requested": number_needed,
        "new_patient_ids_found": len(patient_ids),
        "downloaded_successfully": passed,
        "failed": failed,
        "total_resources": total_resources,
        "elapsed_seconds": round(total_elapsed, 3),
        "raw_directory": str(RAW_DIR.relative_to(PROJECT_ROOT)),
    }

    csv_path, json_path = save_manifest(
        run_name,
        rows,
        summary,
    )

    print()
    print("====================================================")
    print("BATCH DOWNLOAD SUMMARY")
    print("====================================================")
    print(f"Existing before run:       {len(existing)}")
    print(f"New patients requested:    {number_needed}")
    print(f"New IDs found:             {len(patient_ids)}")
    print(f"Downloaded successfully:   {passed}")
    print(f"Failed:                    {failed}")
    print(f"Total resources:           {total_resources}")
    print(f"Elapsed:                   {total_elapsed:.3f}s")
    print()
    print(f"Raw folder: {RAW_DIR}")
    print(f"CSV report: {csv_path}")
    print(f"JSON report: {json_path}")

    if failed == 0 and passed == len(patient_ids):
        print("\nFINAL RESULT: PASS")
    else:
        print(f"\nFINAL RESULT: PARTIAL ({failed} failed)")


if __name__ == "__main__":
    main()
