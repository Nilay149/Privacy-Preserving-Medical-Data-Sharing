#!/usr/bin/env python3
"""
FHIR R4 HealthLake Bundle Parser
--------------------------------
Reads a patient FHIR Bundle from:
    Data/Raw/

Automatically creates and saves outputs into:
    Data/Normalized/
    Data/Keywords/
    Data/Canonical/
    Data/Hashes/
    Data/Reports/
    Data/Encrypted/
    Data/Decrypted/
    Logs/

Recommended project structure:

Data_privacy/
│
├── fhir_parser.py
│
├── Data/
│   ├── Raw/
│   ├── Normalized/
│   ├── Keywords/
│   ├── Canonical/
│   ├── Hashes/
│   ├── Reports/
│   ├── Encrypted/
│   └── Decrypted/
│
└── Logs/

Put the AWS HealthLake file here:
    Data/Raw/patient_complete_emr.json

Run:
    python fhir_parser.py

Optional custom input filename:
    python fhir_parser.py --input another_patient.json
"""

import argparse
import hashlib
import json
import logging
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path


# ============================================================
# 1. PROJECT + FOLDER CONFIGURATION
# ============================================================

SCRIPT_DIR = Path(__file__).resolve().parent

# If you later move this script into a "src" folder,
# the project root will automatically become its parent folder.
if SCRIPT_DIR.name.lower() == "src":
    PROJECT_ROOT = SCRIPT_DIR.parent
else:
    PROJECT_ROOT = SCRIPT_DIR

DATA_DIR = PROJECT_ROOT / "Data"

FOLDERS = {
    "raw": DATA_DIR / "Raw",
    "normalized": DATA_DIR / "Normalized",
    "keywords": DATA_DIR / "Keywords",
    "canonical": DATA_DIR / "Canonical",
    "hashes": DATA_DIR / "Hashes",
    "reports": DATA_DIR / "Reports",
    "encrypted": DATA_DIR / "Encrypted",
    "decrypted": DATA_DIR / "Decrypted",
    "logs": PROJECT_ROOT / "Logs",
}


def create_project_folders():
    """Create every project output folder automatically."""
    for folder in FOLDERS.values():
        folder.mkdir(parents=True, exist_ok=True)


create_project_folders()


# ============================================================
# 2. LOGGING
# ============================================================

LOG_FILE = FOLDERS["logs"] / "fhir_parser.log"

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)

logger = logging.getLogger(__name__)


# ============================================================
# 3. GENERIC SAVE FUNCTIONS
# ============================================================

def save_json(folder_type, filename, data, indent=2):
    """
    Save JSON into the requested project folder.

    Example:
        save_json("normalized", "patient_normalized.json", data)
    """
    if folder_type not in FOLDERS:
        raise ValueError(f"Unknown folder type: {folder_type}")

    output_path = FOLDERS[folder_type] / filename

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(
            data,
            file,
            indent=indent,
            ensure_ascii=False
        )

    logger.info("Saved JSON: %s", output_path)
    return output_path


def save_text(folder_type, filename, text):
    """
    Save plain text into the requested project folder.

    Example:
        save_text("hashes", "patient_hash.txt", hash_value)
    """
    if folder_type not in FOLDERS:
        raise ValueError(f"Unknown folder type: {folder_type}")

    output_path = FOLDERS[folder_type] / filename

    with output_path.open("w", encoding="utf-8") as file:
        file.write(text)

    logger.info("Saved text: %s", output_path)
    return output_path


# ============================================================
# 4. FHIR HELPER FUNCTIONS
# ============================================================

def concept_text(concept):
    """Return CodeableConcept.text or first coding.display/code."""
    if not concept:
        return None

    if concept.get("text"):
        return concept["text"]

    coding = concept.get("coding", [])

    if coding:
        return coding[0].get("display") or coding[0].get("code")

    return None


def concept_code(concept):
    """Return first code from a FHIR CodeableConcept."""
    if not concept:
        return None

    coding = concept.get("coding", [])

    if coding:
        return coding[0].get("code")

    return None


def concept_system(concept):
    """Return first coding system from a FHIR CodeableConcept."""
    if not concept:
        return None

    coding = concept.get("coding", [])

    if coding:
        return coding[0].get("system")

    return None


def coding_code(coding_container):
    """
    Extract code from:
        clinicalStatus.coding[0].code
        verificationStatus.coding[0].code
    """
    if not coding_container:
        return None

    coding = coding_container.get("coding", [])

    if coding:
        return coding[0].get("code")

    return None


def group_resources(bundle):
    """Group Bundle.entry resources by resourceType."""
    grouped = defaultdict(list)

    for entry in bundle.get("entry", []):
        resource = entry.get("resource", {})
        resource_type = resource.get("resourceType")

        if resource_type:
            grouped[resource_type].append(resource)

    return grouped


# ============================================================
# 5. RESOURCE PARSERS
# ============================================================

def parse_patient(patient):
    """
    Keep only pseudonymous/minimal patient fields.

    Intentionally excludes:
        name
        phone
        street address
        SSN
        driver's license
        passport number
    """
    return {
        "patient_id": patient.get("id"),
        "gender": patient.get("gender"),
        "birth_date": patient.get("birthDate"),
    }


def parse_conditions(items):
    output = []

    for item in items:
        output.append({
            "id": item.get("id"),
            "name": concept_text(item.get("code")),
            "code": concept_code(item.get("code")),
            "coding_system": concept_system(item.get("code")),
            "clinical_status": coding_code(item.get("clinicalStatus")),
            "verification_status": coding_code(
                item.get("verificationStatus")
            ),
            "onset": item.get("onsetDateTime"),
            "resolved": item.get("abatementDateTime"),
            "recorded_date": item.get("recordedDate"),
            "encounter_reference": item.get(
                "encounter", {}
            ).get("reference"),
        })

    return output


def parse_observation_value(item):
    """Handle the common FHIR Observation value formats."""

    if "valueQuantity" in item:
        quantity = item["valueQuantity"]

        return {
            "type": "quantity",
            "value": quantity.get("value"),
            "unit": quantity.get("unit"),
            "unit_code": quantity.get("code"),
        }

    if "valueCodeableConcept" in item:
        concept = item["valueCodeableConcept"]

        return {
            "type": "coded",
            "value": concept_text(concept),
            "code": concept_code(concept),
            "coding_system": concept_system(concept),
        }

    if "valueString" in item:
        return {
            "type": "string",
            "value": item.get("valueString"),
        }

    if "valueBoolean" in item:
        return {
            "type": "boolean",
            "value": item.get("valueBoolean"),
        }

    if "valueInteger" in item:
        return {
            "type": "integer",
            "value": item.get("valueInteger"),
        }

    return None


def parse_observations(items):
    output = []

    for item in items:

        category = None

        if item.get("category"):
            category = concept_code(item["category"][0])

        observation = {
            "id": item.get("id"),
            "name": concept_text(item.get("code")),
            "code": concept_code(item.get("code")),
            "coding_system": concept_system(item.get("code")),
            "category": category,
            "status": item.get("status"),
            "date": item.get("effectiveDateTime"),
            "encounter_reference": item.get(
                "encounter", {}
            ).get("reference"),
            "value": parse_observation_value(item),
        }

        # Used by Blood Pressure and similar observations
        components = []

        for component in item.get("component", []):
            quantity = component.get("valueQuantity", {})

            components.append({
                "name": concept_text(component.get("code")),
                "code": concept_code(component.get("code")),
                "coding_system": concept_system(component.get("code")),
                "value": quantity.get("value"),
                "unit": quantity.get("unit"),
                "unit_code": quantity.get("code"),
            })

        if components:
            observation["components"] = components

        output.append(observation)

    return output


def parse_encounters(items):
    output = []

    for item in items:

        encounter_types = item.get("type", [])

        encounter_type = (
            concept_text(encounter_types[0])
            if encounter_types
            else None
        )

        doctor_reference = None

        if item.get("participant"):
            doctor_reference = (
                item["participant"][0]
                .get("individual", {})
                .get("reference")
            )

        reasons = []

        for reason in item.get("reasonCode", []):
            text = concept_text(reason)

            if text:
                reasons.append(text)

        output.append({
            "id": item.get("id"),
            "status": item.get("status"),
            "class": item.get("class", {}).get("code"),
            "type": encounter_type,
            "doctor_reference": doctor_reference,
            "service_provider_reference": item.get(
                "serviceProvider", {}
            ).get("reference"),
            "service_provider": item.get(
                "serviceProvider", {}
            ).get("display"),
            "start": item.get("period", {}).get("start"),
            "end": item.get("period", {}).get("end"),
            "reasons": reasons,
        })

    return output


def parse_medications(items):
    output = []

    for item in items:

        medication = item.get(
            "medicationCodeableConcept",
            {}
        )

        output.append({
            "id": item.get("id"),
            "name": concept_text(medication),
            "code": concept_code(medication),
            "coding_system": concept_system(medication),
            "status": item.get("status"),
            "intent": item.get("intent"),
            "authored_on": item.get("authoredOn"),
            "requester_reference": item.get(
                "requester", {}
            ).get("reference"),
            "encounter_reference": item.get(
                "encounter", {}
            ).get("reference"),
            "reason_references": [
                x.get("reference")
                for x in item.get("reasonReference", [])
            ],
        })

    return output


def parse_diagnostic_reports(items):
    output = []

    for item in items:

        result_list = []

        for result in item.get("result", []):
            result_list.append({
                "reference": result.get("reference"),
                "display": result.get("display"),
            })

        category = None

        if item.get("category"):
            category = concept_text(item["category"][0])

        output.append({
            "id": item.get("id"),
            "name": concept_text(item.get("code")),
            "code": concept_code(item.get("code")),
            "coding_system": concept_system(item.get("code")),
            "category": category,
            "status": item.get("status"),
            "date": item.get("effectiveDateTime"),
            "encounter_reference": item.get(
                "encounter", {}
            ).get("reference"),
            "results": result_list,
        })

    return output


def parse_immunizations(items):
    output = []

    for item in items:

        vaccine = item.get("vaccineCode", {})

        output.append({
            "id": item.get("id"),
            "vaccine": concept_text(vaccine),
            "code": concept_code(vaccine),
            "coding_system": concept_system(vaccine),
            "status": item.get("status"),
            "date": item.get("occurrenceDateTime"),
            "encounter_reference": item.get(
                "encounter", {}
            ).get("reference"),
        })

    return output


def parse_procedures(items):
    output = []

    for item in items:

        period = item.get("performedPeriod", {})

        output.append({
            "id": item.get("id"),
            "procedure": concept_text(item.get("code")),
            "code": concept_code(item.get("code")),
            "coding_system": concept_system(item.get("code")),
            "status": item.get("status"),
            "start": period.get("start"),
            "end": period.get("end"),
            "encounter_reference": item.get(
                "encounter", {}
            ).get("reference"),
            "reason_references": [
                x.get("reference")
                for x in item.get("reasonReference", [])
            ],
        })

    return output


def parse_care_plans(items):
    output = []

    for item in items:

        category = None

        if item.get("category"):
            category = concept_text(item["category"][0])

        activities = []

        for activity in item.get("activity", []):
            detail = activity.get("detail", {})

            activities.append({
                "name": concept_text(detail.get("code")),
                "status": detail.get("status"),
                "location": detail.get(
                    "location", {}
                ).get("display"),
            })

        output.append({
            "id": item.get("id"),
            "status": item.get("status"),
            "intent": item.get("intent"),
            "category": category,
            "start": item.get("period", {}).get("start"),
            "end": item.get("period", {}).get("end"),
            "encounter_reference": item.get(
                "encounter", {}
            ).get("reference"),
            "condition_references": [
                x.get("reference")
                for x in item.get("addresses", [])
            ],
            "activities": activities,
        })

    return output


def parse_care_teams(items):
    output = []

    for item in items:

        participants = []

        for participant in item.get("participant", []):

            role = None

            if participant.get("role"):
                role = concept_text(
                    participant["role"][0]
                )

            participants.append({
                "role": role,
                "member_reference": participant.get(
                    "member", {}
                ).get("reference"),
            })

        reasons = []

        for reason in item.get("reasonCode", []):
            text = concept_text(reason)

            if text:
                reasons.append(text)

        organization_reference = None
        organization_display = None

        organizations = item.get(
            "managingOrganization",
            []
        )

        if organizations:
            organization_reference = organizations[0].get(
                "reference"
            )
            organization_display = organizations[0].get(
                "display"
            )

        output.append({
            "id": item.get("id"),
            "status": item.get("status"),
            "start": item.get("period", {}).get("start"),
            "end": item.get("period", {}).get("end"),
            "encounter_reference": item.get(
                "encounter", {}
            ).get("reference"),
            "reasons": reasons,
            "participants": participants,
            "managing_organization_reference":
                organization_reference,
            "managing_organization":
                organization_display,
        })

    return output


# ============================================================
# 6. KEYWORD EXTRACTION
# ============================================================

def build_candidate_keywords(normalized):
    """
    Generate candidate clinical search keywords.

    Direct patient identifiers are NOT included.
    """
    keywords = set()

    def add(value):
        if isinstance(value, str):
            value = value.strip().lower()

            if value:
                keywords.add(value)

    for item in normalized.get("conditions", []):
        add(item.get("name"))

    for item in normalized.get("medications", []):
        add(item.get("name"))

    for item in normalized.get("observations", []):
        add(item.get("name"))

    for item in normalized.get(
        "diagnostic_reports",
        []
    ):
        add(item.get("name"))

    for item in normalized.get("immunizations", []):
        add(item.get("vaccine"))

    for item in normalized.get("procedures", []):
        add(item.get("procedure"))

    for item in normalized.get("care_plans", []):
        add(item.get("category"))

        for activity in item.get("activities", []):
            add(activity.get("name"))

    return sorted(keywords)


# ============================================================
# 7. CANONICALIZATION + HASHING
# ============================================================

def create_canonical_json(data):
    """
    Create deterministic JSON for hashing/encryption.
    """
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    )


def calculate_sha256(canonical_json):
    return hashlib.sha256(
        canonical_json.encode("utf-8")
    ).hexdigest()


# ============================================================
# 8. MAIN NORMALIZATION FUNCTION
# ============================================================

def normalize_bundle(bundle):

    if bundle.get("resourceType") != "Bundle":
        raise ValueError(
            "Input file is not a FHIR Bundle."
        )

    grouped = group_resources(bundle)

    actual_counts = Counter(
        entry.get("resource", {}).get("resourceType")
        for entry in bundle.get("entry", [])
        if entry.get("resource", {}).get(
            "resourceType"
        )
    )

    patients = grouped.get("Patient", [])

    if not patients:
        raise ValueError(
            "No Patient resource found in Bundle."
        )

    normalized = {
        "source": {
            "resource_type":
                bundle.get("resourceType"),

            "bundle_type":
                bundle.get("type"),

            "reported_total":
                bundle.get("total"),

            "actual_entry_count":
                len(bundle.get("entry", [])),

            "resource_counts":
                dict(sorted(actual_counts.items())),
        },

        "patient":
            parse_patient(patients[0]),

        "conditions":
            parse_conditions(
                grouped.get("Condition", [])
            ),

        "observations":
            parse_observations(
                grouped.get("Observation", [])
            ),

        "encounters":
            parse_encounters(
                grouped.get("Encounter", [])
            ),

        "medications":
            parse_medications(
                grouped.get("MedicationRequest", [])
            ),

        "diagnostic_reports":
            parse_diagnostic_reports(
                grouped.get("DiagnosticReport", [])
            ),

        "immunizations":
            parse_immunizations(
                grouped.get("Immunization", [])
            ),

        "procedures":
            parse_procedures(
                grouped.get("Procedure", [])
            ),

        "care_plans":
            parse_care_plans(
                grouped.get("CarePlan", [])
            ),

        "care_teams":
            parse_care_teams(
                grouped.get("CareTeam", [])
            ),

        "excluded_from_clinical_payload": {
            "Claim":
                len(grouped.get("Claim", [])),

            "ExplanationOfBenefit":
                len(
                    grouped.get(
                        "ExplanationOfBenefit",
                        []
                    )
                ),

            "Provenance":
                len(grouped.get("Provenance", [])),
        },

        "privacy_note":
            (
                "Direct identifiers such as patient name, "
                "phone number, street address, SSN, "
                "driver's-license number, and passport "
                "number are intentionally excluded from "
                "the normalized cryptographic payload."
            ),
    }

    return normalized


# ============================================================
# 9. REPORT CREATION
# ============================================================

def create_summary_report(normalized):

    return {
        "generated_at_utc":
            datetime.utcnow().isoformat() + "Z",

        "patient_id":
            normalized["patient"]["patient_id"],

        "conditions":
            len(normalized["conditions"]),

        "observations":
            len(normalized["observations"]),

        "encounters":
            len(normalized["encounters"]),

        "medications":
            len(normalized["medications"]),

        "diagnostic_reports":
            len(normalized["diagnostic_reports"]),

        "immunizations":
            len(normalized["immunizations"]),

        "procedures":
            len(normalized["procedures"]),

        "care_plans":
            len(normalized["care_plans"]),

        "care_teams":
            len(normalized["care_teams"]),
    }



# ============================================================
# 10A. REUSABLE / BATCH PROCESSING API
# ============================================================

def process_fhir_file(input_path, overwrite=False, verbose=True):
    """
    Process one FHIR Bundle without interactive input.

    This uses the SAME normalization, minimization, keyword extraction,
    canonicalization, and SHA-256 functions as the interactive main().

    Returns a result dictionary suitable for batch experiments.
    """
    import time

    started = time.perf_counter()
    input_path = Path(input_path)

    if not input_path.exists():
        raise FileNotFoundError(f"FHIR file not found: {input_path}")

    bundle = json.loads(input_path.read_text(encoding="utf-8"))

    resource_type = bundle.get("resourceType")
    if resource_type == "OperationOutcome":
        raise ValueError("HealthLake returned OperationOutcome instead of Bundle.")
    if resource_type != "Bundle":
        raise ValueError(f"Input is not a FHIR Bundle: {resource_type}")

    normalized = normalize_bundle(bundle)
    patient_id = normalized["patient"]["patient_id"]

    if not patient_id:
        raise ValueError("Patient resource does not contain an id.")

    short_patient_id = patient_id[:8]

    normalized_path = FOLDERS["normalized"] / f"patient_{short_patient_id}_normalized.json"
    keyword_path = FOLDERS["keywords"] / f"patient_{short_patient_id}_keywords.json"
    canonical_path = FOLDERS["canonical"] / f"patient_{short_patient_id}_canonical.json"
    hash_path = FOLDERS["hashes"] / f"patient_{short_patient_id}_sha256.txt"
    report_path = FOLDERS["reports"] / f"patient_{short_patient_id}_summary.json"

    output_paths = [
        normalized_path,
        keyword_path,
        canonical_path,
        hash_path,
        report_path,
    ]

    if not overwrite and all(path.exists() for path in output_paths):
        existing_keywords = json.loads(keyword_path.read_text(encoding="utf-8"))
        elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
        return {
            "status": "SKIPPED",
            "patient_id": patient_id,
            "short_patient_id": short_patient_id,
            "resource_count": normalized["source"]["actual_entry_count"],
            "keyword_count": existing_keywords.get("total_keywords", 0),
            "normalized_path": str(normalized_path),
            "keyword_path": str(keyword_path),
            "canonical_path": str(canonical_path),
            "hash_path": str(hash_path),
            "report_path": str(report_path),
            "processing_time_ms": elapsed_ms,
        }

    normalized_path = save_json(
        "normalized",
        normalized_path.name,
        normalized,
    )

    keywords = build_candidate_keywords(normalized)

    keyword_data = {
        "patient_id": patient_id,
        "total_keywords": len(keywords),
        "keywords": keywords,
    }

    keyword_path = save_json(
        "keywords",
        keyword_path.name,
        keyword_data,
    )

    canonical_json = create_canonical_json(normalized)

    canonical_path = save_text(
        "canonical",
        canonical_path.name,
        canonical_json,
    )

    hash_value = calculate_sha256(canonical_json)

    hash_path = save_text(
        "hashes",
        hash_path.name,
        hash_value,
    )

    report = create_summary_report(normalized)
    report["candidate_keywords"] = len(keywords)
    report["canonical_sha256"] = hash_value
    report["source_file"] = input_path.name

    report_path = save_json(
        "reports",
        report_path.name,
        report,
    )

    elapsed_ms = round((time.perf_counter() - started) * 1000, 3)

    result = {
        "status": "PASS",
        "patient_id": patient_id,
        "short_patient_id": short_patient_id,
        "resource_count": normalized["source"]["actual_entry_count"],
        "keyword_count": len(keywords),
        "sha256": hash_value,
        "normalized_path": str(normalized_path),
        "keyword_path": str(keyword_path),
        "canonical_path": str(canonical_path),
        "hash_path": str(hash_path),
        "report_path": str(report_path),
        "processing_time_ms": elapsed_ms,
    }

    if verbose:
        print(
            f"FHIR PASS | patient={patient_id} | "
            f"resources={result['resource_count']} | "
            f"keywords={result['keyword_count']} | "
            f"{elapsed_ms} ms"
        )

    return result


# ============================================================
# 10. MAIN PROGRAM
# ============================================================

def main():

    print("\n===================================")
    print("FHIR HEALTHLAKE PARSER")
    print("===================================")

    # Ask which file you want to parse
    input_filename = input(
        "\nEnter raw FHIR filename "
        "(example: patient_02_complete_emr.json): "
    ).strip()

    # Automatically add .json if forgotten
    if not input_filename.lower().endswith(".json"):
        input_filename += ".json"

    # File will always be searched inside Data/Raw
    input_path = FOLDERS["raw"] / input_filename

    # ----------------------------------------------------
    # Check input file
    # ----------------------------------------------------

    if not input_path.exists():

        print("\nERROR: File not found.")

        print("\nExpected location:")
        print(input_path)

        print(
            "\nMake sure the file is inside:"
        )

        print(FOLDERS["raw"])

        return

    try:

        print("\nReading:")
        print(input_path)

        # ------------------------------------------------
        # Load raw FHIR JSON
        # ------------------------------------------------

        with input_path.open(
            "r",
            encoding="utf-8"
        ) as file:

            bundle = json.load(file)


        # ------------------------------------------------
        # Verify it is really a FHIR Bundle
        # ------------------------------------------------

        resource_type = bundle.get("resourceType")

        if resource_type == "OperationOutcome":

            print(
                "\nERROR: HealthLake returned "
                "an OperationOutcome instead of a Bundle."
            )

            print(
                json.dumps(
                    bundle,
                    indent=2
                )
            )

            return


        if resource_type != "Bundle":

            print(
                "\nERROR: Input file is not "
                "a FHIR Bundle."
            )

            print(
                "FHIR resource type:",
                resource_type
            )

            return


        print("\nFHIR Bundle detected successfully.")

        print(
            "Bundle Type:",
            bundle.get("type")
        )

        print(
            "Reported Total:",
            bundle.get("total")
        )


        # ------------------------------------------------
        # Normalize FHIR Bundle
        # ------------------------------------------------

        normalized = normalize_bundle(bundle)

        patient_id = (
            normalized["patient"]["patient_id"]
        )

        # Use first 8 characters for filenames
        short_patient_id = (
            patient_id[:8]
            if patient_id
            else "unknown"
        )


        # ------------------------------------------------
        # Save normalized EMR
        # ------------------------------------------------

        normalized_filename = (
            f"patient_{short_patient_id}_normalized.json"
        )

        normalized_path = save_json(
            "normalized",
            normalized_filename,
            normalized
        )


        # ------------------------------------------------
        # Extract searchable keywords
        # ------------------------------------------------

        keywords = build_candidate_keywords(
            normalized
        )

        keyword_data = {

            "patient_id":
                patient_id,

            "total_keywords":
                len(keywords),

            "keywords":
                keywords
        }

        keyword_filename = (
            f"patient_{short_patient_id}_keywords.json"
        )

        keyword_path = save_json(
            "keywords",
            keyword_filename,
            keyword_data
        )


        # ------------------------------------------------
        # Create canonical JSON
        # ------------------------------------------------

        canonical_json = create_canonical_json(
            normalized
        )

        canonical_filename = (
            f"patient_{short_patient_id}_canonical.json"
        )

        canonical_path = save_text(
            "canonical",
            canonical_filename,
            canonical_json
        )


        # ------------------------------------------------
        # SHA-256 Hash
        # ------------------------------------------------

        hash_value = calculate_sha256(
            canonical_json
        )

        hash_filename = (
            f"patient_{short_patient_id}_sha256.txt"
        )

        hash_path = save_text(
            "hashes",
            hash_filename,
            hash_value
        )


        # ------------------------------------------------
        # Summary report
        # ------------------------------------------------

        report = create_summary_report(
            normalized
        )

        report["candidate_keywords"] = (
            len(keywords)
        )

        report["canonical_sha256"] = (
            hash_value
        )

        report_filename = (
            f"patient_{short_patient_id}_summary.json"
        )

        report_path = save_json(
            "reports",
            report_filename,
            report
        )


        # ------------------------------------------------
        # Final output
        # ------------------------------------------------

        print("\n===================================")
        print("FHIR PROCESSING SUCCESSFUL")
        print("===================================")

        print("\nPatient ID:")
        print(patient_id)

        print("\nResources found:")

        for resource_type, count in (
            normalized["source"]
            ["resource_counts"]
            .items()
        ):

            print(
                f"  {resource_type}: {count}"
            )


        print(
            "\nCandidate keywords:",
            len(keywords)
        )


        print("\nSHA-256:")
        print(hash_value)


        print("\nFiles created:")

        print(
            "\nNormalized EMR:"
        )
        print(normalized_path)

        print(
            "\nKeywords:"
        )
        print(keyword_path)

        print(
            "\nCanonical JSON:"
        )
        print(canonical_path)

        print(
            "\nSHA-256 Hash:"
        )
        print(hash_path)

        print(
            "\nSummary:"
        )
        print(report_path)

        print("\nDone.\n")


    except json.JSONDecodeError as error:

        print(
            "\nERROR: File is not valid JSON."
        )

        print(error)


    except Exception as error:

        print(
            "\nERROR while processing FHIR file:"
        )

        print(error)
        
if __name__ == "__main__":
    main()
