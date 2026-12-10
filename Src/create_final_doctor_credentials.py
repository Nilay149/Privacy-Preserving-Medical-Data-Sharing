import importlib.util
from pathlib import Path
import json

BASE_DIR = Path(__file__).resolve().parent.parent

CREDENTIAL_MANAGER = BASE_DIR / "src" / "credential_manager.py"

spec = importlib.util.spec_from_file_location(
    "credential_manager",
    CREDENTIAL_MANAGER,
)

cm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cm)

cm.ensure_issuer_keys()

FINAL_DIR = BASE_DIR / "Credentials" / "FinalIssued"
FINAL_DIR.mkdir(parents=True, exist_ok=True)


DOCTORS = [
    {
        "doctor_id": "D001",
        "role": "Doctor",
        "hospital": "Hospital-A",
        "specialty": "Infectious Disease",
        "license_status": "Active",
    },
    {
        "doctor_id": "D002",
        "role": "Doctor",
        "hospital": "Hospital-A",
        "specialty": "Cardiology",
        "license_status": "Active",
    },
    {
        "doctor_id": "D003",
        "role": "Doctor",
        "hospital": "Hospital-B",
        "specialty": "Infectious Disease",
        "license_status": "Active",
    },
    {
        "doctor_id": "D004",
        "role": "Doctor",
        "hospital": "Hospital-B",
        "specialty": "Neurology",
        "license_status": "Active",
    },
    {
        "doctor_id": "D005",
        "role": "Doctor",
        "hospital": "Hospital-C",
        "specialty": "Emergency Medicine",
        "license_status": "Active",
    },
    {
        "doctor_id": "D006",
        "role": "Doctor",
        "hospital": "Hospital-A",
        "specialty": "Allergy and Immunology",
        "license_status": "Active",
    },
    {
        "doctor_id": "D007",
        "role": "Doctor",
        "hospital": "Hospital-C",
        "specialty": "Primary Care",
        "license_status": "Active",
    },
    {
        "doctor_id": "D008",
        "role": "Doctor",
        "hospital": "Hospital-D",
        "specialty": "Pulmonology",
        "license_status": "Active",
    },
    {
        "doctor_id": "D009",
        "role": "Doctor",
        "hospital": "Hospital-D",
        "specialty": "Oncology",
        "license_status": "Active",
    },
    {
        "doctor_id": "D010",
        "role": "Doctor",
        "hospital": "Hospital-E",
        "specialty": "Infectious Disease",
        "license_status": "Active",
    },
]


def save_final(credential):
    doctor_id = credential["subject"]["doctor_id"]
    credential_type = credential["credential_type"]

    path = FINAL_DIR / f"{doctor_id}_{credential_type}.json"

    path.write_text(
        json.dumps(
            credential,
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    return path


def issue_final_credentials(doctor):
    doctor_id = doctor["doctor_id"]

    results = []

    med, _ = cm.issue(
        "medical_board",
        doctor_id,
        "medical_license",
        {
            "license_status": doctor["license_status"],
        },
        365,
    )
    results.append(save_final(med))

    employment, _ = cm.issue(
        "hospital_hr",
        doctor_id,
        "hospital_employment",
        {
            "role": doctor["role"],
            "hospital": doctor["hospital"],
            "employment_status": "Active",
        },
        365,
    )
    results.append(save_final(employment))

    specialty, _ = cm.issue(
        "specialty_department",
        doctor_id,
        "specialty",
        {
            "specialty": doctor["specialty"],
        },
        365,
    )
    results.append(save_final(specialty))

    return results


print("=" * 80)
print("CREATING CLEAN FINAL DOCTOR CREDENTIAL SET")
print("=" * 80)

for doctor in DOCTORS:
    print()
    print(
        f"{doctor['doctor_id']} | "
        f"{doctor['hospital']} | "
        f"{doctor['specialty']}"
    )

    paths = issue_final_credentials(doctor)

    for path in paths:
        print("  ->", path.name)

print()
print("=" * 80)
print("FINAL CREDENTIAL SET COMPLETE")
print("=" * 80)
print("Directory:", FINAL_DIR)
