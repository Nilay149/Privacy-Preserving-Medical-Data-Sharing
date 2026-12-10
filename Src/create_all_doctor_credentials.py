import importlib.util
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

CREDENTIAL_MANAGER = (
    BASE_DIR
    / "src"
    / "credential_manager.py"
)

spec = importlib.util.spec_from_file_location(
    "credential_manager",
    CREDENTIAL_MANAGER,
)

cm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cm)

cm.ensure_issuer_keys()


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
        "doctor_id": "D010",
        "role": "Doctor",
        "hospital": "Hospital-E",
        "specialty": "Infectious Disease",
        "license_status": "Active",
    },
]


def issue_credentials_for_doctor(doctor):
    doctor_id = doctor["doctor_id"]

    credentials = []

    credentials.append(
        cm.issue(
            "medical_board",
            doctor_id,
            "medical_license",
            {
                "license_status": doctor["license_status"],
            },
            365,
        )
    )

    credentials.append(
        cm.issue(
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
    )

    credentials.append(
        cm.issue(
            "specialty_department",
            doctor_id,
            "specialty",
            {
                "specialty": doctor["specialty"],
            },
            365,
        )
    )

    return credentials


print("=" * 80)
print("ISSUING SIGNED DOCTOR CREDENTIALS")
print("=" * 80)

for doctor in DOCTORS:
    print()
    print("-" * 80)
    print("Doctor      :", doctor["doctor_id"])
    print("Hospital    :", doctor["hospital"])
    print("Specialty   :", doctor["specialty"])

    issued = issue_credentials_for_doctor(
        doctor
    )

    for credential, path in issued:
        print(
            f"  {credential['credential_type']:<22} "
            f"{credential['credential_id']}"
        )
        print(
            "   saved:",
            path
        )

print()
print("=" * 80)
print("ALL DOCTOR CREDENTIALS CREATED")
print("=" * 80)
