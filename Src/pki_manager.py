from pathlib import Path
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa


BASE_DIR = Path(__file__).resolve().parent.parent
PKI_DIR = BASE_DIR / "PKI"

ROOT_CA_DIR = PKI_DIR / "root_ca"

ROOT_CA_KEY = ROOT_CA_DIR / "root_ca_private_key.pem"
ROOT_CA_CERT = ROOT_CA_DIR / "root_ca_certificate.pem"


def create_root_ca():
    ROOT_CA_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    # --------------------------------------------------------
    # 1. Generate Root CA private key
    # --------------------------------------------------------

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=3072,
    )

    # --------------------------------------------------------
    # 2. Root CA identity
    # --------------------------------------------------------

    subject = issuer = x509.Name([
        x509.NameAttribute(
            NameOID.COUNTRY_NAME,
            "US",
        ),
        x509.NameAttribute(
            NameOID.STATE_OR_PROVINCE_NAME,
            "Michigan",
        ),
        x509.NameAttribute(
            NameOID.ORGANIZATION_NAME,
            "Healthcare Research Consortium",
        ),
        x509.NameAttribute(
            NameOID.ORGANIZATIONAL_UNIT_NAME,
            "Blockchain Healthcare PKI",
        ),
        x509.NameAttribute(
            NameOID.COMMON_NAME,
            "Healthcare Research Root CA",
        ),
    ])

    now = datetime.now(timezone.utc)

    # --------------------------------------------------------
    # 3. Build self-signed X.509 Root CA certificate
    # --------------------------------------------------------

    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(
            private_key.public_key()
        )
        .serial_number(
            x509.random_serial_number()
        )
        .not_valid_before(
            now - timedelta(minutes=1)
        )
        .not_valid_after(
            now + timedelta(days=3650)
        )
        .add_extension(
            x509.BasicConstraints(
                ca=True,
                path_length=1,
            ),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(
                private_key.public_key()
            ),
            critical=False,
        )
        .sign(
            private_key=private_key,
            algorithm=hashes.SHA256(),
        )
    )

    # --------------------------------------------------------
    # 4. Save private key
    # --------------------------------------------------------

    with ROOT_CA_KEY.open("wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    # --------------------------------------------------------
    # 5. Save certificate
    # --------------------------------------------------------

    with ROOT_CA_CERT.open("wb") as f:
        f.write(
            certificate.public_bytes(
                serialization.Encoding.PEM
            )
        )

    print("=" * 72)
    print("ROOT CA CREATED")
    print("=" * 72)
    print("Private key :", ROOT_CA_KEY)
    print("Certificate :", ROOT_CA_CERT)
    print()
    print("Subject     :", certificate.subject.rfc4514_string())
    print("Issuer      :", certificate.issuer.rfc4514_string())
    print("Serial      :", certificate.serial_number)
    print("Valid from  :", certificate.not_valid_before_utc)
    print("Valid until :", certificate.not_valid_after_utc)
    print("CA          : TRUE")


if __name__ == "__main__":
    create_root_ca()


# ============================================================
# HOSPITAL CERTIFICATE ISSUANCE
# ============================================================

HOSPITALS_DIR = PKI_DIR / "hospitals"


def load_root_ca():
    with ROOT_CA_KEY.open("rb") as f:
        root_key = serialization.load_pem_private_key(
            f.read(),
            password=None,
        )

    with ROOT_CA_CERT.open("rb") as f:
        root_cert = x509.load_pem_x509_certificate(
            f.read()
        )

    return root_key, root_cert


def issue_hospital_certificate(hospital_name):
    HOSPITALS_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    hospital_dir = (
        HOSPITALS_DIR
        / hospital_name
    )

    hospital_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    key_path = (
        hospital_dir
        / "private_key.pem"
    )

    cert_path = (
        hospital_dir
        / "certificate.pem"
    )

    root_key, root_cert = load_root_ca()

    # --------------------------------------------------------
    # Generate hospital private key
    # --------------------------------------------------------

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=3072,
    )

    subject = x509.Name([
        x509.NameAttribute(
            NameOID.COUNTRY_NAME,
            "US",
        ),
        x509.NameAttribute(
            NameOID.STATE_OR_PROVINCE_NAME,
            "Michigan",
        ),
        x509.NameAttribute(
            NameOID.ORGANIZATION_NAME,
            "Healthcare Research Consortium",
        ),
        x509.NameAttribute(
            NameOID.ORGANIZATIONAL_UNIT_NAME,
            hospital_name,
        ),
        x509.NameAttribute(
            NameOID.COMMON_NAME,
            hospital_name,
        ),
    ])

    now = datetime.now(timezone.utc)

    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(
            root_cert.subject
        )
        .public_key(
            private_key.public_key()
        )
        .serial_number(
            x509.random_serial_number()
        )
        .not_valid_before(
            now - timedelta(minutes=1)
        )
        .not_valid_after(
            now + timedelta(days=825)
        )
        .add_extension(
            x509.BasicConstraints(
                ca=False,
                path_length=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName(
                    hospital_name.lower()
                )
            ]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(
                private_key.public_key()
            ),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                root_key.public_key()
            ),
            critical=False,
        )
        .sign(
            private_key=root_key,
            algorithm=hashes.SHA256(),
        )
    )

    # Save hospital private key
    with key_path.open("wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    # Save hospital certificate
    with cert_path.open("wb") as f:
        f.write(
            certificate.public_bytes(
                serialization.Encoding.PEM
            )
        )

    return {
        "hospital": hospital_name,
        "private_key": key_path,
        "certificate": cert_path,
        "serial": certificate.serial_number,
    }


def create_all_hospital_certificates():
    hospitals = [
        "Hospital-A",
        "Hospital-B",
        "Hospital-C",
        "Hospital-D",
        "Hospital-E",
    ]

    print()
    print("=" * 72)
    print("ISSUING HOSPITAL CERTIFICATES")
    print("=" * 72)

    for hospital in hospitals:
        result = issue_hospital_certificate(
            hospital
        )

        print()
        print("Hospital    :", result["hospital"])
        print("Certificate :", result["certificate"])
        print("Private key :", result["private_key"])
        print("Serial      :", result["serial"])




# ============================================================
# DOCTOR CERTIFICATE ISSUANCE
# ============================================================

DOCTORS_DIR = PKI_DIR / "doctors"


def load_hospital_identity(hospital_name):
    hospital_dir = (
        HOSPITALS_DIR
        / hospital_name
    )

    key_path = (
        hospital_dir
        / "private_key.pem"
    )

    cert_path = (
        hospital_dir
        / "certificate.pem"
    )

    with key_path.open("rb") as f:
        hospital_key = serialization.load_pem_private_key(
            f.read(),
            password=None,
        )

    with cert_path.open("rb") as f:
        hospital_cert = x509.load_pem_x509_certificate(
            f.read()
        )

    return hospital_key, hospital_cert


def issue_doctor_certificate(
    doctor_id,
    hospital_name,
    specialty,
):
    DOCTORS_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    doctor_dir = (
        DOCTORS_DIR
        / doctor_id
    )

    doctor_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    key_path = (
        doctor_dir
        / "private_key.pem"
    )

    cert_path = (
        doctor_dir
        / "certificate.pem"
    )

    hospital_key, hospital_cert = load_hospital_identity(
        hospital_name
    )

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=3072,
    )

    subject = x509.Name([
        x509.NameAttribute(
            NameOID.COUNTRY_NAME,
            "US",
        ),
        x509.NameAttribute(
            NameOID.STATE_OR_PROVINCE_NAME,
            "Michigan",
        ),
        x509.NameAttribute(
            NameOID.ORGANIZATION_NAME,
            "Healthcare Research Consortium",
        ),
        x509.NameAttribute(
            NameOID.ORGANIZATIONAL_UNIT_NAME,
            hospital_name,
        ),
        x509.NameAttribute(
            NameOID.TITLE,
            "Doctor",
        ),
        x509.NameAttribute(
            NameOID.COMMON_NAME,
            doctor_id,
        ),
    ])

    now = datetime.now(timezone.utc)

    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(
            hospital_cert.subject
        )
        .public_key(
            private_key.public_key()
        )
        .serial_number(
            x509.random_serial_number()
        )
        .not_valid_before(
            now - timedelta(minutes=1)
        )
        .not_valid_after(
            now + timedelta(days=365)
        )
        .add_extension(
            x509.BasicConstraints(
                ca=False,
                path_length=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([
                x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH,
            ]),
            critical=False,
        )
        .add_extension(
            x509.UnrecognizedExtension(
                x509.ObjectIdentifier(
                    "1.3.6.1.4.1.55555.1.1"
                ),
                f"specialty={specialty}".encode(),
            ),
            critical=False,
        )
        .add_extension(
            x509.UnrecognizedExtension(
                x509.ObjectIdentifier(
                    "1.3.6.1.4.1.55555.1.2"
                ),
                f"hospital={hospital_name}".encode(),
            ),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(
                private_key.public_key()
            ),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                hospital_key.public_key()
            ),
            critical=False,
        )
        .sign(
            private_key=hospital_key,
            algorithm=hashes.SHA256(),
        )
    )

    with key_path.open("wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    with cert_path.open("wb") as f:
        f.write(
            certificate.public_bytes(
                serialization.Encoding.PEM
            )
        )

    print("=" * 72)
    print("DOCTOR CERTIFICATE ISSUED")
    print("=" * 72)
    print("Doctor      :", doctor_id)
    print("Hospital    :", hospital_name)
    print("Specialty   :", specialty)
    print("Certificate :", cert_path)
    print("Private key :", key_path)
    print("Issuer      :", certificate.issuer.rfc4514_string())
    print("Subject     :", certificate.subject.rfc4514_string())
    print("Valid until :", certificate.not_valid_after_utc)




# ============================================================
# CERTIFICATE CHAIN VERIFICATION
# ============================================================

from cryptography.hazmat.primitives.asymmetric import padding


def load_certificate(path):
    with Path(path).open("rb") as f:
        return x509.load_pem_x509_certificate(
            f.read()
        )


def verify_signature(child_cert, issuer_cert):
    issuer_public_key = issuer_cert.public_key()

    issuer_public_key.verify(
        child_cert.signature,
        child_cert.tbs_certificate_bytes,
        padding.PKCS1v15(),
        child_cert.signature_hash_algorithm,
    )

    return True


def verify_doctor_certificate_chain(
    doctor_id,
    hospital_name,
):
    doctor_cert_path = (
        DOCTORS_DIR
        / doctor_id
        / "certificate.pem"
    )

    hospital_cert_path = (
        HOSPITALS_DIR
        / hospital_name
        / "certificate.pem"
    )

    doctor_cert = load_certificate(
        doctor_cert_path
    )

    hospital_cert = load_certificate(
        hospital_cert_path
    )

    root_cert = load_certificate(
        ROOT_CA_CERT
    )

    now = datetime.now(timezone.utc)

    print("=" * 72)
    print("PKI CERTIFICATE CHAIN VERIFICATION")
    print("=" * 72)

    # --------------------------------------------------------
    # 1. Doctor certificate validity period
    # --------------------------------------------------------

    doctor_time_valid = (
        doctor_cert.not_valid_before_utc
        <= now
        <= doctor_cert.not_valid_after_utc
    )

    print(
        "Doctor certificate time validity :",
        "PASS" if doctor_time_valid else "FAIL"
    )

    # --------------------------------------------------------
    # 2. Hospital certificate validity period
    # --------------------------------------------------------

    hospital_time_valid = (
        hospital_cert.not_valid_before_utc
        <= now
        <= hospital_cert.not_valid_after_utc
    )

    print(
        "Hospital certificate time validity:",
        "PASS" if hospital_time_valid else "FAIL"
    )

    # --------------------------------------------------------
    # 3. Doctor issuer must match Hospital certificate subject
    # --------------------------------------------------------

    doctor_issuer_match = (
        doctor_cert.issuer
        == hospital_cert.subject
    )

    print(
        "Doctor issuer matches Hospital-A :",
        "PASS" if doctor_issuer_match else "FAIL"
    )

    # --------------------------------------------------------
    # 4. Hospital issuer must match Root CA subject
    # --------------------------------------------------------

    hospital_issuer_match = (
        hospital_cert.issuer
        == root_cert.subject
    )

    print(
        "Hospital issuer matches Root CA   :",
        "PASS" if hospital_issuer_match else "FAIL"
    )

    # --------------------------------------------------------
    # 5. Verify Doctor certificate signature
    # --------------------------------------------------------

    try:
        verify_signature(
            doctor_cert,
            hospital_cert,
        )
        doctor_signature_valid = True
    except Exception:
        doctor_signature_valid = False

    print(
        "Doctor certificate signature      :",
        "PASS" if doctor_signature_valid else "FAIL"
    )

    # --------------------------------------------------------
    # 6. Verify Hospital certificate signature
    # --------------------------------------------------------

    try:
        verify_signature(
            hospital_cert,
            root_cert,
        )
        hospital_signature_valid = True
    except Exception:
        hospital_signature_valid = False

    print(
        "Hospital certificate signature    :",
        "PASS" if hospital_signature_valid else "FAIL"
    )

    # --------------------------------------------------------
    # 7. Check Root CA is actually a CA
    # --------------------------------------------------------

    root_basic_constraints = (
        root_cert.extensions
        .get_extension_for_class(
            x509.BasicConstraints
        )
        .value
    )

    root_is_ca = (
        root_basic_constraints.ca is True
    )

    print(
        "Root certificate CA status         :",
        "PASS" if root_is_ca else "FAIL"
    )

    # --------------------------------------------------------
    # FINAL RESULT
    # --------------------------------------------------------

    overall = all([
        doctor_time_valid,
        hospital_time_valid,
        doctor_issuer_match,
        hospital_issuer_match,
        doctor_signature_valid,
        hospital_signature_valid,
        root_is_ca,
    ])

    print("-" * 72)

    print(
        "PKI AUTHENTICATION RESULT          :",
        "PASS" if overall else "FAIL"
    )

    return overall


# ============================================================
# CREATE PROJECT DOCTOR CERTIFICATES
# ============================================================

PROJECT_DOCTORS = [
    {
        "doctor_id": "D001",
        "hospital": "Hospital-A",
        "specialty": "Infectious Disease",
    },
    {
        "doctor_id": "D002",
        "hospital": "Hospital-A",
        "specialty": "Cardiology",
    },
    {
        "doctor_id": "D003",
        "hospital": "Hospital-B",
        "specialty": "Infectious Disease",
    },
    {
        "doctor_id": "D006",
        "hospital": "Hospital-A",
        "specialty": "Allergy and Immunology",
    },
    {
        "doctor_id": "D007",
        "hospital": "Hospital-C",
        "specialty": "Primary Care",
    },
    {
        "doctor_id": "D008",
        "hospital": "Hospital-D",
        "specialty": "Pulmonology",
    },
    {
        "doctor_id": "D010",
        "hospital": "Hospital-E",
        "specialty": "Infectious Disease",
    },
]


def create_all_doctor_certificates():
    print()
    print("=" * 72)
    print("ISSUING PROJECT DOCTOR CERTIFICATES")
    print("=" * 72)

    for doctor in PROJECT_DOCTORS:
        issue_doctor_certificate(
            doctor_id=doctor["doctor_id"],
            hospital_name=doctor["hospital"],
            specialty=doctor["specialty"],
        )

        print()


# ============================================================
# GENERAL CLINICAL STAFF CERTIFICATE
# ============================================================

def issue_clinical_staff_certificate(
    staff_id,
    role,
    hospital_name,
    specialty,
):
    staff_dir = (
        DOCTORS_DIR
        / staff_id
    )

    staff_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    key_path = (
        staff_dir
        / "private_key.pem"
    )

    cert_path = (
        staff_dir
        / "certificate.pem"
    )

    hospital_key, hospital_cert = load_hospital_identity(
        hospital_name
    )

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=3072,
    )

    subject = x509.Name([
        x509.NameAttribute(
            NameOID.COUNTRY_NAME,
            "US",
        ),
        x509.NameAttribute(
            NameOID.STATE_OR_PROVINCE_NAME,
            "Michigan",
        ),
        x509.NameAttribute(
            NameOID.ORGANIZATION_NAME,
            "Healthcare Research Consortium",
        ),
        x509.NameAttribute(
            NameOID.ORGANIZATIONAL_UNIT_NAME,
            hospital_name,
        ),
        x509.NameAttribute(
            NameOID.TITLE,
            role,
        ),
        x509.NameAttribute(
            NameOID.COMMON_NAME,
            staff_id,
        ),
    ])

    now = datetime.now(timezone.utc)

    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(
            hospital_cert.subject
        )
        .public_key(
            private_key.public_key()
        )
        .serial_number(
            x509.random_serial_number()
        )
        .not_valid_before(
            now - timedelta(minutes=1)
        )
        .not_valid_after(
            now + timedelta(days=365)
        )
        .add_extension(
            x509.BasicConstraints(
                ca=False,
                path_length=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([
                x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH,
            ]),
            critical=False,
        )
        .add_extension(
            x509.UnrecognizedExtension(
                x509.ObjectIdentifier(
                    "1.3.6.1.4.1.55555.1.1"
                ),
                f"specialty={specialty}".encode(),
            ),
            critical=False,
        )
        .add_extension(
            x509.UnrecognizedExtension(
                x509.ObjectIdentifier(
                    "1.3.6.1.4.1.55555.1.2"
                ),
                f"hospital={hospital_name}".encode(),
            ),
            critical=False,
        )
        .sign(
            private_key=hospital_key,
            algorithm=hashes.SHA256(),
        )
    )

    key_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )

    cert_path.write_bytes(
        certificate.public_bytes(
            serialization.Encoding.PEM
        )
    )

    print("=" * 72)
    print("CLINICAL STAFF CERTIFICATE ISSUED")
    print("=" * 72)
    print("ID          :", staff_id)
    print("Role        :", role)
    print("Hospital    :", hospital_name)
    print("Specialty   :", specialty)
    print("Certificate :", cert_path)
    print("Issuer      :", certificate.issuer.rfc4514_string())


# ============================================================
# CORRECTED HOSPITAL INTERMEDIATE CA ISSUANCE
# ============================================================

def issue_hospital_intermediate_ca(hospital_name):
    HOSPITALS_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    hospital_dir = (
        HOSPITALS_DIR
        / hospital_name
    )

    hospital_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    key_path = (
        hospital_dir
        / "private_key.pem"
    )

    cert_path = (
        hospital_dir
        / "certificate.pem"
    )

    root_key, root_cert = load_root_ca()

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=3072,
    )

    subject = x509.Name([
        x509.NameAttribute(
            NameOID.COUNTRY_NAME,
            "US",
        ),
        x509.NameAttribute(
            NameOID.STATE_OR_PROVINCE_NAME,
            "Michigan",
        ),
        x509.NameAttribute(
            NameOID.ORGANIZATION_NAME,
            "Healthcare Research Consortium",
        ),
        x509.NameAttribute(
            NameOID.ORGANIZATIONAL_UNIT_NAME,
            "Hospital Intermediate CA",
        ),
        x509.NameAttribute(
            NameOID.COMMON_NAME,
            hospital_name,
        ),
    ])

    now = datetime.now(timezone.utc)

    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(
            root_cert.subject
        )
        .public_key(
            private_key.public_key()
        )
        .serial_number(
            x509.random_serial_number()
        )
        .not_valid_before(
            now - timedelta(minutes=1)
        )
        .not_valid_after(
            now + timedelta(days=1825)
        )
        .add_extension(
            x509.BasicConstraints(
                ca=True,
                path_length=0,
            ),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(
                private_key.public_key()
            ),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                root_key.public_key()
            ),
            critical=False,
        )
        .sign(
            private_key=root_key,
            algorithm=hashes.SHA256(),
        )
    )

    key_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )

    cert_path.write_bytes(
        certificate.public_bytes(
            serialization.Encoding.PEM
        )
    )

    print("=" * 72)
    print("HOSPITAL INTERMEDIATE CA ISSUED")
    print("=" * 72)
    print("Hospital    :", hospital_name)
    print("Certificate :", cert_path)
    print("Private key :", key_path)
    print("CA          : TRUE")
    print("Path length : 0")


def recreate_all_hospital_intermediate_cas():
    hospitals = [
        "Hospital-A",
        "Hospital-B",
        "Hospital-C",
        "Hospital-D",
        "Hospital-E",
    ]

    print()
    print("=" * 72)
    print("RECREATING HOSPITAL INTERMEDIATE CAs")
    print("=" * 72)

    for hospital in hospitals:
        issue_hospital_intermediate_ca(
            hospital
        )

        print()


# ============================================================
# STRICT PKI CHAIN VERIFICATION
# ============================================================

def verify_user_certificate_chain(
    user_id,
    hospital_name,
):
    user_cert_path = (
        DOCTORS_DIR
        / user_id
        / "certificate.pem"
    )

    hospital_cert_path = (
        HOSPITALS_DIR
        / hospital_name
        / "certificate.pem"
    )

    user_cert = load_certificate(
        user_cert_path
    )

    hospital_cert = load_certificate(
        hospital_cert_path
    )

    root_cert = load_certificate(
        ROOT_CA_CERT
    )

    now = datetime.now(timezone.utc)

    checks = {}

    # --------------------------------------------------------
    # VALIDITY PERIODS
    # --------------------------------------------------------

    checks["user_time_valid"] = (
        user_cert.not_valid_before_utc
        <= now
        <= user_cert.not_valid_after_utc
    )

    checks["hospital_time_valid"] = (
        hospital_cert.not_valid_before_utc
        <= now
        <= hospital_cert.not_valid_after_utc
    )

    checks["root_time_valid"] = (
        root_cert.not_valid_before_utc
        <= now
        <= root_cert.not_valid_after_utc
    )

    # --------------------------------------------------------
    # ISSUER / SUBJECT RELATIONSHIPS
    # --------------------------------------------------------

    checks["user_issuer_matches_hospital"] = (
        user_cert.issuer
        == hospital_cert.subject
    )

    checks["hospital_issuer_matches_root"] = (
        hospital_cert.issuer
        == root_cert.subject
    )

    checks["root_self_issued"] = (
        root_cert.issuer
        == root_cert.subject
    )

    # --------------------------------------------------------
    # BASIC CONSTRAINTS
    # --------------------------------------------------------

    user_bc = (
        user_cert.extensions
        .get_extension_for_class(
            x509.BasicConstraints
        )
        .value
    )

    hospital_bc = (
        hospital_cert.extensions
        .get_extension_for_class(
            x509.BasicConstraints
        )
        .value
    )

    root_bc = (
        root_cert.extensions
        .get_extension_for_class(
            x509.BasicConstraints
        )
        .value
    )

    checks["user_is_end_entity"] = (
        user_bc.ca is False
    )

    checks["hospital_is_ca"] = (
        hospital_bc.ca is True
    )

    checks["hospital_path_length_zero"] = (
        hospital_bc.path_length == 0
    )

    checks["root_is_ca"] = (
        root_bc.ca is True
    )

    # --------------------------------------------------------
    # KEY USAGE
    # --------------------------------------------------------

    hospital_ku = (
        hospital_cert.extensions
        .get_extension_for_class(
            x509.KeyUsage
        )
        .value
    )

    root_ku = (
        root_cert.extensions
        .get_extension_for_class(
            x509.KeyUsage
        )
        .value
    )

    checks["hospital_can_sign_certificates"] = (
        hospital_ku.key_cert_sign is True
    )

    checks["hospital_can_sign_crl"] = (
        hospital_ku.crl_sign is True
    )

    checks["root_can_sign_certificates"] = (
        root_ku.key_cert_sign is True
    )

    # --------------------------------------------------------
    # SIGNATURE VERIFICATION
    # --------------------------------------------------------

    try:
        verify_signature(
            user_cert,
            hospital_cert,
        )
        checks["user_signature_valid"] = True
    except Exception:
        checks["user_signature_valid"] = False

    try:
        verify_signature(
            hospital_cert,
            root_cert,
        )
        checks["hospital_signature_valid"] = True
    except Exception:
        checks["hospital_signature_valid"] = False

    try:
        verify_signature(
            root_cert,
            root_cert,
        )
        checks["root_signature_valid"] = True
    except Exception:
        checks["root_signature_valid"] = False

    # --------------------------------------------------------
    # SUBJECT ID CHECK
    # --------------------------------------------------------

    try:
        common_name = (
            user_cert.subject
            .get_attributes_for_oid(
                NameOID.COMMON_NAME
            )[0]
            .value
        )
    except Exception:
        common_name = None

    checks["subject_id_matches"] = (
        common_name == user_id
    )

    # --------------------------------------------------------
    # PRINT
    # --------------------------------------------------------

    print("=" * 76)
    print("STRICT PKI CERTIFICATE CHAIN VERIFICATION")
    print("=" * 76)

    print("User ID                    :", user_id)
    print("Expected hospital          :", hospital_name)
    print()

    labels = [
        ("User certificate time", "user_time_valid"),
        ("Hospital certificate time", "hospital_time_valid"),
        ("Root certificate time", "root_time_valid"),

        ("User issuer = hospital", "user_issuer_matches_hospital"),
        ("Hospital issuer = root", "hospital_issuer_matches_root"),
        ("Root self-issued", "root_self_issued"),

        ("User is end entity", "user_is_end_entity"),
        ("Hospital is Intermediate CA", "hospital_is_ca"),
        ("Hospital path length = 0", "hospital_path_length_zero"),
        ("Root is CA", "root_is_ca"),

        ("Hospital keyCertSign", "hospital_can_sign_certificates"),
        ("Hospital crlSign", "hospital_can_sign_crl"),
        ("Root keyCertSign", "root_can_sign_certificates"),

        ("User certificate signature", "user_signature_valid"),
        ("Hospital certificate signature", "hospital_signature_valid"),
        ("Root self-signature", "root_signature_valid"),

        ("Certificate subject ID", "subject_id_matches"),
    ]

    for label, key in labels:
        print(
            f"{label:<32}: "
            f"{'PASS' if checks[key] else 'FAIL'}"
        )

    overall = all(
        checks.values()
    )

    print("-" * 76)

    print(
        "STRICT PKI RESULT               :",
        "PASS" if overall else "FAIL"
    )

    return {
        "user_id": user_id,
        "hospital": hospital_name,
        "checks": checks,
        "valid": overall,
    }
