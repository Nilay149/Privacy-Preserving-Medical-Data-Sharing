
"""
MK-IPSE centralized-TA research baseline.

This is an algebraic simulator of the paper's
Setup -> KeyGen -> Enc -> Trapdoor -> Search -> Dec flow.

It represents cyclic-group elements by their exponents so the equations can
be tested without a pairing library. It is NOT production cryptography.
AES-256-GCM still protects the real EMR; this file tests searchable access.
"""

import hashlib, json, logging, secrets
from dataclasses import dataclass
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent

# If the Python file is inside /src, use the parent folder as project root
if SCRIPT_DIR.name.lower() == "src":
    ROOT = SCRIPT_DIR.parent
else:
    ROOT = SCRIPT_DIR

DATA = ROOT / "Data"
KEYWORDS = DATA / "Keywords"
OUT = DATA / "MKIPSE"
LOGS = ROOT / "Logs"
for d in (KEYWORDS, OUT, LOGS):
    d.mkdir(parents=True, exist_ok=True)

logging.basicConfig(
    filename=LOGS / "mk_ipse.log",
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)

# Large prime scalar field modulus (BLS12-381 scalar order).
P = 52435875175126190479447740508185965837690552500527637822603658699938581184513

def mod(x): return x % P

def rnd():
    x = 0
    while x == 0:
        x = secrets.randbelow(P)
    return x

def inv(x):
    x %= P
    if x == 0:
        raise ValueError("Cannot invert zero.")
    return pow(x, P - 2, P)

def H(text):
    return int.from_bytes(
        hashlib.sha256(text.strip().lower().encode()).digest(), "big"
    ) % P

def dot(a, b):
    if len(a) != len(b):
        raise ValueError("Vector length mismatch.")
    return sum((x % P) * (y % P) for x, y in zip(a, b)) % P

@dataclass(frozen=True)
class G:
    e: int
    def __post_init__(self): object.__setattr__(self, "e", self.e % P)
    def __mul__(self, o): return G(self.e + o.e)
    def __pow__(self, k): return G(self.e * (k % P))

@dataclass(frozen=True)
class GT:
    e: int
    def __post_init__(self): object.__setattr__(self, "e", self.e % P)
    def __mul__(self, o): return GT(self.e + o.e)
    def __truediv__(self, o): return GT(self.e - o.e)
    def __pow__(self, k): return GT(self.e * (k % P))

def pair(a, b):
    return GT(a.e * b.e)

g = G(1)
gt = GT(1)

def setup(n):
    alpha, beta = rnd(), rnd()
    s = [rnd() for _ in range(n)]
    msk = {"alpha": alpha, "beta": beta, "s": s}
    pp = {"h": G(beta), "hi": [G(v) for v in s]}
    return msk, pp

def keygen(msk, y):
    beta_i = inv(msk["beta"])
    mu, theta = rnd(), rnd()
    sy = dot(msk["s"], y)
    return {
        "sk1": G((msk["alpha"] + mu) * beta_i),
        "sk2": G(beta_i),
        "sk3": G(theta),
        "sky": G((mu - theta * sy) * beta_i),
        "_mu": mu,
        "_theta": theta,
    }

def enc_one(msk, pp, keyword, message, x):
    t = rnd()
    hw = H(keyword)
    return {
        "_keyword": keyword,       # local debug only
        "_t": t,                   # local debug only
        "ct_star": pp["h"] ** t,
        "ct_m": message * (gt ** (msk["alpha"] * t)),
        "ct_w": (gt ** (msk["alpha"] * t)) * pair(g ** hw, g ** t),
        "ct_i": [(pp["hi"][i] ** t) * (g ** x[i]) for i in range(len(x))],
    }

def trapdoor(msk, sk, query, y):
    beta_i = inv(msk["beta"])
    hq = H(query)
    d = 1
    return {
        "_query": query,
        "T0": G(hq * beta_i),
        "Tstar": G((msk["alpha"] * d + sk["_mu"] * d + hq) * beta_i),
        "Ti": [G(sk["_theta"] * yi) for yi in y],
        "sky": sk["sky"],
        "d": d,
    }

def search(ct, tk):
    # B = e(ct*,sk_y) * product e(T_i,ct_i)
    B = pair(ct["ct_star"], tk["sky"])
    for Ti, cti in zip(tk["Ti"], ct["ct_i"]):
        B = B * pair(Ti, cti)

    # D = e(ct*,T*) / B^d ; singleton D' = ct_w
    D = pair(ct["ct_star"], tk["Tstar"]) / (B ** tk["d"])
    Dp = ct["ct_w"]
    return D.e == Dp.e, B

def dec(ct, sk, B):
    # m = ct_m * B / e(ct*,sk1)
    return ct["ct_m"] * B / pair(ct["ct_star"], sk["sk1"])

def profile_scalar(role, specialty, license_status, hospital):
    return H("|".join([
        role.strip().lower(),
        specialty.strip().lower(),
        license_status.strip().lower(),
        hospital.strip().lower(),
    ]))

def vectors(required, doctor):
    req = profile_scalar(
        required["role"], required["specialty"],
        required["license_status"], required["hospital"]
    )
    doc = profile_scalar(
        doctor["role"], doctor["specialty"],
        doctor["license_status"], doctor["hospital"]
    )
    # <x,y> = doc - req, so zero means the prototype policy matches.
    return [(-req) % P, 1], [1, doc]

def load_keywords(path):
    obj = json.loads(path.read_text(encoding="utf-8"))
    raw = obj.get("keywords", [])
    words = []
    for item in raw:
        if isinstance(item, str):
            w = item.strip()
        elif isinstance(item, dict):
            w = str(item.get("keyword") or item.get("term") or item.get("text") or "").strip()
        else:
            w = str(item).strip()
        if w and w.lower() not in {x.lower() for x in words}:
            words.append(w)
    return obj, words

def save_json(path, obj):
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False), encoding="utf-8")

def ask(label, default):
    v = input(f"{label} [{default}]: ").strip()
    return v or default


def run_baseline(words, queries, required, doctor):
    x, y = vectors(required, doctor)
    policy_ok = dot(x, y) == 0

    # 1) Setup by temporary centralized Trusted Authority
    msk, pp = setup(len(x))

    # 2) Doctor key generation by temporary centralized TA
    sk = keygen(msk, y)

    # Abstract group message used only to test Dec().
    # It is NOT the real AES key yet.
    message = GT(rnd())

    # 3) Encrypt each parser keyword as a singleton searchable entry.
    index = [enc_one(msk, pp, w, message, x) for w in words]

    qresults = []

    # 4) Trapdoor, 5) Search, 6) Dec
    for q in queries:
        tk = trapdoor(msk, sk, q, y)
        found = False
        dec_ok = False
        pos = None

        for i, ct in enumerate(index):
            match, B = search(ct, tk)
            if match:
                found = True
                pos = i
                recovered = dec(ct, sk, B)
                dec_ok = recovered.e == message.e
                break

        qresults.append({
            "query": q,
            "match": found,
            "decryption_verified": dec_ok,
            "matched_index_position": pos,
        })

    all_match = bool(qresults) and all(r["match"] for r in qresults)
    all_dec = bool(qresults) and all(
        r["decryption_verified"] for r in qresults if r["match"]
    )

    if not policy_ok:
        final = "ACCESS DENIED"
    elif all_match and all_dec:
        final = "AUTHORIZED + MATCH"
    else:
        final = "AUTHORIZED + NO MATCH"

    return {
        "x": x,
        "y": y,
        "inner_product": dot(x, y),
        "policy_ok": policy_ok,
        "query_results": qresults,
        "final": final,
        "index": index,
    }

def serialize_ct(ct):
    return {
        "ct_star": str(ct["ct_star"].e),
        "ct_m": str(ct["ct_m"].e),
        "ct_w": str(ct["ct_w"].e),
        "ct_i": [str(v.e) for v in ct["ct_i"]],
    }

def main():
    print("\n====================================================")
    print("MK-IPSE RESEARCH BASELINE")
    print("Setup -> KeyGen -> Enc -> Trapdoor -> Search -> Dec")
    print("====================================================")
    print("NOTE: algebraic simulator only; NOT production cryptography.")

    name = input(
        "\nEnter patient keyword filename "
        "(example: patient_05016305_keywords.json): "
    ).strip()
    if not name.lower().endswith(".json"):
        name += ".json"

    path = KEYWORDS / name
    if not path.exists():
        print("\nERROR: keyword file not found:")
        print(path)
        print("\nAvailable keyword files:")
        files = sorted(KEYWORDS.glob("*.json"))
        if files:
            for x in files:
                print(" ", x.name)
        else:
            print("  No JSON files found in Data/Keywords/")
        return

    try:
        doc, words = load_keywords(path)
        if not words:
            print("\nERROR: no keywords found in this JSON file.")
            return

        patient_id = str(doc.get("patient_id") or path.stem)
        short = patient_id[:8]

        print(f"\nPatient reference: {patient_id}")
        print(f"Keywords loaded: {len(words)}")
        print("\nExamples:")
        for w in words[:12]:
            print(" -", w)

        print("\n--- PATIENT ACCESS POLICY ---")
        required = {
            "role": ask("Required role", "Doctor"),
            "specialty": ask("Required specialty", "Infectious Disease"),
            "license_status": ask("Required license status", "Active"),
            "hospital": ask("Required hospital", "Hospital-A"),
        }

        print("\n--- DOCTOR PROFILE ---")
        doctor = {
            "role": ask("Doctor role", "Doctor"),
            "specialty": ask("Doctor specialty", required["specialty"]),
            "license_status": ask("Doctor license status", "Active"),
            "hospital": ask("Doctor hospital", required["hospital"]),
        }

        qtext = input(
            "\nEnter keyword(s), comma separated "
            "(example: COVID-19, fever): "
        ).strip()
        queries = [x.strip() for x in qtext.split(",") if x.strip()]
        if not queries:
            print("\nERROR: enter at least one keyword.")
            return

        print("\nRunning centralized-TA baseline...")
        print("1. Setup()")
        print("2. KeyGen()")
        print("3. Enc()")
        print("4. Trapdoor()")
        print("5. Search()")
        print("6. Dec()")

        result = run_baseline(words, queries, required, doctor)

        index_path = OUT / f"patient_{short}_mkipse_index_SIMULATION.json"
        result_path = OUT / f"patient_{short}_mkipse_result.json"

        save_json(index_path, {
            "warning": "RESEARCH SIMULATION ONLY - exponents are visible.",
            "patient_reference": patient_id,
            "stage": "MK-IPSE centralized Trusted Authority baseline",
            "keyword_count": len(words),
            "ciphertext_entries": [serialize_ct(x) for x in result["index"]],
        })

        save_json(result_path, {
            "warning": "Algebraic simulator, not production pairing crypto.",
            "patient_reference": patient_id,
            "required_profile": required,
            "doctor_profile": doctor,
            "policy_inner_product": str(result["inner_product"]),
            "policy_check": "PASS" if result["policy_ok"] else "FAIL",
            "query_results": result["query_results"],
            "final_result": result["final"],
        })

        print("\n====================================================")
        print("MK-IPSE BASELINE RESULT")
        print("====================================================")
        print("Centralized TA: ACTIVE for this baseline")
        print("Policy check:", "PASS" if result["policy_ok"] else "FAIL")
        print("Inner product <x,y>:", result["inner_product"])
        print("(0 means the prototype doctor profile matches the policy.)")

        for r in result["query_results"]:
            print(f"\nQuery: {r['query']}")
            print("Encrypted search:", "MATCH" if r["match"] else "NO MATCH")
            if r["match"]:
                print(
                    "Dec() verification:",
                    "PASS" if r["decryption_verified"] else "FAIL"
                )

        print("\nFINAL RESULT:", result["final"])
        print("\nFiles created:")
        print(" ", index_path)
        print(" ", result_path)
        print(" ", LOGS / "mk_ipse.log")

        print("\nImportant:")
        print("The recovered message is an abstract group token.")
        print("Your AES key is not yet wrapped by MK-IPSE.")
        print("\nNext after this baseline passes:")
        print("Credential Issuer -> DKC -> DKG/threshold replacement of TA.")

        logging.info(
            "patient=%s policy=%s final=%s",
            patient_id, result["policy_ok"], result["final"]
        )

    except Exception as e:
        print("\nERROR during MK-IPSE baseline:")
        print(e)
        logging.exception("MK-IPSE baseline failed")

if __name__ == "__main__":
    main()
