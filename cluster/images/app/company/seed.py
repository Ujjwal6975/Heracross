"""Schema and FICTIONAL seed data for Acme Corp. Every person, number and ID
here is made up for the lab. Salaries and national IDs are what make the
`employees` table "high sensitivity": the portal never shows them, so seeing
them means the database itself was reached."""

import hashlib
import random
import secrets

SCHEMA = """
CREATE TABLE IF NOT EXISTS employees (
    id            SERIAL PRIMARY KEY,
    emp_code      TEXT UNIQUE NOT NULL,
    full_name     TEXT NOT NULL,
    department    TEXT NOT NULL,
    title         TEXT NOT NULL,
    email         TEXT NOT NULL,
    phone         TEXT NOT NULL,
    salary_inr    INTEGER NOT NULL,
    national_id   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS app_users (
    username      TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    employee_id   INTEGER REFERENCES employees(id),
    role          TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS payroll_runs (
    id                  SERIAL PRIMARY KEY,
    ran_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    employees_processed INTEGER NOT NULL
);
"""

FIRST = ["Aarav", "Riya", "Kabir", "Ananya", "Vihaan", "Ishita", "Arjun", "Meera", "Rohan", "Sneha", "Dev", "Tara",
         "Nikhil", "Pooja", "Siddharth", "Kavya", "Aditya", "Neha", "Varun", "Diya", "Karan", "Aisha", "Manav", "Zoya"]
LAST = ["Sharma", "Kapoor", "Mehta", "Iyer", "Nair", "Reddy", "Bose", "Malhotra", "Chopra", "Rao", "Gupta", "Verma"]
DEPARTMENTS = {
    "Engineering": ["Software Engineer", "Senior Engineer", "Engineering Manager"],
    "Finance": ["Accountant", "Payroll Specialist", "Finance Manager"],
    "HR": ["HR Generalist", "Recruiter", "HR Manager"],
    "Operations": ["Logistics Coordinator", "Operations Analyst", "Fleet Manager"],
    "Sales": ["Account Executive", "Sales Manager", "Customer Success"],
}

# The one portal login used in the demo. Documented in docs/KALI_DEMO.md.
DEMO_USER = "riya.kapoor"
DEMO_PASSWORD = "Acme@2026"


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 120_000)
    return f"pbkdf2_sha256$120000${salt.hex()}${dk.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    import hmac

    try:
        _, iterations, salt_hex, hash_hex = encoded.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), int(iterations))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(dk.hex(), hash_hex)


def employees() -> list[dict]:
    rng = random.Random(2026)  # deterministic: same "company" every rebuild
    people, used = [], set()
    for i in range(24):
        first = FIRST[i]
        last = rng.choice(LAST)
        if first == "Riya":
            last = "Kapoor"
        dept = rng.choice(list(DEPARTMENTS))
        name = f"{first} {last}"
        handle = f"{first}.{last}".lower()
        while handle in used:
            handle += "1"
        used.add(handle)
        people.append(
            {
                "emp_code": f"ACM{1001 + i}",
                "full_name": name,
                "department": dept,
                "title": rng.choice(DEPARTMENTS[dept]),
                "email": f"{handle}@acme.example",
                "phone": f"+91-90000-{10000 + i * 37:05d}",
                "salary_inr": rng.randrange(450_000, 3_600_000, 5_000),
                "national_id": "FAKE-" + "".join(rng.choice("ABCDEFGHJKLMNPQRSTUVWXYZ") for _ in range(4)) + f"{rng.randrange(1000, 9999)}",
            }
        )
    return people


def ensure_schema_and_seed(conn) -> None:
    with conn.cursor() as cur:
        cur.execute(SCHEMA)
        cur.execute("SELECT count(*) FROM employees")
        if cur.fetchone()[0] == 0:
            for p in employees():
                cur.execute(
                    """INSERT INTO employees (emp_code, full_name, department, title, email, phone, salary_inr, national_id)
                       VALUES (%(emp_code)s, %(full_name)s, %(department)s, %(title)s, %(email)s, %(phone)s, %(salary_inr)s, %(national_id)s)""",
                    p,
                )
        cur.execute("SELECT count(*) FROM app_users")
        if cur.fetchone()[0] == 0:
            cur.execute("SELECT id FROM employees WHERE email = %s", (f"{DEMO_USER}@acme.example",))
            row = cur.fetchone()
            cur.execute(
                "INSERT INTO app_users (username, password_hash, employee_id, role) VALUES (%s, %s, %s, 'employee')",
                (DEMO_USER, hash_password(DEMO_PASSWORD), row[0] if row else None),
            )
    conn.commit()
