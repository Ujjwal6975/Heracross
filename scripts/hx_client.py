"""Signed-in HTTP session for the demo scripts.

The API attributes every decision to the signed-in account, so the scripts
log in like the dashboard does. The password comes from the HX_PASSWORD
environment variable or a hidden prompt, never from the command line.
"""

import getpass
import os
import sys

import requests

BASE = "http://127.0.0.1:8000"


def add_login_args(parser) -> None:
    parser.add_argument("--user", default=os.environ.get("HX_USER", "admin"), help="Heracross admin account (default: admin, or HX_USER)")


def login(user: str) -> requests.Session:
    password = os.environ.get("HX_PASSWORD") or getpass.getpass(f"Heracross password for {user}: ")
    session = requests.Session()
    resp = session.post(f"{BASE}/auth/login", json={"username": user, "password": password}, timeout=30)
    if resp.status_code != 200:
        print(f"Sign-in as {user} failed ({resp.status_code}): {resp.text[:200]}")
        sys.exit(1)
    if resp.json().get("role") != "admin":
        print(f"{user} is not an admin; this script approves and enforces policies.")
        sys.exit(1)
    print(f"Signed in as {user}.")
    return session
