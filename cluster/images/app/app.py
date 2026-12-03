"""Entry point: one image, four roles of the fictional Acme Corp app.

SERVICE_NAME picks the role, matching the lab workload it runs as:
    web    (hx-dmz)  login + home pages, the internet-facing tier
    api    (hx-app)  business API: login check, employee directory
    auth   (hx-app)  issues and validates session tokens
    worker (hx-app)  background payroll job, no Service
"""

import importlib
import os

SERVICE_NAME = os.environ.get("SERVICE_NAME", "web")
ROLES = {"web", "api", "auth", "worker"}
if SERVICE_NAME not in ROLES:
    raise SystemExit(f"SERVICE_NAME must be one of {sorted(ROLES)}, got {SERVICE_NAME!r}")

app = importlib.import_module(f"company.{SERVICE_NAME}").app
