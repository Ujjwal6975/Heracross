"""auth (hx-app): issues and validates signed session tokens.

Callers: api issues a token after checking a password; web and api
validate tokens. Both are declared flows (web->auth, api->auth).
"""

import base64
import hashlib
import hmac
import json
import os
import time

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

SECRET = os.environ.get("AUTH_SECRET", "").encode()
TTL_S = 3600

app = FastAPI(title="Acme auth")


class IssueRequest(BaseModel):
    username: str
    name: str
    role: str


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _sign(body: str) -> str:
    return _b64(hmac.new(SECRET, body.encode(), hashlib.sha256).digest())


@app.get("/health")
def health():
    return {"status": "ok", "service": "auth", "configured": bool(SECRET)}


@app.post("/issue")
def issue(req: IssueRequest):
    if not SECRET:
        raise HTTPException(status_code=503, detail="AUTH_SECRET not configured")
    body = _b64(json.dumps({"sub": req.username, "name": req.name, "role": req.role, "exp": int(time.time()) + TTL_S}).encode())
    return {"token": f"{body}.{_sign(body)}", "expires_in": TTL_S}


@app.get("/validate")
def validate(token: str):
    try:
        body, sig = token.split(".", 1)
        if not SECRET or not hmac.compare_digest(sig, _sign(body)):
            raise ValueError("bad signature")
        claims = json.loads(_unb64(body))
        if claims["exp"] < time.time():
            raise ValueError("expired")
    except (ValueError, KeyError, json.JSONDecodeError):
        raise HTTPException(status_code=401, detail="invalid or expired session")
    return {"username": claims["sub"], "name": claims["name"], "role": claims["role"]}
