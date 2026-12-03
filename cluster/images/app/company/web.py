"""web (hx-dmz): Acme's internet-facing employee portal.

Declared flows it uses: web -> auth (validate sessions), web -> api (login,
directory, stats). It never talks to the database itself, which is exactly
why Heracross can block web -> db without breaking the site.
"""

from urllib.parse import parse_qs

import requests
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from company.common import API_URL, AUTH_URL, HTTP_TIMEOUT, e, page

COOKIE = "acme_session"
app = FastAPI(title="Acme web")


def _user(request: Request) -> dict | None:
    token = request.cookies.get(COOKIE)
    if not token:
        return None
    try:
        r = requests.get(f"{AUTH_URL}/validate", params={"token": token}, timeout=HTTP_TIMEOUT)
    except requests.RequestException:
        return None
    return r.json() if r.status_code == 200 else None


def _login_form(error: str = "", username: str = "") -> str:
    err = f'<div class="err">{e(error)}</div>' if error else ""
    return page(
        "Sign in",
        f"""<form class="login card" method="post" action="/login">
  <h1>Employee portal</h1><p class="muted">Sign in with your Acme account.</p>
  <label for="u">Username</label><input id="u" name="username" value="{e(username)}" autocomplete="username" required>
  <label for="p">Password</label><input id="p" name="password" type="password" autocomplete="current-password" required>
  <button type="submit">Sign in</button>{err}
</form>""",
    )


@app.get("/health")
def health():
    return {"status": "ok", "service": "web"}


@app.get("/")
def root(request: Request):
    return RedirectResponse("/home" if request.cookies.get(COOKIE) else "/login", status_code=303)


@app.get("/login", response_class=HTMLResponse)
def login_page():
    return _login_form()


@app.post("/login")
async def login(request: Request):
    form = parse_qs((await request.body()).decode())
    username = (form.get("username") or [""])[0]
    password = (form.get("password") or [""])[0]
    try:
        r = requests.post(f"{API_URL}/login", json={"username": username, "password": password}, timeout=HTTP_TIMEOUT)
    except requests.RequestException:
        return HTMLResponse(_login_form("The sign-in service is unreachable right now.", username), status_code=503)
    if r.status_code != 200:
        msg = "Wrong username or password." if r.status_code == 401 else "Sign-in is temporarily unavailable."
        return HTMLResponse(_login_form(msg, username), status_code=r.status_code)
    resp = RedirectResponse("/home", status_code=303)
    resp.set_cookie(COOKIE, r.json()["token"], httponly=True, samesite="lax", max_age=3600)
    return resp


@app.get("/logout")
def logout():
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie(COOKIE)
    return resp


@app.get("/home", response_class=HTMLResponse)
def home(request: Request):
    user = _user(request)
    if user is None:
        return RedirectResponse("/login", status_code=303)
    headers = {"Authorization": f"Bearer {request.cookies[COOKIE]}"}
    people, stats, problem = [], {}, ""
    try:
        people = requests.get(f"{API_URL}/employees", headers=headers, timeout=HTTP_TIMEOUT).json().get("employees", [])
        stats = requests.get(f"{API_URL}/stats", headers=headers, timeout=HTTP_TIMEOUT).json()
    except (requests.RequestException, ValueError):
        problem = '<p class="err">Some company data is unavailable right now.</p>'

    rows = "".join(
        f"<tr><td>{e(p['name'])}</td><td>{e(p['department'])}</td><td>{e(p['title'])}</td><td>{e(p['email'])}</td></tr>"
        for p in people
    )
    last = (stats.get("last_payroll_run") or "not yet")[:19].replace("T", " ")
    body = f"""
<div class="card"><h1>Welcome back, {e(user['name'].split()[0])}</h1>
  <p class="muted">Signed in as {e(user['username'])} &middot; role: {e(user['role'])}</p>
  <div class="grid">
    <div class="stat"><b>{e(stats.get('employees', '-'))}</b>employees</div>
    <div class="stat"><b>{e(stats.get('departments', '-'))}</b>departments</div>
    <div class="stat"><b>{e(last)}</b>last payroll run (UTC)</div>
  </div>{problem}
</div>
<div class="card"><h2>Announcements</h2>
  <p>Q4 town hall is on Friday. Remember to submit travel claims before the 25th.</p>
</div>
<div class="card"><h2>Employee directory</h2>
  <table><tr><th>Name</th><th>Department</th><th>Title</th><th>Email</th></tr>{rows}</table>
  <p class="muted">Salary and ID details are held by HR and are never shown here.</p>
</div>"""
    return page("Home", body, user)
