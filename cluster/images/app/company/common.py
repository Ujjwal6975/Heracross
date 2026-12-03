import html
import os

COMPANY = "Acme Corp"
LAB_BANNER = "Fictional company &middot; demo workload for the Heracross zero-trust lab"

# Service addresses inside the cluster. These are exactly the declared
# intent flows (cluster/intent.yaml), so the app's real traffic is the
# traffic Heracross's policies must keep working.
API_URL = os.environ.get("API_URL", "http://api.hx-app.svc.cluster.local:8000")
AUTH_URL = os.environ.get("AUTH_URL", "http://auth.hx-app.svc.cluster.local:8000")
DATABASE_URL = os.environ.get("DATABASE_URL", "")
REDIS_URL = os.environ.get("REDIS_URL", "redis://cache.hx-data.svc.cluster.local:6379/0")

# Internal calls fail fast: if a policy ever blocked a *declared* flow, the
# page says so within seconds instead of hanging.
HTTP_TIMEOUT = (2, 4)


def e(value) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


STYLE = """
:root{--navy:#0f2a4a;--ink:#1d2433;--muted:#5d6779;--line:#dfe3ea;--bg:#f5f7fa;--card:#fff;--accent:#1f6feb;--warn:#8a5a00;--warnbg:#fff6e0;--bad:#b42318}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 "Segoe UI",Roboto,Arial,sans-serif}
.lab{background:var(--warnbg);color:var(--warn);font-size:12px;text-align:center;padding:5px 16px;border-bottom:1px solid #f1d9a6}
nav{background:var(--navy);color:#fff;display:flex;align-items:center;justify-content:space-between;padding:12px 24px;gap:12px;flex-wrap:wrap}
nav .logo{font-weight:700;letter-spacing:.02em;font-size:18px}nav .logo span{color:#7cc4ff}
nav a{color:#dbe7f5;text-decoration:none;margin-left:16px;font-size:14px}
main{max-width:980px;margin:28px auto;padding:0 16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:22px 24px;margin-bottom:18px}
h1{font-size:22px;margin:0 0 6px}h2{font-size:16px;margin:0 0 12px}
.muted{color:var(--muted);font-size:13px}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line)}
th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.04em}
form.login{max-width:360px;margin:60px auto}label{display:block;font-size:13px;color:var(--muted);margin:12px 0 4px}
input{width:100%;padding:10px 12px;border:1px solid var(--line);border-radius:7px;font:inherit}
button{margin-top:16px;width:100%;padding:10px;border:0;border-radius:7px;background:var(--accent);color:#fff;font:inherit;font-weight:600;cursor:pointer}
.err{color:var(--bad);font-size:14px;margin-top:10px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px}
.stat{background:var(--bg);border-radius:8px;padding:14px}.stat b{display:block;font-size:22px}
pre{background:#0d1117;color:#e6edf3;padding:14px;border-radius:8px;overflow:auto;font-size:13px;white-space:pre-wrap;word-break:break-all}
footer{text-align:center;color:var(--muted);font-size:12px;margin:30px 0}
"""


def page(title: str, body: str, user: dict | None = None) -> str:
    right = (
        f'<span>{e(user["name"])}</span><a href="/home">Home</a><a href="/logout">Sign out</a>'
        if user
        else '<a href="/login">Sign in</a>'
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(title)} &middot; {COMPANY}</title><style>{STYLE}</style></head>
<body>
<div class="lab">{LAB_BANNER}</div>
<nav><div class="logo">ACME<span>&nbsp;CORP</span></div><div>{right}</div></nav>
<main>{body}</main>
<footer>&copy; 2026 {COMPANY} (fictional) &middot; Employee portal</footer>
</body></html>"""
