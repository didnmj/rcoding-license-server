import os
import datetime
import json
import base64
import hashlib
import hmac
import uuid
from functools import wraps
from pathlib import Path

from flask import Flask, request, jsonify, redirect, url_for, session

import db

app = Flask(__name__)
app.secret_key     = os.environ.get("SECRET_KEY", "default-secret-" + str(uuid.uuid4()))
ADMIN_PASSWORD     = os.environ.get("ADMIN_PASSWORD", "admin1234")
ADMIN_API_KEY      = os.environ.get("ADMIN_API_KEY", "api-key-1234")
PRIVKEY_PATH       = Path(__file__).parent / "private_key.pem"

db.init_db()


# ---------- helpers ----------------------------------------------------------

def _sign(payload: bytes) -> bytes:
    secret = os.environ.get("HMAC_SECRET", "fallback-secret").encode()
    return hmac.new(secret, payload, hashlib.sha256).digest()


def _issue_key(hwid: str, days: int, program: str):
    hwid = hwid.upper().strip()
    if days == -1:
        expires_at = "9999-12-31"
        kind = "PERMANENT"
    else:
        expires_at = (datetime.date.today() + datetime.timedelta(days=days)).isoformat()
        kind = f"{days}DAYS"

    payload = json.dumps(
        {"hwid": hwid, "expires_at": expires_at, "kind": kind, "program": program,
         "issued": datetime.date.today().isoformat()},
        separators=(",", ":")
    ).encode()

    if PRIVKEY_PATH.exists():
        try:
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding as apad
            priv = serialization.load_pem_private_key(PRIVKEY_PATH.read_bytes(), password=None)
            signature = priv.sign(payload, apad.PKCS1v15(), hashes.SHA256())
        except Exception:
            signature = _sign(payload)
    else:
        signature = _sign(payload)

    key = base64.urlsafe_b64encode(payload + b"|" + signature).decode().rstrip("=")
    return key, expires_at


def _server_time():
    return datetime.datetime.utcnow().isoformat() + "Z"


def _client_ip():
    return request.headers.get("X-Forwarded-For", request.remote_addr)


def require_api_key(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        data = request.get_json(silent=True) or {}
        key = request.headers.get("X-API-Key", "") or data.get("api_key", "")
        if key != ADMIN_API_KEY:
            return jsonify({"ok": False, "error": "Unauthorized"}), 401
        return f(*args, **kwargs)
    return decorated


def require_login(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("admin"):
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


# ---------- API --------------------------------------------------------------

@app.route("/api/verify", methods=["POST"])
def api_verify():
    data    = request.get_json(silent=True) or {}
    hwid    = (data.get("hwid") or "").upper().strip()
    program = data.get("program", "rcoding")
    ip      = _client_ip()

    if not hwid:
        return jsonify({"ok": False, "valid": False, "error": "No HWID"})

    if db.is_blacklisted(hwid):
        db.add_log(hwid, program, "BLACKLISTED", ip)
        return jsonify({"ok": True, "valid": False,
                        "error": "This license has been blocked. Contact admin.",
                        "server_time": _server_time()})

    lic = db.get_license_by_hwid(hwid, program)
    if not lic:
        db.add_log(hwid, program, "NOT_FOUND", ip)
        return jsonify({"ok": True, "valid": False,
                        "error": "No license registered for this PC.",
                        "server_time": _server_time()})

    today = datetime.date.today()
    if lic["expires_at"] == "9999-12-31":
        days_left, kind, valid = -1, "permanent", True
    else:
        expires   = datetime.date.fromisoformat(lic["expires_at"])
        days_left = (expires - today).days
        kind      = "monthly"
        valid     = days_left >= 0

    db.add_log(hwid, program, "OK" if valid else "EXPIRED", ip)
    db.update_last_seen(hwid, program)

    return jsonify({
        "ok": True, "valid": valid, "kind": kind,
        "expires_at": lic["expires_at"], "days_left": days_left,
        "server_time": _server_time(), "customer": lic["customer"],
        "error": "" if valid else f"License expired on {lic['expires_at']}",
    })


@app.route("/api/version", methods=["GET"])
def api_version():
    prog = db.get_program(request.args.get("program", "rcoding"))
    if not prog:
        return jsonify({"ok": False, "error": "Program not found"})
    return jsonify({"ok": True, "version": prog["version"],
                    "download_url": prog["download_url"],
                    "changelog": prog["changelog"]})


@app.route("/api/issue", methods=["POST"])
@require_api_key
def api_issue():
    data = request.get_json(silent=True) or {}
    hwid = (data.get("hwid") or "").upper().strip()
    days = int(data.get("days", 30))
    program  = data.get("program", "rcoding")
    customer = data.get("customer", "")
    plan     = data.get("plan", f"{days}days")
    note     = data.get("note", "")
    if not hwid:
        return jsonify({"ok": False, "error": "HWID required"})
    key, exp = _issue_key(hwid, days, program)
    db.add_license(hwid, key, customer, program, plan, days, exp, note)
    return jsonify({"ok": True, "license_key": key, "expires_at": exp, "hwid": hwid})


@app.route("/api/revoke", methods=["POST"])
@require_api_key
def api_revoke():
    data = request.get_json(silent=True) or {}
    db.revoke_license(data.get("id"))
    return jsonify({"ok": True})


@app.route("/api/blacklist/add", methods=["POST"])
@require_api_key
def api_blacklist_add():
    data = request.get_json(silent=True) or {}
    hwid = (data.get("hwid") or "").upper().strip()
    if not hwid:
        return jsonify({"ok": False, "error": "HWID required"})
    db.add_blacklist(hwid, data.get("reason", ""))
    return jsonify({"ok": True})


@app.route("/api/blacklist/remove", methods=["POST"])
@require_api_key
def api_blacklist_remove():
    data = request.get_json(silent=True) or {}
    db.remove_blacklist((data.get("hwid") or "").upper().strip())
    return jsonify({"ok": True})


# ---------- Admin Web UI -----------------------------------------------------

CSS = """
<style>
*{box-sizing:border-box;margin:0;padding:0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;}
body{background:#0f0f0f;color:#e4e4e7;font-size:13px;}
a{color:#3b82f6;text-decoration:none;}
.nav{background:#1a1a1a;border-bottom:1px solid #2a2a2a;padding:0 24px;display:flex;align-items:center;gap:20px;height:50px;}
.nav .logo{font-size:14px;font-weight:700;color:#fff;margin-right:16px;}
.nav a{color:#a1a1aa;font-size:12px;}
.nav a.on,.nav a:hover{color:#fff;}
.wrap{max-width:1100px;margin:0 auto;padding:24px;}
h2{font-size:17px;font-weight:600;margin-bottom:18px;}
h3{font-size:13px;font-weight:600;margin-bottom:10px;color:#a1a1aa;}
.card{background:#1a1a1a;border:1px solid #2a2a2a;border-radius:8px;padding:18px;margin-bottom:18px;}
.g2{display:grid;grid-template-columns:1fr 1fr;gap:14px;}
.g4{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;}
.stat{background:#222;border:1px solid #2a2a2a;border-radius:6px;padding:14px;text-align:center;}
.stat .n{font-size:26px;font-weight:700;color:#3b82f6;}
.stat .l{font-size:11px;color:#71717a;margin-top:3px;}
input,select,textarea{background:#222;border:1px solid #333;border-radius:5px;color:#e4e4e7;padding:6px 9px;font-size:12px;width:100%;outline:none;margin-bottom:8px;}
input:focus,select:focus{border-color:#3b82f6;}
label{display:block;font-size:11px;color:#a1a1aa;margin-bottom:3px;}
.btn{display:inline-block;padding:7px 14px;border-radius:5px;font-size:12px;font-weight:500;cursor:pointer;border:none;}
.btn-p{background:#3b82f6;color:#fff;}
.btn-p:hover{background:#2563eb;}
.btn-d{background:transparent;border:1px solid #7f1d1d;color:#fca5a5;}
.btn-d:hover{background:#450a0a;}
.btn-s{background:#14532d;color:#86efac;}
.btn-sm{padding:3px 9px;font-size:11px;}
table{width:100%;border-collapse:collapse;font-size:12px;}
th{padding:7px 9px;background:#222;border-bottom:1px solid #2a2a2a;text-align:left;color:#a1a1aa;font-weight:500;}
td{padding:6px 9px;border-bottom:1px solid #222;color:#d4d4d8;}
tr:hover td{background:#1e1e1e;}
.ok{color:#22c55e;} .no{color:#ef4444;} .warn{color:#f59e0b;}
.mono{font-family:Consolas,monospace;font-size:11px;}
.msg{padding:9px 13px;border-radius:5px;margin-bottom:14px;font-size:12px;}
.msg-ok{background:#14532d;color:#86efac;}
.msg-err{background:#7f1d1d;color:#fca5a5;}
.flex{display:flex;gap:7px;align-items:center;}
</style>
"""


def page(title, body, active=""):
    links = [("Dashboard","/admin","d"),("Licenses","/admin/licenses","l"),
             ("Programs","/admin/programs","p"),("Blacklist","/admin/blacklist","b"),("Logs","/admin/logs","g")]
    nav = "".join(f'<a href="{u}" class="{"on" if k==active else ""}">{n}</a>' for n,u,k in links)
    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">'
            f'<title>{title}</title>{CSS}</head><body>'
            f'<div class="nav"><span class="logo">Rcoding License</span>{nav}'
            f'<a href="/logout" style="margin-left:auto;color:#71717a;">Logout</a></div>'
            f'<div class="wrap">{body}</div></body></html>')


@app.route("/")
def index():
    return redirect(url_for("admin_dash") if session.get("admin") else url_for("login"))


@app.route("/login", methods=["GET","POST"])
def login():
    err = ""
    if request.method == "POST":
        if request.form.get("password") == ADMIN_PASSWORD:
            session["admin"] = True
            return redirect(url_for("admin_dash"))
        err = "Wrong password."
    return (f'<!DOCTYPE html><html><head><meta charset="UTF-8"><title>Login</title>{CSS}</head>'
            f'<body style="display:flex;align-items:center;justify-content:center;height:100vh;">'
            f'<div style="width:320px"><div style="text-align:center;margin-bottom:24px;">'
            f'<div style="font-size:20px;font-weight:700;">Rcoding License</div>'
            f'<div style="color:#71717a;font-size:12px;margin-top:4px;">Admin Login</div></div>'
            f'<div class="card">'
            f'{"<div class=msg msg-err>"+err+"</div>" if err else ""}'
            f'<form method="POST"><label>Password</label>'
            f'<input type="password" name="password" autofocus>'
            f'<button class="btn btn-p" style="width:100%;padding:9px;margin-top:4px;">Login</button>'
            f'</form></div></div></body></html>')


@app.route("/logout")
def logout():
    session.pop("admin", None)
    return redirect(url_for("login"))


@app.route("/admin")
@require_login
def admin_dash():
    lics  = db.get_all_licenses()
    bls   = db.get_all_blacklist()
    progs = db.get_all_programs()
    today = datetime.date.today().isoformat()
    active  = sum(1 for l in lics if l["is_active"] and l["expires_at"] >= today)
    expired = sum(1 for l in lics if l["expires_at"] < today and l["expires_at"] != "9999-12-31")

    prog_rows = "".join(
        f"<tr><td class='mono'>{p['code']}</td><td>{p['name']}</td>"
        f"<td>{p['version']}</td><td>{p['updated_at'][:10]}</td></tr>"
        for p in progs
    )
    lic_rows = "".join(_lrow(l) for l in lics[:10])

    body = (f'<h2>Dashboard</h2>'
            f'<div class="g4" style="margin-bottom:20px;">'
            f'<div class="stat"><div class="n">{len(lics)}</div><div class="l">Total</div></div>'
            f'<div class="stat"><div class="n ok">{active}</div><div class="l">Active</div></div>'
            f'<div class="stat"><div class="n no">{expired}</div><div class="l">Expired</div></div>'
            f'<div class="stat"><div class="n warn">{len(bls)}</div><div class="l">Blacklist</div></div>'
            f'</div>'
            f'<h3>Programs</h3><div class="card"><table>'
            f'<tr><th>Code</th><th>Name</th><th>Version</th><th>Updated</th></tr>{prog_rows}</table></div>'
            f'<h3>Recent Licenses</h3><div class="card"><table>'
            f'<tr><th>HWID</th><th>Customer</th><th>Program</th><th>Plan</th><th>Expires</th><th>Status</th></tr>'
            f'{lic_rows}</table></div>')
    return page("Dashboard", body, "d")


def _lrow(l):
    today  = datetime.date.today().isoformat()
    active = l["is_active"] and l["expires_at"] >= today
    badge  = '<span class="ok">Active</span>' if active else '<span class="no">Inactive</span>'
    exp    = "Permanent" if l["expires_at"] == "9999-12-31" else l["expires_at"]
    return (f'<tr><td class="mono">{l["hwid"]}</td><td>{l["customer"] or "-"}</td>'
            f'<td>{l["program"]}</td><td>{l["plan"]}</td><td>{exp}</td><td>{badge}</td></tr>')


@app.route("/admin/licenses", methods=["GET","POST"])
@require_login
def admin_licenses():
    msg = ""
    progs = db.get_all_programs()
    if request.method == "POST":
        action = request.form.get("action")
        if action == "issue":
            hwid     = request.form.get("hwid","").upper().strip()
            days     = int(request.form.get("days", 30))
            program  = request.form.get("program","rcoding")
            customer = request.form.get("customer","")
            plan     = request.form.get("plan", f"{days}days")
            note     = request.form.get("note","")
            if hwid:
                key, exp = _issue_key(hwid, days, program)
                db.add_license(hwid, key, customer, program, plan, days, exp, note)
                msg = f"OK | HWID: {hwid} | Expires: {exp}"
            else:
                msg = "ERROR: HWID required"
        elif action == "revoke":
            db.revoke_license(request.form.get("id"))
            msg = "Revoked"
        elif action == "restore":
            db.restore_license(request.form.get("id"))
            msg = "Restored"

    lics     = db.get_all_licenses()
    today    = datetime.date.today().isoformat()
    prog_opt = "".join(f'<option value="{p["code"]}">{p["name"]}</option>' for p in progs)
    rows = ""
    for l in lics:
        active = l["is_active"] and l["expires_at"] >= today
        badge  = '<span class="ok">Active</span>' if active else '<span class="no">Inactive</span>'
        exp    = "Permanent" if l["expires_at"] == "9999-12-31" else l["expires_at"]
        act    = "restore" if not l["is_active"] else "revoke"
        btn_c  = "btn-s" if not l["is_active"] else "btn-d"
        btn_t  = "Restore" if not l["is_active"] else "Revoke"
        rows  += (f'<tr><td>{l["id"]}</td><td class="mono">{l["hwid"]}</td>'
                  f'<td>{l["customer"] or "-"}</td><td>{l["program"]}</td>'
                  f'<td>{l["plan"]}</td><td>{exp}</td>'
                  f'<td>{l["last_seen"][:10] if l["last_seen"] else "-"}</td>'
                  f'<td>{badge}</td>'
                  f'<td><form method="POST" style="display:inline">'
                  f'<input type="hidden" name="id" value="{l["id"]}">'
                  f'<input type="hidden" name="action" value="{act}">'
                  f'<button class="btn btn-sm {btn_c}">{btn_t}</button></form></td></tr>')

    msg_cls = "msg-ok" if "OK" in msg else "msg-err"
    msg_html = f'<div class="msg {msg_cls}">{msg}</div>' if msg else ""

    body = (f'<h2>Licenses</h2>{msg_html}'
            f'<div class="card"><h3>Issue New License</h3>'
            f'<form method="POST"><input type="hidden" name="action" value="issue">'
            f'<div class="g2">'
            f'<div><label>HWID *</label><input name="hwid" placeholder="A3F9B12C4E7D8A01" class="mono">'
            f'<label>Customer</label><input name="customer" placeholder="Name / ID"></div>'
            f'<div><label>Program</label><select name="program">{prog_opt}</select>'
            f'<label>Plan Name</label><input name="plan" value="1month">'
            f'<label>Days (-1 = permanent)</label><input name="days" type="number" value="30">'
            f'<label>Note</label><input name="note"></div>'
            f'</div><button class="btn btn-p" style="margin-top:8px;">Issue</button></form></div>'
            f'<div class="card"><h3>All Licenses ({len(lics)})</h3><table>'
            f'<tr><th>#</th><th>HWID</th><th>Customer</th><th>Program</th><th>Plan</th>'
            f'<th>Expires</th><th>Last Seen</th><th>Status</th><th></th></tr>'
            f'{rows}</table></div>')
    return page("Licenses", body, "l")


@app.route("/admin/programs", methods=["GET","POST"])
@require_login
def admin_programs():
    msg = ""
    if request.method == "POST":
        action = request.form.get("action")
        if action == "add":
            db.add_program(request.form.get("code",""), request.form.get("name",""))
            msg = "OK: Program added"
        elif action == "update":
            db.update_program_version(
                request.form.get("code",""), request.form.get("version",""),
                request.form.get("download_url",""), request.form.get("changelog",""))
            msg = "OK: Version updated"

    progs    = db.get_all_programs()
    prog_opt = "".join(f'<option value="{p["code"]}">{p["name"]} ({p["code"]})</option>' for p in progs)
    rows     = "".join(
        f'<tr><td class="mono">{p["code"]}</td><td>{p["name"]}</td>'
        f'<td><b>{p["version"]}</b></td><td>{p["download_url"] or "-"}</td><td>{p["updated_at"][:10]}</td></tr>'
        for p in progs
    )
    msg_html = f'<div class="msg msg-ok">{msg}</div>' if msg else ""

    body = (f'<h2>Programs</h2>{msg_html}<div class="g2">'
            f'<div class="card"><h3>Update Version</h3>'
            f'<form method="POST"><input type="hidden" name="action" value="update">'
            f'<label>Program</label><select name="code">{prog_opt}</select>'
            f'<label>New Version</label><input name="version" placeholder="2.1.0">'
            f'<label>Download URL (ZIP)</label><input name="download_url">'
            f'<label>Changelog</label><textarea name="changelog" rows="3"></textarea>'
            f'<button class="btn btn-p">Update</button></form></div>'
            f'<div class="card"><h3>Add Program</h3>'
            f'<form method="POST"><input type="hidden" name="action" value="add">'
            f'<label>Code (english)</label><input name="code" placeholder="my_program">'
            f'<label>Name</label><input name="name" placeholder="My Program">'
            f'<button class="btn btn-p">Add</button></form></div></div>'
            f'<div class="card"><table>'
            f'<tr><th>Code</th><th>Name</th><th>Version</th><th>Download URL</th><th>Updated</th></tr>'
            f'{rows}</table></div>')
    return page("Programs", body, "p")


@app.route("/admin/blacklist", methods=["GET","POST"])
@require_login
def admin_blacklist():
    msg = ""
    if request.method == "POST":
        action = request.form.get("action")
        hwid   = (request.form.get("hwid","")).upper().strip()
        if action == "add" and hwid:
            db.add_blacklist(hwid, request.form.get("reason",""))
            msg = f"Blocked: {hwid}"
        elif action == "remove" and hwid:
            db.remove_blacklist(hwid)
            msg = f"Unblocked: {hwid}"

    bls  = db.get_all_blacklist()
    rows = "".join(
        f'<tr><td class="mono">{b["hwid"]}</td><td>{b["reason"] or "-"}</td>'
        f'<td>{b["added_at"][:10]}</td>'
        f'<td><form method="POST" style="display:inline">'
        f'<input type="hidden" name="action" value="remove">'
        f'<input type="hidden" name="hwid" value="{b["hwid"]}">'
        f'<button class="btn btn-sm btn-d">Unblock</button></form></td></tr>'
        for b in bls
    )
    msg_html = f'<div class="msg msg-ok">{msg}</div>' if msg else ""
    body = (f'<h2>Blacklist</h2>{msg_html}'
            f'<div class="card"><form method="POST">'
            f'<input type="hidden" name="action" value="add">'
            f'<div class="flex">'
            f'<input name="hwid" placeholder="HWID" class="mono" style="width:200px;margin:0">'
            f'<input name="reason" placeholder="Reason" style="flex:1;margin:0">'
            f'<button class="btn btn-d">Block</button></div></form></div>'
            f'<div class="card"><table>'
            f'<tr><th>HWID</th><th>Reason</th><th>Date</th><th></th></tr>'
            f'{rows or "<tr><td colspan=4 style=text-align:center;padding:18px;color:#71717a>No blocked users</td></tr>"}'
            f'</table></div>')
    return page("Blacklist", body, "b")


@app.route("/admin/logs")
@require_login
def admin_logs():
    logs = db.get_recent_logs(200)
    color_map = {"OK": "#22c55e", "EXPIRED": "#ef4444",
                 "NOT_FOUND": "#f59e0b", "BLACKLISTED": "#ef4444"}
    rows = ""
    for l in logs:
        c = color_map.get(l["result"], "#a1a1aa")
        rows += (f'<tr><td class="mono">{l["hwid"] or "-"}</td>'
                 f'<td>{l["program"] or "-"}</td>'
                 f'<td style="color:{c}">{l["result"]}</td>'
                 f'<td>{l["ip"] or "-"}</td>'
                 f'<td>{l["created_at"][:19] if l["created_at"] else "-"}</td></tr>')

    body = (f'<h2>Verify Logs (last 200)</h2><div class="card"><table>'
            f'<tr><th>HWID</th><th>Program</th><th>Result</th><th>IP</th><th>Time (UTC)</th></tr>'
            f'{rows or "<tr><td colspan=5 style=text-align:center;padding:18px;color:#71717a>No logs</td></tr>"}'
            f'</table></div>')
    return page("Logs", body, "g")


# ---------- run --------------------------------------------------------------

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
