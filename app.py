import base64, hashlib, io, json, sqlite3
from functools import wraps
from datetime import datetime, timezone
from pathlib import Path

import numpy as np, qrcode
from flask import Flask, redirect, render_template, request, session, url_for
from sklearn.ensemble import IsolationForest

app = Flask(__name__)
app.secret_key = "change-this-secret-key-in-production"
DB_PATH = Path(__file__).with_name("creds.db")

class FraudDetector:
    def __init__(self):
        self.model = IsolationForest(contamination=.05, random_state=42)
        self.model.fit(np.array([
            [1, 0, 10], [2, 0, 11], [1.5, 0, 14], [2.5, 0, 15],
            [1, 0, 16], [3, 0, 12], [2, 0, 13], [1, 0, 17],
        ]))

    def evaluate(self, rpm, mismatches, hour):
        score = float(self.model.decision_function([[rpm, mismatches, hour]])[0])
        pct = round(min(1, max(0, 1 / (1 + np.exp(score * 5)))) * 100, 1)
        if pct >= 65: return pct, "HIGH RISK", "danger"
        if pct >= 35: return pct, "MEDIUM RISK", "warn"
        return pct, "LOW RISK", "safe"


ai = FraudDetector()


def sha(record):
    data = {key: str(record[key]).strip() for key in (
        "credential_id", "holder_name", "credential_type", "issue_date")}
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def qr(cid, digest):
    image = qrcode.make(json.dumps({"credential_id": cid, "hash": digest}, sort_keys=True),
                        border=2)
    image = image.convert("RGB")
    image_buf = io.BytesIO()
    image.save(image_buf, "PNG")
    return base64.b64encode(image_buf.getvalue()).decode()


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with db() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS users(
            email TEXT PRIMARY KEY, password_hash TEXT NOT NULL,
            display_name TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS credentials(
                credential_id TEXT PRIMARY KEY, holder_name TEXT NOT NULL,
                credential_type TEXT NOT NULL, issue_date TEXT NOT NULL,
                payload_hash TEXT NOT NULL, status TEXT DEFAULT 'ACTIVE');
            CREATE TABLE IF NOT EXISTS verification_logs(
                log_id INTEGER PRIMARY KEY AUTOINCREMENT,
                credential_id TEXT NOT NULL, outcome TEXT NOT NULL,
                risk_pct REAL NOT NULL, risk_label TEXT NOT NULL,
                checked_at TEXT NOT NULL);
        """)
        if not conn.execute("SELECT 1 FROM credentials").fetchone():
            rec = dict(credential_id="CRED-2026-104", holder_name="Riya Verma",
                       credential_type="Computer Science Degree", issue_date="2026-11-22")
            conn.execute("INSERT INTO credentials VALUES(?,?,?,?,?, 'ACTIVE')",
                         (rec["credential_id"], rec["holder_name"],
                          rec["credential_type"], rec["issue_date"], sha(rec)))
        if not conn.execute("SELECT 1 FROM users").fetchone():
            conn.execute(
                "INSERT INTO users VALUES(?,?,?)",
                ("admin@credverify.local",
                 hashlib.sha256(b"admin123").hexdigest(),
                 "Admin"))


def dashboard():
    with db() as conn:
        creds = conn.execute(
            "SELECT * FROM credentials ORDER BY rowid DESC"
        ).fetchall()
        logs = conn.execute("""
            SELECT l.*, c.holder_name FROM verification_logs l
            LEFT JOIN credentials c USING(credential_id)
            ORDER BY l.log_id DESC LIMIT 10
        """).fetchall()
    return creds, logs


def spotlight(creds):
    rec = creds[0] if creds else {
        "credential_id": "", "holder_name": "", "credential_type": "",
        "issue_date": "", "payload_hash": "", "status": "ACTIVE"}
    return dict(rec, qr_b64=qr(rec["credential_id"], rec["payload_hash"]) if rec["credential_id"] else "")


def context(creds, logs, active="issue", issued=None, verified=None, error=None):
    return dict(creds=creds, logs=logs, spotlight=spotlight(creds),
                active_tab=active, issued=issued, verified=verified, error=error,
                verify_form=dict(query="", submitted_hash="", rpm="2", hour="14"),
                verdict=dict(badge_class="safe", badge_text="READY", headline="Awaiting Verification",
                             explanation="Enter details or choose a quick test.",
                             risk_class="safe", risk_label="NOT ASSESSED", risk_note="Run verification to calculate risk.",
                             credential_id="-", expected_hash="-", submitted_hash="-",
                             rpm="2", hour="14", mismatches="0"))


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_email"):
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user_email"):
        return redirect(url_for("index"))

    error = None
    email = ""
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        password_hash = hashlib.sha256(password.encode()).hexdigest()
        with db() as conn:
            user = conn.execute(
                "SELECT * FROM users WHERE LOWER(email)=LOWER(?) AND password_hash=?",
                (email, password_hash)).fetchone()
        if user:
            session["user_email"] = user["email"]
            session["display_name"] = user["display_name"]
            return redirect(url_for("index"))
        error = "The email or password is incorrect."

    return render_template("login.html", error=error, email=email)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def index():
    creds, logs = dashboard()
    return render_template("index.html", **context(creds, logs))


@app.route("/issue", methods=["POST"])
@login_required
def issue():
    rec = {key: request.form.get(key, "").strip() for key in
           ("credential_id", "holder_name", "credential_type", "issue_date")}
    missing = [key for key, value in rec.items() if not value]
    if missing:
        creds, logs = dashboard()
        data = context(creds, logs)
        data["error"] = "All credential fields are required."
        return render_template("index.html", **data), 400

    digest = sha(rec)
    try:
        with db() as conn:
            conn.execute("INSERT INTO credentials VALUES(?,?,?,?,?, 'ACTIVE')",
                         (rec["credential_id"], rec["holder_name"],
                          rec["credential_type"], rec["issue_date"], digest))
    except sqlite3.IntegrityError:
        creds, logs = dashboard()
        data = context(creds, logs)
        data["error"] = f"Credential ID '{rec['credential_id']}' already exists."
        return render_template("index.html", **data)

    creds, logs = dashboard()
    data = context(creds, logs)
    data["issued"] = dict(rec, hash=digest, qr_img=qr(rec["credential_id"], digest))
    return render_template("index.html", **data)


@app.route("/verify", methods=["POST"])
@login_required
def verify():
    query = request.form.get("query", "").strip()
    submitted = request.form.get("submitted_hash", "").strip().lower()
    try:
        rpm = float(request.form.get("rpm", 2) or 2)
        mismatches = float(request.form.get("mismatches", 0) or 0)
        hour = int(request.form.get("hour", 14) or 14)
    except (TypeError, ValueError):
        creds, logs = dashboard()
        data = context(creds, logs, active="verify")
        data["error"] = "RPM, mismatch count, and hour must be valid numbers."
        return render_template("index.html", **data), 400

    if not np.isfinite(rpm) or rpm < 0:
        rpm = 2
    if not np.isfinite(mismatches) or mismatches < 0:
        mismatches = 0
    if hour < 0 or hour > 23:
        creds, logs = dashboard()
        data = context(creds, logs, active="verify")
        data["error"] = "Hour must be between 0 and 23."
        return render_template("index.html", **data), 400

    with db() as conn:
        row = conn.execute("""
            SELECT * FROM credentials
            WHERE LOWER(credential_id)=LOWER(?) OR LOWER(holder_name) LIKE LOWER(?)
        """, (query, f"%{query}%")).fetchone()

        if not row:
            outcome, headline, desc = "INVALID", "Record Not Found", "No matching Credential ID or Holder Name exists."
            cid, holder, effective_mismatches = query or "UNKNOWN", "N/A", max(mismatches, 1)
            expected = "-"
        elif row["status"] == "REVOKED":
            outcome, headline, desc = "REVOKED", "Credential Revoked", "This credential was officially cancelled."
            cid, holder, effective_mismatches = row["credential_id"], row["holder_name"], mismatches
            expected = row["payload_hash"]
        else:
            cid, holder = row["credential_id"], row["holder_name"]
            expected = sha(dict(row))
            check = submitted or row["payload_hash"]
            if check == expected == row["payload_hash"]:
                outcome, headline, desc = "VALID", "Authentic & Unchanged", "SHA-256 fingerprint matches the official record."
                effective_mismatches = mismatches
            else:
                outcome, headline, desc = "TAMPERED", "Tampering / Mismatch Detected", "The submitted hash does not match the original credential."
                effective_mismatches = max(mismatches, 1)

        pct, label, theme = ai.evaluate(rpm, effective_mismatches, hour)
        conn.execute("""
            INSERT INTO verification_logs
            (credential_id,outcome,risk_pct,risk_label,checked_at)
            VALUES(?,?,?,?,?)
        """, (cid, outcome, pct, label, datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")))

    creds, logs = dashboard()
    data = context(creds, logs, active="verify")
    data["verify_form"] = dict(query=query, submitted_hash=submitted, rpm=str(rpm), hour=str(hour))
    data["verdict"] = dict(
        badge_class=theme if outcome == "VALID" else "danger",
        badge_text=outcome,
        headline=headline, explanation=desc,
        risk_class=theme, risk_label=label,
        risk_note=f"{pct}% calculated fraud risk.",
        credential_id=cid, expected_hash=expected,
        submitted_hash=submitted or "(database hash)", rpm=str(rpm),
        hour=str(hour), mismatches=str(effective_mismatches))
    data["verified"] = dict(cid=cid, holder=holder, outcome=outcome,
                            headline=headline, desc=desc, risk_pct=pct,
                            risk_label=label, risk_theme=theme)
    return render_template("index.html", **data)


@app.route("/revoke/<cid>", methods=["POST"])
@login_required
def revoke(cid):
    with db() as conn:
        conn.execute("UPDATE credentials SET status='REVOKED' WHERE credential_id=?", (cid,))
    return redirect(url_for("index"))


@app.route("/reset", methods=["POST"])
@login_required
def reset():
    with db() as conn:
        conn.execute("DELETE FROM verification_logs")
        conn.execute("DELETE FROM credentials")
    init_db()
    return redirect(url_for("index"))


@app.route("/clear-logs", methods=["POST"])
@login_required
def clear_logs():
    with db() as conn:
        conn.execute("DELETE FROM verification_logs")
    return redirect(url_for("index"))


if __name__ == "__main__":
    init_db()
    app.run(debug=True)

