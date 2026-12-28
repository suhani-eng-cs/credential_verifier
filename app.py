import base64, hashlib, io, json, sqlite3
import os
from functools import wraps
from datetime import datetime, timezone
from pathlib import Path

import numpy as np, qrcode
from flask import Flask, flash, redirect, render_template, request, session, url_for
from sklearn.ensemble import IsolationForest

app = Flask(__name__)
app.secret_key = os.environ.get("CREDVERIFY_SECRET_KEY", "development-only-change-me")
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
DB_PATH = Path(__file__).with_name("creds.db")

class FraudDetector:
    def __init__(self):
        self.model = IsolationForest(contamination=.05, random_state=42)
        self.training_count = 0
        self.fit_from_samples([
            [1, 0, 10], [2, 0, 11], [1.5, 0, 14], [2.5, 0, 15],
            [1, 0, 16], [3, 0, 12], [2, 0, 13], [1, 0, 17],
        ])

    def fit_from_samples(self, samples):
        samples = np.asarray(samples, dtype=float)
        if len(samples) >= 8:
            self.model = IsolationForest(contamination=.05, random_state=42)
            self.model.fit(samples)
            self.training_count = len(samples)

    def evaluate(self, rpm, mismatches, hour):
        score = float(self.model.decision_function([[rpm, mismatches, hour]])[0])
        anomaly = 1 / (1 + np.exp(score * 5))
        mismatch_risk = min(mismatches / 3, 1) * 45
        rpm_risk = min(rpm / 100, 1) * 25
        unusual_hour = 15 if hour < 6 or hour > 22 else 0
        pct = round(min(100, max(0, anomaly * 30 + mismatch_risk + rpm_risk + unusual_hour)), 1)

        factors = []
        if mismatches:
            factors.append(f"{int(mismatches) if mismatches.is_integer() else mismatches} hash mismatch(es)")
        if rpm >= 60:
            factors.append(f"{rpm:g} requests/minute")
        if unusual_hour:
            factors.append(f"unusual hour ({hour}:00)")
        if not factors:
            factors.append("normal telemetry")

        if pct >= 65:
            return pct, "HIGH RISK", "danger", "; ".join(factors)
        if pct >= 35:
            return pct, "MEDIUM RISK", "warn", "; ".join(factors)
        return pct, "LOW RISK", "safe", "; ".join(factors)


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


class DatabaseConnection:
    def __init__(self):
        self.connection = sqlite3.connect(DB_PATH)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA foreign_keys = ON")
        self.connection.execute("PRAGMA busy_timeout = 5000")

    def __enter__(self):
        return self.connection

    def __exit__(self, exc_type, exc_value, traceback):
        if exc_type is None:
            self.connection.commit()
        else:
            self.connection.rollback()
        self.connection.close()


def db():
    return DatabaseConnection()


def init_db():
    with db() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS users(
            email TEXT PRIMARY KEY, password_hash TEXT NOT NULL,
                display_name TEXT NOT NULL,
                CHECK(length(email) > 0),
                CHECK(length(display_name) > 0));
            CREATE TABLE IF NOT EXISTS credentials(
                credential_id TEXT PRIMARY KEY, holder_name TEXT NOT NULL,
                credential_type TEXT NOT NULL, issue_date TEXT NOT NULL,
                payload_hash TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'ACTIVE',
                CHECK(status IN ('ACTIVE', 'REVOKED')),
                CHECK(length(payload_hash)=64));
            CREATE TABLE IF NOT EXISTS verification_logs(
                log_id INTEGER PRIMARY KEY AUTOINCREMENT,
                credential_id TEXT NOT NULL, outcome TEXT NOT NULL,
                risk_pct REAL NOT NULL, risk_label TEXT NOT NULL,
                checked_at TEXT NOT NULL, rpm REAL NOT NULL DEFAULT 0,
                mismatches REAL NOT NULL DEFAULT 0, hour INTEGER NOT NULL DEFAULT 14,
                CHECK(outcome IN ('VALID', 'INVALID', 'TAMPERED', 'REVOKED')),
                CHECK(risk_pct >= 0 AND risk_pct <= 100),
                CHECK(rpm >= 0),
                CHECK(mismatches >= 0),
                CHECK(hour >= 0 AND hour <= 23));
            CREATE TABLE IF NOT EXISTS risk_samples(
                sample_id INTEGER PRIMARY KEY AUTOINCREMENT,
                rpm REAL NOT NULL, mismatches REAL NOT NULL,
                hour INTEGER NOT NULL, outcome TEXT NOT NULL,
                recorded_at TEXT NOT NULL,
                CHECK(outcome IN ('VALID', 'INVALID', 'TAMPERED', 'REVOKED')),
                CHECK(rpm >= 0),
                CHECK(mismatches >= 0),
                CHECK(hour >= 0 AND hour <= 23));
        """)
        log_columns = {row["name"] for row in conn.execute("PRAGMA table_info(verification_logs)").fetchall()}
        for column, definition in (
            ("rpm", "REAL NOT NULL DEFAULT 0"),
            ("mismatches", "REAL NOT NULL DEFAULT 0"),
            ("hour", "INTEGER NOT NULL DEFAULT 14"),
        ):
            if column not in log_columns:
                conn.execute(f"ALTER TABLE verification_logs ADD COLUMN {column} {definition}")

        conn.execute("CREATE INDEX IF NOT EXISTS idx_credentials_status ON credentials(status)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_credentials_holder ON credentials(holder_name)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_logs_checked_at ON verification_logs(checked_at DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_logs_outcome ON verification_logs(outcome)")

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


def dashboard(page=1, per_page=10, credential_query="", status="ALL", outcome="ALL"):
    try:
        page = max(1, int(page or 1))
    except (TypeError, ValueError):
        page = 1
    credential_query = credential_query.strip()

    with db() as conn:
        where = []
        params = []
        if credential_query:
            where.append("(LOWER(credential_id) LIKE LOWER(?) OR LOWER(holder_name) LIKE LOWER(?) OR LOWER(credential_type) LIKE LOWER(?))")
            params.extend((f"%{credential_query}%", f"%{credential_query}%", f"%{credential_query}%"))
        if status in ("ACTIVE", "REVOKED"):
            where.append("status=?")
            params.append(status)
        credential_where = f"WHERE {' AND '.join(where)}" if where else ""
        credential_count = conn.execute(
            f"SELECT COUNT(*) FROM credentials {credential_where}", params
        ).fetchone()[0]
        credential_pages = max(1, (credential_count + per_page - 1) // per_page)
        page = min(page, credential_pages)
        creds = conn.execute(
            f"SELECT * FROM credentials {credential_where} ORDER BY credential_id DESC LIMIT ? OFFSET ?",
            (*params, per_page, (page - 1) * per_page)
        ).fetchall()

        log_params = []
        log_where = ""
        if outcome in ("VALID", "INVALID", "TAMPERED", "REVOKED"):
            log_where = "WHERE l.outcome=?"
            log_params.append(outcome)
        log_count = conn.execute(
            f"SELECT COUNT(*) FROM verification_logs l {log_where}", log_params
        ).fetchone()[0]
        log_pages = max(1, (log_count + per_page - 1) // per_page)
        logs = conn.execute(f"""
            SELECT l.*, c.holder_name FROM verification_logs l
            LEFT JOIN credentials c USING(credential_id)
            {log_where}
            ORDER BY l.log_id DESC LIMIT ? OFFSET ?
        """, (*log_params, per_page, (page - 1) * per_page)).fetchall()

        samples = conn.execute(
            "SELECT rpm, mismatches, hour FROM risk_samples ORDER BY sample_id DESC LIMIT 500"
        ).fetchall()
        if len(samples) >= 8:
            ai.fit_from_samples([[row["rpm"], row["mismatches"], row["hour"]] for row in samples])

    return creds, logs, {
        "credential_count": credential_count,
        "credential_pages": credential_pages,
        "log_count": log_count,
        "log_pages": log_pages,
        "page": page,
        "per_page": per_page,
        "credential_query": credential_query,
        "status": status,
        "outcome": outcome,
    }


def spotlight(creds):
    rec = creds[0] if creds else {
        "credential_id": "", "holder_name": "", "credential_type": "",
        "issue_date": "", "payload_hash": "", "status": "ACTIVE"}
    return dict(rec, qr_b64=qr(rec["credential_id"], rec["payload_hash"]) if rec["credential_id"] else "")


def context(creds, logs, active="issue", issued=None, verified=None, error=None, meta=None):
    meta = meta or {
        "credential_count": len(creds), "credential_pages": 1, "log_count": len(logs),
        "log_pages": 1, "page": 1, "per_page": 10, "credential_query": "",
        "status": "ALL", "outcome": "ALL",
    }
    return dict(creds=creds, logs=logs, spotlight=spotlight(creds),
                active_tab=active, issued=issued, verified=verified, error=error,
                meta=meta,
                issue_form=dict(credential_id="", holder_name="", credential_type="", issue_date=""),
                verify_form=dict(query="", submitted_hash="", rpm="2", mismatches="0", hour="14"),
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
    creds, logs, meta = dashboard(
        request.args.get("page", 1),
        credential_query=request.args.get("q", ""),
        status=request.args.get("status", "ALL"),
        outcome=request.args.get("outcome", "ALL"),
    )
    return render_template("index.html", **context(creds, logs, meta=meta))


@app.route("/issue", methods=["POST"])
@login_required
def issue():
    rec = {key: request.form.get(key, "").strip() for key in
           ("credential_id", "holder_name", "credential_type", "issue_date")}
    missing = [key for key, value in rec.items() if not value]
    if missing:
        creds, logs, meta = dashboard()
        data = context(creds, logs, meta=meta)
        data["error"] = "All credential fields are required."
        data["issue_form"] = rec
        return render_template("index.html", **data), 400

    digest = sha(rec)
    try:
        with db() as conn:
            conn.execute("INSERT INTO credentials VALUES(?,?,?,?,?, 'ACTIVE')",
                         (rec["credential_id"], rec["holder_name"],
                          rec["credential_type"], rec["issue_date"], digest))
    except sqlite3.IntegrityError:
        creds, logs, meta = dashboard()
        data = context(creds, logs, meta=meta)
        data["error"] = f"Credential ID '{rec['credential_id']}' already exists."
        data["issue_form"] = rec
        return render_template("index.html", **data)

    creds, logs, meta = dashboard()
    data = context(creds, logs, meta=meta)
    data["issued"] = dict(rec, hash=digest, qr_img=qr(rec["credential_id"], digest))
    flash("Credential issued successfully.", "success")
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
        creds, logs, meta = dashboard()
        data = context(creds, logs, active="verify", meta=meta)
        data["error"] = "RPM, mismatch count, and hour must be valid numbers."
        data["verify_form"] = dict(query=query, submitted_hash=submitted,
                                   rpm=request.form.get("rpm", "2"), mismatches=request.form.get("mismatches", "0"),
                                   hour=request.form.get("hour", "14"))
        return render_template("index.html", **data), 400

    if not np.isfinite(rpm) or rpm < 0:
        rpm = 2
    if not np.isfinite(mismatches) or mismatches < 0:
        mismatches = 0
    if hour < 0 or hour > 23:
        creds, logs, meta = dashboard()
        data = context(creds, logs, active="verify", meta=meta)
        data["error"] = "Hour must be between 0 and 23."
        data["verify_form"] = dict(query=query, submitted_hash=submitted, rpm=str(rpm),
                                   mismatches=str(mismatches), hour=str(request.form.get("hour", "14")))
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

        pct, label, theme, factors = ai.evaluate(rpm, effective_mismatches, hour)
        conn.execute("""
            INSERT INTO verification_logs
            (credential_id,outcome,risk_pct,risk_label,checked_at,rpm,mismatches,hour)
            VALUES(?,?,?,?,?,?,?,?)
        """, (cid, outcome, pct, label, datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
              rpm, effective_mismatches, hour))
        conn.execute("""
            INSERT INTO risk_samples(rpm,mismatches,hour,outcome,recorded_at)
            VALUES(?,?,?,?,?)
        """, (rpm, effective_mismatches, hour, outcome,
              datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")))

    creds, logs, meta = dashboard()
    data = context(creds, logs, active="verify", meta=meta)
    data["verify_form"] = dict(query=query, submitted_hash=submitted, rpm=str(rpm),
                               mismatches=str(mismatches), hour=str(hour))
    data["verdict"] = dict(
        badge_class=theme if outcome == "VALID" else "danger",
        badge_text=outcome,
        headline=headline, explanation=desc,
        risk_class=theme, risk_label=label,
        risk_note=f"{pct}% calculated fraud risk. Key factors: {factors}",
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
        cursor = conn.execute("UPDATE credentials SET status='REVOKED' WHERE credential_id=?", (cid,))
    if cursor.rowcount:
        flash(f"Credential '{cid}' revoked.", "success")
    else:
        flash("Credential not found.", "error")
    return redirect(url_for("index"))


@app.route("/reset", methods=["POST"])
@login_required
def reset():
    with db() as conn:
        conn.execute("DELETE FROM verification_logs")
        conn.execute("DELETE FROM credentials")
        conn.execute("DELETE FROM risk_samples")
    init_db()
    flash("Database reset to the default sample record.", "success")
    return redirect(url_for("index"))


@app.route("/clear-logs", methods=["POST"])
@login_required
def clear_logs():
    with db() as conn:
        conn.execute("DELETE FROM verification_logs")
        conn.execute("DELETE FROM risk_samples")
    flash("Verification logs and AI samples cleared.", "success")
    return redirect(url_for("index"))


if __name__ == "__main__":
    init_db()
    app.run(debug=True)

