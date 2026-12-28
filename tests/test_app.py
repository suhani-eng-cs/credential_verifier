import os
import tempfile
import unittest

import app as application


class CredentialVerifierTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test.db")
        application.DB_PATH = application.Path(self.db_path)
        application.app.config.update(TESTING=True)
        application.init_db()
        self.client = application.app.test_client()

    def tearDown(self):
        self.temp_dir.cleanup()

    def login(self):
        return self.client.post("/login", data={
            "email": "admin@credverify.local",
            "password": "admin123",
        })

    def test_login_redirects_authenticated_user(self):
        response = self.login()
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].endswith("/"))
        self.assertEqual(self.client.get("/").status_code, 200)

    def test_issue_credential_and_store_hash(self):
        self.login()
        response = self.client.post("/issue", data={
            "credential_id": "TEST-001",
            "holder_name": "Test Holder",
            "credential_type": "Test Certificate",
            "issue_date": "2026-12-28",
        })
        self.assertEqual(response.status_code, 200)
        with application.db() as conn:
            row = conn.execute(
                "SELECT * FROM credentials WHERE credential_id=?", ("TEST-001",)
            ).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(len(row["payload_hash"]), 64)
        self.assertEqual(row["status"], "ACTIVE")

    def test_valid_verification_creates_log_and_ai_sample(self):
        self.login()
        rec = {
            "credential_id": "TEST-002",
            "holder_name": "Valid Holder",
            "credential_type": "Degree",
            "issue_date": "2026-12-28",
        }
        digest = application.sha(rec)
        with application.db() as conn:
            conn.execute(
                "INSERT INTO credentials VALUES(?,?,?,?,?, 'ACTIVE')",
                (rec["credential_id"], rec["holder_name"], rec["credential_type"],
                 rec["issue_date"], digest),
            )

        response = self.client.post("/verify", data={
            "query": "TEST-002",
            "submitted_hash": digest,
            "rpm": "2",
            "mismatches": "0",
            "hour": "14",
        })
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"VALID", response.data)
        with application.db() as conn:
            log = conn.execute(
                "SELECT * FROM verification_logs WHERE credential_id=?", ("TEST-002",)
            ).fetchone()
            sample = conn.execute(
                "SELECT * FROM risk_samples WHERE outcome='VALID'"
            ).fetchone()
        self.assertEqual(log["outcome"], "VALID")
        self.assertEqual(log["mismatches"], 0)
        self.assertIsNotNone(sample)

    def test_tampered_verification_marks_mismatch(self):
        self.login()
        rec = {
            "credential_id": "TEST-003",
            "holder_name": "Tamper Holder",
            "credential_type": "License",
            "issue_date": "2026-12-28",
        }
        digest = application.sha(rec)
        with application.db() as conn:
            conn.execute(
                "INSERT INTO credentials VALUES(?,?,?,?,?, 'ACTIVE')",
                (rec["credential_id"], rec["holder_name"], rec["credential_type"],
                 rec["issue_date"], digest),
            )

        response = self.client.post("/verify", data={
            "query": "TEST-003",
            "submitted_hash": "0" * 64,
            "rpm": "80",
            "mismatches": "0",
            "hour": "23",
        })
        self.assertIn(b"TAMPERED", response.data)
        with application.db() as conn:
            log = conn.execute(
                "SELECT * FROM verification_logs WHERE credential_id=?", ("TEST-003",)
            ).fetchone()
        self.assertEqual(log["outcome"], "TAMPERED")
        self.assertGreaterEqual(log["mismatches"], 1)

    def test_invalid_hour_returns_validation_error(self):
        self.login()
        response = self.client.post("/verify", data={
            "query": "TEST-004",
            "rpm": "2",
            "mismatches": "0",
            "hour": "25",
        })
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"Hour must be between 0 and 23", response.data)

    def test_revoke_and_clear_logs(self):
        self.login()
        self.client.post("/revoke/CRED-2026-104")
        with application.db() as conn:
            status = conn.execute(
                "SELECT status FROM credentials WHERE credential_id='CRED-2026-104'"
            ).fetchone()["status"]
            conn.execute(
                "INSERT INTO verification_logs "
                "(credential_id,outcome,risk_pct,risk_label,checked_at,rpm,mismatches,hour) "
                "VALUES(?,?,?,?,?,?,?,?)",
                ("CRED-2026-104", "REVOKED", 10, "LOW RISK", "2026-12-28", 2, 0, 14),
            )
        self.assertEqual(status, "REVOKED")

        response = self.client.post("/clear-logs")
        self.assertEqual(response.status_code, 302)
        with application.db() as conn:
            count = conn.execute("SELECT COUNT(*) FROM verification_logs").fetchone()[0]
            sample_count = conn.execute("SELECT COUNT(*) FROM risk_samples").fetchone()[0]
        self.assertEqual(count, 0)
        self.assertEqual(sample_count, 0)


if __name__ == "__main__":
    unittest.main()
