# CredVerify

CredVerify is a Flask-based credential verification system for issuing digital records, generating QR codes, checking SHA-256 fingerprints, and assessing verification risk.

The repository includes both:

- A full Flask application backed by SQLite.
- A browser-only GitHub Pages demo backed by JSON and `localStorage`.

## Live demo

[Open the CredVerify static demo](https://suhani-eng-cs.github.io/credential_verifier/)

The static demo does not run the Flask server, AI model, or SQLite database. Changes made in the demo are stored only in the current browser.

## Features

- Issue credentials with an ID, holder name, credential type, and issue date
- Generate a SHA-256 fingerprint for each credential
- Generate and download a credential QR code
- Verify credentials by ID or holder name
- Detect missing records, revoked credentials, and hash mismatches
- Estimate fraud risk from mismatch count, requests per minute, and hour of verification
- View, filter, and paginate credential records and verification logs
- Revoke credentials or reset the database
- Run the interface locally with a password-protected Flask login

## How verification works

1. CredVerify creates a canonical SHA-256 fingerprint from the credential ID, holder name, credential type, and issue date.
2. The fingerprint is stored in SQLite and encoded into a QR code.
3. During verification, CredVerify compares the submitted fingerprint with the stored official fingerprint.
4. An isolation forest model combines telemetry with mismatch and timing indicators to calculate a fraud-risk percentage.

The hash comparison detects changes to the stored credential fields or submitted hash. It is an integrity check, not a public-key digital signature or an authoritative identity-verification service.

## Run locally

### Prerequisites

- Python 3.9 or newer

### Installation

```powershell
git clone https://github.com/suhani-eng-cs/credential_verifier.git
cd credential_verifier
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000/login`.

### Demo login

| Field | Value |
| --- | --- |
| Email | `admin@credverify.local` |
| Password | `admin123` |

Change the login and secret key before deploying publicly. Set a strong Flask secret key with the `CREDVERIFY_SECRET_KEY` environment variable.

```powershell
$env:CREDVERIFY_SECRET_KEY = "replace-with-a-long-random-secret"
python app.py
```

## Run tests

```powershell
python -m unittest discover -s tests -v
```

The test suite uses a temporary SQLite database and covers login, credential issuance, valid and tampered verification, validation errors, revocation, and log clearing.

## Project structure

```text
app.py                 Flask application and SQLite data model
creds.db               Local SQLite database
requirements.txt       Python dependencies
templates/             Flask login and dashboard templates
docs/                  Static GitHub Pages demo
tests/test_app.py      Unit tests
```

## Technology

- Python
- Flask
- SQLite
- NumPy
- scikit-learn
- QR Code
- HTML, CSS, and JavaScript

## Security notes

This project is intended as an educational credential-management demonstration. Before production use, add:

- Secure password hashing and user management
- Server-side authorization and HTTPS
- Persistent secrets and environment-based configuration
- Public-key signatures or a trusted signing authority
- Database backup, audit, and operational controls
