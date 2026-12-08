# SecureVault — File Encryption & Decryption Tool

> **Protect Your Files. Control Your Privacy.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.x-000000?style=flat-square&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![Cryptography](https://img.shields.io/badge/Cipher-AES--256--GCM-00e5ff?style=flat-square)](https://cryptography.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981?style=flat-square)](LICENSE)

**GitHub Topics:** `cybersecurity` `python` `flask` `encryption` `decryption` `aes-256-gcm` `cryptography` `file-security` `information-security`

---

## Table of Contents

1. [Project Introduction](#project-introduction)
2. [Problem Statement](#problem-statement)
3. [Project Objectives](#project-objectives)
4. [Key Features](#key-features)
5. [Technology Stack](#technology-stack)
6. [Cryptography Architecture](#cryptography-architecture)
7. [Encryption & Decryption Workflows](#encryption--decryption-workflows)
8. [Folder Structure](#folder-structure)
9. [Installation Instructions (Windows & Kali Linux)](#installation-instructions)
10. [How to Use the Application](#how-to-use-the-application)
11. [Application Screenshots](#application-screenshots)
12. [Security Considerations](#security-considerations)
13. [Testing Instructions](#testing-instructions)
14. [Future Improvements](#future-improvements)
15. [Author](#author)

---

## Project Introduction

**SecureVault** is a local-first cybersecurity web application built with Python, Flask, and the Python `cryptography` library. It provides an intuitive security operations dashboard for encrypting and decrypting files using **AES-256-GCM** (Authenticated Encryption with Associated Data) and **PBKDF2-HMAC-SHA256** password-based key derivation.

Unlike naive encryption demos that reuse static IVs, omit authentication tags, or persist keys/passwords, SecureVault is engineered around modern cryptographic hygiene: fresh CSPRNG salts and nonces on every encryption, AAD-bound binary headers, fail-closed atomic decryption, strict CSRF and path traversal protections, and zero-knowledge SQLite activity auditing.

---

## Problem Statement

Individuals and organizations frequently store sensitive documents, financial records, keys, and media on local drives or transfer them over untrusted channels. Relying on unauthenticated ciphers (such as raw AES-CBC without HMAC), weak static keys, or cloud tools that retain user credentials exposes files to silent tampering, brute-force attacks, and third-party data breaches.

---

## Project Objectives

- Encrypt user-uploaded files locally using **AES-256-GCM** with password-derived 256-bit keys.
- Derive keys securely using **PBKDF2-HMAC-SHA256** with a fresh 16-byte cryptographic salt and configurable iteration count.
- Guarantee **confidentiality and integrity** by detecting wrong passwords and any single-bit ciphertext/header modification before writing output.
- Never store encryption passwords, raw keys, or file plaintext contents in SQLite or logs.
- Maintain a clean local audit log of operations and encryption metrics via SQLAlchemy.
- Deliver a responsive, accessible dark cybersecurity interface compatible with **Windows** and **Kali Linux**.

---

## Key Features

- **Real Authenticated Encryption (AES-256-GCM):** 256-bit encryption + 128-bit GHASH authentication tag.
- **Strong Key Derivation (PBKDF2-HMAC-SHA256):** Configurable work factor (default `600,000` iterations per OWASP guidance).
- **Unique Salt & Nonce Per File:** Fresh 16-byte salt and 12-byte nonce generated from `os.urandom()` for every encryption.
- **Authenticated Header (AAD):** 37-byte `.enc` header (`SVLT` magic, version, iteration count, salt, nonce) is bound as Associated Authenticated Data.
- **Fail-Closed Atomic Writes:** Decrypted files are verified in memory first and written atomically via `os.replace()`; failed authentication produces zero output files.
- **Cybersecurity Dashboard:** Live metrics for encrypted files, decrypted files, data volume processed, auth rejections, and security posture.
- **Modern UX:** Drag-and-drop uploads, real-time password strength meter, show/hide toggles, progress indicator, and responsive tables.
- **Activity History:** Filterable audit table (`ENCRYPT`/`DECRYPT`, `SUCCESS`/`FAILED`) backed by SQLite.
- **Security Hardening:** Flask-WTF CSRF protection, path traversal blocking, extension allowlisting, file size limits, strict CSP & HTTP security headers.

---

## Technology Stack

| Layer | Technology |
| :--- | :--- |
| **Backend** | Python 3.10+, Flask, Flask-SQLAlchemy, Flask-WTF |
| **Cryptography** | `cryptography` (`AESGCM`, `PBKDF2HMAC`, SHA-256) |
| **Database** | SQLite + SQLAlchemy ORM |
| **Frontend** | HTML5, CSS3, JavaScript (ES6+), Bootstrap 5, Font Awesome |
| **Testing** | Pytest |

---

## Cryptography Architecture

Every encrypted `.enc` file produced by SecureVault follows a 37-byte binary header plus authenticated ciphertext:

```text
+---------------+-------------+------------------+----------------+----------------+------------------------------------+
| Magic (4 B)   | Version(1B) | Iterations (4 B) | Salt (16 B)    | Nonce (12 B)   | AES-256-GCM Ciphertext + Tag (16B) |
| b"SVLT"       | 0x01        | uint32 big-endian| os.urandom(16) | os.urandom(12) | AESGCM.encrypt(nonce, data, header)|
+---------------+-------------+------------------+----------------+----------------+------------------------------------+
```

- **Key Derivation:** `PBKDF2-HMAC-SHA256(password, salt, iterations) -> 32-byte (256-bit) AES key`
- **AEAD Binding:** The entire 37-byte header is passed as `associated_data` (`AAD`) to `AESGCM`. Any modification to the header or ciphertext invalidates the 128-bit GCM authentication tag.

---

## Encryption & Decryption Workflows

### Encryption Workflow (`POST /encrypt`)

1. Validate uploaded file presence, safe filename (no traversal), allowed extension, and non-empty matching passwords.
2. Read the file in binary mode (`"rb"`).
3. Generate a 16-byte random salt and 12-byte random nonce using `os.urandom()`.
4. Derive a 256-bit key using `PBKDF2-HMAC-SHA256`.
5. Pack the 37-byte `SVLT` header and encrypt the payload with `AES-256-GCM` (binding the header as AAD).
6. Atomically write `<uuid>_<filename>.enc` to `encrypted_files/` and delete the temporary upload.
7. Log operation metadata (without password or key) to SQLite and return a secure download link.

### Decryption Workflow (`POST /decrypt`)

1. Validate uploaded `.enc` file presence, safe filename, and non-empty password.
2. Parse and verify the 37-byte `SVLT` header (magic bytes, format version, iteration bounds).
3. Re-derive the 256-bit key using the extracted salt, iteration count, and user-supplied password.
4. Decrypt and verify the 128-bit GCM authentication tag in memory via `AESGCM.decrypt()`.
5. If authentication fails (wrong password or tampered file), abort immediately with zero output files written and record `FAILED` status.
6. If authentication succeeds, atomically write the restored file to `decrypted_files/` and provide a secure download link.

---

## Folder Structure

```text
.
├── app.py                      # Flask application factory, routes, security headers & upload controls
├── config.py                   # Environment-driven configuration & testing config
├── requirements.txt            # Python dependencies
├── .env.example                # Environment variable template
├── .gitignore                  # Excludes venv, .env, DB, and runtime user files
├── LICENSE                     # MIT License
├── README.md                   # Project documentation
├── encryption/
│   ├── __init__.py
│   ├── file_format.py          # SVLT binary header spec, validation, and PBKDF2 key derivation
│   ├── encrypt.py              # AES-256-GCM encryption and atomic file writes
│   └── decrypt.py              # Fail-closed AES-256-GCM decryption & tag verification
├── database/
│   ├── __init__.py
│   └── models.py               # User, FileOperation, and ApplicationSetting SQLAlchemy models
├── templates/                  # Jinja2 templates (base, index, encrypt, decrypt, history, about)
├── static/
│   ├── css/style.css           # Dark cybersecurity glassmorphic UI styles
│   ├── js/script.js            # Drag-drop, password strength, toggles, AJAX progress
│   └── images/
├── tests/
│   ├── test_encryption.py      # Encryption unit tests
│   ├── test_decryption.py      # Decryption & tamper detection tests
│   └── test_security.py        # Web validation, CSRF, path traversal & DB privacy tests
├── uploads/                    # Ephemeral staging directory (auto-cleaned)
├── encrypted_files/            # Generated .enc output artifacts (gitignored)
├── decrypted_files/            # Restored output artifacts (gitignored)
└── instance/                   # Local SQLite database directory (gitignored)
```

---

## Installation Instructions

### Windows (PowerShell)

```powershell
# 1. Clone the repository and enter the directory
git clone <your-repo-url>
cd <repo-folder>

# 2. Create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Install dependencies
python -m pip install -r requirements.txt

# 4. Configure environment variables
Copy-Item .env.example .env
# Edit .env and set a strong random SECRET_KEY

# 5. Run the application
python app.py
```

Open `http://127.0.0.1:5000` in your browser.

### Kali Linux / Debian / Ubuntu

```bash
# 1. Clone the repository and enter the directory
git clone <your-repo-url>
cd <repo-folder>

# 2. Ensure Python 3 & venv are available
sudo apt update && sudo apt install -y python3 python3-venv python3-pip

# 3. Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 4. Install dependencies
pip install -r requirements.txt

# 5. Configure environment variables
cp .env.example .env
python3 -c "import secrets; print('SECRET_KEY=' + secrets.token_hex(32))" >> .env

# 6. Run the application
python3 app.py
```

Open `http://127.0.0.1:5000` in your browser.

---

## How to Use the Application

1. **Dashboard (`/`):** Monitor total encrypted/decrypted files, processed volume, auth rejections, and cryptographic specifications.
2. **Encrypt (`/encrypt`):** Drag and drop (or browse) a supported file, enter and confirm a strong password, click **Encrypt File**, and download the generated `.enc` file.
3. **Decrypt (`/decrypt`):** Upload a `.enc` file, enter the original password, click **Decrypt File**, and download the authenticated restored file.
4. **Activity History (`/history`):** Filter and review past encryption/decryption operations and download available outputs.
5. **About & Security (`/about`):** Review detailed explanations of AES-256-GCM, PBKDF2, salts, nonces, and the `.enc` binary container.

---

## Application Screenshots

> *Placeholder links — capture screenshots from the live local app and store them under `static/images/` before publishing to GitHub.*

- **Dashboard Overview:** `![SecureVault Dashboard](static/images/screenshot-dashboard.png)`
- **File Encryption Page:** `![SecureVault Encrypt](static/images/screenshot-encrypt.png)`
- **File Decryption Page:** `![SecureVault Decrypt](static/images/screenshot-decrypt.png)`
- **Activity History:** `![SecureVault History](static/images/screenshot-history.png)`
- **Security Architecture:** `![SecureVault Security](static/images/screenshot-about.png)`

---

## Security Considerations

- **Local Development Binding:** Defaults to `127.0.0.1:5000` with `FLASK_DEBUG=false`. To deploy on a network, run behind a TLS-terminating reverse proxy (e.g., Nginx + Gunicorn) with `SESSION_COOKIE_SECURE=true` and a strong `SECRET_KEY`.
- **Password Responsibility:** SecureVault does not store or recover passwords. If a password is forgotten, the encrypted `.enc` file cannot be decrypted.
- **Memory & File Hygiene:** Uploaded temp files are deleted immediately after processing, and `.gitignore` prevents committing `instance/`, `.env`, `uploads/`, `encrypted_files/`, or `decrypted_files/`.
- **In-Memory Processing Note:** `AESGCM` processes files in memory up to `MAX_FILE_SIZE_MB` (default `50 MB`). Very large multi-gigabyte files would require chunked streaming AEAD.

---

## Testing Instructions

Run the complete automated test suite using `pytest`:

```bash
pytest -v
```

The test suite verifies:
- TXT, PDF, and PNG image encryption
- Binary round-trip decryption
- Incorrect password rejection & tampered ciphertext/header detection
- Invalid/corrupted `.enc` file rejection
- Empty file and empty password handling
- Distinct salt/nonce/ciphertext on repeated encryption
- Unsupported file extension rejection
- Zero partial files created on failed decryption
- Zero password leakage in SQLite database rows or raw DB file
- Upload validation, CSRF enforcement, and path traversal prevention

---

## Future Improvements

- Chunked streaming AES-256-GCM encryption for multi-gigabyte files.
- Argon2id key derivation option alongside PBKDF2-HMAC-SHA256.
- Optional multi-user authentication with per-user encrypted vault isolation.
- Automatic scheduled cleanup / TTL expiration for temporary download artifacts.
- CLI companion script for headless batch encryption on Linux/Windows servers.

---

## Author

**SecureVault** — Built as a cybersecurity & applied cryptography portfolio project.
Feel free to fork, audit, and open issues or pull requests.
#   F i l e - E n c r y p t i o n - a n d - D e c r y p t i o n - T o o l -  
 #   F i l e - E n c r y p t i o n - a n d - D e c r y p t i o n - T o o l -  
 