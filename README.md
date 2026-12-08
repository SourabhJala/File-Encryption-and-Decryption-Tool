# 🔐 SecureVault – File Encryption & Decryption Tool

<p align="center">
  <strong>Protect Your Files. Control Your Privacy.</strong>
</p>

<p align="center">
  A Python-based cybersecurity application for secure file encryption and decryption using AES-256-GCM authenticated encryption.
</p>

<p align="center">
  ![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)
  ![Flask](https://img.shields.io/badge/Flask-3.x-black?logo=flask)
  ![Encryption](https://img.shields.io/badge/Encryption-AES--256--GCM-green)
  ![Security](https://img.shields.io/badge/Security-Cryptography-red)
  ![License](https://img.shields.io/badge/License-MIT-yellow)
</p>

---

## 📌 Project Overview

**SecureVault** is a local-first file encryption and decryption web application developed using Python and Flask.

It allows users to protect sensitive files through password-based encryption and securely restore them whenever required.

The application uses modern cryptographic techniques to maintain file confidentiality and integrity.

Unlike basic encryption applications, SecureVault implements authenticated encryption, unique cryptographic salts and nonces, password-based key derivation, and tamper detection.

### 🎯 Project Objectives

- Protect sensitive files using AES-256-GCM encryption.
- Generate encryption keys using PBKDF2-HMAC-SHA256.
- Prevent unauthorized file decryption.
- Detect corrupted or modified encrypted files.
- Maintain secure activity logs without storing passwords or encryption keys.
- Provide a simple and user-friendly web interface.

---

## ✨ Key Features

| Feature | Description |
|---|---|
| AES-256-GCM | Authenticated file encryption |
| PBKDF2-HMAC-SHA256 | Secure password-based key derivation |
| Unique Salt | Generates a fresh 16-byte salt |
| Unique Nonce | Generates a fresh 12-byte nonce |
| Tamper Detection | Detects modifications to encrypted files |
| Password Protection | Prevents unauthorized decryption |
| File Integrity | Authenticated decryption before output |
| Activity History | Records encryption and decryption operations |
| Security Dashboard | Displays application activity and metrics |
| CSRF Protection | Protects web forms against CSRF attacks |
| Path Traversal Protection | Validates filenames and prevents unsafe paths |
| File Validation | Enforces supported file extensions and size limits |

---

## 🛠️ Technology Stack

**Backend**
- Python 3.10+
- Flask
- Flask-SQLAlchemy
- Flask-WTF

**Cryptography**
- AES-256-GCM
- PBKDF2-HMAC-SHA256
- SHA-256
- Python Cryptography Library

**Frontend**
- HTML5
- CSS3
- JavaScript
- Bootstrap 5
- Font Awesome

**Database**
- SQLite
- SQLAlchemy

**Testing**
- Pytest

---

## 🔐 Cryptographic Architecture

SecureVault uses authenticated encryption to protect files.

### 1. AES-256-GCM

AES-256-GCM provides:

- Confidentiality
- Data integrity
- Authentication

It uses a 256-bit encryption key and produces a 128-bit authentication tag.

### 2. PBKDF2-HMAC-SHA256

The application derives a cryptographic key from the user's password using PBKDF2-HMAC-SHA256.

Default configuration:

- Algorithm: SHA-256
- Iterations: 600,000
- Salt length: 16 bytes
- Derived key length: 32 bytes

### 3. Unique Salt and Nonce

Every encryption operation generates:

- A new 16-byte cryptographically random salt.
- A new 12-byte cryptographically random nonce.

This prevents reuse of the same encryption parameters across files.

### 4. Encrypted File Structure

SecureVault uses a custom `.enc` file format.

```text
+----------------+----------------+
| Magic Bytes    | 4 Bytes        |
| Version        | 1 Byte         |
| Iterations     | 4 Bytes        |
| Salt           | 16 Bytes       |
| Nonce          | 12 Bytes       |
+----------------+----------------+
| AES-GCM Ciphertext + Auth Tag    |
+---------------------------------+
```

The 37-byte header is authenticated as Additional Authenticated Data (AAD).

Any modification to the authenticated header or ciphertext causes authentication to fail.

---

## ⚙️ Installation and Setup

### Requirements

- Python 3.10 or above
- Git
- pip
- Windows / Kali Linux / Ubuntu

### 🪟 Windows Installation

**Step 1: Clone the repository**

```powershell
git clone https://github.com/SourabhJala/File-Encryption-and-Decryption-Tool.git

cd File-Encryption-and-Decryption-Tool
```

**Step 2: Create a virtual environment**

```powershell
python -m venv .venv
```

**Step 3: Activate the environment**

```powershell
.\.venv\Scripts\Activate.ps1
```

**Step 4: Install dependencies**

```powershell
python -m pip install -r requirements.txt
```

**Step 5: Configure environment variables**

```powershell
Copy-Item .env.example .env
```

Generate a secure Flask secret key:

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

Add the generated key to your `.env` file.

**Step 6: Start the application**

```powershell
python app.py
```

Open your browser:

```text
http://127.0.0.1:5000
```

### 🐉 Kali Linux / Ubuntu Installation

**Step 1: Install Python and Git**

```bash
sudo apt update

sudo apt install python3 python3-pip python3-venv git -y
```

**Step 2: Clone the repository**

```bash
git clone https://github.com/SourabhJala/File-Encryption-and-Decryption-Tool.git

cd File-Encryption-and-Decryption-Tool
```

**Step 3: Create a virtual environment**

```bash
python3 -m venv .venv
```

**Step 4: Activate the environment**

```bash
source .venv/bin/activate
```

**Step 5: Install dependencies**

```bash
pip install -r requirements.txt
```

**Step 6: Configure environment**

```bash
cp .env.example .env
```

Generate a secret key:

```bash
python3 -c "import secrets; print('SECRET_KEY=' + secrets.token_hex(32))" >> .env
```

**Step 7: Run SecureVault**

```bash
python3 app.py
```

Open:

```text
http://127.0.0.1:5000
```

---

## 🚀 How to Use SecureVault

### File Encryption

1. Open the SecureVault dashboard.
2. Navigate to the Encrypt section.
3. Select the file you want to protect.
4. Enter a strong encryption password.
5. Confirm the password.
6. Click the Encrypt File button.
7. Download your encrypted `.enc` file.

### File Decryption

1. Navigate to the Decrypt section.
2. Upload your encrypted `.enc` file.
3. Enter the original encryption password.
4. Click Decrypt File.
5. Download the restored original file.

**Important:** You must use the original password to decrypt your file. SecureVault does not provide password recovery.

---

## 🧪 Security Testing

SecureVault includes automated tests using Pytest.

Run the test suite:

```bash
pytest -v
```

### Security Test Cases

| Test Case | Expected Result |
|---|---|
| Valid file encryption | Encryption successful |
| Valid file decryption | Original file restored |
| Incorrect password | Decryption rejected |
| Modified ciphertext | Authentication failure |
| Modified file header | File rejected |
| Corrupted encrypted file | Safe rejection |
| Empty password | Validation error |
| Unsupported extension | Upload rejected |
| Repeated encryption | Unique encryption parameters |
| Path traversal attempt | Unsafe path rejected |
| CSRF validation | Invalid request rejected |
| Database inspection | No plaintext passwords or raw encryption keys |

### Verify File Integrity

After decrypting a file, compare its SHA-256 hash with the original file.

Windows:

```powershell
Get-FileHash .\original.txt -Algorithm SHA256

Get-FileHash .\decrypted.txt -Algorithm SHA256
```

Both hashes should match.

---

## 📁 Project Structure

```text
File-Encryption-and-Decryption-Tool/
│
├── app.py
├── config.py
├── requirements.txt
├── .env.example
├── .gitignore
├── README.md
├── LICENSE
│
├── encryption/
│   ├── __init__.py
│   ├── encrypt.py
│   ├── decrypt.py
│   └── file_format.py
│
├── database/
│   ├── __init__.py
│   └── models.py
│
├── templates/
│
├── static/
│   ├── css/
│   ├── js/
│   └── images/
│
├── tests/
│   ├── test_encryption.py
│   ├── test_decryption.py
│   └── test_security.py
│
├── uploads/
├── encrypted_files/
├── decrypted_files/
└── instance/
```

---

## 🛡️ Security Considerations

- Never share your encryption password.
- Keep your Flask secret key private.
- Do not commit `.env` files to GitHub.
- Use strong, unique passwords.
- Keep encrypted backups of important files.
- Run the application locally unless properly configured for secure deployment.
- Use HTTPS and a production-ready WSGI server when deploying beyond localhost.
- The current application processes files in memory, with a default maximum file size of 50 MB.

---

## 🔮 Future Improvements

Potential enhancements include:

- Argon2id password-based key derivation.
- Chunked encryption for large files.
- Multi-user authentication.
- Role-based access control.
- Automatic temporary file cleanup.
- Command-line encryption and decryption support.
- Additional security monitoring and audit features.

---

## 👨‍💻 Author

**Sourabh Jala**

Cybersecurity Enthusiast | Ethical Hacking | Web Application Security | VAPT

GitHub: [@SourabhJala](https://github.com/SourabhJala)

Project Repository: [File Encryption and Decryption Tool](https://github.com/SourabhJala/File-Encryption-and-Decryption-Tool)

---

## 📜 License

This project is licensed under the MIT License.

See the [LICENSE](LICENSE) file for details.

---

<p align="center">
  <strong>Secure Your Files. Protect Your Privacy. 🔐</strong>
</p>

<p align="center">
  If you find this project useful, consider giving it a ⭐ on GitHub.
</p>
