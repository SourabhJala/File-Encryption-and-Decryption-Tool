"""Automated security and web endpoint tests for SecureVault."""

from __future__ import annotations

import io
import re
from pathlib import Path

import pytest

from app import _resolve_safe_path, create_app
from config import TestingConfig
from database.models import FileOperation, db


@pytest.fixture()
def app_ctx(tmp_path: Path):
    """Create an isolated Flask app + SQLite DB + temp directories per test."""

    class LocalTestConfig(TestingConfig):
        INSTANCE_DIR = tmp_path / "instance"
        UPLOAD_FOLDER = tmp_path / "uploads"
        ENCRYPTED_FOLDER = tmp_path / "encrypted_files"
        DECRYPTED_FOLDER = tmp_path / "decrypted_files"
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{(tmp_path / 'instance' / 'test.db').as_posix()}"
        PBKDF2_ITERATIONS = 50_000

    app = create_app(LocalTestConfig)
    with app.app_context():
        yield app, tmp_path
        db.session.remove()
        db.engine.dispose()


def _get_csrf_token(client, path: str = "/encrypt") -> str:
    resp = client.get(path)
    assert resp.status_code == 200
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', resp.get_data(as_text=True))
    assert match is not None, "CSRF token missing from form"
    return match.group(1)


def test_security_headers_present(app_ctx) -> None:
    """Verify baseline HTTP security headers are set on responses."""
    app, _ = app_ctx
    client = app.test_client()
    resp = client.get("/")

    assert resp.status_code == 200
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    assert "default-src 'self'" in resp.headers.get("Content-Security-Policy", "")


def test_csrf_protection_enforced(app_ctx) -> None:
    """Verify POST requests without a valid CSRF token are rejected."""
    app, _ = app_ctx
    client = app.test_client()

    resp = client.post(
        "/encrypt",
        data={
            "file": (io.BytesIO(b"hello"), "hello.txt"),
            "password": "StrongPassword!1",
            "confirm_password": "StrongPassword!1",
        },
        content_type="multipart/form-data",
    )
    assert resp.status_code == 400


def test_no_encryption_password_in_database(app_ctx) -> None:
    """13. Verify encryption passwords and raw keys are never stored in SQLite."""
    app, tmp_path = app_ctx
    client = app.test_client()
    secret_password = "UltraSecretPassword!987654"
    csrf = _get_csrf_token(client, "/encrypt")

    resp = client.post(
        "/encrypt",
        data={
            "csrf_token": csrf,
            "file": (io.BytesIO(b"Sensitive corporate memo"), "memo.txt"),
            "password": secret_password,
            "confirm_password": secret_password,
        },
        content_type="multipart/form-data",
        headers={"X-Requested-With": "XMLHttpRequest"},
    )
    assert resp.status_code == 200
    payload = resp.get_json()
    assert payload["ok"] is True

    # Check ORM records & columns
    ops = FileOperation.query.all()
    assert len(ops) == 1
    op_dict = {col.name: getattr(ops[0], col.name) for col in FileOperation.__table__.columns}
    assert secret_password not in str(op_dict)
    assert "password" not in op_dict

    # Inspect raw SQLite database file bytes directly
    db_bytes = (tmp_path / "instance" / "test.db").read_bytes()
    assert secret_password.encode("utf-8") not in db_bytes


def test_upload_validation(app_ctx) -> None:
    """14. Verify missing file, empty password, and password mismatch validation."""
    app, _ = app_ctx
    client = app.test_client()
    csrf = _get_csrf_token(client, "/encrypt")

    # Missing file
    r_missing = client.post(
        "/encrypt",
        data={
            "csrf_token": csrf,
            "password": "ValidPassword!1",
            "confirm_password": "ValidPassword!1",
        },
        content_type="multipart/form-data",
        headers={"X-Requested-With": "XMLHttpRequest"},
    )
    assert r_missing.status_code == 400
    assert r_missing.get_json()["ok"] is False

    # Password mismatch
    r_mismatch = client.post(
        "/encrypt",
        data={
            "csrf_token": csrf,
            "file": (io.BytesIO(b"abc"), "note.txt"),
            "password": "PasswordOne!1",
            "confirm_password": "PasswordTwo!2",
        },
        content_type="multipart/form-data",
        headers={"X-Requested-With": "XMLHttpRequest"},
    )
    assert r_mismatch.status_code == 400
    assert "do not match" in r_mismatch.get_json()["error"].lower()

    # Empty password
    r_empty_pwd = client.post(
        "/encrypt",
        data={
            "csrf_token": csrf,
            "file": (io.BytesIO(b"abc"), "note.txt"),
            "password": "",
            "confirm_password": "",
        },
        content_type="multipart/form-data",
        headers={"X-Requested-With": "XMLHttpRequest"},
    )
    assert r_empty_pwd.status_code == 400
    assert r_empty_pwd.get_json()["ok"] is False


def test_unsupported_file_handling(app_ctx) -> None:
    """11. Reject unsupported executable/script extensions on /encrypt and non-.enc on /decrypt."""
    app, _ = app_ctx
    client = app.test_client()
    csrf = _get_csrf_token(client, "/encrypt")

    r_exe = client.post(
        "/encrypt",
        data={
            "csrf_token": csrf,
            "file": (io.BytesIO(b"MZ..."), "payload.exe"),
            "password": "StrongPassword!1",
            "confirm_password": "StrongPassword!1",
        },
        content_type="multipart/form-data",
        headers={"X-Requested-With": "XMLHttpRequest"},
    )
    assert r_exe.status_code == 400
    assert "unsupported file type" in r_exe.get_json()["error"].lower()

    r_no_ext = client.post(
        "/encrypt",
        data={
            "csrf_token": csrf,
            "file": (io.BytesIO(b"data"), "README"),
            "password": "StrongPassword!1",
            "confirm_password": "StrongPassword!1",
        },
        content_type="multipart/form-data",
        headers={"X-Requested-With": "XMLHttpRequest"},
    )
    assert r_no_ext.status_code == 400

    csrf_dec = _get_csrf_token(client, "/decrypt")
    r_not_enc = client.post(
        "/decrypt",
        data={
            "csrf_token": csrf_dec,
            "file": (io.BytesIO(b"plain"), "notes.txt"),
            "password": "StrongPassword!1",
        },
        content_type="multipart/form-data",
        headers={"X-Requested-With": "XMLHttpRequest"},
    )
    assert r_not_enc.status_code == 400
    assert ".enc" in r_not_enc.get_json()["error"]


def test_path_traversal_prevention(app_ctx) -> None:
    """15. Prevent path traversal in uploaded filenames and download path resolution."""
    app, tmp_path = app_ctx
    client = app.test_client()
    csrf = _get_csrf_token(client, "/encrypt")

    for malicious_name in ("../../etc/passwd.txt", "..\\..\\secret.txt", "sub/dir/file.txt"):
        resp = client.post(
            "/encrypt",
            data={
                "csrf_token": csrf,
                "file": (io.BytesIO(b"test"), malicious_name),
                "password": "StrongPassword!1",
                "confirm_password": "StrongPassword!1",
            },
            content_type="multipart/form-data",
            headers={"X-Requested-With": "XMLHttpRequest"},
        )
        assert resp.status_code == 400
        assert "disallowed path characters" in resp.get_json()["error"].lower()

    # Download route traversal attempts return 404
    assert client.get("/download/../../app.py").status_code == 404
    assert client.get("/download/999999").status_code == 404

    # Direct path resolver verification
    base = tmp_path / "encrypted_files"
    assert _resolve_safe_path(base, "../app.py") is None
    assert _resolve_safe_path(base, "sub/file.enc") is None
    assert _resolve_safe_path(base, "valid_file.enc") == (base / "valid_file.enc").resolve()


def test_end_to_end_web_encrypt_decrypt_download_and_history(app_ctx) -> None:
    """Verify full HTTP workflow: encrypt -> download .enc -> decrypt -> download restored -> history."""
    app, tmp_path = app_ctx
    client = app.test_client()
    original_bytes = b"Full end-to-end SecureVault verification payload."

    # 1. Encrypt via POST /encrypt
    csrf_enc = _get_csrf_token(client, "/encrypt")
    enc_resp = client.post(
        "/encrypt",
        data={
            "csrf_token": csrf_enc,
            "file": (io.BytesIO(original_bytes), "report.txt"),
            "password": "E2EPassword!2026",
            "confirm_password": "E2EPassword!2026",
        },
        content_type="multipart/form-data",
        headers={"X-Requested-With": "XMLHttpRequest"},
    )
    assert enc_resp.status_code == 200
    enc_json = enc_resp.get_json()
    assert enc_json["ok"] is True

    # 2. Download encrypted .enc
    dl_enc = client.get(enc_json["download_url"])
    assert dl_enc.status_code == 200
    encrypted_bytes = dl_enc.data
    assert original_bytes not in encrypted_bytes

    # 3. Wrong password on POST /decrypt must fail with 401 and zero decrypted files created
    csrf_dec = _get_csrf_token(client, "/decrypt")
    bad_dec = client.post(
        "/decrypt",
        data={
            "csrf_token": csrf_dec,
            "file": (io.BytesIO(encrypted_bytes), "report.txt.enc"),
            "password": "WrongPassword!999",
        },
        content_type="multipart/form-data",
        headers={"X-Requested-With": "XMLHttpRequest"},
    )
    assert bad_dec.status_code == 401
    assert bad_dec.get_json()["ok"] is False
    decrypted_files = [
        p for p in (tmp_path / "decrypted_files").iterdir() if p.name != ".gitkeep"
    ]
    assert decrypted_files == []

    # 4. Correct password on POST /decrypt restores original file
    good_dec = client.post(
        "/decrypt",
        data={
            "csrf_token": csrf_dec,
            "file": (io.BytesIO(encrypted_bytes), "report.txt.enc"),
            "password": "E2EPassword!2026",
        },
        content_type="multipart/form-data",
        headers={"X-Requested-With": "XMLHttpRequest"},
    )
    assert good_dec.status_code == 200
    dec_json = good_dec.get_json()
    assert dec_json["ok"] is True

    dl_dec = client.get(dec_json["download_url"])
    assert dl_dec.status_code == 200
    assert dl_dec.data == original_bytes

    # 5. History, Dashboard, and About pages render cleanly
    assert client.get("/").status_code == 200
    history_html = client.get("/history").get_data(as_text=True)
    assert "report.txt" in history_html
    assert "AES-256-GCM" in history_html
    assert client.get("/about").status_code == 200
