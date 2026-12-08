import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def _get_int_env(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw)
    except ValueError:
        return default


class Config:
    """Base configuration for SecureVault."""

    SECRET_KEY = os.getenv("SECRET_KEY") or os.urandom(32).hex()
    DEBUG = os.getenv("FLASK_DEBUG", "false").lower() in {"1", "true", "yes"}

    INSTANCE_DIR = BASE_DIR / "instance"
    UPLOAD_FOLDER = BASE_DIR / "uploads"
    ENCRYPTED_FOLDER = BASE_DIR / "encrypted_files"
    DECRYPTED_FOLDER = BASE_DIR / "decrypted_files"

    SQLALCHEMY_DATABASE_URI = os.getenv(
        "DATABASE_URL",
        f"sqlite:///{(INSTANCE_DIR / 'securevault.db').as_posix()}",
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    MAX_FILE_SIZE_MB = _get_int_env("MAX_FILE_SIZE_MB", 50)
    MAX_CONTENT_LENGTH = MAX_FILE_SIZE_MB * 1024 * 1024

    PBKDF2_ITERATIONS = _get_int_env("PBKDF2_ITERATIONS", 600_000)

    ALLOWED_EXTENSIONS = {
        "txt",
        "pdf",
        "png",
        "jpg",
        "jpeg",
        "gif",
        "webp",
        "bmp",
        "csv",
        "json",
        "xml",
        "md",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "ppt",
        "pptx",
        "zip",
        "tar",
        "gz",
        "log",
        "yaml",
        "yml",
        "ini",
        "conf",
    }
    ENCRYPTED_EXTENSION = "enc"

    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.getenv("SESSION_COOKIE_SECURE", "false").lower() in {
        "1",
        "true",
        "yes",
    }


class TestingConfig(Config):
    """Testing configuration with isolated temporary storage."""

    TESTING = True
    WTF_CSRF_ENABLED = True
    PBKDF2_ITERATIONS = 100_000
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
