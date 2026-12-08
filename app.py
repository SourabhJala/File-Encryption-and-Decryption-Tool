"""SecureVault Flask Web Application — File Encryption & Decryption Tool."""

from __future__ import annotations

import logging
import os
import uuid
from pathlib import Path

from flask import (
    Flask,
    Response,
    jsonify,
    render_template,
    request,
    send_file,
    url_for,
)
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.utils import secure_filename

from config import Config
from database.models import ApplicationSetting, FileOperation, db
from encryption import (
    ALGORITHM_NAME,
    DecryptionAuthenticationError,
    InvalidFileFormatError,
    KDF_NAME,
    SecureVaultCryptoError,
    ValidationError,
    decrypt_file,
    encrypt_file,
)

csrf = CSRFProtect()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("securevault")


def _wants_json() -> bool:
    """Return True if the request expects a JSON response (AJAX/fetch)."""
    return (
        request.headers.get("X-Requested-With") == "XMLHttpRequest"
        or request.accept_mimetypes["application/json"]
        > request.accept_mimetypes["text/html"]
    )


def _format_bytes(size: int) -> str:
    """Human-readable byte formatter for templates."""
    if size < 1024:
        return f"{size} B"
    for unit in ("KB", "MB", "GB"):
        size /= 1024.0
        if size < 1024.0:
            return f"{size:.2f} {unit}"
    return f"{size:.2f} TB"


def _has_path_traversal(raw_filename: str) -> bool:
    """Detect explicit path traversal or separator sequences in a filename."""
    if not raw_filename or "\x00" in raw_filename:
        return True
    if "/" in raw_filename or "\\" in raw_filename or ".." in raw_filename:
        return True
    return False


def _validate_upload(
    file_storage,
    allowed_extensions: set[str],
    require_encrypted: bool = False,
) -> tuple[str | None, str | None]:
    """Validate uploaded file presence, safe filename, and extension."""
    if file_storage is None or not file_storage.filename:
        return None, "No file selected. Please choose a file to upload."

    raw_name = file_storage.filename
    if _has_path_traversal(raw_name):
        return None, "Invalid filename: disallowed path characters detected."

    safe_name = secure_filename(raw_name)
    if not safe_name or "." not in safe_name:
        return None, "Unsupported file format: file must have a valid extension."

    ext = safe_name.rsplit(".", 1)[1].lower()
    if require_encrypted:
        if ext != Config.ENCRYPTED_EXTENSION:
            return None, "Invalid file type: decryption requires a .enc file."
    else:
        if ext not in allowed_extensions:
            return (
                None,
                f"Unsupported file type '.{ext}'. Please upload a supported document, text, archive, or image file.",
            )

    return safe_name, None


def _resolve_safe_path(base_dir: Path, filename: str) -> Path | None:
    """Resolve a filename inside base_dir and verify it cannot escape base_dir."""
    if _has_path_traversal(filename):
        return None
    safe_name = secure_filename(filename)
    if not safe_name or safe_name != filename:
        return None
    base_resolved = base_dir.resolve()
    target_resolved = (base_resolved / safe_name).resolve()
    if not target_resolved.is_relative_to(base_resolved):
        return None
    return target_resolved


def _record_operation(
    original_filename: str,
    encrypted_filename: str,
    stored_filename: str | None,
    operation_type: str,
    file_size: int,
    status: str,
) -> FileOperation:
    """Persist operation metadata to SQLite without ever storing passwords or keys."""
    op = FileOperation(
        original_filename=original_filename,
        encrypted_filename=encrypted_filename,
        stored_filename=stored_filename,
        operation_type=operation_type,
        algorithm=ALGORITHM_NAME,
        file_size=max(0, int(file_size)),
        operation_status=status,
    )
    db.session.add(op)
    db.session.commit()
    return op


def create_app(config_class: type[Config] = Config) -> Flask:
    """Create and configure the SecureVault Flask application."""
    app = Flask(__name__)
    app.config.from_object(config_class)

    for folder_key in (
        "INSTANCE_DIR",
        "UPLOAD_FOLDER",
        "ENCRYPTED_FOLDER",
        "DECRYPTED_FOLDER",
    ):
        Path(app.config[folder_key]).mkdir(parents=True, exist_ok=True)

    db.init_app(app)
    csrf.init_app(app)

    with app.app_context():
        db.create_all()
        if ApplicationSetting.query.first() is None:
            db.session.add(
                ApplicationSetting(
                    default_output_path=str(app.config["ENCRYPTED_FOLDER"]),
                    theme="dark-cyber",
                )
            )
            db.session.commit()

    app.jinja_env.filters["format_bytes"] = _format_bytes

    @app.after_request
    def add_security_headers(response: Response) -> Response:
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = (
            "geolocation=(), microphone=(), camera=()"
        )
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' https://cdn.jsdelivr.net; "
            "style-src 'self' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://fonts.googleapis.com; "
            "font-src 'self' https://cdnjs.cloudflare.com https://fonts.gstatic.com; "
            "img-src 'self' data:; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'none'; "
            "form-action 'self';"
        )
        if request.endpoint in {"encrypt_route", "decrypt_route", "download_route"}:
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
            response.headers["Pragma"] = "no-cache"
        return response

    def _render_error_page(msg: str, status_code: int):
        if request.endpoint == "decrypt_route":
            return (
                render_template(
                    "decrypt.html",
                    error=msg,
                    max_file_size_mb=app.config["MAX_FILE_SIZE_MB"],
                ),
                status_code,
            )
        return (
            render_template(
                "encrypt.html",
                error=msg,
                max_file_size_mb=app.config["MAX_FILE_SIZE_MB"],
                allowed_extensions=sorted(app.config["ALLOWED_EXTENSIONS"]),
                iterations=app.config["PBKDF2_ITERATIONS"],
            ),
            status_code,
        )

    @app.errorhandler(CSRFError)
    def handle_csrf_error(exc: CSRFError):
        msg = "Security token missing or expired. Please refresh the page and try again."
        if _wants_json():
            return jsonify({"ok": False, "error": msg}), 400
        return _render_error_page(msg, 400)

    @app.errorhandler(413)
    def handle_file_too_large(_exc):
        max_mb = app.config["MAX_FILE_SIZE_MB"]
        msg = f"File exceeds the maximum allowed size of {max_mb} MB."
        if _wants_json():
            return jsonify({"ok": False, "error": msg}), 413
        return _render_error_page(msg, 413)

    @app.errorhandler(404)
    def handle_not_found(_exc):
        if _wants_json():
            return jsonify({"ok": False, "error": "Requested resource not found."}), 404
        return (
            render_template(
                "index.html",
                total_encrypted=FileOperation.query.filter_by(
                    operation_type="ENCRYPT", operation_status="SUCCESS"
                ).count(),
                total_decrypted=FileOperation.query.filter_by(
                    operation_type="DECRYPT", operation_status="SUCCESS"
                ).count(),
                total_failed=FileOperation.query.filter_by(
                    operation_status="FAILED"
                ).count(),
                total_bytes=sum(
                    op.file_size
                    for op in FileOperation.query.filter_by(
                        operation_status="SUCCESS"
                    ).all()
                ),
                recent_operations=FileOperation.query.order_by(
                    FileOperation.created_at.desc()
                )
                .limit(6)
                .all(),
                algorithm=ALGORITHM_NAME,
                kdf=KDF_NAME,
                iterations=app.config["PBKDF2_ITERATIONS"],
                error="The requested resource or file could not be found.",
            ),
            404,
        )

    @app.route("/")
    def index():
        total_encrypted = FileOperation.query.filter_by(
            operation_type="ENCRYPT", operation_status="SUCCESS"
        ).count()
        total_decrypted = FileOperation.query.filter_by(
            operation_type="DECRYPT", operation_status="SUCCESS"
        ).count()
        total_failed = FileOperation.query.filter_by(
            operation_status="FAILED"
        ).count()
        total_bytes = sum(
            op.file_size
            for op in FileOperation.query.filter_by(operation_status="SUCCESS").all()
        )
        recent_operations = (
            FileOperation.query.order_by(FileOperation.created_at.desc())
            .limit(6)
            .all()
        )
        return render_template(
            "index.html",
            total_encrypted=total_encrypted,
            total_decrypted=total_decrypted,
            total_failed=total_failed,
            total_bytes=total_bytes,
            recent_operations=recent_operations,
            algorithm=ALGORITHM_NAME,
            kdf=KDF_NAME,
            iterations=app.config["PBKDF2_ITERATIONS"],
        )

    @app.route("/encrypt", methods=["GET", "POST"])
    def encrypt_route():
        if request.method == "GET":
            return render_template(
                "encrypt.html",
                max_file_size_mb=app.config["MAX_FILE_SIZE_MB"],
                allowed_extensions=sorted(app.config["ALLOWED_EXTENSIONS"]),
                iterations=app.config["PBKDF2_ITERATIONS"],
            )

        uploaded_file = request.files.get("file")
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        safe_name, validation_error = _validate_upload(
            uploaded_file,
            app.config["ALLOWED_EXTENSIONS"],
            require_encrypted=False,
        )
        if validation_error or safe_name is None:
            if _wants_json():
                return jsonify({"ok": False, "error": validation_error}), 400
            return (
                render_template(
                    "encrypt.html",
                    error=validation_error,
                    max_file_size_mb=app.config["MAX_FILE_SIZE_MB"],
                    allowed_extensions=sorted(app.config["ALLOWED_EXTENSIONS"]),
                    iterations=app.config["PBKDF2_ITERATIONS"],
                ),
                400,
            )

        if not password or not password.strip():
            msg = "Encryption password cannot be empty."
            if _wants_json():
                return jsonify({"ok": False, "error": msg}), 400
            return (
                render_template(
                    "encrypt.html",
                    error=msg,
                    max_file_size_mb=app.config["MAX_FILE_SIZE_MB"],
                    allowed_extensions=sorted(app.config["ALLOWED_EXTENSIONS"]),
                    iterations=app.config["PBKDF2_ITERATIONS"],
                ),
                400,
            )

        if password != confirm_password:
            msg = "Passwords do not match. Please confirm your encryption password."
            if _wants_json():
                return jsonify({"ok": False, "error": msg}), 400
            return (
                render_template(
                    "encrypt.html",
                    error=msg,
                    max_file_size_mb=app.config["MAX_FILE_SIZE_MB"],
                    allowed_extensions=sorted(app.config["ALLOWED_EXTENSIONS"]),
                    iterations=app.config["PBKDF2_ITERATIONS"],
                ),
                400,
            )

        unique_id = uuid.uuid4().hex[:12]
        temp_upload_path = Path(app.config["UPLOAD_FOLDER"]) / f"{unique_id}_{safe_name}"
        encrypted_display_name = f"{safe_name}.{app.config['ENCRYPTED_EXTENSION']}"
        stored_encrypted_name = f"{unique_id}_{encrypted_display_name}"
        output_path = Path(app.config["ENCRYPTED_FOLDER"]) / stored_encrypted_name

        try:
            uploaded_file.save(temp_upload_path)
            original_size = encrypt_file(
                temp_upload_path,
                output_path,
                password=password,
                iterations=app.config["PBKDF2_ITERATIONS"],
            )
            op = _record_operation(
                original_filename=safe_name,
                encrypted_filename=encrypted_display_name,
                stored_filename=stored_encrypted_name,
                operation_type="ENCRYPT",
                file_size=original_size,
                status="SUCCESS",
            )
            logger.info("Encrypted file operation id=%s size=%s", op.id, original_size)

            download_url = url_for("download_route", operation_id=op.id)
            if _wants_json():
                return jsonify(
                    {
                        "ok": True,
                        "message": f"'{safe_name}' encrypted successfully with AES-256-GCM.",
                        "operation_id": op.id,
                        "encrypted_filename": encrypted_display_name,
                        "original_size": original_size,
                        "download_url": download_url,
                    }
                )
            return render_template(
                "encrypt.html",
                success=f"'{safe_name}' encrypted successfully with AES-256-GCM.",
                download_url=download_url,
                encrypted_filename=encrypted_display_name,
                max_file_size_mb=app.config["MAX_FILE_SIZE_MB"],
                allowed_extensions=sorted(app.config["ALLOWED_EXTENSIONS"]),
                iterations=app.config["PBKDF2_ITERATIONS"],
            )
        except (ValidationError, SecureVaultCryptoError) as exc:
            _record_operation(
                original_filename=safe_name,
                encrypted_filename=encrypted_display_name,
                stored_filename=None,
                operation_type="ENCRYPT",
                file_size=0,
                status="FAILED",
            )
            if output_path.exists():
                output_path.unlink(missing_ok=True)
            if _wants_json():
                return jsonify({"ok": False, "error": str(exc)}), 400
            return (
                render_template(
                    "encrypt.html",
                    error=str(exc),
                    max_file_size_mb=app.config["MAX_FILE_SIZE_MB"],
                    allowed_extensions=sorted(app.config["ALLOWED_EXTENSIONS"]),
                    iterations=app.config["PBKDF2_ITERATIONS"],
                ),
                400,
            )
        finally:
            if temp_upload_path.exists():
                temp_upload_path.unlink(missing_ok=True)

    @app.route("/decrypt", methods=["GET", "POST"])
    def decrypt_route():
        if request.method == "GET":
            return render_template(
                "decrypt.html",
                max_file_size_mb=app.config["MAX_FILE_SIZE_MB"],
            )

        uploaded_file = request.files.get("file")
        password = request.form.get("password", "")

        safe_name, validation_error = _validate_upload(
            uploaded_file,
            app.config["ALLOWED_EXTENSIONS"],
            require_encrypted=True,
        )
        if validation_error or safe_name is None:
            if _wants_json():
                return jsonify({"ok": False, "error": validation_error}), 400
            return (
                render_template(
                    "decrypt.html",
                    error=validation_error,
                    max_file_size_mb=app.config["MAX_FILE_SIZE_MB"],
                ),
                400,
            )

        if not password or not password.strip():
            msg = "Decryption password cannot be empty."
            if _wants_json():
                return jsonify({"ok": False, "error": msg}), 400
            return (
                render_template(
                    "decrypt.html",
                    error=msg,
                    max_file_size_mb=app.config["MAX_FILE_SIZE_MB"],
                ),
                400,
            )

        restored_name = safe_name[: -len(f".{app.config['ENCRYPTED_EXTENSION']}")]
        restored_name = secure_filename(restored_name) or "restored_file.bin"

        unique_id = uuid.uuid4().hex[:12]
        temp_upload_path = Path(app.config["UPLOAD_FOLDER"]) / f"{unique_id}_{safe_name}"
        stored_decrypted_name = f"{unique_id}_{restored_name}"
        output_path = Path(app.config["DECRYPTED_FOLDER"]) / stored_decrypted_name

        try:
            uploaded_file.save(temp_upload_path)
            input_size = temp_upload_path.stat().st_size
            restored_size = decrypt_file(
                temp_upload_path,
                output_path,
                password=password,
            )
            op = _record_operation(
                original_filename=restored_name,
                encrypted_filename=safe_name,
                stored_filename=stored_decrypted_name,
                operation_type="DECRYPT",
                file_size=restored_size,
                status="SUCCESS",
            )
            logger.info("Decrypted file operation id=%s size=%s", op.id, restored_size)

            download_url = url_for("download_route", operation_id=op.id)
            if _wants_json():
                return jsonify(
                    {
                        "ok": True,
                        "message": f"'{restored_name}' authenticated and restored successfully.",
                        "operation_id": op.id,
                        "restored_filename": restored_name,
                        "restored_size": restored_size,
                        "download_url": download_url,
                    }
                )
            return render_template(
                "decrypt.html",
                success=f"'{restored_name}' authenticated and restored successfully.",
                download_url=download_url,
                restored_filename=restored_name,
                max_file_size_mb=app.config["MAX_FILE_SIZE_MB"],
            )
        except DecryptionAuthenticationError as exc:
            _record_operation(
                original_filename=restored_name,
                encrypted_filename=safe_name,
                stored_filename=None,
                operation_type="DECRYPT",
                file_size=temp_upload_path.stat().st_size
                if temp_upload_path.exists()
                else 0,
                status="FAILED",
            )
            logger.warning("Decryption authentication failure for file=%s", safe_name)
            if _wants_json():
                return jsonify({"ok": False, "error": str(exc)}), 401
            return (
                render_template(
                    "decrypt.html",
                    error=str(exc),
                    max_file_size_mb=app.config["MAX_FILE_SIZE_MB"],
                ),
                401,
            )
        except (InvalidFileFormatError, ValidationError, SecureVaultCryptoError) as exc:
            _record_operation(
                original_filename=restored_name,
                encrypted_filename=safe_name,
                stored_filename=None,
                operation_type="DECRYPT",
                file_size=temp_upload_path.stat().st_size
                if temp_upload_path.exists()
                else 0,
                status="FAILED",
            )
            logger.warning("Invalid encrypted file rejected file=%s", safe_name)
            if _wants_json():
                return jsonify({"ok": False, "error": str(exc)}), 400
            return (
                render_template(
                    "decrypt.html",
                    error=str(exc),
                    max_file_size_mb=app.config["MAX_FILE_SIZE_MB"],
                ),
                400,
            )
        finally:
            if temp_upload_path.exists():
                temp_upload_path.unlink(missing_ok=True)

    @app.route("/history")
    def history_route():
        op_type = request.args.get("type", "").upper()
        status = request.args.get("status", "").upper()

        query = FileOperation.query
        if op_type in {"ENCRYPT", "DECRYPT"}:
            query = query.filter_by(operation_type=op_type)
        if status in {"SUCCESS", "FAILED"}:
            query = query.filter_by(operation_status=status)

        operations = query.order_by(FileOperation.created_at.desc()).all()
        return render_template(
            "history.html",
            operations=operations,
            active_type=op_type,
            active_status=status,
        )

    @app.route("/download/<int:operation_id>")
    def download_route(operation_id: int):
        op = db.session.get(FileOperation, operation_id)
        if op is None or op.operation_status != "SUCCESS" or not op.stored_filename:
            return jsonify({"ok": False, "error": "File not found."}), 404

        if op.operation_type == "ENCRYPT":
            base_dir = Path(app.config["ENCRYPTED_FOLDER"])
            download_name = op.encrypted_filename
        elif op.operation_type == "DECRYPT":
            base_dir = Path(app.config["DECRYPTED_FOLDER"])
            download_name = op.original_filename
        else:
            return jsonify({"ok": False, "error": "Invalid operation type."}), 400

        target_path = _resolve_safe_path(base_dir, op.stored_filename)
        if target_path is None or not target_path.is_file():
            return jsonify({"ok": False, "error": "Stored file is no longer available."}), 404

        return send_file(
            target_path,
            as_attachment=True,
            download_name=download_name,
        )

    @app.route("/about")
    def about_route():
        return render_template(
            "about.html",
            algorithm=ALGORITHM_NAME,
            kdf=KDF_NAME,
            iterations=app.config["PBKDF2_ITERATIONS"],
        )

    return app


app = create_app()

if __name__ == "__main__":
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "5000"))
    app.run(host=host, port=port, debug=app.config["DEBUG"])
