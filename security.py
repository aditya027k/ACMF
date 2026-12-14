"""Security helpers: input validation, password hashing, HMAC tokens, and log redaction."""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import os
import re
import secrets
from typing import Any


_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_INVITE_CODE_RE = re.compile(r"^[A-Za-z0-9_-]{6,64}$")

_SENSITIVE_PATTERNS = [
    re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]+", re.I),
    re.compile(r"((?:api[_-]?key|token|secret|password|authorization)\s*[:=]\s*)[^\s,;\"']+", re.I),
    re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\bsb_(?:secret|publishable)_[A-Za-z0-9_-]+\b"),
]

_EPHEMERAL_SESSION_SECRET: str | None = None


def sanitize_log_text(text: Any) -> str:
    """Redact credentials, JWTs, API keys, and Authorization headers from log text."""
    value = str(text or "")
    for pattern in _SENSITIVE_PATTERNS:
        if pattern.groups:
            value = pattern.sub(r"\1[REDACTED]", value)
        else:
            value = pattern.sub("[REDACTED]", value)
    return value


class RedactingFilter(logging.Filter):
    """Logging filter that strips sensitive tokens before records leave the process."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = sanitize_log_text(record.msg)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(sanitize_log_text(arg) for arg in record.args)
            elif isinstance(record.args, dict):
                record.args = {
                    key: sanitize_log_text(val) for key, val in record.args.items()
                }
        return True


def get_logger(name: str = "acmf") -> logging.Logger:
    """Return a configured application logger with automatic secret redaction."""
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
        )
        handler.addFilter(RedactingFilter())
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
    return logger


def strip_control_chars(text: str) -> str:
    """Remove ASCII control characters while preserving normal whitespace and newlines."""
    return _CONTROL_CHARS_RE.sub("", text)


def validate_email(email: str) -> str:
    """Validate and normalize an email address."""
    cleaned = strip_control_chars(email).strip().lower()
    if not cleaned or len(cleaned) > 254 or not _EMAIL_RE.fullmatch(cleaned):
        raise ValueError("Enter a valid email address.")
    return cleaned


def validate_password(password: str) -> str:
    """Enforce strong password rules for registration and password resets."""
    if not isinstance(password, str) or len(password) < 10 or len(password) > 128:
        raise ValueError("Password must be between 10 and 128 characters.")
    if password.strip() != password and not password.strip():
        raise ValueError("Password cannot be blank.")
    has_upper = any(ch.isupper() for ch in password)
    has_lower = any(ch.islower() for ch in password)
    has_digit = any(ch.isdigit() for ch in password)
    has_special = any(not ch.isalnum() for ch in password)
    if not (has_upper and has_lower and has_digit and has_special):
        raise ValueError(
            "Password must include uppercase, lowercase, a digit, and a special character."
        )
    return password


def validate_display_name(name: str) -> str:
    """Sanitize and bound user display names."""
    cleaned = " ".join(strip_control_chars(name).split())[:80]
    if not cleaned:
        raise ValueError("Display name cannot be empty.")
    return cleaned


def validate_memory_content(content: str) -> str:
    """Validate user-edited or user-created memory text."""
    cleaned = strip_control_chars(content).strip()
    if not cleaned:
        raise ValueError("Memory content cannot be empty.")
    if len(cleaned) > 1000:
        raise ValueError("Memory content cannot exceed 1000 characters.")
    return cleaned


def validate_session_title(title: str) -> str:
    """Validate chat session titles."""
    cleaned = " ".join(strip_control_chars(title).split())[:160]
    return cleaned or "New conversation"


def validate_invite_code(code: str) -> str:
    """Validate college invitation code format."""
    cleaned = strip_control_chars(code).strip()
    if not _INVITE_CODE_RE.fullmatch(cleaned):
        raise ValueError("Invalid invitation code format.")
    return cleaned


def hash_password(password: str) -> str:
    """Hash a password using salted scrypt (never stores plaintext)."""
    salt = secrets.token_bytes(16)
    n_cost, r_cost, p_cost = 16384, 8, 1
    derived = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=n_cost, r=r_cost, p=p_cost, dklen=32
    )
    return f"scrypt${n_cost}${r_cost}${p_cost}${salt.hex()}${derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored scrypt hash in constant time."""
    if not password or not stored_hash:
        return False
    try:
        algorithm, n_str, r_str, p_str, salt_hex, digest_hex = stored_hash.split("$")
        if algorithm != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_str),
            r=int(r_str),
            p=int(p_str),
            dklen=len(expected),
        )
        return hmac.compare_digest(derived, expected)
    except (ValueError, TypeError):
        return False


def generate_token(num_bytes: int = 32) -> str:
    """Generate a cryptographically random URL-safe token."""
    return secrets.token_urlsafe(num_bytes)


def hash_token(token: str) -> str:
    """Compute a deterministic SHA-256 hex digest for server-side token storage."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_pkce_pair() -> tuple[str, str]:
    """Return (code_verifier, S256 code_challenge) for OAuth 2.0 PKCE."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def is_placeholder_value(value: str | None) -> bool:
    """Return True if an env value is blank or an unreplaced template placeholder."""
    cleaned = (value or "").strip()
    if not cleaned:
        return True
    lowered = cleaned.lower()
    return (
        (cleaned.startswith("<") and cleaned.endswith(">"))
        or lowered.startswith("replace-with-")
        or lowered.startswith("your-")
    )


def get_session_secret() -> str:
    """Return APP_SESSION_SECRET or an ephemeral per-process secret for local runs."""
    global _EPHEMERAL_SESSION_SECRET
    configured = os.getenv("APP_SESSION_SECRET", "").strip()
    if configured and not is_placeholder_value(configured):
        return configured
    if _EPHEMERAL_SESSION_SECRET is None:
        _EPHEMERAL_SESSION_SECRET = secrets.token_urlsafe(32)
    return _EPHEMERAL_SESSION_SECRET


def evaluate_production_gates(env: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """Evaluate production readiness and security gates without exposing secret values."""
    source = env if env is not None else os.environ
    app_env = source.get("APP_ENV", "development").strip().lower()
    is_prod = app_env == "production"

    gates: list[dict[str, Any]] = []

    session_secret = source.get("APP_SESSION_SECRET", "").strip()
    secret_ok = not is_placeholder_value(session_secret) and len(session_secret) >= 32
    gates.append(
        {
            "name": "Session signing secret",
            "ok": secret_ok or not is_prod,
            "critical": is_prod,
            "message": (
                "APP_SESSION_SECRET is configured with >= 32 characters."
                if secret_ok
                else "APP_SESSION_SECRET is missing, placeholder, or shorter than 32 characters."
            ),
        }
    )

    db_backend = source.get("DB_BACKEND", "auto").strip().lower()
    supa_url = source.get("SUPABASE_URL", "").strip()
    supa_key = source.get("SUPABASE_ANON_KEY", "").strip()
    supa_service_key = source.get("SUPABASE_SERVICE_ROLE_KEY", "").strip()
    using_supabase_db = db_backend == "supabase" or (
        db_backend == "auto"
        and not is_placeholder_value(supa_url)
        and not is_placeholder_value(supa_service_key)
    )

    if using_supabase_db:
        supa_db_ok = (
            supa_url.startswith("https://")
            and not is_placeholder_value(supa_url)
            and not is_placeholder_value(supa_service_key)
        )
        gates.append(
            {
                "name": "Supabase database credentials",
                "ok": supa_db_ok or not is_prod,
                "critical": is_prod,
                "message": (
                    "SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY configured for unified database mode."
                    if supa_db_ok
                    else "SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY is missing or a placeholder."
                ),
            }
        )
    else:
        mysql_pw = source.get("MYSQL_PASSWORD") or source.get("MYSQLPASSWORD") or ""
        mysql_url = source.get("MYSQL_URL") or source.get("DATABASE_URL") or ""
        db_ok = (bool(mysql_pw) and not is_placeholder_value(mysql_pw)) or mysql_url.startswith(
            ("mysql://", "mysql2://")
        )
        gates.append(
            {
                "name": "MySQL credentials",
                "ok": db_ok or not is_prod,
                "critical": is_prod,
                "message": (
                    "MySQL credentials or MYSQL_URL configured."
                    if db_ok
                    else "MySQL password/URL is missing or still a placeholder."
                ),
            }
        )

    railway_domain = source.get("RAILWAY_PUBLIC_DOMAIN", "").strip()
    app_url = source.get("APP_BASE_URL", "").strip() or (
        f"https://{railway_domain}" if railway_domain else "http://localhost:8501"
    )
    https_ok = app_url.lower().startswith("https://")
    gates.append(
        {
            "name": "HTTPS public origin",
            "ok": https_ok or not is_prod,
            "critical": is_prod,
            "message": (
                f"APP_BASE_URL uses HTTPS ({app_url})."
                if https_ok
                else "APP_BASE_URL does not use https:// in production."
            ),
        }
    )

    auth_provider = source.get("AUTH_PROVIDER", "auto").strip().lower()
    supa_ok = (
        supa_url.startswith("https://")
        and not is_placeholder_value(supa_url)
        and not is_placeholder_value(supa_key)
    )
    if auth_provider == "supabase" or (auth_provider == "auto" and is_prod):
        gates.append(
            {
                "name": "Supabase Auth configuration",
                "ok": supa_ok,
                "critical": auth_provider == "supabase",
                "message": (
                    "Supabase HTTPS URL and anon key configured."
                    if supa_ok
                    else "Supabase Auth is not configured (local scrypt fallback will be used unless set)."
                ),
            }
        )

    google_enabled = source.get("GOOGLE_OAUTH_ENABLED", "false").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }
    if google_enabled:
        gates.append(
            {
                "name": "Google OAuth prerequisites",
                "ok": supa_ok and (https_ok or not is_prod),
                "critical": True,
                "message": (
                    "Google OAuth prerequisites satisfied."
                    if (supa_ok and (https_ok or not is_prod))
                    else "GOOGLE_OAUTH_ENABLED=true requires valid SUPABASE_URL, SUPABASE_ANON_KEY, and HTTPS in production."
                ),
            }
        )

    return gates


def sign_value(value: str, secret: str | None = None) -> str:
    """Sign an opaque value with HMAC-SHA256."""
    key = (secret or get_session_secret()).encode("utf-8")
    sig = hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{value}.{sig}"


def verify_signed_value(signed_value: str, secret: str | None = None) -> str | None:
    """Verify an HMAC-signed value and return the original payload if valid."""
    if not signed_value or "." not in signed_value:
        return None
    value, provided_sig = signed_value.rsplit(".", 1)
    expected_sig = hmac.new(
        (secret or get_session_secret()).encode("utf-8"),
        value.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    if hmac.compare_digest(provided_sig, expected_sig):
        return value
    return None
