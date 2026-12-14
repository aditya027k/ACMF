"""Supabase Auth HTTP client and authentication configuration loader."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from dotenv import load_dotenv
import requests

from security import get_logger, is_placeholder_value, sanitize_log_text


_LOGGER = get_logger("acmf.auth_client")
_DEFAULT_APP_URL = "http://localhost:8501"
_SHARED_HTTP = requests.Session()


@dataclass(frozen=True)
class AuthConfig:
    """Validated authentication and college access configuration (no secrets in repr)."""

    auth_provider: str
    supabase_url: str
    supabase_anon_key: str
    supabase_service_role_key: str
    app_base_url: str
    redirect_url: str
    google_oauth_enabled: bool
    access_mode: str
    allowed_email_domains: tuple[str, ...]
    admin_emails: tuple[str, ...]
    admin_student_login_policy: str = "reject"

    def __repr__(self) -> str:
        return (
            f"AuthConfig(auth_provider={self.auth_provider!r}, "
            f"supabase_configured={self.supabase_configured!r}, "
            f"google_oauth_enabled={self.google_oauth_enabled!r}, "
            f"access_mode={self.access_mode!r}, "
            f"admin_student_login_policy={self.admin_student_login_policy!r})"
        )

    @property
    def supabase_configured(self) -> bool:
        return bool(self.supabase_url and self.supabase_anon_key)

    @property
    def effective_provider(self) -> str:
        if self.auth_provider == "local":
            return "local"
        if self.auth_provider == "supabase":
            return "supabase"
        return "supabase" if self.supabase_configured else "local"

    @property
    def google_ready(self) -> bool:
        return (
            self.effective_provider == "supabase"
            and self.supabase_configured
            and self.google_oauth_enabled
        )


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _parse_csv(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return ()
    return tuple(item.strip().lower() for item in raw.split(",") if item.strip())


def load_auth_config() -> AuthConfig:
    """Load authentication settings from project .env and environment variables."""
    load_dotenv(Path(__file__).resolve().parent / ".env", override=False)
    raw_provider = os.getenv("AUTH_PROVIDER", "auto").strip().lower()
    if raw_provider not in {"auto", "supabase", "local"}:
        raw_provider = "auto"

    access_mode = os.getenv("ACCESS_MODE", "invite_or_approval").strip().lower()
    if access_mode not in {"invite_or_approval", "invite_only", "approval_required"}:
        access_mode = "invite_or_approval"

    raw_supabase_url = os.getenv("SUPABASE_URL", "").strip().rstrip("/")
    supabase_url = "" if is_placeholder_value(raw_supabase_url) else raw_supabase_url
    raw_anon_key = os.getenv("SUPABASE_ANON_KEY", "").strip()
    supabase_anon_key = "" if is_placeholder_value(raw_anon_key) else raw_anon_key
    raw_service_key = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()
    supabase_service_key = "" if is_placeholder_value(raw_service_key) else raw_service_key

    railway_domain = os.getenv("RAILWAY_PUBLIC_DOMAIN", "").strip()
    default_app_url = f"https://{railway_domain}" if railway_domain else _DEFAULT_APP_URL
    app_base_url = os.getenv("APP_BASE_URL", "").strip().rstrip("/") or default_app_url
    redirect_url = os.getenv("SUPABASE_REDIRECT_URL", "").strip() or app_base_url
    admin_student_policy = os.getenv("ADMIN_STUDENT_LOGIN_POLICY", "reject").strip().lower()
    if admin_student_policy not in {"reject", "redirect_admin"}:
        admin_student_policy = "reject"

    return AuthConfig(
        auth_provider=raw_provider,
        supabase_url=supabase_url,
        supabase_anon_key=supabase_anon_key,
        supabase_service_role_key=supabase_service_key,
        app_base_url=app_base_url,
        redirect_url=redirect_url,
        google_oauth_enabled=_parse_bool(os.getenv("GOOGLE_OAUTH_ENABLED"), default=False),
        access_mode=access_mode,
        allowed_email_domains=_parse_csv(os.getenv("ALLOWED_EMAIL_DOMAINS")),
        admin_emails=_parse_csv(os.getenv("ADMIN_EMAILS")),
        admin_student_login_policy=admin_student_policy,
    )


class AuthClientError(Exception):
    """Sanitized authentication provider error safe to display to users."""


def _safe_supabase_error(status: int, body: dict[str, Any] | None) -> str:
    """Map Supabase Auth HTTP errors to safe, non-sensitive user messages."""
    code = ""
    raw_msg = ""
    if isinstance(body, dict):
        code = str(body.get("error_code") or body.get("error") or "").lower()
        raw_msg = str(body.get("msg") or body.get("error_description") or body.get("message") or "").lower()

    if status == 429 or "rate" in code or "too many" in raw_msg:
        return "Too many authentication requests. Please wait a few minutes and try again."
    if "invalid_credentials" in code or "invalid login credentials" in raw_msg:
        return "Invalid email or password."
    if "email_not_confirmed" in code or "email not confirmed" in raw_msg:
        return "Please verify your email address before signing in."
    if "user_already_exists" in code or "already registered" in raw_msg:
        return "An account with this email already exists."
    if "weak_password" in code or "password" in code:
        return "Password does not meet security requirements."
    if status in {401, 403}:
        return "Authentication session could not be verified. Please sign in again."
    if status == 400:
        return "Authentication request was rejected. Check your input and configuration."
    if status >= 500:
        return "Authentication service is temporarily unavailable. Please try again later."
    return f"Authentication request failed (HTTP {status})."


class SupabaseAuthClient:
    """Minimal, TLS-verified client for Supabase GoTrue Auth REST endpoints."""

    def __init__(self, supabase_url: str, anon_key: str, service_role_key: str = "") -> None:
        if not supabase_url or not anon_key:
            raise ValueError("SUPABASE_URL and SUPABASE_ANON_KEY must be configured.")
        if not supabase_url.startswith("https://") and not supabase_url.startswith("http://127.0.0.1"):
            raise ValueError("SUPABASE_URL must use HTTPS.")
        self.base_url = supabase_url.rstrip("/")
        self.anon_key = anon_key
        self.service_role_key = service_role_key
        self._http = _SHARED_HTTP

    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        access_token: str | None = None,
        use_service_role: bool = False,
        params: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        api_key = self.service_role_key if use_service_role else self.anon_key
        if not api_key:
            raise AuthClientError("Required Supabase credential is not configured.")
        headers = {
            "apikey": api_key,
            "Accept": "application/json",
        }
        if access_token:
            headers["Authorization"] = f"Bearer {access_token}"
        elif use_service_role:
            headers["Authorization"] = f"Bearer {api_key}"
        if payload is not None:
            headers["Content-Type"] = "application/json"

        url = f"{self.base_url}/auth/v1/{path.lstrip('/')}"
        try:
            response = self._http.request(
                method=method,
                url=url,
                headers=headers,
                json=payload,
                params=params,
                timeout=15,
            )
        except requests.RequestException as exc:
            _LOGGER.warning("Supabase network error on %s: %s", path, sanitize_log_text(exc))
            raise AuthClientError(
                "Could not reach authentication service. Check internet access and SUPABASE_URL."
            ) from exc

        parsed: dict[str, Any] | None = None
        if response.content:
            try:
                candidate = response.json()
                if isinstance(candidate, dict):
                    parsed = candidate
            except ValueError:
                parsed = None

        if response.status_code >= 400:
            _LOGGER.warning("Supabase auth error HTTP %s on %s", response.status_code, path)
            raise AuthClientError(_safe_supabase_error(response.status_code, parsed))

        return parsed or {}

    def sign_up(self, email: str, password: str, display_name: str, redirect_to: str | None = None) -> dict[str, Any]:
        params = {"redirect_to": redirect_to} if redirect_to else None
        data = self._request(
            "POST",
            "signup",
            payload={"email": email, "password": password, "data": {"display_name": display_name}},
            params=params,
        )
        user = data.get("user") if isinstance(data.get("user"), dict) else data
        return {
            "user": user if isinstance(user, dict) else {},
            "access_token": data.get("access_token"),
            "refresh_token": data.get("refresh_token"),
            "needs_email_confirmation": not bool(data.get("access_token")),
        }

    def sign_in_with_password(self, email: str, password: str) -> dict[str, Any]:
        data = self._request(
            "POST",
            "token",
            params={"grant_type": "password"},
            payload={"email": email, "password": password},
        )
        access_token = data.get("access_token")
        if not access_token:
            raise AuthClientError("Authentication response was missing an access token.")
        verified_user = self.verify_access_token(str(access_token))
        return {
            "access_token": str(access_token),
            "refresh_token": data.get("refresh_token"),
            "user": verified_user,
        }

    def verify_access_token(self, access_token: str) -> dict[str, Any]:
        if not access_token:
            raise AuthClientError("Missing authentication token.")
        user = self._request("GET", "user", access_token=access_token)
        if not user.get("id"):
            raise AuthClientError("Verified user identity is missing subject ID.")
        return user

    def send_password_recovery(self, email: str, redirect_to: str | None = None) -> None:
        params = {"redirect_to": redirect_to} if redirect_to else None
        self._request("POST", "recover", payload={"email": email}, params=params)

    def verify_recovery_token(self, token_hash: str) -> dict[str, Any]:
        if not token_hash or not token_hash.strip():
            raise AuthClientError("Missing password recovery token.")
        data = self._request(
            "POST",
            "verify",
            payload={"token_hash": token_hash.strip(), "type": "recovery"},
        )
        access_token = data.get("access_token")
        if not access_token:
            raise AuthClientError("Password recovery link is invalid or expired.")
        verified_user = self.verify_access_token(str(access_token))
        return {"access_token": str(access_token), "user": verified_user}

    def update_password(self, access_token: str, new_password: str) -> None:
        self._request(
            "PUT",
            "user",
            payload={"password": new_password},
            access_token=access_token,
        )

    def sign_out(self, access_token: str) -> None:
        if not access_token:
            return
        try:
            self._request("POST", "logout", access_token=access_token)
        except AuthClientError:
            pass

    def build_google_authorize_url(self, redirect_to: str, code_challenge: str) -> str:
        query = urlencode(
            {
                "provider": "google",
                "redirect_to": redirect_to,
                "code_challenge": code_challenge,
                "code_challenge_method": "s256",
            }
        )
        return f"{self.base_url}/auth/v1/authorize?{query}"

    def exchange_pkce_code(self, auth_code: str, code_verifier: str) -> dict[str, Any]:
        data = self._request(
            "POST",
            "token",
            params={"grant_type": "pkce"},
            payload={"auth_code": auth_code, "code_verifier": code_verifier},
        )
        access_token = data.get("access_token")
        if not access_token:
            raise AuthClientError("OAuth login did not return a valid session token.")
        verified_user = self.verify_access_token(str(access_token))
        return {
            "access_token": str(access_token),
            "refresh_token": data.get("refresh_token"),
            "user": verified_user,
        }

    def delete_user(self, supabase_user_id: str) -> bool:
        if not self.service_role_key:
            return False
        self._request(
            "DELETE",
            f"admin/users/{supabase_user_id}",
            use_service_role=True,
        )
        return True
