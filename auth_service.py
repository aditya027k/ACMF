"""Authentication, role-based access validation, and college security service."""

from __future__ import annotations

import uuid
from typing import Any

from auth_client import AuthClientError, AuthConfig, SupabaseAuthClient, load_auth_config
from database import Database
from security import (
    generate_pkce_pair,
    generate_token,
    get_logger,
    hash_password,
    hash_token,
    sign_value,
    validate_display_name,
    validate_email,
    validate_invite_code,
    validate_password,
    verify_password,
    verify_signed_value,
)


_LOGGER = get_logger("acmf.auth_service")

_LOGIN_MAX_ATTEMPTS = 5
_LOGIN_WINDOW_SECONDS = 900
_REGISTER_MAX_ATTEMPTS = 5
_REGISTER_WINDOW_SECONDS = 900
_DEFAULT_SESSION_TTL_HOURS = 4
_REMEMBER_ME_TTL_HOURS = 168


class AuthServiceError(Exception):
    """User-safe authentication or authorization error."""


class AccountSuspendedError(AuthServiceError):
    """Raised when a suspended or rejected account attempts to authenticate."""


class AuthService:
    """Coordinate Supabase/local auth, provider-subject mapping, role enforcement, and MySQL sessions."""

    def __init__(self, database: Database, config: AuthConfig | None = None) -> None:
        self.db = database
        self.config = config or load_auth_config()
        self._supabase: SupabaseAuthClient | None = None
        if self.config.effective_provider == "supabase" and self.config.supabase_configured:
            self._supabase = SupabaseAuthClient(
                self.config.supabase_url,
                self.config.supabase_anon_key,
                self.config.supabase_service_role_key,
            )

    @property
    def provider_mode(self) -> str:
        return self.config.effective_provider

    def _require_supabase(self) -> SupabaseAuthClient:
        if not self._supabase:
            raise AuthServiceError(
                "Supabase Auth is selected, but SUPABASE_URL or SUPABASE_ANON_KEY is missing."
            )
        return self._supabase

    def _check_domain_allowed(self, email: str) -> None:
        if not self.config.allowed_email_domains:
            return
        domain = email.rsplit("@", 1)[-1].lower()
        if domain not in self.config.allowed_email_domains:
            allowed = ", ".join(self.config.allowed_email_domains)
            raise AuthServiceError(
                f"Registration is restricted to approved college domains ({allowed})."
            )

    def _enforce_rate_limit(
        self, scope: str, actor: str, max_attempts: int, window_seconds: int
    ) -> None:
        actor_key = hash_token(f"{scope}:{actor.lower()}")
        recent = self.db.count_recent_attempts(scope, actor_key, window_seconds)
        if recent >= max_attempts:
            self.db.log_audit_event(None, f"rate_limit_{scope}", "blocked", "Too many attempts")
            raise AuthServiceError(
                "Too many attempts in a short period. Please wait 15 minutes and try again."
            )
        self.db.record_rate_limit_attempt(scope, actor_key)

    def _determine_student_registration_access(
        self,
        email: str,
        invite_code: str | None,
    ) -> tuple[str, str]:
        """Determine initial (role, approval_status) for public student registration."""
        clean_invite = invite_code.strip() if invite_code else ""
        if clean_invite:
            try:
                validated_code = validate_invite_code(clean_invite)
            except ValueError as exc:
                raise AuthServiceError(str(exc)) from exc
            invite = self.db.consume_invite(hash_token(validated_code), email)
            if not invite:
                raise AuthServiceError(
                    "The invitation code is invalid, expired, revoked, or restricted to another email."
                )
            if str(invite["assigned_role"]) != "student":
                raise AuthServiceError(
                    "Administrator accounts cannot be created via public student registration."
                )
            return "student", "approved"

        if self.config.access_mode == "invite_only":
            raise AuthServiceError(
                "Student registration requires a valid college invitation code."
            )

        return "student", "pending"

    def _validate_login_role(
        self, user_id: int, actual_role: str, selected_role: str | None
    ) -> None:
        """Verify server-side role matches the login role policy without trusting browser input."""
        if selected_role is None:
            return
        normalized = selected_role.strip().lower()
        if normalized not in {"student", "admin"}:
            raise AuthServiceError("Invalid login role selection.")

        if normalized == "admin" and actual_role != "admin":
            self.db.log_audit_event(
                user_id,
                "login_role_mismatch",
                "denied",
                "Non-admin account attempted Admin login",
            )
            raise AuthServiceError(
                "Access denied: Administrator privileges are required for Admin sign-in."
            )

        if normalized == "student" and actual_role == "admin":
            if self.config.admin_student_login_policy == "reject":
                self.db.log_audit_event(
                    user_id,
                    "login_role_mismatch",
                    "denied",
                    "Admin account selected Student tab under reject policy",
                )
                raise AuthServiceError(
                    "This account has Administrator privileges. Please sign in using the Admin tab."
                )

    def _issue_session(
        self, user_id: int, auth_provider: str, remember_me: bool = False
    ) -> str:
        raw_token = generate_token(32)
        ttl_hours = _REMEMBER_ME_TTL_HOURS if remember_me else _DEFAULT_SESSION_TTL_HOURS
        self.db.create_auth_session(
            user_id, hash_token(raw_token), auth_provider, ttl_hours=ttl_hours
        )
        return raw_token

    def register(
        self,
        email: str,
        password: str,
        display_name: str,
        invite_code: str | None = None,
        confirm_password: str | None = None,
    ) -> dict[str, Any]:
        """Register a new Student account (no public admin registration)."""
        clean_email = validate_email(email)
        validate_password(password)
        if confirm_password is not None and password != confirm_password:
            raise AuthServiceError("Passwords do not match.")
        clean_name = validate_display_name(display_name)
        self._check_domain_allowed(clean_email)
        self._enforce_rate_limit(
            "register", clean_email, _REGISTER_MAX_ATTEMPTS, _REGISTER_WINDOW_SECONDS
        )

        if self.provider_mode == "supabase":
            client = self._require_supabase()
            if self.config.access_mode == "invite_only" and not (invite_code and invite_code.strip()):
                raise AuthServiceError("Student registration requires a valid college invitation code.")
            try:
                signup = client.sign_up(
                    clean_email,
                    password,
                    clean_name,
                    redirect_to=self.config.redirect_url,
                )
            except AuthClientError as exc:
                self.db.log_audit_event(None, "register_supabase", "failure", str(exc))
                raise AuthServiceError(str(exc)) from exc

            remote_user = signup["user"]
            subject_id = str(remote_user.get("id") or "")
            if not subject_id:
                raise AuthServiceError("Authentication provider did not return a user subject ID.")

            existing = self.db.get_identity_by_subject("supabase", subject_id)
            if existing:
                raise AuthServiceError("An account for this identity already exists. Please sign in.")

            email_verified = bool(remote_user.get("email_confirmed_at"))
            role, approval_status = self._determine_student_registration_access(
                clean_email, invite_code
            )
            user_id = self.db.create_identity_user(
                provider="supabase",
                provider_subject_id=subject_id,
                email=clean_email,
                display_name=clean_name,
                role=role,
                approval_status=approval_status,
                email_verified=email_verified,
            )
            self.db.log_audit_event(user_id, "register_supabase", "success", f"role={role}, status={approval_status}")

            session_token = None
            if not signup["needs_email_confirmation"]:
                session_token = self._issue_session(user_id, "supabase", remember_me=False)
            return {
                "user_id": user_id,
                "role": role,
                "approval_status": approval_status,
                "needs_email_confirmation": signup["needs_email_confirmation"],
                "session_token": session_token,
                "supabase_access_token": signup.get("access_token"),
            }

        # Local scrypt authentication mode
        if self.db.get_local_auth_record(clean_email):
            raise AuthServiceError("An account with this email already exists.")

        role, approval_status = self._determine_student_registration_access(
            clean_email, invite_code
        )
        subject_id = str(uuid.uuid4())
        user_id = self.db.create_identity_user(
            provider="local",
            provider_subject_id=subject_id,
            email=clean_email,
            display_name=clean_name,
            role=role,
            approval_status=approval_status,
            email_verified=False,
        )
        self.db.set_local_password(user_id, hash_password(password))
        self.db.log_audit_event(user_id, "register_local", "success", f"role={role}, status={approval_status}")
        session_token = self._issue_session(user_id, "local", remember_me=False)
        return {
            "user_id": user_id,
            "role": role,
            "approval_status": approval_status,
            "needs_email_confirmation": False,
            "session_token": session_token,
            "supabase_access_token": None,
        }

    def login_with_password(
        self,
        email: str,
        password: str,
        selected_role: str | None = None,
        remember_me: bool = False,
    ) -> dict[str, Any]:
        clean_email = validate_email(email)
        if not password:
            raise AuthServiceError("Password is required.")
        self._enforce_rate_limit("login", clean_email, _LOGIN_MAX_ATTEMPTS, _LOGIN_WINDOW_SECONDS)

        if self.provider_mode == "supabase":
            client = self._require_supabase()
            try:
                auth_data = client.sign_in_with_password(clean_email, password)
            except AuthClientError as exc:
                self.db.log_audit_event(None, "login_supabase", "failure", str(exc))
                raise AuthServiceError(str(exc)) from exc

            remote_user = auth_data["user"]
            subject_id = str(remote_user["id"])
            verified_email = str(remote_user.get("email") or clean_email).lower()
            email_verified = bool(remote_user.get("email_confirmed_at"))
            user_meta = remote_user.get("user_metadata") or {}
            display_name = str(
                user_meta.get("display_name")
                or user_meta.get("full_name")
                or verified_email.split("@")[0]
            )[:80]

            identity = self.db.get_identity_by_subject("supabase", subject_id)
            if identity:
                user_id = int(identity["user_id"])
                actual_role = str(identity["role"])
                approval_status = str(identity["approval_status"])
                self.db.touch_identity_login("supabase", subject_id, verified_email, email_verified)
            else:
                self._check_domain_allowed(verified_email)
                actual_role = (
                    "admin"
                    if (email_verified and verified_email in self.config.admin_emails)
                    else "student"
                )
                approval_status = "approved" if actual_role == "admin" else "pending"
                user_id = self.db.create_identity_user(
                    provider="supabase",
                    provider_subject_id=subject_id,
                    email=verified_email,
                    display_name=display_name,
                    role=actual_role,
                    approval_status=approval_status,
                    email_verified=email_verified,
                )

            if approval_status == "suspended":
                self.db.log_audit_event(user_id, "login_supabase", "denied", "Account suspended")
                raise AccountSuspendedError(
                    "Access denied: This account has been suspended or rejected by an administrator."
                )

            self._validate_login_role(user_id, actual_role, selected_role)

            session_token = self._issue_session(user_id, "supabase", remember_me=remember_me)
            self.db.log_audit_event(
                user_id,
                "login_supabase",
                "success",
                f"role={actual_role}, status={approval_status}",
            )
            return {
                "user_id": user_id,
                "role": actual_role,
                "approval_status": approval_status,
                "remember_me": remember_me,
                "session_token": session_token,
                "supabase_access_token": auth_data["access_token"],
            }

        # Local scrypt authentication mode
        record = self.db.get_local_auth_record(clean_email)
        if not record or not verify_password(password, str(record["password_hash"])):
            self.db.log_audit_event(None, "login_local", "failure", "Invalid credentials")
            raise AuthServiceError("Invalid email or password.")

        user_id = int(record["user_id"])
        actual_role = str(record["role"])
        approval_status = str(record["approval_status"])
        if approval_status == "suspended":
            self.db.log_audit_event(user_id, "login_local", "denied", "Account suspended")
            raise AccountSuspendedError(
                "Access denied: This account has been suspended or rejected by an administrator."
            )

        self._validate_login_role(user_id, actual_role, selected_role)

        self.db.touch_identity_login("local", str(record["provider_subject_id"]), clean_email, False)
        session_token = self._issue_session(user_id, "local", remember_me=remember_me)
        self.db.log_audit_event(
            user_id, "login_local", "success", f"role={actual_role}, status={approval_status}"
        )
        return {
            "user_id": user_id,
            "role": actual_role,
            "approval_status": approval_status,
            "remember_me": remember_me,
            "session_token": session_token,
            "supabase_access_token": None,
        }

    def start_google_oauth(self) -> dict[str, str]:
        """Generate a single-use PKCE flow and Google authorize URL via Supabase."""
        if not self.config.google_ready:
            raise AuthServiceError("Google Sign-In is not enabled or Supabase is not configured.")
        client = self._require_supabase()
        verifier, challenge = generate_pkce_pair()
        flow_id = generate_token(24)
        self.db.store_pkce_flow(hash_token(flow_id), verifier, ttl_seconds=300)
        authorize_url = client.build_google_authorize_url(self.config.redirect_url, challenge)
        return {
            "authorize_url": authorize_url,
            "signed_flow_cookie": sign_value(flow_id),
            "flow_id": flow_id,
        }

    def complete_google_oauth(
        self,
        auth_code: str,
        signed_flow_cookie: str | None = None,
        fallback_flow_id: str | None = None,
        invite_code: str | None = None,
        selected_role: str | None = None,
        remember_me: bool = False,
    ) -> dict[str, Any]:
        """Validate PKCE verifier, exchange code with Supabase, and map provider subject ID."""
        if not auth_code or not auth_code.strip():
            raise AuthServiceError("Missing OAuth authorization code.")
        client = self._require_supabase()

        flow_id: str | None = None
        if signed_flow_cookie:
            flow_id = verify_signed_value(signed_flow_cookie)
        if not flow_id and fallback_flow_id:
            flow_id = fallback_flow_id
        if not flow_id:
            raise AuthServiceError(
                "OAuth security state expired or could not be verified. Please try signing in again."
            )

        code_verifier = self.db.consume_pkce_flow(hash_token(flow_id))
        if not code_verifier:
            raise AuthServiceError("OAuth login state was already used or expired. Please retry.")

        try:
            auth_data = client.exchange_pkce_code(auth_code.strip(), code_verifier)
        except AuthClientError as exc:
            self.db.log_audit_event(None, "login_google", "failure", str(exc))
            raise AuthServiceError(str(exc)) from exc

        remote_user = auth_data["user"]
        subject_id = str(remote_user["id"])
        verified_email = str(remote_user.get("email") or "").lower()
        if not verified_email:
            raise AuthServiceError("Google identity did not provide a verified email.")
        email_verified = bool(remote_user.get("email_confirmed_at")) or bool(
            remote_user.get("identities")
        )
        user_meta = remote_user.get("user_metadata") or {}
        display_name = str(
            user_meta.get("full_name")
            or user_meta.get("name")
            or verified_email.split("@")[0]
        )[:80]

        identity = self.db.get_identity_by_subject("supabase", subject_id)
        if identity:
            user_id = int(identity["user_id"])
            actual_role = str(identity["role"])
            approval_status = str(identity["approval_status"])
            self.db.touch_identity_login("supabase", subject_id, verified_email, email_verified)
        else:
            self._check_domain_allowed(verified_email)
            if invite_code and invite_code.strip():
                actual_role, approval_status = self._determine_student_registration_access(
                    verified_email, invite_code
                )
            elif email_verified and verified_email in self.config.admin_emails:
                actual_role, approval_status = "admin", "approved"
            else:
                actual_role, approval_status = "student", "pending"

            user_id = self.db.create_identity_user(
                provider="supabase",
                provider_subject_id=subject_id,
                email=verified_email,
                display_name=display_name,
                role=actual_role,
                approval_status=approval_status,
                email_verified=email_verified,
            )

        if approval_status == "suspended":
            self.db.log_audit_event(user_id, "login_google", "denied", "Account suspended")
            raise AccountSuspendedError(
                "Access denied: This account has been suspended or rejected by an administrator."
            )

        self._validate_login_role(user_id, actual_role, selected_role)

        session_token = self._issue_session(user_id, "google", remember_me=remember_me)
        self.db.log_audit_event(
            user_id, "login_google", "success", f"role={actual_role}, status={approval_status}"
        )
        return {
            "user_id": user_id,
            "role": actual_role,
            "approval_status": approval_status,
            "remember_me": remember_me,
            "session_token": session_token,
            "supabase_access_token": auth_data["access_token"],
        }

    def redeem_invite_for_pending_user(self, user_id: int, email: str, invite_code: str) -> str:
        validated = validate_invite_code(invite_code)
        invite = self.db.consume_invite(hash_token(validated), email)
        if not invite:
            raise AuthServiceError(
                "Invitation code is invalid, expired, revoked, or restricted to another email."
            )
        if str(invite["assigned_role"]) != "student":
            raise AuthServiceError(
                "Administrator invitations cannot be redeemed from a student account."
            )
        self.db.update_user_access(
            user_id,
            approval_status="approved",
            role="student",
        )
        self.db.log_audit_event(user_id, "invite_redeem", "success", "role=student")
        return "student"

    def validate_session(self, raw_token: str | None) -> dict[str, Any] | None:
        """Validate opaque server-side session token against MySQL auth_sessions."""
        if not raw_token:
            return None
        session_row = self.db.validate_auth_session(hash_token(raw_token))
        if not session_row:
            return None
        if session_row.get("approval_status") == "suspended":
            self.db.revoke_auth_session(hash_token(raw_token))
            return None
        return session_row

    def logout(self, raw_token: str | None, supabase_access_token: str | None = None) -> None:
        if raw_token:
            self.db.revoke_auth_session(hash_token(raw_token))
        if supabase_access_token and self._supabase:
            self._supabase.sign_out(supabase_access_token)

    def request_password_recovery(self, email: str) -> dict[str, Any]:
        """Request password recovery without ever revealing whether an email is registered."""
        clean_email = validate_email(email)
        self._enforce_rate_limit("reset", clean_email, _LOGIN_MAX_ATTEMPTS, _LOGIN_WINDOW_SECONDS)
        generic_message = (
            "If an account exists for that email, password recovery instructions have been processed."
        )
        if self.provider_mode == "supabase":
            client = self._require_supabase()
            try:
                client.send_password_recovery(clean_email, redirect_to=self.config.redirect_url)
            except AuthClientError as exc:
                _LOGGER.warning("Supabase recovery request warning: %s", exc)
            return {
                "mode": "supabase",
                "message": generic_message,
            }

        record = self.db.get_local_auth_record(clean_email)
        if record:
            self.db.log_audit_event(
                int(record["user_id"]),
                "password_reset_request",
                "logged",
                "Local recovery requested (admin/CLI token required)",
            )
        return {
            "mode": "local",
            "message": (
                f"{generic_message} In offline local mode, obtain a single-use reset token "
                "from your college administrator and enter it on the Reset Password page."
            ),
        }

    def issue_admin_local_reset_token(
        self, admin_user_id: int | None, target_email: str
    ) -> str:
        """Issue a single-use 30-minute reset token for a local user (admin/CLI only)."""
        clean_email = validate_email(target_email)
        record = self.db.get_local_auth_record(clean_email)
        if not record:
            raise AuthServiceError("No local password account found for that email.")
        raw_token = generate_token(24)
        target_user_id = int(record["user_id"])
        self.db.create_password_reset_token(target_user_id, hash_token(raw_token), ttl_minutes=30)
        self.db.log_audit_event(
            admin_user_id,
            "password_reset_token_issued",
            "success",
            f"target_user_id={target_user_id}",
        )
        return raw_token

    def validate_local_reset_token(self, reset_token: str) -> bool:
        if not reset_token or not reset_token.strip():
            return False
        row = self.db.validate_password_reset_token(hash_token(reset_token.strip()))
        return row is not None

    def reset_local_password_with_token(
        self,
        reset_token: str,
        new_password: str,
        confirm_password: str | None = None,
    ) -> None:
        if confirm_password is not None and new_password != confirm_password:
            raise AuthServiceError("Passwords do not match.")
        validate_password(new_password)
        if not reset_token or not reset_token.strip():
            raise AuthServiceError("Recovery token is required.")
        user_id = self.db.consume_password_reset_token(hash_token(reset_token.strip()))
        if not user_id:
            raise AuthServiceError("Recovery token is invalid or has expired.")
        self.db.set_local_password(user_id, hash_password(new_password))
        self.db.revoke_all_user_sessions(user_id)
        self.db.log_audit_event(user_id, "password_reset_complete", "success", "Local password updated")

    def complete_supabase_password_reset(
        self,
        new_password: str,
        confirm_password: str,
        token_hash: str | None = None,
        access_token: str | None = None,
    ) -> None:
        if new_password != confirm_password:
            raise AuthServiceError("Passwords do not match.")
        validate_password(new_password)
        client = self._require_supabase()
        verified_token = access_token
        remote_user: dict[str, Any] = {}
        try:
            if token_hash:
                verified = client.verify_recovery_token(token_hash)
                verified_token = str(verified["access_token"])
                remote_user = verified["user"]
            elif verified_token:
                remote_user = client.verify_access_token(verified_token)
            else:
                raise AuthServiceError("Recovery token is missing or invalid.")
            client.update_password(verified_token, new_password)
        except AuthClientError as exc:
            raise AuthServiceError(str(exc)) from exc

        subject_id = str(remote_user.get("id") or "")
        if subject_id:
            identity = self.db.get_identity_by_subject("supabase", subject_id)
            if identity:
                uid = int(identity["user_id"])
                self.db.revoke_all_user_sessions(uid)
                self.db.log_audit_event(
                    uid, "password_reset_complete", "success", "Supabase password reset"
                )

    def change_authenticated_password(
        self,
        user_id: int,
        new_password: str,
        current_password: str | None = None,
        supabase_access_token: str | None = None,
    ) -> None:
        validate_password(new_password)
        user = self.db.get_user_by_id(user_id)
        if not user:
            raise AuthServiceError("User not found.")

        if self.provider_mode == "supabase":
            if not supabase_access_token:
                raise AuthServiceError("Please sign in again to change your password.")
            client = self._require_supabase()
            try:
                client.update_password(supabase_access_token, new_password)
            except AuthClientError as exc:
                raise AuthServiceError(str(exc)) from exc
            self.db.log_audit_event(user_id, "password_change", "success", "Supabase password updated")
            return

        record = self.db.get_local_auth_record(str(user["email"]))
        if not record or not current_password or not verify_password(current_password, str(record["password_hash"])):
            raise AuthServiceError("Current password is incorrect.")
        self.db.set_local_password(user_id, hash_password(new_password))
        self.db.log_audit_event(user_id, "password_change", "success", "Local password updated")

    def create_college_invite(
        self,
        admin_user_id: int | None,
        allowed_email: str | None = None,
        assigned_role: str = "student",
        max_uses: int = 1,
        expires_days: int = 7,
    ) -> str:
        clean_email = validate_email(allowed_email) if (allowed_email and allowed_email.strip()) else None
        raw_code = f"ACMF-{generate_token(9).upper().replace('-', '').replace('_', '')[:12]}"
        self.db.create_invite(
            code_hash=hash_token(raw_code),
            code_hint=raw_code[-4:],
            created_by=admin_user_id,
            allowed_email=clean_email,
            assigned_role=assigned_role,
            max_uses=max_uses,
            expires_days=expires_days,
        )
        self.db.log_audit_event(
            admin_user_id, "invite_create", "success", f"role={assigned_role}, max_uses={max_uses}"
        )
        return raw_code

    def delete_account_and_cleanup(self, user_id: int) -> dict[str, Any]:
        identities = self.db.delete_user_account(user_id)
        remote_deleted = False
        if self._supabase and self.config.supabase_service_role_key:
            for ident in identities:
                if ident.get("provider") == "supabase" and ident.get("provider_subject_id"):
                    try:
                        remote_deleted = self._supabase.delete_user(str(ident["provider_subject_id"]))
                    except AuthClientError as exc:
                        _LOGGER.warning("Supabase user delete skipped: %s", exc)
        return {"mysql_deleted": True, "supabase_deleted": remote_deleted}
