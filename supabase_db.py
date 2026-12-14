"""Unified Supabase (PostgreSQL via PostgREST HTTPS) persistence layer for ACMF."""

from __future__ import annotations

import hashlib
import math
import os
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
import requests

from context_manager import normalize_memory_text
from security import (
    get_logger,
    is_placeholder_value,
    sanitize_log_text,
    validate_memory_content,
    validate_session_title,
)


_LOGGER = get_logger("acmf.supabase_db")
_SHARED_REST_HTTP = requests.Session()


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_iso(dt: datetime | None = None) -> str:
    target = dt or _utc_now()
    if target.tzinfo is None:
        target = target.replace(tzinfo=timezone.utc)
    else:
        target = target.astimezone(timezone.utc)
    return target.isoformat()


def _parse_iso(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    if isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)
        except ValueError:
            return None
    return None


class SupabaseDatabase:
    """Server-side Supabase PostgREST database adapter with strict user isolation."""

    backend_name = "supabase"

    def __init__(self, supabase_url: str, service_role_key: str) -> None:
        if not supabase_url or not service_role_key:
            raise ValueError("SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are required for Supabase DB.")
        if not supabase_url.startswith("https://") and not supabase_url.startswith("http://127.0.0.1"):
            raise ValueError("SUPABASE_URL must use HTTPS.")
        self.base_url = supabase_url.rstrip("/")
        self.service_role_key = service_role_key
        self._http = _SHARED_REST_HTTP

    def __repr__(self) -> str:
        return f"SupabaseDatabase(base_url={self.base_url!r})"

    @classmethod
    def from_environment(cls) -> "SupabaseDatabase":
        load_dotenv(Path(__file__).resolve().parent / ".env", override=False)
        raw_url = os.getenv("SUPABASE_URL", "").strip().rstrip("/")
        raw_key = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()
        if is_placeholder_value(raw_url) or is_placeholder_value(raw_key):
            raise ValueError(
                "SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY must be set (non-placeholder) for Supabase DB."
            )
        return cls(supabase_url=raw_url, service_role_key=raw_key)

    def _rest(
        self,
        method: str,
        table: str,
        params: list[tuple[str, str]] | dict[str, str] | None = None,
        payload: dict[str, Any] | list[dict[str, Any]] | None = None,
        prefer: str | None = None,
    ) -> tuple[Any, dict[str, str]]:
        headers = {
            "apikey": self.service_role_key,
            "Authorization": f"Bearer {self.service_role_key}",
            "Accept": "application/json",
        }
        if payload is not None:
            headers["Content-Type"] = "application/json"
        if prefer:
            headers["Prefer"] = prefer

        url = f"{self.base_url}/rest/v1/{table.lstrip('/')}"
        try:
            response = self._http.request(
                method=method,
                url=url,
                headers=headers,
                params=params,
                json=payload,
                timeout=15,
            )
        except requests.RequestException as exc:
            _LOGGER.warning("Supabase REST network error on %s: %s", table, sanitize_log_text(exc))
            raise RuntimeError(
                "Could not reach Supabase database API. Check internet access and SUPABASE_URL."
            ) from exc

        if response.status_code >= 400:
            code = ""
            if response.content:
                try:
                    err_json = response.json()
                    if isinstance(err_json, dict):
                        code = str(err_json.get("code") or "")
                except ValueError:
                    pass
            _LOGGER.warning("Supabase REST error HTTP %s on %s code=%s", response.status_code, table, code)
            if response.status_code == 404 or code == "PGRST205":
                raise RuntimeError(
                    "Supabase database tables are not initialized. "
                    "Run supabase_schema.sql in Supabase Dashboard -> SQL Editor."
                )
            if response.status_code in {401, 403}:
                raise RuntimeError(
                    "Supabase rejected database authentication. Verify SUPABASE_SERVICE_ROLE_KEY."
                )
            raise RuntimeError(f"Supabase database error (HTTP {response.status_code}).")

        data: Any = []
        if response.content:
            try:
                data = response.json()
            except ValueError:
                data = []
        return data, {k.lower(): v for k, v in response.headers.items()}

    def _select(
        self,
        table: str,
        params: list[tuple[str, str]],
        prefer: str | None = None,
    ) -> list[dict[str, Any]]:
        data, _ = self._rest("GET", table, params=params, prefer=prefer)
        return data if isinstance(data, list) else []

    def _insert(
        self,
        table: str,
        payload: dict[str, Any],
        prefer: str = "return=representation",
    ) -> list[dict[str, Any]]:
        data, _ = self._rest("POST", table, payload=payload, prefer=prefer)
        return data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])

    def _update(
        self,
        table: str,
        params: list[tuple[str, str]],
        payload: dict[str, Any],
        prefer: str = "return=representation",
    ) -> list[dict[str, Any]]:
        data, _ = self._rest("PATCH", table, params=params, payload=payload, prefer=prefer)
        return data if isinstance(data, list) else []

    def _delete(
        self,
        table: str,
        params: list[tuple[str, str]],
        prefer: str = "return=representation",
    ) -> list[dict[str, Any]]:
        data, _ = self._rest("DELETE", table, params=params, prefer=prefer)
        return data if isinstance(data, list) else []

    # ---------- Initialization & Lifecycle ----------

    def wait_until_ready(self, max_attempts: int = 4, delay_seconds: float = 1.5) -> None:
        last_error: Exception | None = None
        for attempt in range(max(1, int(max_attempts))):
            try:
                self._select("users", [("select", "user_id"), ("limit", "1")])
                return
            except Exception as exc:
                last_error = exc
                if attempt + 1 < max_attempts:
                    time.sleep(max(0.1, float(delay_seconds)))
        if last_error is not None:
            raise last_error

    def initialize(self) -> None:
        """Verify required Supabase Postgres tables exist."""
        required = (
            "users",
            "chat_sessions",
            "messages",
            "memories",
            "user_identities",
            "auth_sessions",
            "college_invites",
            "oauth_pkce_flows",
            "password_reset_tokens",
            "audit_logs",
            "rate_limit_events",
        )
        for table in required:
            self._select(table, [("select", "*"), ("limit", "1")])

    def apply_migrations(self) -> list[str]:
        self.initialize()
        return ["supabase_schema_verified"]

    def get_migration_status(self) -> list[dict[str, Any]]:
        return [{"version": "supabase_schema.sql", "applied_at": "managed in Supabase SQL Editor"}]

    def prune_expired_security_records(self) -> None:
        try:
            day_ago = _utc_iso(_utc_now() - timedelta(days=1))
            hour_ago = _utc_iso(_utc_now() - timedelta(hours=1))
            month_ago = _utc_iso(_utc_now() - timedelta(days=30))
            self._delete("oauth_pkce_flows", [("expires_at", f"lt.{day_ago}")], prefer="return=minimal")
            self._delete("password_reset_tokens", [("expires_at", f"lt.{day_ago}")], prefer="return=minimal")
            self._delete("rate_limit_events", [("created_at", f"lt.{hour_ago}")], prefer="return=minimal")
            self._delete(
                "auth_sessions",
                [("expires_at", f"lt.{month_ago}"), ("created_at", f"lt.{month_ago}")],
                prefer="return=minimal",
            )
        except Exception:
            pass

    # ---------- Identity & Auth Session Persistence ----------

    def get_user_by_id(self, user_id: int) -> dict[str, Any] | None:
        rows = self._select(
            "users",
            [
                ("user_id", f"eq.{int(user_id)}"),
                ("select", "user_id,username,email,display_name,role,approval_status,created_at"),
                ("limit", "1"),
            ],
        )
        return rows[0] if rows else None

    def get_identity_by_subject(
        self, provider: str, provider_subject_id: str
    ) -> dict[str, Any] | None:
        rows = self._select(
            "user_identities",
            [
                ("provider", f"eq.{provider}"),
                ("provider_subject_id", f"eq.{provider_subject_id}"),
                (
                    "select",
                    "identity_id,user_id,provider,provider_subject_id,provider_email,email_verified,"
                    "users(username,email,display_name,role,approval_status)",
                ),
                ("limit", "1"),
            ],
        )
        if not rows:
            return None
        row = dict(rows[0])
        user_obj = row.pop("users", None) or {}
        if isinstance(user_obj, dict):
            row.update(user_obj)
        return row

    def create_identity_user(
        self,
        provider: str,
        provider_subject_id: str,
        email: str,
        display_name: str,
        role: str = "student",
        approval_status: str = "pending",
        email_verified: bool = False,
    ) -> int:
        if role not in {"student", "admin"}:
            raise ValueError("Unsupported role.")
        if approval_status not in {"pending", "approved", "suspended"}:
            raise ValueError("Unsupported approval status.")

        suffix = hashlib.sha256(f"{provider}:{provider_subject_id}".encode("utf-8")).hexdigest()[:10]
        base = re.sub(r"[^A-Za-z0-9_]", "_", email.split("@")[0])[:40].strip("_") or "user"
        unique_username = f"{base}_{suffix}"[:80]

        created_users = self._insert(
            "users",
            {
                "username": unique_username,
                "email": email,
                "display_name": display_name,
                "role": role,
                "approval_status": approval_status,
            },
        )
        if not created_users:
            raise RuntimeError("Failed to create user record in Supabase.")
        user_id = int(created_users[0]["user_id"])
        try:
            self._insert(
                "user_identities",
                {
                    "user_id": user_id,
                    "provider": provider,
                    "provider_subject_id": provider_subject_id,
                    "provider_email": email,
                    "email_verified": bool(email_verified),
                    "last_login_at": _utc_iso(),
                },
                prefer="return=minimal",
            )
        except Exception:
            try:
                self._delete("users", [("user_id", f"eq.{user_id}")], prefer="return=minimal")
            except Exception:
                pass
            raise
        return user_id

    def touch_identity_login(
        self,
        provider: str,
        provider_subject_id: str,
        email: str,
        email_verified: bool,
    ) -> None:
        self._update(
            "user_identities",
            [
                ("provider", f"eq.{provider}"),
                ("provider_subject_id", f"eq.{provider_subject_id}"),
            ],
            {
                "provider_email": email,
                "email_verified": bool(email_verified),
                "last_login_at": _utc_iso(),
            },
            prefer="return=minimal",
        )

    def set_local_password(self, user_id: int, password_hash: str) -> None:
        self._rest(
            "POST",
            "local_credentials",
            params=[("on_conflict", "user_id")],
            payload={
                "user_id": int(user_id),
                "password_hash": password_hash,
                "updated_at": _utc_iso(),
            },
            prefer="resolution=merge-duplicates,return=minimal",
        )

    def get_local_auth_record(self, email: str) -> dict[str, Any] | None:
        identities = self._select(
            "user_identities",
            [
                ("provider", "eq.local"),
                ("provider_email", f"eq.{email}"),
                (
                    "select",
                    "user_id,provider_subject_id,users(username,email,display_name,role,approval_status)",
                ),
                ("limit", "1"),
            ],
        )
        if not identities:
            return None
        ident = dict(identities[0])
        user_obj = ident.pop("users", None) or {}
        if isinstance(user_obj, dict):
            ident.update(user_obj)
        creds = self._select(
            "local_credentials",
            [("user_id", f"eq.{ident['user_id']}"), ("select", "password_hash"), ("limit", "1")],
        )
        if not creds:
            return None
        ident["password_hash"] = creds[0]["password_hash"]
        return ident

    def create_auth_session(
        self,
        user_id: int,
        token_hash: str,
        auth_provider: str,
        ttl_hours: int = 12,
    ) -> int:
        expires_at = _utc_iso(_utc_now() + timedelta(hours=max(1, int(ttl_hours))))
        rows = self._insert(
            "auth_sessions",
            {
                "user_id": int(user_id),
                "token_hash": token_hash,
                "auth_provider": auth_provider[:32],
                "expires_at": expires_at,
                "last_seen_at": _utc_iso(),
            },
        )
        return int(rows[0]["auth_session_id"]) if rows else 0

    def validate_auth_session(self, token_hash: str) -> dict[str, Any] | None:
        now = _utc_now()
        rows = self._select(
            "auth_sessions",
            [
                ("token_hash", f"eq.{token_hash}"),
                ("revoked_at", "is.null"),
                ("expires_at", f"gt.{_utc_iso(now)}"),
                (
                    "select",
                    "auth_session_id,user_id,auth_provider,expires_at,last_seen_at,"
                    "users(username,email,display_name,role,approval_status)",
                ),
                ("limit", "1"),
            ],
        )
        if not rows:
            return None
        row = dict(rows[0])
        user_obj = row.pop("users", None) or {}
        if isinstance(user_obj, dict):
            row.update(user_obj)
        last_seen = _parse_iso(row.get("last_seen_at"))
        if last_seen is None or (now - last_seen).total_seconds() >= 300:
            self._update(
                "auth_sessions",
                [("auth_session_id", f"eq.{row['auth_session_id']}")],
                {"last_seen_at": _utc_iso(now)},
                prefer="return=minimal",
            )
        return row

    def revoke_auth_session(self, token_hash: str) -> None:
        self._update(
            "auth_sessions",
            [("token_hash", f"eq.{token_hash}"), ("revoked_at", "is.null")],
            {"revoked_at": _utc_iso()},
            prefer="return=minimal",
        )

    def revoke_all_user_sessions(self, user_id: int) -> None:
        self._update(
            "auth_sessions",
            [("user_id", f"eq.{int(user_id)}"), ("revoked_at", "is.null")],
            {"revoked_at": _utc_iso()},
            prefer="return=minimal",
        )

    def count_active_sessions(self, user_id: int) -> int:
        rows = self._select(
            "auth_sessions",
            [
                ("user_id", f"eq.{int(user_id)}"),
                ("revoked_at", "is.null"),
                ("expires_at", f"gt.{_utc_iso()}"),
                ("select", "auth_session_id"),
            ],
        )
        return len(rows)

    def store_pkce_flow(self, flow_hash: str, code_verifier: str, ttl_seconds: int = 300) -> None:
        expires_at = _utc_iso(_utc_now() + timedelta(seconds=max(30, int(ttl_seconds))))
        self._rest(
            "POST",
            "oauth_pkce_flows",
            params=[("on_conflict", "flow_id")],
            payload={
                "flow_id": flow_hash,
                "code_verifier": code_verifier,
                "expires_at": expires_at,
                "consumed_at": None,
            },
            prefer="resolution=merge-duplicates,return=minimal",
        )

    def consume_pkce_flow(self, flow_hash: str) -> str | None:
        now_iso = _utc_iso()
        updated = self._update(
            "oauth_pkce_flows",
            [
                ("flow_id", f"eq.{flow_hash}"),
                ("consumed_at", "is.null"),
                ("expires_at", f"gt.{now_iso}"),
            ],
            {"consumed_at": now_iso},
        )
        return str(updated[0]["code_verifier"]) if updated else None

    def create_password_reset_token(
        self, user_id: int, token_hash: str, ttl_minutes: int = 30
    ) -> None:
        expires_at = _utc_iso(_utc_now() + timedelta(minutes=max(5, int(ttl_minutes))))
        self._insert(
            "password_reset_tokens",
            {
                "user_id": int(user_id),
                "token_hash": token_hash,
                "expires_at": expires_at,
            },
            prefer="return=minimal",
        )

    def validate_password_reset_token(self, token_hash: str) -> dict[str, Any] | None:
        rows = self._select(
            "password_reset_tokens",
            [
                ("token_hash", f"eq.{token_hash}"),
                ("used_at", "is.null"),
                ("expires_at", f"gt.{_utc_iso()}"),
                ("select", "reset_id,user_id,expires_at"),
                ("limit", "1"),
            ],
        )
        return rows[0] if rows else None

    def consume_password_reset_token(self, token_hash: str) -> int | None:
        now_iso = _utc_iso()
        updated = self._update(
            "password_reset_tokens",
            [
                ("token_hash", f"eq.{token_hash}"),
                ("used_at", "is.null"),
                ("expires_at", f"gt.{now_iso}"),
            ],
            {"used_at": now_iso},
        )
        return int(updated[0]["user_id"]) if updated else None

    # ---------- College Invites & Admin Governance ----------

    def create_invite(
        self,
        code_hash: str,
        code_hint: str,
        created_by: int | None = None,
        allowed_email: str | None = None,
        assigned_role: str = "student",
        max_uses: int = 1,
        expires_days: int = 7,
    ) -> int:
        if assigned_role not in {"student", "admin"}:
            raise ValueError("Invalid role.")
        expires_at = _utc_iso(_utc_now() + timedelta(days=max(1, int(expires_days))))
        rows = self._insert(
            "college_invites",
            {
                "code_hash": code_hash,
                "code_hint": code_hint[:16],
                "allowed_email": allowed_email.lower().strip() if allowed_email else None,
                "assigned_role": assigned_role,
                "max_uses": max(1, int(max_uses)),
                "uses_count": 0,
                "created_by": created_by,
                "expires_at": expires_at,
            },
        )
        return int(rows[0]["invite_id"]) if rows else 0

    def consume_invite(self, code_hash: str, email: str) -> dict[str, Any] | None:
        clean_email = email.strip().lower()
        now = _utc_now()
        rows = self._select(
            "college_invites",
            [
                ("code_hash", f"eq.{code_hash}"),
                ("revoked_at", "is.null"),
                ("select", "invite_id,allowed_email,assigned_role,max_uses,uses_count,expires_at"),
                ("limit", "1"),
            ],
        )
        if not rows:
            return None
        row = rows[0]
        exp = _parse_iso(row.get("expires_at"))
        if exp and exp <= now:
            return None
        if int(row["uses_count"]) >= int(row["max_uses"]):
            return None
        if row.get("allowed_email") and str(row["allowed_email"]).lower() != clean_email:
            return None

        old_count = int(row["uses_count"])
        updated = self._update(
            "college_invites",
            [
                ("invite_id", f"eq.{row['invite_id']}"),
                ("uses_count", f"eq.{old_count}"),
                ("revoked_at", "is.null"),
            ],
            {"uses_count": old_count + 1},
        )
        return updated[0] if updated else None

    def list_invites(self) -> list[dict[str, Any]]:
        return self._select(
            "college_invites",
            [
                (
                    "select",
                    "invite_id,code_hint,allowed_email,assigned_role,max_uses,"
                    "uses_count,expires_at,revoked_at,created_at",
                ),
                ("order", "created_at.desc"),
                ("limit", "100"),
            ],
        )

    def revoke_invite(self, invite_id: int) -> bool:
        updated = self._update(
            "college_invites",
            [("invite_id", f"eq.{int(invite_id)}"), ("revoked_at", "is.null")],
            {"revoked_at": _utc_iso()},
        )
        return bool(updated)

    def list_users(self) -> list[dict[str, Any]]:
        users = self._select(
            "users",
            [
                (
                    "select",
                    "user_id,username,email,display_name,role,approval_status,created_at,"
                    "user_identities(provider)",
                ),
                ("order", "created_at.desc"),
            ],
        )
        result: list[dict[str, Any]] = []
        for u in users:
            row = dict(u)
            idents = row.pop("user_identities", None) or []
            row["provider"] = idents[0].get("provider") if idents and isinstance(idents, list) else None
            result.append(row)
        return result

    def update_user_access(
        self,
        target_user_id: int,
        approval_status: str,
        role: str | None = None,
    ) -> bool:
        if approval_status not in {"pending", "approved", "suspended"}:
            raise ValueError("Unsupported approval status.")
        if role is not None and role not in {"student", "admin"}:
            raise ValueError("Unsupported role.")
        payload: dict[str, Any] = {
            "approval_status": approval_status,
            "updated_at": _utc_iso(),
        }
        if role is not None:
            payload["role"] = role
        updated = self._update(
            "users",
            [("user_id", f"eq.{int(target_user_id)}"), ("approval_status", "neq.legacy")],
            payload,
        )
        if approval_status == "suspended":
            self.revoke_all_user_sessions(target_user_id)
        return bool(updated)

    def list_legacy_users(self) -> list[dict[str, Any]]:
        rows = self._select(
            "users",
            [
                ("approval_status", "eq.legacy"),
                ("select", "user_id,username,created_at,user_identities(identity_id)"),
                ("order", "user_id.asc"),
            ],
        )
        legacy: list[dict[str, Any]] = []
        for row in rows:
            if row.get("user_identities"):
                continue
            uid = int(row["user_id"])
            sessions = self.list_sessions(uid)
            memories = self.get_memories(uid)
            legacy.append(
                {
                    "user_id": uid,
                    "username": row["username"],
                    "created_at": row["created_at"],
                    "session_count": len(sessions),
                    "memory_count": len(memories),
                }
            )
        return legacy

    def claim_legacy_user_data(
        self, legacy_user_id: int, target_user_id: int, admin_user_id: int | None = None
    ) -> dict[str, int]:
        if legacy_user_id == target_user_id:
            raise ValueError("Legacy source and target user must differ.")
        legacy_rows = self._select(
            "users",
            [
                ("user_id", f"eq.{int(legacy_user_id)}"),
                ("approval_status", "eq.legacy"),
                ("select", "user_id,user_identities(identity_id)"),
                ("limit", "1"),
            ],
        )
        if not legacy_rows or legacy_rows[0].get("user_identities"):
            raise ValueError("Legacy unowned account not found.")

        target_rows = self._select(
            "users",
            [
                ("user_id", f"eq.{int(target_user_id)}"),
                ("approval_status", "neq.legacy"),
                ("select", "user_id"),
                ("limit", "1"),
            ],
        )
        if not target_rows:
            raise ValueError("Verified target user not found.")

        moved_sessions = self._update(
            "chat_sessions",
            [("user_id", f"eq.{int(legacy_user_id)}")],
            {"user_id": int(target_user_id)},
        )

        legacy_memories = self._select(
            "memories",
            [
                ("user_id", f"eq.{int(legacy_user_id)}"),
                ("select", "memory_id,memory_key,content,frequency,usefulness,last_used,created_at"),
            ],
        )
        existing_keys = {
            m["memory_key"]
            for m in self._select(
                "memories",
                [("user_id", f"eq.{int(target_user_id)}"), ("select", "memory_key")],
            )
        }
        moved_memories_count = 0
        for mem in legacy_memories:
            if mem["memory_key"] not in existing_keys:
                self._insert(
                    "memories",
                    {
                        "user_id": int(target_user_id),
                        "memory_key": mem["memory_key"],
                        "content": mem["content"],
                        "frequency": mem["frequency"],
                        "usefulness": mem["usefulness"],
                        "last_used": mem["last_used"],
                        "created_at": mem["created_at"],
                    },
                    prefer="return=minimal",
                )
                moved_memories_count += 1
        self._delete("memories", [("user_id", f"eq.{int(legacy_user_id)}")], prefer="return=minimal")
        self.log_audit_event(
            admin_user_id,
            "legacy_claim",
            "success",
            f"Transferred legacy user_id={legacy_user_id} to user_id={target_user_id}",
        )
        return {"sessions": len(moved_sessions), "memories": moved_memories_count}

    # ---------- Chat, Message & Memory Operations (Strictly User-Scoped) ----------

    def create_session(self, user_id: int, title: str) -> int:
        clean_title = validate_session_title(title)
        rows = self._insert(
            "chat_sessions",
            {"user_id": int(user_id), "title": clean_title},
        )
        return int(rows[0]["session_id"])

    def list_sessions(self, user_id: int) -> list[dict[str, Any]]:
        return self._select(
            "chat_sessions",
            [
                ("user_id", f"eq.{int(user_id)}"),
                ("select", "session_id,title,updated_at"),
                ("order", "updated_at.desc"),
            ],
        )

    def delete_session(self, session_id: int, user_id: int) -> bool:
        deleted = self._delete(
            "chat_sessions",
            [("session_id", f"eq.{int(session_id)}"), ("user_id", f"eq.{int(user_id)}")],
        )
        return bool(deleted)

    def delete_all_sessions(self, user_id: int) -> int:
        deleted = self._delete(
            "chat_sessions",
            [("user_id", f"eq.{int(user_id)}")],
        )
        return len(deleted)

    def _assert_session_owned(self, session_id: int, user_id: int) -> bool:
        rows = self._select(
            "chat_sessions",
            [
                ("session_id", f"eq.{int(session_id)}"),
                ("user_id", f"eq.{int(user_id)}"),
                ("select", "session_id"),
                ("limit", "1"),
            ],
        )
        return bool(rows)

    def get_messages(self, session_id: int, user_id: int) -> list[dict[str, Any]]:
        if not self._assert_session_owned(session_id, user_id):
            return []
        return self._select(
            "messages",
            [
                ("session_id", f"eq.{int(session_id)}"),
                ("select", "message_id,role,content,context_metadata,created_at"),
                ("order", "message_id.asc"),
            ],
        )

    def add_message(
        self,
        session_id: int,
        user_id: int,
        role: str,
        content: str,
        context_metadata: str | None = None,
    ) -> int:
        if role not in {"user", "assistant", "system"}:
            raise ValueError("Unsupported message role.")
        if not self._assert_session_owned(session_id, user_id):
            raise ValueError("Chat session not found for the active user.")
        rows = self._insert(
            "messages",
            {
                "session_id": int(session_id),
                "role": role,
                "content": content,
                "context_metadata": context_metadata,
            },
        )
        self._update(
            "chat_sessions",
            [("session_id", f"eq.{int(session_id)}"), ("user_id", f"eq.{int(user_id)}")],
            {"updated_at": _utc_iso()},
            prefer="return=minimal",
        )
        return int(rows[0]["message_id"]) if rows else 0

    def add_memory(self, user_id: int, content: str) -> None:
        clean_content = content.strip()[:1000]
        if not clean_content:
            return
        normalized = normalize_memory_text(clean_content)
        if not normalized:
            return

        key = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
        now_iso = _utc_iso()
        existing = self._select(
            "memories",
            [
                ("user_id", f"eq.{int(user_id)}"),
                ("memory_key", f"eq.{key}"),
                ("select", "memory_id,frequency"),
                ("limit", "1"),
            ],
        )
        if existing:
            self._update(
                "memories",
                [("memory_id", f"eq.{existing[0]['memory_id']}"), ("user_id", f"eq.{int(user_id)}")],
                {"frequency": int(existing[0]["frequency"]) + 1, "last_used": now_iso},
                prefer="return=minimal",
            )
        else:
            self._insert(
                "memories",
                {
                    "user_id": int(user_id),
                    "memory_key": key,
                    "content": clean_content,
                    "frequency": 1,
                    "usefulness": 0.5,
                    "last_used": now_iso,
                },
                prefer="return=minimal",
            )

        all_memories = self.get_memories(user_id)
        excess = len(all_memories) - 500
        if excess > 0:
            now = _utc_now()

            def _prune_rank(item: dict[str, Any]) -> tuple[float, str]:
                freq = int(item.get("frequency") or 1)
                usefulness = float(item.get("usefulness") or 0.5)
                last_used = _parse_iso(item.get("last_used")) or now
                age_hours = max(0.0, (now - last_used).total_seconds() / 3600)
                score = (
                    min(1.0, math.log1p(freq) / math.log1p(20)) * 0.18
                    + math.exp(-age_hours / 168.0) * 0.14
                    + usefulness * 0.10
                )
                return score, str(item.get("created_at") or "")

            lowest = sorted(all_memories, key=_prune_rank)[:excess]
            ids = ",".join(str(int(item["memory_id"])) for item in lowest)
            self._delete(
                "memories",
                [("user_id", f"eq.{int(user_id)}"), ("memory_id", f"in.({ids})")],
                prefer="return=minimal",
            )

    def get_memories(self, user_id: int) -> list[dict[str, Any]]:
        return self._select(
            "memories",
            [
                ("user_id", f"eq.{int(user_id)}"),
                ("select", "memory_id,content,frequency,usefulness,last_used,created_at"),
                ("order", "created_at.desc"),
            ],
        )

    def update_memory(self, memory_id: int, user_id: int, new_content: str) -> bool:
        clean_content = validate_memory_content(new_content)
        normalized = normalize_memory_text(clean_content)
        if not normalized:
            raise ValueError("Memory content cannot be empty.")
        new_key = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
        existing = self._select(
            "memories",
            [
                ("user_id", f"eq.{int(user_id)}"),
                ("memory_key", f"eq.{new_key}"),
                ("memory_id", f"neq.{int(memory_id)}"),
                ("select", "memory_id"),
                ("limit", "1"),
            ],
        )
        if existing:
            raise ValueError("A memory with the same normalized content already exists.")
        updated = self._update(
            "memories",
            [("memory_id", f"eq.{int(memory_id)}"), ("user_id", f"eq.{int(user_id)}")],
            {"content": clean_content, "memory_key": new_key, "last_used": _utc_iso()},
        )
        if not updated:
            raise ValueError("Memory not found for this user.")
        return True

    def delete_memory(self, memory_id: int, user_id: int) -> bool:
        deleted = self._delete(
            "memories",
            [("memory_id", f"eq.{int(memory_id)}"), ("user_id", f"eq.{int(user_id)}")],
        )
        return bool(deleted)

    def delete_all_memories(self, user_id: int) -> int:
        deleted = self._delete("memories", [("user_id", f"eq.{int(user_id)}")])
        return len(deleted)

    def mark_memories_used(self, memory_ids: list[int], user_id: int | None = None) -> None:
        unique_ids = list(dict.fromkeys(int(mid) for mid in memory_ids if mid is not None))
        if not unique_ids:
            return
        ids_csv = ",".join(str(mid) for mid in unique_ids)
        params: list[tuple[str, str]] = [
            ("memory_id", f"in.({ids_csv})"),
            ("select", "memory_id,frequency,usefulness"),
        ]
        if user_id is not None:
            params.append(("user_id", f"eq.{int(user_id)}"))
        rows = self._select("memories", params)
        now_iso = _utc_iso()
        for row in rows:
            patch_params = [("memory_id", f"eq.{row['memory_id']}")]
            if user_id is not None:
                patch_params.append(("user_id", f"eq.{int(user_id)}"))
            self._update(
                "memories",
                patch_params,
                {
                    "last_used": now_iso,
                    "frequency": int(row.get("frequency") or 1) + 1,
                    "usefulness": min(1.0, round(float(row.get("usefulness") or 0.5) + 0.01, 3)),
                },
                prefer="return=minimal",
            )

    # ---------- Privacy: Data Export & Account Deletion ----------

    def export_user_data(self, user_id: int) -> dict[str, Any]:
        user = self.get_user_by_id(user_id)
        if not user:
            raise ValueError("User not found.")
        identities = self._select(
            "user_identities",
            [
                ("user_id", f"eq.{int(user_id)}"),
                ("select", "provider,provider_email,email_verified,last_login_at,created_at"),
            ],
        )
        sessions = self.list_sessions(user_id)
        exported_sessions = [
            {**session, "messages": self.get_messages(int(session["session_id"]), user_id)}
            for session in sessions
        ]
        memories = self.get_memories(user_id)
        return {
            "profile": {
                "user_id": user["user_id"],
                "username": user["username"],
                "email": user["email"],
                "display_name": user["display_name"],
                "role": user["role"],
                "approval_status": user["approval_status"],
                "created_at": user["created_at"],
            },
            "identities": identities,
            "sessions": exported_sessions,
            "memories": memories,
        }

    def delete_user_account(self, user_id: int) -> list[dict[str, Any]]:
        identities = self._select(
            "user_identities",
            [
                ("user_id", f"eq.{int(user_id)}"),
                ("select", "provider,provider_subject_id"),
            ],
        )
        self.log_audit_event(user_id, "account_delete", "success", "User requested account deletion")
        deleted = self._delete("users", [("user_id", f"eq.{int(user_id)}")])
        if not deleted:
            raise ValueError("User account not found.")
        return identities

    # ---------- Rate Limiting & Audit Logging ----------

    def record_rate_limit_attempt(self, scope: str, actor_key: str) -> None:
        self._insert(
            "rate_limit_events",
            {"scope": scope[:64], "actor_key": actor_key[:64]},
            prefer="return=minimal",
        )

    def count_recent_attempts(
        self, scope: str, actor_key: str, window_seconds: int
    ) -> int:
        cutoff = _utc_iso(_utc_now() - timedelta(seconds=max(1, int(window_seconds))))
        rows = self._select(
            "rate_limit_events",
            [
                ("scope", f"eq.{scope[:64]}"),
                ("actor_key", f"eq.{actor_key[:64]}"),
                ("created_at", f"gte.{cutoff}"),
                ("select", "attempt_id"),
            ],
        )
        return len(rows)

    def log_audit_event(
        self,
        user_id: int | None,
        event_type: str,
        outcome: str,
        details: str | None = None,
    ) -> None:
        safe_details = sanitize_log_text(details)[:500] if details else None
        try:
            self._insert(
                "audit_logs",
                {
                    "user_id": user_id,
                    "event_type": event_type[:64],
                    "outcome": outcome[:32],
                    "details": safe_details,
                },
                prefer="return=minimal",
            )
        except Exception:
            pass

    def list_audit_logs(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self._select(
            "audit_logs",
            [
                ("select", "log_id,user_id,event_type,outcome,details,created_at,users(email)"),
                ("order", "log_id.desc"),
                ("limit", str(max(1, min(200, int(limit))))),
            ],
        )
        result: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            user_obj = item.pop("users", None) or {}
            item["email"] = user_obj.get("email") if isinstance(user_obj, dict) else None
            result.append(item)
        return result
