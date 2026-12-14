"""MySQL persistence layer for ACMF with identity mapping, migrations, and user isolation."""

from __future__ import annotations

import hashlib
import os
import re
import time
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from dotenv import load_dotenv
try:
    import mysql.connector
    from mysql.connector import Error, pooling
except ImportError:  # pragma: no cover - optional when running unified Supabase mode
    mysql = None  # type: ignore[assignment]
    Error = Exception  # type: ignore[misc,assignment]
    pooling = None  # type: ignore[assignment]

from context_manager import normalize_memory_text
from security import (
    is_placeholder_value,
    sanitize_log_text,
    validate_memory_content,
    validate_session_title,
)


def _split_sql_statements(sql_text: str) -> list[str]:
    cleaned_lines = [
        line for line in sql_text.splitlines() if not line.lstrip().startswith("--")
    ]
    return [
        statement.strip()
        for statement in "\n".join(cleaned_lines).split(";")
        if statement.strip()
    ]


class Database:
    """Manage pooled MySQL connections, migrations, and strictly user-scoped operations."""

    def __init__(
        self,
        host: str,
        port: int,
        user: str,
        password: str,
        database: str,
        pool_size: int = 2,
        ssl_ca: str = "",
        skip_ddl: bool = False,
    ) -> None:
        if not re.fullmatch(r"[A-Za-z0-9_]+", database):
            raise ValueError("MYSQL_DATABASE may contain only letters, digits, and underscores.")
        self.config: dict[str, Any] = {
            "host": host,
            "port": port,
            "user": user,
            "password": password,
            "database": database,
            "charset": "utf8mb4",
            "use_unicode": True,
            "connection_timeout": 5,
            "time_zone": "+00:00",
        }
        if ssl_ca:
            self.config["ssl_ca"] = ssl_ca
            self.config["ssl_verify_cert"] = True
        self._pool_size = max(1, int(pool_size))
        self._skip_ddl = bool(skip_ddl)
        self._pool: pooling.MySQLConnectionPool | None = None

    def __repr__(self) -> str:
        return (
            f"Database(host={self.config['host']!r}, port={self.config['port']!r}, "
            f"database={self.config['database']!r})"
        )

    @classmethod
    def from_environment(cls) -> Any:
        load_dotenv(Path(__file__).resolve().parent / ".env", override=False)
        db_backend = os.getenv("DB_BACKEND", "auto").strip().lower()
        supa_url = os.getenv("SUPABASE_URL", "").strip()
        supa_service_key = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()
        if db_backend == "supabase" or (
            db_backend == "auto"
            and not is_placeholder_value(supa_url)
            and not is_placeholder_value(supa_service_key)
        ):
            from supabase_db import SupabaseDatabase

            return SupabaseDatabase.from_environment()

        skip_ddl = os.getenv("MYSQL_SKIP_DDL", "false").strip().lower() in {
            "1",
            "true",
            "yes",
            "on",
        }
        ssl_ca = os.getenv("MYSQL_SSL_CA", "").strip()

        host = os.getenv("MYSQL_HOST", "").strip() or os.getenv("MYSQLHOST", "").strip()
        raw_port = os.getenv("MYSQL_PORT", "").strip() or os.getenv("MYSQLPORT", "").strip()
        user = os.getenv("MYSQL_USER", "").strip() or os.getenv("MYSQLUSER", "").strip()
        password = os.getenv("MYSQL_PASSWORD")
        if password is None:
            password = os.getenv("MYSQLPASSWORD")
        database = (
            os.getenv("MYSQL_DATABASE", "").strip()
            or os.getenv("MYSQLDATABASE", "").strip()
        )

        # Support Railway / cloud MYSQL_URL (mysql://user:pass@host:port/db) when individual vars are omitted.
        mysql_url = os.getenv("MYSQL_URL", "").strip() or os.getenv("DATABASE_URL", "").strip()
        if mysql_url.startswith(("mysql://", "mysql2://")) and not host:
            parsed = urlparse(mysql_url)
            host = parsed.hostname or host
            if not raw_port and parsed.port:
                raw_port = str(parsed.port)
            if not user and parsed.username:
                user = unquote(parsed.username)
            if password is None and parsed.password is not None:
                password = unquote(parsed.password)
            if not database and parsed.path:
                database = parsed.path.lstrip("/")

        raw_port = raw_port or "3306"
        try:
            port = int(raw_port)
        except ValueError as exc:
            raise ValueError("MYSQL_PORT must be a valid integer.") from exc
        if not 1 <= port <= 65535:
            raise ValueError("MYSQL_PORT must be between 1 and 65535.")

        raw_pool = os.getenv("MYSQL_POOL_SIZE", "2").strip() or "2"
        try:
            pool_size = max(1, min(10, int(raw_pool)))
        except ValueError:
            pool_size = 2

        return cls(
            host=host or "127.0.0.1",
            port=port,
            user=user or "root",
            password=password or "",
            database=database or "adaptive_context_db",
            pool_size=pool_size,
            ssl_ca=ssl_ca,
            skip_ddl=skip_ddl,
        )

    def wait_until_ready(self, max_attempts: int = 6, delay_seconds: float = 2.0) -> None:
        """Wait briefly for MySQL container readiness during cloud cold starts."""
        last_error: Exception | None = None
        for attempt in range(max(1, int(max_attempts))):
            try:
                conn = self._connect(include_database=self._skip_ddl)
                conn.close()
                return
            except Error as exc:
                last_error = exc
                if attempt + 1 < max_attempts:
                    time.sleep(max(0.1, float(delay_seconds)))
        if last_error is not None:
            raise last_error

    def _connect(self, include_database: bool = True) -> Any:
        config = dict(self.config)
        if not include_database:
            config.pop("database")
            return mysql.connector.connect(**config)

        if self._pool is None:
            try:
                self._pool = pooling.MySQLConnectionPool(
                    pool_name=f"acmf_pool_{id(self)}",
                    pool_size=self._pool_size,
                    pool_reset_session=False,
                    **config,
                )
            except (Error, ValueError):
                return mysql.connector.connect(**config)

        try:
            return self._pool.get_connection()
        except Error:
            return mysql.connector.connect(**config)

    def _verify_runtime_tables(self) -> None:
        required = ("users", "chat_sessions", "messages", "memories", "user_identities", "auth_sessions")
        for table_name in required:
            self._execute(f"SELECT 1 FROM `{table_name}` LIMIT 1", fetch=True)

    def initialize(self) -> None:
        """Initialize database and apply non-destructive migrations when permitted."""
        if self._skip_ddl:
            self._verify_runtime_tables()
            return

        try:
            connection = self._connect(include_database=False)
            try:
                cursor = connection.cursor()
                cursor.execute(
                    f"CREATE DATABASE IF NOT EXISTS `{self.config['database']}` "
                    "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
                )
                connection.commit()
                cursor.close()
            finally:
                connection.close()

            schema_path = Path(__file__).with_name("schema.sql")
            statements = _split_sql_statements(schema_path.read_text(encoding="utf-8"))
            connection = self._connect()
            try:
                cursor = connection.cursor()
                for statement in statements:
                    cursor.execute(statement)
                connection.commit()
                cursor.close()
            except Error:
                connection.rollback()
                raise
            finally:
                connection.close()

            self.apply_migrations()
        except Error as exc:
            # Least-privilege app users (SELECT/INSERT/UPDATE/DELETE only) cannot run DDL.
            if getattr(exc, "errno", None) in {1044, 1045, 1142, 1227}:
                self._verify_runtime_tables()
                return
            raise

    def apply_migrations(self) -> list[str]:
        """Apply idempotent, non-destructive schema migrations and return applied versions."""
        applied: list[str] = []
        migrations_dir = Path(__file__).with_name("migrations")

        migration_001 = migrations_dir / "001_initial_schema.sql"
        migration_002 = migrations_dir / "002_security_and_auth.sql"

        connection = self._connect()
        try:
            cursor = connection.cursor(dictionary=True)
            if migration_001.exists():
                for statement in _split_sql_statements(migration_001.read_text(encoding="utf-8")):
                    cursor.execute(statement)
            if migration_002.exists():
                for statement in _split_sql_statements(migration_002.read_text(encoding="utf-8")):
                    cursor.execute(statement)

            cursor.execute(
                "SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS "
                "WHERE TABLE_SCHEMA = %s AND TABLE_NAME = 'users'",
                (self.config["database"],),
            )
            existing_cols = {row["COLUMN_NAME"] for row in cursor.fetchall()}

            alter_clauses = [
                ("email", "ADD COLUMN email VARCHAR(255) NULL"),
                ("display_name", "ADD COLUMN display_name VARCHAR(120) NULL"),
                ("role", "ADD COLUMN role ENUM('student', 'admin') NOT NULL DEFAULT 'student'"),
                (
                    "approval_status",
                    "ADD COLUMN approval_status ENUM('pending', 'approved', 'suspended', 'legacy') NOT NULL DEFAULT 'approved'",
                ),
                (
                    "updated_at",
                    "ADD COLUMN updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP",
                ),
            ]
            for col_name, clause in alter_clauses:
                if col_name not in existing_cols:
                    cursor.execute(f"ALTER TABLE users {clause}")

            cursor.execute("SELECT version FROM schema_migrations")
            recorded = {row["version"] for row in cursor.fetchall()}

            if "001_initial_schema" not in recorded:
                cursor.execute(
                    "INSERT IGNORE INTO schema_migrations (version) VALUES ('001_initial_schema')"
                )
                applied.append("001_initial_schema")

            if "002_security_and_auth" not in recorded:
                # Preserve pre-existing unowned local accounts as 'legacy' so new logins never claim them.
                cursor.execute(
                    "UPDATE users u LEFT JOIN user_identities ui ON ui.user_id = u.user_id "
                    "SET u.approval_status = 'legacy' WHERE ui.identity_id IS NULL"
                )
                cursor.execute(
                    "INSERT IGNORE INTO schema_migrations (version) VALUES ('002_security_and_auth')"
                )
                applied.append("002_security_and_auth")

            connection.commit()
            cursor.close()
            return applied
        except Error:
            connection.rollback()
            raise
        finally:
            connection.close()

    def get_migration_status(self) -> list[dict[str, Any]]:
        return self._execute(
            "SELECT version, applied_at FROM schema_migrations ORDER BY version",
            fetch=True,
        )

    def rollback_auth_migration(self, confirm: bool = False) -> None:
        """Safely drop auth extension tables only while preserving users, chats, and memories."""
        if not confirm:
            raise ValueError("Rollback requires confirm=True.")
        rollback_path = Path(__file__).with_name("migrations") / "002_rollback_auth.sql"
        statements = _split_sql_statements(rollback_path.read_text(encoding="utf-8"))
        connection = self._connect()
        try:
            cursor = connection.cursor()
            for statement in statements:
                cursor.execute(statement)
            connection.commit()
            cursor.close()
        except Error:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _execute(
        self,
        sql: str,
        params: tuple[Any, ...] = (),
        fetch: bool = False,
        many: bool = False,
    ) -> list[dict[str, Any]] | int:
        for attempt in range(2):
            connection = self._connect()
            try:
                if hasattr(connection, "is_connected") and not connection.is_connected():
                    connection.reconnect(attempts=1, delay=0)
                cursor = connection.cursor(dictionary=True)
                if many:
                    cursor.executemany(sql, params)
                else:
                    cursor.execute(sql, params)
                result: list[dict[str, Any]] | int
                if fetch:
                    result = cursor.fetchall()
                elif many:
                    result = cursor.rowcount
                else:
                    result = cursor.lastrowid if cursor.lastrowid else cursor.rowcount
                connection.commit()
                cursor.close()
                return result
            except Error as exc:
                try:
                    connection.rollback()
                except Error:
                    pass
                if attempt == 0 and getattr(exc, "errno", None) in {2006, 2013, 2055}:
                    continue
                raise
            finally:
                try:
                    connection.close()
                except Error:
                    pass
        raise RuntimeError("Database execution failed after reconnect attempt.")

    # ---------- Legacy compatibility helper (no longer exposed in UI) ----------

    def get_or_create_user(self, username: str) -> int:
        clean_name = username.strip()[:80] or "guest"
        rows = self._execute(
            "SELECT user_id FROM users WHERE username = %s",
            (clean_name,),
            fetch=True,
        )
        if rows:
            return int(rows[0]["user_id"])

        self._execute(
            "INSERT IGNORE INTO users (username) VALUES (%s)",
            (clean_name,),
        )
        rows = self._execute(
            "SELECT user_id FROM users WHERE username = %s",
            (clean_name,),
            fetch=True,
        )
        if not rows:
            raise RuntimeError("Could not create or load user profile.")
        return int(rows[0]["user_id"])

    # ---------- Identity & Auth Session Persistence ----------

    def get_user_by_id(self, user_id: int) -> dict[str, Any] | None:
        rows = self._execute(
            "SELECT user_id, username, email, display_name, role, approval_status, created_at "
            "FROM users WHERE user_id = %s",
            (user_id,),
            fetch=True,
        )
        return rows[0] if rows else None

    def get_identity_by_subject(
        self, provider: str, provider_subject_id: str
    ) -> dict[str, Any] | None:
        rows = self._execute(
            "SELECT ui.identity_id, ui.user_id, ui.provider, ui.provider_subject_id, "
            "ui.provider_email, ui.email_verified, u.username, u.email, u.display_name, "
            "u.role, u.approval_status "
            "FROM user_identities ui "
            "JOIN users u ON u.user_id = ui.user_id "
            "WHERE ui.provider = %s AND ui.provider_subject_id = %s",
            (provider, provider_subject_id),
            fetch=True,
        )
        return rows[0] if rows else None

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
        """Create a brand-new isolated MySQL user mapped to a stable provider subject ID."""
        if role not in {"student", "admin"}:
            raise ValueError("Unsupported role.")
        if approval_status not in {"pending", "approved", "suspended"}:
            raise ValueError("Unsupported approval status.")

        # Never collide with or claim pre-existing legacy usernames (e.g. guest, student1).
        suffix = hashlib.sha256(f"{provider}:{provider_subject_id}".encode("utf-8")).hexdigest()[:10]
        base = re.sub(r"[^A-Za-z0-9_]", "_", email.split("@")[0])[:40].strip("_") or "user"
        unique_username = f"{base}_{suffix}"[:80]

        connection = self._connect()
        try:
            cursor = connection.cursor(dictionary=True)
            cursor.execute(
                "INSERT INTO users (username, email, display_name, role, approval_status) "
                "VALUES (%s, %s, %s, %s, %s)",
                (unique_username, email, display_name, role, approval_status),
            )
            user_id = int(cursor.lastrowid)
            cursor.execute(
                "INSERT INTO user_identities "
                "(user_id, provider, provider_subject_id, provider_email, email_verified, last_login_at) "
                "VALUES (%s, %s, %s, %s, %s, CURRENT_TIMESTAMP)",
                (user_id, provider, provider_subject_id, email, 1 if email_verified else 0),
            )
            connection.commit()
            cursor.close()
            return user_id
        except Error:
            connection.rollback()
            raise
        finally:
            connection.close()

    def touch_identity_login(
        self,
        provider: str,
        provider_subject_id: str,
        email: str,
        email_verified: bool,
    ) -> None:
        self._execute(
            "UPDATE user_identities SET provider_email = %s, email_verified = %s, "
            "last_login_at = CURRENT_TIMESTAMP "
            "WHERE provider = %s AND provider_subject_id = %s",
            (email, 1 if email_verified else 0, provider, provider_subject_id),
        )

    def set_local_password(self, user_id: int, password_hash: str) -> None:
        self._execute(
            "INSERT INTO local_credentials (user_id, password_hash) VALUES (%s, %s) "
            "ON DUPLICATE KEY UPDATE password_hash = %s",
            (user_id, password_hash, password_hash),
        )

    def get_local_auth_record(self, email: str) -> dict[str, Any] | None:
        rows = self._execute(
            "SELECT u.user_id, u.username, u.email, u.display_name, u.role, u.approval_status, "
            "ui.provider_subject_id, lc.password_hash "
            "FROM user_identities ui "
            "JOIN users u ON u.user_id = ui.user_id "
            "JOIN local_credentials lc ON lc.user_id = u.user_id "
            "WHERE ui.provider = 'local' AND ui.provider_email = %s",
            (email,),
            fetch=True,
        )
        return rows[0] if rows else None

    def create_auth_session(
        self,
        user_id: int,
        token_hash: str,
        auth_provider: str,
        ttl_hours: int = 12,
    ) -> int:
        result = self._execute(
            "INSERT INTO auth_sessions (user_id, token_hash, auth_provider, expires_at) "
            "VALUES (%s, %s, %s, DATE_ADD(UTC_TIMESTAMP(), INTERVAL %s HOUR))",
            (user_id, token_hash, auth_provider[:32], max(1, int(ttl_hours))),
        )
        return int(result)

    def validate_auth_session(self, token_hash: str) -> dict[str, Any] | None:
        rows = self._execute(
            "SELECT s.auth_session_id, s.user_id, s.auth_provider, s.expires_at, "
            "TIMESTAMPDIFF(SECOND, s.last_seen_at, CURRENT_TIMESTAMP) AS idle_seconds, "
            "u.username, u.email, u.display_name, u.role, u.approval_status "
            "FROM auth_sessions s "
            "JOIN users u ON u.user_id = s.user_id "
            "WHERE s.token_hash = %s AND s.revoked_at IS NULL "
            "AND s.expires_at > UTC_TIMESTAMP()",
            (token_hash,),
            fetch=True,
        )
        if not rows:
            return None
        row = rows[0]
        idle_seconds = row.get("idle_seconds")
        if idle_seconds is None or int(idle_seconds) >= 300:
            self._execute(
                "UPDATE auth_sessions SET last_seen_at = CURRENT_TIMESTAMP WHERE auth_session_id = %s",
                (row["auth_session_id"],),
            )
        return row

    def prune_expired_security_records(self) -> None:
        """Keep auth/rate-limit tables compact for low-memory environments."""
        try:
            self._execute(
                "DELETE FROM oauth_pkce_flows WHERE expires_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 1 DAY)"
            )
            self._execute(
                "DELETE FROM password_reset_tokens WHERE expires_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 1 DAY)"
            )
            self._execute(
                "DELETE FROM rate_limit_events WHERE created_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 1 HOUR)"
            )
            self._execute(
                "DELETE FROM auth_sessions "
                "WHERE (revoked_at IS NOT NULL OR expires_at < UTC_TIMESTAMP()) "
                "AND created_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 30 DAY)"
            )
        except Error:
            pass

    def revoke_auth_session(self, token_hash: str) -> None:
        self._execute(
            "UPDATE auth_sessions SET revoked_at = CURRENT_TIMESTAMP "
            "WHERE token_hash = %s AND revoked_at IS NULL",
            (token_hash,),
        )

    def revoke_all_user_sessions(self, user_id: int) -> None:
        self._execute(
            "UPDATE auth_sessions SET revoked_at = CURRENT_TIMESTAMP "
            "WHERE user_id = %s AND revoked_at IS NULL",
            (user_id,),
        )

    def count_active_sessions(self, user_id: int) -> int:
        rows = self._execute(
            "SELECT COUNT(*) AS active_count FROM auth_sessions "
            "WHERE user_id = %s AND revoked_at IS NULL AND expires_at > UTC_TIMESTAMP()",
            (user_id,),
            fetch=True,
        )
        return int(rows[0]["active_count"]) if rows else 0

    def store_pkce_flow(self, flow_hash: str, code_verifier: str, ttl_seconds: int = 300) -> None:
        self._execute(
            "INSERT INTO oauth_pkce_flows (flow_id, code_verifier, expires_at) "
            "VALUES (%s, %s, DATE_ADD(UTC_TIMESTAMP(), INTERVAL %s SECOND)) "
            "ON DUPLICATE KEY UPDATE code_verifier = %s, "
            "expires_at = DATE_ADD(UTC_TIMESTAMP(), INTERVAL %s SECOND), consumed_at = NULL",
            (flow_hash, code_verifier, ttl_seconds, code_verifier, ttl_seconds),
        )

    def consume_pkce_flow(self, flow_hash: str) -> str | None:
        connection = self._connect()
        try:
            cursor = connection.cursor(dictionary=True)
            cursor.execute(
                "SELECT code_verifier FROM oauth_pkce_flows "
                "WHERE flow_id = %s AND consumed_at IS NULL AND expires_at > UTC_TIMESTAMP()",
                (flow_hash,),
            )
            row = cursor.fetchone()
            if not row:
                connection.commit()
                cursor.close()
                return None
            cursor.execute(
                "UPDATE oauth_pkce_flows SET consumed_at = CURRENT_TIMESTAMP "
                "WHERE flow_id = %s AND consumed_at IS NULL",
                (flow_hash,),
            )
            updated = cursor.rowcount
            connection.commit()
            cursor.close()
            return str(row["code_verifier"]) if updated else None
        except Error:
            connection.rollback()
            raise
        finally:
            connection.close()

    def create_password_reset_token(
        self, user_id: int, token_hash: str, ttl_minutes: int = 30
    ) -> None:
        self._execute(
            "INSERT INTO password_reset_tokens (user_id, token_hash, expires_at) "
            "VALUES (%s, %s, DATE_ADD(UTC_TIMESTAMP(), INTERVAL %s MINUTE))",
            (user_id, token_hash, max(5, int(ttl_minutes))),
        )

    def validate_password_reset_token(self, token_hash: str) -> dict[str, Any] | None:
        rows = self._execute(
            "SELECT reset_id, user_id, expires_at FROM password_reset_tokens "
            "WHERE token_hash = %s AND used_at IS NULL AND expires_at > UTC_TIMESTAMP()",
            (token_hash,),
            fetch=True,
        )
        return rows[0] if rows else None

    def consume_password_reset_token(self, token_hash: str) -> int | None:
        connection = self._connect()
        try:
            cursor = connection.cursor(dictionary=True)
            cursor.execute(
                "SELECT reset_id, user_id FROM password_reset_tokens "
                "WHERE token_hash = %s AND used_at IS NULL AND expires_at > UTC_TIMESTAMP()",
                (token_hash,),
            )
            row = cursor.fetchone()
            if not row:
                connection.commit()
                cursor.close()
                return None
            cursor.execute(
                "UPDATE password_reset_tokens SET used_at = CURRENT_TIMESTAMP "
                "WHERE reset_id = %s AND used_at IS NULL",
                (row["reset_id"],),
            )
            updated = cursor.rowcount
            connection.commit()
            cursor.close()
            return int(row["user_id"]) if updated else None
        except Error:
            connection.rollback()
            raise
        finally:
            connection.close()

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
        result = self._execute(
            "INSERT INTO college_invites "
            "(code_hash, code_hint, allowed_email, assigned_role, max_uses, created_by, expires_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, DATE_ADD(UTC_TIMESTAMP(), INTERVAL %s DAY))",
            (
                code_hash,
                code_hint[:16],
                allowed_email.lower().strip() if allowed_email else None,
                assigned_role,
                max(1, int(max_uses)),
                created_by,
                max(1, int(expires_days)),
            ),
        )
        return int(result)

    def consume_invite(self, code_hash: str, email: str) -> dict[str, Any] | None:
        clean_email = email.strip().lower()
        connection = self._connect()
        try:
            cursor = connection.cursor(dictionary=True)
            cursor.execute(
                "SELECT invite_id, allowed_email, assigned_role, max_uses, uses_count "
                "FROM college_invites "
                "WHERE code_hash = %s AND revoked_at IS NULL "
                "AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP()) "
                "AND uses_count < max_uses",
                (code_hash,),
            )
            row = cursor.fetchone()
            if not row:
                connection.commit()
                cursor.close()
                return None
            if row["allowed_email"] and row["allowed_email"].lower() != clean_email:
                connection.commit()
                cursor.close()
                return None
            cursor.execute(
                "UPDATE college_invites SET uses_count = uses_count + 1 "
                "WHERE invite_id = %s AND uses_count < max_uses",
                (row["invite_id"],),
            )
            if not cursor.rowcount:
                connection.rollback()
                cursor.close()
                return None
            connection.commit()
            cursor.close()
            return row
        except Error:
            connection.rollback()
            raise
        finally:
            connection.close()

    def list_invites(self) -> list[dict[str, Any]]:
        return self._execute(
            "SELECT invite_id, code_hint, allowed_email, assigned_role, max_uses, "
            "uses_count, expires_at, revoked_at, created_at "
            "FROM college_invites ORDER BY created_at DESC LIMIT 100",
            fetch=True,
        )

    def revoke_invite(self, invite_id: int) -> bool:
        updated = self._execute(
            "UPDATE college_invites SET revoked_at = CURRENT_TIMESTAMP "
            "WHERE invite_id = %s AND revoked_at IS NULL",
            (invite_id,),
        )
        return bool(updated)

    def list_users(self) -> list[dict[str, Any]]:
        return self._execute(
            "SELECT u.user_id, u.username, u.email, u.display_name, u.role, "
            "u.approval_status, u.created_at, "
            "MAX(ui.provider) AS provider "
            "FROM users u LEFT JOIN user_identities ui ON ui.user_id = u.user_id "
            "GROUP BY u.user_id, u.username, u.email, u.display_name, u.role, "
            "u.approval_status, u.created_at "
            "ORDER BY u.created_at DESC",
            fetch=True,
        )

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
        if role is None:
            updated = self._execute(
                "UPDATE users SET approval_status = %s "
                "WHERE user_id = %s AND approval_status != 'legacy'",
                (approval_status, target_user_id),
            )
        else:
            updated = self._execute(
                "UPDATE users SET approval_status = %s, role = %s "
                "WHERE user_id = %s AND approval_status != 'legacy'",
                (approval_status, role, target_user_id),
            )
        if approval_status == "suspended":
            self.revoke_all_user_sessions(target_user_id)
        return bool(updated)

    def list_legacy_users(self) -> list[dict[str, Any]]:
        return self._execute(
            "SELECT u.user_id, u.username, u.created_at, "
            "(SELECT COUNT(*) FROM chat_sessions s WHERE s.user_id = u.user_id) AS session_count, "
            "(SELECT COUNT(*) FROM memories m WHERE m.user_id = u.user_id) AS memory_count "
            "FROM users u "
            "LEFT JOIN user_identities ui ON ui.user_id = u.user_id "
            "WHERE ui.identity_id IS NULL AND u.approval_status = 'legacy' "
            "ORDER BY u.user_id",
            fetch=True,
        )

    def claim_legacy_user_data(
        self, legacy_user_id: int, target_user_id: int, admin_user_id: int | None = None
    ) -> dict[str, int]:
        """Explicitly transfer legacy unowned sessions and memories to a verified user."""
        if legacy_user_id == target_user_id:
            raise ValueError("Legacy source and target user must differ.")
        connection = self._connect()
        try:
            cursor = connection.cursor(dictionary=True)
            cursor.execute(
                "SELECT u.user_id, u.username, u.approval_status "
                "FROM users u LEFT JOIN user_identities ui ON ui.user_id = u.user_id "
                "WHERE u.user_id = %s AND ui.identity_id IS NULL AND u.approval_status = 'legacy'",
                (legacy_user_id,),
            )
            legacy_row = cursor.fetchone()
            if not legacy_row:
                raise ValueError("Legacy unowned account not found.")

            cursor.execute(
                "SELECT user_id FROM users WHERE user_id = %s AND approval_status != 'legacy'",
                (target_user_id,),
            )
            if not cursor.fetchone():
                raise ValueError("Verified target user not found.")

            cursor.execute(
                "UPDATE chat_sessions SET user_id = %s WHERE user_id = %s",
                (target_user_id, legacy_user_id),
            )
            moved_sessions = int(cursor.rowcount)

            cursor.execute(
                "INSERT IGNORE INTO memories "
                "(user_id, memory_key, content, frequency, usefulness, last_used, created_at) "
                "SELECT %s, memory_key, content, frequency, usefulness, last_used, created_at "
                "FROM memories WHERE user_id = %s",
                (target_user_id, legacy_user_id),
            )
            moved_memories = int(cursor.rowcount)
            cursor.execute("DELETE FROM memories WHERE user_id = %s", (legacy_user_id,))
            cursor.execute(
                "INSERT INTO audit_logs (user_id, event_type, outcome, details) "
                "VALUES (%s, 'legacy_claim', 'success', %s)",
                (
                    admin_user_id,
                    f"Transferred legacy user_id={legacy_user_id} to user_id={target_user_id}",
                ),
            )
            connection.commit()
            cursor.close()
            return {"sessions": moved_sessions, "memories": moved_memories}
        except Error:
            connection.rollback()
            raise
        finally:
            connection.close()

    # ---------- Chat, Message & Memory Operations (Strictly User-Scoped) ----------

    def create_session(self, user_id: int, title: str) -> int:
        clean_title = validate_session_title(title)
        result = self._execute(
            "INSERT INTO chat_sessions (user_id, title) VALUES (%s, %s)",
            (user_id, clean_title),
        )
        return int(result)

    def list_sessions(self, user_id: int) -> list[dict[str, Any]]:
        return self._execute(
            "SELECT session_id, title, updated_at FROM chat_sessions "
            "WHERE user_id = %s ORDER BY updated_at DESC",
            (user_id,),
            fetch=True,
        )

    def delete_session(self, session_id: int, user_id: int) -> bool:
        deleted = self._execute(
            "DELETE FROM chat_sessions WHERE session_id = %s AND user_id = %s",
            (session_id, user_id),
        )
        return bool(deleted)

    def delete_all_sessions(self, user_id: int) -> int:
        deleted = self._execute(
            "DELETE FROM chat_sessions WHERE user_id = %s",
            (user_id,),
        )
        return int(deleted)

    def get_messages(self, session_id: int, user_id: int) -> list[dict[str, Any]]:
        return self._execute(
            "SELECT m.message_id, m.role, m.content, m.context_metadata, m.created_at "
            "FROM messages m JOIN chat_sessions s ON s.session_id = m.session_id "
            "WHERE m.session_id = %s AND s.user_id = %s ORDER BY m.message_id",
            (session_id, user_id),
            fetch=True,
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
        inserted = self._execute(
            "INSERT INTO messages (session_id, role, content, context_metadata) "
            "SELECT %s, %s, %s, %s FROM chat_sessions WHERE session_id = %s AND user_id = %s",
            (session_id, role, content, context_metadata, session_id, user_id),
        )
        if not inserted:
            raise ValueError("Chat session not found for the active user.")
        self._execute(
            "UPDATE chat_sessions SET updated_at = CURRENT_TIMESTAMP WHERE session_id = %s AND user_id = %s",
            (session_id, user_id),
        )
        return int(inserted)

    def add_memory(self, user_id: int, content: str) -> None:
        clean_content = content.strip()[:1000]
        if not clean_content:
            return
        normalized = normalize_memory_text(clean_content)
        if not normalized:
            return

        key = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
        self._execute(
            "INSERT INTO memories (user_id, memory_key, content, frequency, usefulness) "
            "VALUES (%s, %s, %s, 1, 0.5) "
            "ON DUPLICATE KEY UPDATE frequency = frequency + 1, last_used = CURRENT_TIMESTAMP",
            (user_id, key, clean_content),
        )
        count_rows = self._execute(
            "SELECT COUNT(*) AS memory_count FROM memories WHERE user_id = %s",
            (user_id,),
            fetch=True,
        )
        excess = int(count_rows[0]["memory_count"]) - 500
        if excess > 0:
            self._execute(
                "DELETE FROM memories WHERE user_id = %s "
                "ORDER BY (LEAST(1.0, LOG(1 + frequency) / LOG(21)) * 0.18 + "
                "EXP(-GREATEST(TIMESTAMPDIFF(HOUR, last_used, CURRENT_TIMESTAMP), 0) / 168.0) * 0.14 + "
                "usefulness * 0.10) ASC, created_at ASC LIMIT %s",
                (user_id, excess),
            )

    def get_memories(self, user_id: int) -> list[dict[str, Any]]:
        return self._execute(
            "SELECT memory_id, content, frequency, usefulness, last_used, created_at "
            "FROM memories WHERE user_id = %s ORDER BY created_at DESC",
            (user_id,),
            fetch=True,
        )

    def update_memory(self, memory_id: int, user_id: int, new_content: str) -> bool:
        clean_content = validate_memory_content(new_content)
        normalized = normalize_memory_text(clean_content)
        if not normalized:
            raise ValueError("Memory content cannot be empty.")
        new_key = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
        existing = self._execute(
            "SELECT memory_id FROM memories WHERE user_id = %s AND memory_key = %s AND memory_id != %s",
            (user_id, new_key, memory_id),
            fetch=True,
        )
        if existing:
            raise ValueError("A memory with the same normalized content already exists.")
        updated = self._execute(
            "UPDATE memories SET content = %s, memory_key = %s, last_used = CURRENT_TIMESTAMP "
            "WHERE memory_id = %s AND user_id = %s",
            (clean_content, new_key, memory_id, user_id),
        )
        if not updated:
            raise ValueError("Memory not found for this user.")
        return True

    def delete_memory(self, memory_id: int, user_id: int) -> bool:
        deleted = self._execute(
            "DELETE FROM memories WHERE memory_id = %s AND user_id = %s",
            (memory_id, user_id),
        )
        return bool(deleted)

    def delete_all_memories(self, user_id: int) -> int:
        deleted = self._execute(
            "DELETE FROM memories WHERE user_id = %s",
            (user_id,),
        )
        return int(deleted)

    def mark_memories_used(
        self, memory_ids: list[int], user_id: int | None = None
    ) -> None:
        unique_ids = list(dict.fromkeys(int(mid) for mid in memory_ids if mid is not None))
        if not unique_ids:
            return
        if user_id is None:
            self._execute(
                "UPDATE memories SET last_used = CURRENT_TIMESTAMP, "
                "frequency = frequency + 1, "
                "usefulness = LEAST(1.0, usefulness + 0.01) WHERE memory_id = %s",
                tuple((memory_id,) for memory_id in unique_ids),
                many=True,
            )
            return
        self._execute(
            "UPDATE memories SET last_used = CURRENT_TIMESTAMP, "
            "frequency = frequency + 1, "
            "usefulness = LEAST(1.0, usefulness + 0.01) WHERE memory_id = %s AND user_id = %s",
            tuple((memory_id, user_id) for memory_id in unique_ids),
            many=True,
        )

    # ---------- Privacy: Data Export & Account Deletion ----------

    def export_user_data(self, user_id: int) -> dict[str, Any]:
        user = self.get_user_by_id(user_id)
        if not user:
            raise ValueError("User not found.")
        identities = self._execute(
            "SELECT provider, provider_email, email_verified, last_login_at, created_at "
            "FROM user_identities WHERE user_id = %s",
            (user_id,),
            fetch=True,
        )
        sessions = self.list_sessions(user_id)
        exported_sessions: list[dict[str, Any]] = []
        for session in sessions:
            msgs = self.get_messages(int(session["session_id"]), user_id)
            exported_sessions.append({**session, "messages": msgs})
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
        identities = self._execute(
            "SELECT provider, provider_subject_id FROM user_identities WHERE user_id = %s",
            (user_id,),
            fetch=True,
        )
        self.log_audit_event(user_id, "account_delete", "success", "User requested account deletion")
        deleted = self._execute(
            "DELETE FROM users WHERE user_id = %s",
            (user_id,),
        )
        if not deleted:
            raise ValueError("User account not found.")
        return identities

    # ---------- Rate Limiting & Audit Logging ----------

    def record_rate_limit_attempt(self, scope: str, actor_key: str) -> None:
        self._execute(
            "INSERT INTO rate_limit_events (scope, actor_key) VALUES (%s, %s)",
            (scope[:64], actor_key[:64]),
        )

    def count_recent_attempts(
        self, scope: str, actor_key: str, window_seconds: int
    ) -> int:
        rows = self._execute(
            "SELECT COUNT(*) AS attempt_count FROM rate_limit_events "
            "WHERE scope = %s AND actor_key = %s "
            "AND created_at >= DATE_SUB(UTC_TIMESTAMP(), INTERVAL %s SECOND)",
            (scope[:64], actor_key[:64], max(1, int(window_seconds))),
            fetch=True,
        )
        return int(rows[0]["attempt_count"]) if rows else 0

    def log_audit_event(
        self,
        user_id: int | None,
        event_type: str,
        outcome: str,
        details: str | None = None,
    ) -> None:
        safe_details = sanitize_log_text(details)[:500] if details else None
        try:
            self._execute(
                "INSERT INTO audit_logs (user_id, event_type, outcome, details) "
                "VALUES (%s, %s, %s, %s)",
                (user_id, event_type[:64], outcome[:32], safe_details),
            )
        except Error:
            pass

    def list_audit_logs(self, limit: int = 50) -> list[dict[str, Any]]:
        return self._execute(
            "SELECT l.log_id, l.user_id, u.email, l.event_type, l.outcome, l.details, l.created_at "
            "FROM audit_logs l LEFT JOIN users u ON u.user_id = l.user_id "
            "ORDER BY l.log_id DESC LIMIT %s",
            (max(1, min(200, int(limit))),),
            fetch=True,
        )
