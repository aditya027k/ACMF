import hashlib
import os
import unittest
from unittest.mock import MagicMock, patch

from database import Database


class DatabaseTests(unittest.TestCase):
    def test_from_environment_validates_port_and_repr_hides_password(self) -> None:
        with patch("database.load_dotenv"):
            with patch.dict(
                os.environ,
                {
                    "MYSQL_HOST": "127.0.0.1",
                    "MYSQL_PORT": "bad-port",
                    "MYSQL_USER": "root",
                    "MYSQL_PASSWORD": "super-secret-password",
                    "MYSQL_DATABASE": "adaptive_context_db",
                },
                clear=True,
            ):
                with self.assertRaises(ValueError):
                    Database.from_environment()

            with patch.dict(
                os.environ,
                {
                    "MYSQL_HOST": "127.0.0.1",
                    "MYSQL_PORT": "3306",
                    "MYSQL_USER": "root",
                    "MYSQL_PASSWORD": "super-secret-password",
                    "MYSQL_DATABASE": "adaptive_context_db",
                    "MYSQL_SKIP_DDL": "true",
                },
                clear=True,
            ):
                db = Database.from_environment()

        self.assertNotIn("super-secret-password", repr(db))
        self.assertEqual(db.config["time_zone"], "+00:00")
        self.assertTrue(db._skip_ddl)

    def test_from_environment_supports_railway_mysql_vars_and_mysql_url(self) -> None:
        with patch("database.load_dotenv"):
            with patch.dict(
                os.environ,
                {
                    "MYSQLHOST": "mysql.railway.internal",
                    "MYSQLPORT": "3307",
                    "MYSQLUSER": "railway",
                    "MYSQLPASSWORD": "railway-secret-password",
                    "MYSQLDATABASE": "railway_db",
                },
                clear=True,
            ):
                db_vars = Database.from_environment()
            self.assertEqual(db_vars.config["host"], "mysql.railway.internal")
            self.assertEqual(db_vars.config["port"], 3307)
            self.assertEqual(db_vars.config["database"], "railway_db")
            self.assertNotIn("railway-secret-password", repr(db_vars))

            with patch.dict(
                os.environ,
                {
                    "MYSQL_URL": "mysql://railuser:urlsecret@roundhouse.proxy.rlwy.net:44210/railway",
                },
                clear=True,
            ):
                db_url = Database.from_environment()
            self.assertEqual(db_url.config["host"], "roundhouse.proxy.rlwy.net")
            self.assertEqual(db_url.config["port"], 44210)
            self.assertEqual(db_url.config["user"], "railuser")
            self.assertEqual(db_url.config["database"], "railway")
            self.assertNotIn("urlsecret", repr(db_url))

    def test_get_or_create_user_queries_before_inserting(self) -> None:
        db = Database("127.0.0.1", 3306, "root", "secret", "adaptive_context_db")
        with patch.object(db, "_execute", return_value=[{"user_id": 7}]) as execute:
            user_id = db.get_or_create_user("  alice  ")

        self.assertEqual(user_id, 7)
        self.assertEqual(execute.call_count, 1)
        self.assertIn("SELECT user_id FROM users", execute.call_args.args[0])

    def test_get_or_create_user_inserts_with_insert_ignore_when_missing(self) -> None:
        db = Database("127.0.0.1", 3306, "root", "secret", "adaptive_context_db")
        with patch.object(
            db, "_execute", side_effect=[[], 1, [{"user_id": 12}]]
        ) as execute:
            user_id = db.get_or_create_user("bob")

        self.assertEqual(user_id, 12)
        self.assertEqual(execute.call_count, 3)
        self.assertIn("INSERT IGNORE INTO users", execute.call_args_list[1].args[0])

    def test_add_message_raises_if_session_does_not_belong_to_user(self) -> None:
        db = Database("127.0.0.1", 3306, "root", "secret", "adaptive_context_db")
        with patch.object(db, "_execute", return_value=0):
            with self.assertRaises(ValueError):
                db.add_message(99, 1, "user", "Hello")

    def test_add_memory_normalizes_key_and_prunes_excess(self) -> None:
        db = Database("127.0.0.1", 3306, "root", "secret", "adaptive_context_db")
        with patch.object(
            db, "_execute", side_effect=[1, [{"memory_count": 503}], 3]
        ) as execute:
            db.add_memory(1, "  My   meeting is at 9am! ")

        expected_key = hashlib.sha256(b"my meeting is at 9am").hexdigest()
        insert_call = execute.call_args_list[0]
        self.assertEqual(insert_call.args[1][1], expected_key)
        prune_call = execute.call_args_list[2]
        self.assertIn("DELETE FROM memories", prune_call.args[0])
        self.assertEqual(prune_call.args[1], (1, 3))

    def test_mark_memories_used_deduplicates_and_scopes_to_user(self) -> None:
        db = Database("127.0.0.1", 3306, "root", "secret", "adaptive_context_db")
        with patch.object(db, "_execute", return_value=2) as execute:
            db.mark_memories_used([5, 5, 9], user_id=3)

        sql = execute.call_args.args[0]
        params = execute.call_args.args[1]
        self.assertIn("AND user_id = %s", sql)
        self.assertIn("frequency = frequency + 1", sql)
        self.assertEqual(params, ((5, 3), (9, 3)))
        self.assertTrue(execute.call_args.kwargs["many"])

    def test_initialize_creates_database_applies_schema_and_migrations(self) -> None:
        db = Database("127.0.0.1", 3306, "root", "secret", "adaptive_context_db")
        no_db_conn = MagicMock()
        with_db_conn = MagicMock()
        with patch.object(db, "_connect", side_effect=[no_db_conn, with_db_conn]):
            with patch.object(db, "apply_migrations") as apply_migrations:
                db.initialize()

        no_db_cursor = no_db_conn.cursor.return_value
        self.assertIn("CREATE DATABASE IF NOT EXISTS `adaptive_context_db`", no_db_cursor.execute.call_args.args[0])
        with_db_cursor = with_db_conn.cursor.return_value
        self.assertEqual(with_db_cursor.execute.call_count, 13)
        with_db_conn.commit.assert_called_once()
        apply_migrations.assert_called_once()

    def test_skip_ddl_verifies_runtime_tables_without_running_create(self) -> None:
        db = Database("127.0.0.1", 3306, "acmf_app", "secret", "adaptive_context_db", skip_ddl=True)
        with patch.object(db, "_execute", return_value=[{"1": 1}]) as execute:
            db.initialize()
        self.assertEqual(execute.call_count, 6)
        self.assertTrue(all("SELECT 1 FROM" in call.args[0] for call in execute.call_args_list))

    def test_apply_migrations_adds_missing_user_columns_and_marks_legacy(self) -> None:
        db = Database("127.0.0.1", 3306, "root", "secret", "adaptive_context_db")
        conn = MagicMock()
        cursor = conn.cursor.return_value
        cursor.fetchall.side_effect = [
            [{"COLUMN_NAME": "user_id"}, {"COLUMN_NAME": "username"}, {"COLUMN_NAME": "created_at"}],
            [],
        ]
        with patch.object(db, "_connect", return_value=conn):
            applied = db.apply_migrations()

        self.assertEqual(applied, ["001_initial_schema", "002_security_and_auth"])
        executed_sql = "\n".join(call.args[0] for call in cursor.execute.call_args_list)
        self.assertIn("ALTER TABLE users ADD COLUMN email", executed_sql)
        self.assertIn("SET u.approval_status = 'legacy'", executed_sql)
        conn.commit.assert_called_once()

    def test_rollback_auth_migration_requires_confirm_and_preserves_core_tables(self) -> None:
        db = Database("127.0.0.1", 3306, "root", "secret", "adaptive_context_db")
        with self.assertRaises(ValueError):
            db.rollback_auth_migration(confirm=False)

        conn = MagicMock()
        cursor = conn.cursor.return_value
        with patch.object(db, "_connect", return_value=conn):
            db.rollback_auth_migration(confirm=True)

        executed_sql = "\n".join(call.args[0] for call in cursor.execute.call_args_list)
        self.assertIn("DROP TABLE IF EXISTS user_identities", executed_sql)
        self.assertNotIn("DROP TABLE IF EXISTS users", executed_sql)
        self.assertNotIn("DROP TABLE IF EXISTS chat_sessions", executed_sql)
        self.assertNotIn("DROP TABLE IF EXISTS memories", executed_sql)
        conn.commit.assert_called_once()

    def test_memory_update_and_delete_are_strictly_scoped_to_user(self) -> None:
        db = Database("127.0.0.1", 3306, "root", "secret", "adaptive_context_db")
        with patch.object(db, "_execute", side_effect=[[], 0]):
            with self.assertRaises(ValueError):
                db.update_memory(10, user_id=2, new_content="Updated fact")

        with patch.object(db, "_execute", side_effect=[[], 1]) as execute:
            ok = db.update_memory(10, user_id=1, new_content="My laptop has 32GB RAM.")
        self.assertTrue(ok)
        self.assertIn("WHERE memory_id = %s AND user_id = %s", execute.call_args_list[1].args[0])

        with patch.object(db, "_execute", return_value=0) as execute:
            self.assertFalse(db.delete_memory(10, user_id=2))
            self.assertIn("WHERE memory_id = %s AND user_id = %s", execute.call_args.args[0])

    def test_session_delete_and_export_and_account_delete_enforce_ownership(self) -> None:
        db = Database("127.0.0.1", 3306, "root", "secret", "adaptive_context_db")
        with patch.object(db, "_execute", return_value=0) as execute:
            self.assertFalse(db.delete_session(55, user_id=2))
            self.assertIn("WHERE session_id = %s AND user_id = %s", execute.call_args.args[0])

        with patch.object(
            db,
            "get_user_by_id",
            return_value={
                "user_id": 3,
                "username": "alice_123",
                "email": "alice@college.edu",
                "display_name": "Alice",
                "role": "student",
                "approval_status": "approved",
                "created_at": "2026-12-14",
            },
        ), patch.object(db, "_execute", return_value=[]), patch.object(
            db, "list_sessions", return_value=[{"session_id": 8, "title": "Study"}]
        ), patch.object(
            db, "get_messages", return_value=[{"message_id": 1, "role": "user", "content": "Hi"}]
        ), patch.object(
            db, "get_memories", return_value=[{"memory_id": 4, "content": "I study CSE"}]
        ):
            exported = db.export_user_data(3)

        self.assertEqual(exported["profile"]["email"], "alice@college.edu")
        self.assertEqual(len(exported["sessions"]), 1)
        self.assertEqual(exported["memories"][0]["content"], "I study CSE")
        self.assertNotIn("password_hash", repr(exported))

        with patch.object(db, "_execute", side_effect=[[{"provider": "local", "provider_subject_id": "sub-1"}], 1]):
            with patch.object(db, "log_audit_event"):
                identities = db.delete_user_account(3)
        self.assertEqual(identities[0]["provider_subject_id"], "sub-1")


if __name__ == "__main__":
    unittest.main()
