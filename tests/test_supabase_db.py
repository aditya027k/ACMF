import os
import unittest
from unittest.mock import MagicMock, patch

from database import Database
from supabase_db import SupabaseDatabase


def _fake_rest_response(status: int, payload):
    resp = MagicMock()
    resp.status_code = status
    resp.headers = {}
    resp.content = b"1" if payload is not None else b""
    resp.json.return_value = payload
    return resp


class SupabaseDatabaseTests(unittest.TestCase):
    def test_from_environment_routes_to_supabase_when_configured(self) -> None:
        with patch("database.load_dotenv"):
            with patch.dict(
                os.environ,
                {
                    "DB_BACKEND": "auto",
                    "SUPABASE_URL": "https://proj.supabase.co",
                    "SUPABASE_SERVICE_ROLE_KEY": "sb_secret_service_role_key",
                },
                clear=True,
            ):
                db = Database.from_environment()

        self.assertIsInstance(db, SupabaseDatabase)
        self.assertNotIn("sb_secret_service_role_key", repr(db))

    def test_supabase_db_requires_https_and_sanitizes_errors(self) -> None:
        with self.assertRaises(ValueError):
            SupabaseDatabase("http://proj.supabase.co", "sb_secret_key")

        db = SupabaseDatabase("https://proj.supabase.co", "sb_secret_key")
        with patch.object(
            db._http,
            "request",
            return_value=_fake_rest_response(404, {"code": "PGRST205"}),
        ):
            with self.assertRaises(RuntimeError) as ctx:
                db.initialize()
        self.assertIn("supabase_schema.sql", str(ctx.exception))
        self.assertNotIn("sb_secret_key", str(ctx.exception))

    def test_identity_creation_session_and_atomic_pkce_and_reset_tokens(self) -> None:
        db = SupabaseDatabase("https://proj.supabase.co", "sb_secret_key")

        with patch.object(
            db._http,
            "request",
            side_effect=[
                _fake_rest_response(201, [{"user_id": 15}]),
                _fake_rest_response(201, []),
            ],
        ):
            uid = db.create_identity_user(
                provider="supabase",
                provider_subject_id="sub-abc-123",
                email="student@college.edu",
                display_name="Student One",
                role="student",
                approval_status="approved",
                email_verified=True,
            )
        self.assertEqual(uid, 15)

        with patch.object(
            db._http,
            "request",
            side_effect=[
                _fake_rest_response(200, [{"code_verifier": "verifier-xyz"}]),
                _fake_rest_response(200, []),
            ],
        ):
            self.assertEqual(db.consume_pkce_flow("flow-hash"), "verifier-xyz")
            self.assertIsNone(db.consume_pkce_flow("flow-hash"))

        with patch.object(
            db._http,
            "request",
            side_effect=[
                _fake_rest_response(200, [{"user_id": 15}]),
                _fake_rest_response(200, []),
            ],
        ):
            self.assertEqual(db.consume_password_reset_token("reset-hash"), 15)
            self.assertIsNone(db.consume_password_reset_token("reset-hash"))

    def test_chat_message_memory_ownership_and_export(self) -> None:
        db = SupabaseDatabase("https://proj.supabase.co", "sb_secret_key")

        # Unowned session prevents adding or reading messages
        with patch.object(db._http, "request", return_value=_fake_rest_response(200, [])):
            self.assertEqual(db.get_messages(99, user_id=2), [])
            with self.assertRaises(ValueError):
                db.add_message(99, user_id=2, role="user", content="Hi")

        # Update memory checks duplicate key and user_id ownership
        with patch.object(
            db._http,
            "request",
            side_effect=[
                _fake_rest_response(200, []),
                _fake_rest_response(200, [{"memory_id": 5}]),
            ],
        ):
            self.assertTrue(db.update_memory(5, user_id=15, new_content="My laptop has 32GB RAM"))

        with patch.object(
            db._http,
            "request",
            side_effect=[
                _fake_rest_response(200, []),
                _fake_rest_response(200, []),
            ],
        ):
            with self.assertRaises(ValueError):
                db.update_memory(5, user_id=99, new_content="Unauthorized edit")

        # Delete session scoped by user_id
        with patch.object(db._http, "request", return_value=_fake_rest_response(200, [])) as req:
            self.assertFalse(db.delete_session(10, user_id=99))
            sent_params = dict(req.call_args.kwargs["params"])
            self.assertEqual(sent_params["user_id"], "eq.99")

    def test_mark_memories_used_updates_frequency_and_usefulness(self) -> None:
        db = SupabaseDatabase("https://proj.supabase.co", "sb_secret_key")
        with patch.object(
            db._http,
            "request",
            side_effect=[
                _fake_rest_response(200, [{"memory_id": 7, "frequency": 2, "usefulness": 0.5}]),
                _fake_rest_response(200, []),
            ],
        ) as req:
            db.mark_memories_used([7, 7], user_id=15)

        patch_call = req.call_args_list[1]
        payload = patch_call.kwargs["json"]
        self.assertEqual(payload["frequency"], 3)
        self.assertEqual(payload["usefulness"], 0.51)


if __name__ == "__main__":
    unittest.main()
