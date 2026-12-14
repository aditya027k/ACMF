import logging
import unittest

from security import (
    RedactingFilter,
    evaluate_production_gates,
    generate_pkce_pair,
    hash_password,
    is_placeholder_value,
    sanitize_log_text,
    sign_value,
    validate_email,
    validate_memory_content,
    validate_password,
    verify_password,
    verify_signed_value,
)


class SecurityTests(unittest.TestCase):
    def test_password_hashing_uses_scrypt_salt_and_never_stores_plaintext(self) -> None:
        pw = "College@2026!"
        hashed_a = hash_password(pw)
        hashed_b = hash_password(pw)

        self.assertNotIn(pw, hashed_a)
        self.assertTrue(hashed_a.startswith("scrypt$"))
        self.assertNotEqual(hashed_a, hashed_b)
        self.assertTrue(verify_password(pw, hashed_a))
        self.assertFalse(verify_password("WrongPassword@1", hashed_a))

    def test_input_validators_reject_invalid_data(self) -> None:
        self.assertEqual(validate_email(" Student@College.EDU "), "student@college.edu")
        with self.assertRaises(ValueError):
            validate_email("not-an-email")
        with self.assertRaises(ValueError):
            validate_password("short")
        with self.assertRaises(ValueError):
            validate_password("alllowercase123!")
        self.assertEqual(validate_password("StrongPass@2026"), "StrongPass@2026")
        with self.assertRaises(ValueError):
            validate_memory_content("   ")
        self.assertEqual(validate_memory_content("Line\x00One"), "LineOne")

    def test_signed_cookie_and_pkce_verification(self) -> None:
        signed = sign_value("session-abc", secret="test-hmac-secret")
        self.assertEqual(verify_signed_value(signed, secret="test-hmac-secret"), "session-abc")
        self.assertIsNone(verify_signed_value(signed + "tamper", secret="test-hmac-secret"))
        self.assertIsNone(verify_signed_value(signed, secret="wrong-secret"))

        verifier, challenge = generate_pkce_pair()
        self.assertGreater(len(verifier), 32)
        self.assertNotEqual(verifier, challenge)
        self.assertNotIn("=", challenge)

    def test_log_redaction_strips_keys_jwts_and_passwords(self) -> None:
        raw = (
            "Authorization: Bearer super-secret-jwt-token "
            "LLM_API_KEY=AIzaSyDummySecretKey1234567890 "
            "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature123 "
            "password=MySecretPassword1"
        )
        redacted = sanitize_log_text(raw)
        self.assertNotIn("super-secret-jwt-token", redacted)
        self.assertNotIn("AIzaSyDummySecretKey1234567890", redacted)
        self.assertNotIn("signature123", redacted)
        self.assertNotIn("MySecretPassword1", redacted)

        record = logging.LogRecord("acmf", logging.INFO, __file__, 1, "Failed with %s", (raw,), None)
        self.assertTrue(RedactingFilter().filter(record))
        self.assertNotIn("MySecretPassword1", record.getMessage())

    def test_production_gates_and_placeholder_detection(self) -> None:
        self.assertTrue(is_placeholder_value(""))
        self.assertTrue(is_placeholder_value("<REPLACE_WITH_KEY>"))
        self.assertTrue(is_placeholder_value("replace-with-32-byte-random-secret"))
        self.assertFalse(is_placeholder_value("A_Real_32_Char_Plus_Random_Secret_Value_123"))

        bad_gates = evaluate_production_gates(
            {
                "APP_ENV": "production",
                "APP_SESSION_SECRET": "replace-with-32-byte-random-secret",
                "MYSQL_PASSWORD": "<REPLACE_WITH_MYSQL_PASSWORD>",
                "APP_BASE_URL": "http://localhost:8501",
                "AUTH_PROVIDER": "supabase",
                "SUPABASE_URL": "<REPLACE_WITH_URL>",
                "SUPABASE_ANON_KEY": "",
                "GOOGLE_OAUTH_ENABLED": "true",
            }
        )
        self.assertTrue(any(not g["ok"] and g["critical"] for g in bad_gates))
        self.assertNotIn("replace-with-32-byte", repr(bad_gates))

        good_gates = evaluate_production_gates(
            {
                "APP_ENV": "production",
                "DB_BACKEND": "supabase",
                "APP_SESSION_SECRET": "0123456789abcdef0123456789abcdef0123",
                "APP_BASE_URL": "https://acmf.up.railway.app",
                "AUTH_PROVIDER": "supabase",
                "SUPABASE_URL": "https://proj.supabase.co",
                "SUPABASE_ANON_KEY": "sb_publishable_real_anon_key",
                "SUPABASE_SERVICE_ROLE_KEY": "sb_secret_real_service_key",
                "GOOGLE_OAUTH_ENABLED": "true",
            }
        )
        self.assertTrue(all(g["ok"] for g in good_gates))
        self.assertNotIn("sb_secret_real_service_key", repr(good_gates))
        self.assertNotIn("sb_publishable_real_anon_key", repr(good_gates))


if __name__ == "__main__":
    unittest.main()
