import os
import unittest
from unittest.mock import MagicMock, patch

from auth_client import AuthConfig, AuthClientError, SupabaseAuthClient, load_auth_config
from auth_service import AccountSuspendedError, AuthService, AuthServiceError
from security import hash_password, hash_token, sign_value


def _local_config(**overrides) -> AuthConfig:
    base = {
        "auth_provider": "local",
        "supabase_url": "",
        "supabase_anon_key": "",
        "supabase_service_role_key": "",
        "app_base_url": "http://localhost:8501",
        "redirect_url": "http://localhost:8501",
        "google_oauth_enabled": False,
        "access_mode": "invite_or_approval",
        "allowed_email_domains": (),
        "admin_emails": (),
    }
    base.update(overrides)
    return AuthConfig(**base)


def _supabase_config(**overrides) -> AuthConfig:
    base = {
        "auth_provider": "supabase",
        "supabase_url": "https://example.supabase.co",
        "supabase_anon_key": "sb_publishable_dummy_key",
        "supabase_service_role_key": "",
        "app_base_url": "http://localhost:8501",
        "redirect_url": "http://localhost:8501",
        "google_oauth_enabled": True,
        "access_mode": "invite_or_approval",
        "allowed_email_domains": ("college.edu",),
        "admin_emails": ("admin@college.edu",),
    }
    base.update(overrides)
    return AuthConfig(**base)


class AuthTests(unittest.TestCase):
    def _mock_db(self) -> MagicMock:
        db = MagicMock()
        db.count_recent_attempts.return_value = 0
        return db

    def test_auth_config_repr_hides_supabase_keys(self) -> None:
        cfg = _supabase_config(supabase_service_role_key="sb_secret_service_key")
        self.assertNotIn("sb_publishable_dummy_key", repr(cfg))
        self.assertNotIn("sb_secret_service_key", repr(cfg))

    def test_load_auth_config_uses_railway_public_domain_fallback(self) -> None:
        with patch("auth_client.load_dotenv"):
            with patch.dict(
                os.environ,
                {"RAILWAY_PUBLIC_DOMAIN": "acmf-prod.up.railway.app"},
                clear=True,
            ):
                cfg = load_auth_config()
        self.assertEqual(cfg.app_base_url, "https://acmf-prod.up.railway.app")
        self.assertEqual(cfg.redirect_url, "https://acmf-prod.up.railway.app")

    def test_local_registration_login_logout_and_failure(self) -> None:
        db = self._mock_db()
        db.get_local_auth_record.return_value = None
        db.consume_invite.return_value = {"assigned_role": "student"}
        db.create_identity_user.return_value = 42

        service = AuthService(db, config=_local_config())
        reg = service.register(
            "student@college.edu",
            "StrongPass@2026",
            "Aarav Sharma",
            invite_code="ACMF-INVITE1234",
        )
        self.assertEqual(reg["user_id"], 42)
        self.assertEqual(reg["approval_status"], "approved")
        self.assertTrue(reg["session_token"])
        stored_hash = db.set_local_password.call_args.args[1]
        self.assertNotIn("StrongPass@2026", stored_hash)

        db.get_local_auth_record.return_value = {
            "user_id": 42,
            "role": "student",
            "approval_status": "approved",
            "provider_subject_id": "sub-local-42",
            "password_hash": stored_hash,
        }
        login = service.login_with_password(
            "student@college.edu",
            "StrongPass@2026",
            selected_role="student",
            remember_me=True,
        )
        self.assertEqual(login["user_id"], 42)
        self.assertEqual(login["role"], "student")
        self.assertTrue(login["session_token"])
        self.assertEqual(db.create_auth_session.call_args.kwargs["ttl_hours"], 168)

        with self.assertRaises(AuthServiceError):
            service.login_with_password("student@college.edu", "WrongPass@2026")

        service.logout(login["session_token"])
        db.revoke_auth_session.assert_called_once_with(hash_token(login["session_token"]))

    def test_domain_restriction_and_rate_limiting_block_unauthorized_attempts(self) -> None:
        db = self._mock_db()
        service = AuthService(
            db, config=_local_config(allowed_email_domains=("college.edu",))
        )
        with self.assertRaises(AuthServiceError):
            service.register("outsider@gmail.com", "StrongPass@2026", "Outsider")

        db.count_recent_attempts.return_value = 5
        with self.assertRaises(AuthServiceError):
            service.login_with_password("student@college.edu", "StrongPass@2026")

    def test_validate_session_rejects_suspended_or_invalid_session(self) -> None:
        db = self._mock_db()
        service = AuthService(db, config=_local_config())
        self.assertIsNone(service.validate_session(None))

        db.validate_auth_session.return_value = {
            "user_id": 9,
            "approval_status": "suspended",
        }
        self.assertIsNone(service.validate_session("opaque-token"))
        db.revoke_auth_session.assert_called_once_with(hash_token("opaque-token"))

    def test_google_oauth_pkce_maps_by_provider_subject_id_not_email(self) -> None:
        db = self._mock_db()
        service = AuthService(db, config=_supabase_config())
        flow = service.start_google_oauth()
        self.assertIn("provider=google", flow["authorize_url"])
        self.assertIn("code_challenge_method=s256", flow["authorize_url"])
        db.store_pkce_flow.assert_called_once()

        db.consume_pkce_flow.return_value = "pkce-verifier-xyz"
        db.get_identity_by_subject.return_value = None
        db.create_identity_user.return_value = 101

        with patch.object(
            service._supabase,
            "exchange_pkce_code",
            return_value={
                "access_token": "supa-access-tok",
                "user": {
                    "id": "google-sub-uuid-999",
                    "email": "priya@college.edu",
                    "email_confirmed_at": "2026-12-14T10:00:00Z",
                    "user_metadata": {"full_name": "Priya Patel"},
                },
            },
        ):
            res = service.complete_google_oauth(
                "oauth-code-123",
                signed_flow_cookie=flow["signed_flow_cookie"],
            )

        self.assertEqual(res["user_id"], 101)
        self.assertEqual(res["approval_status"], "pending")
        db.get_identity_by_subject.assert_called_once_with("supabase", "google-sub-uuid-999")
        db.create_identity_user.assert_called_once()

        # Replaying or using tampered PKCE cookie must fail safely.
        db.consume_pkce_flow.return_value = None
        with self.assertRaises(AuthServiceError):
            service.complete_google_oauth("oauth-code-123", signed_flow_cookie=flow["signed_flow_cookie"])
        with self.assertRaises(AuthServiceError):
            service.complete_google_oauth("oauth-code-123", signed_flow_cookie="tampered.sig")

    def test_supabase_client_sanitizes_errors_and_never_leaks_keys(self) -> None:
        client = SupabaseAuthClient("https://example.supabase.co", "sb_publishable_secret_key")
        mock_resp = MagicMock()
        mock_resp.status_code = 400
        mock_resp.content = b'{"error_code":"invalid_credentials","msg":"Invalid login credentials"}'
        mock_resp.json.return_value = {
            "error_code": "invalid_credentials",
            "msg": "Invalid login credentials",
        }
        with patch("auth_client.requests.request", return_value=mock_resp):
            with self.assertRaises(AuthClientError) as ctx:
                client.sign_in_with_password("user@college.edu", "bad")
        self.assertEqual(str(ctx.exception), "Invalid email or password.")
        self.assertNotIn("sb_publishable_secret_key", str(ctx.exception))

    def test_account_deletion_cleans_mysql_and_calls_supabase_when_configured(self) -> None:
        db = self._mock_db()
        db.delete_user_account.return_value = [
            {"provider": "supabase", "provider_subject_id": "sub-del-1"}
        ]
        service = AuthService(
            db,
            config=_supabase_config(supabase_service_role_key="sb_secret_role_key"),
        )
        with patch.object(service._supabase, "delete_user", return_value=True) as remote_del:
            res = service.delete_account_and_cleanup(55)
        self.assertTrue(res["mysql_deleted"])
        self.assertTrue(res["supabase_deleted"])
        remote_del.assert_called_once_with("sub-del-1")

    def test_role_enforcement_rejects_student_admin_login_and_follows_admin_policy(self) -> None:
        db = self._mock_db()
        pw_hash = hash_password("StrongPass@2026")
        db.get_local_auth_record.return_value = {
            "user_id": 11,
            "role": "student",
            "approval_status": "approved",
            "provider_subject_id": "sub-stu-11",
            "password_hash": pw_hash,
        }
        service = AuthService(db, config=_local_config())
        with self.assertRaises(AuthServiceError):
            service.login_with_password("stu@college.edu", "StrongPass@2026", selected_role="admin")
        db.create_auth_session.assert_not_called()

        # Admin logging into Admin tab succeeds
        db.get_local_auth_record.return_value = {
            "user_id": 1,
            "role": "admin",
            "approval_status": "approved",
            "provider_subject_id": "sub-adm-1",
            "password_hash": pw_hash,
        }
        admin_login = service.login_with_password(
            "admin@college.edu", "StrongPass@2026", selected_role="admin"
        )
        self.assertEqual(admin_login["role"], "admin")

        # Admin selecting Student tab under default 'reject' policy is rejected
        with self.assertRaises(AuthServiceError):
            service.login_with_password("admin@college.edu", "StrongPass@2026", selected_role="student")

        # Admin selecting Student tab under 'redirect_admin' policy preserves server role 'admin'
        redirect_service = AuthService(
            db, config=_local_config(admin_student_login_policy="redirect_admin")
        )
        redirected = redirect_service.login_with_password(
            "admin@college.edu", "StrongPass@2026", selected_role="student"
        )
        self.assertEqual(redirected["role"], "admin")

    def test_suspended_account_rejected_on_login_and_no_public_admin_registration(self) -> None:
        db = self._mock_db()
        pw_hash = hash_password("StrongPass@2026")
        db.get_local_auth_record.return_value = {
            "user_id": 22,
            "role": "student",
            "approval_status": "suspended",
            "provider_subject_id": "sub-susp-22",
            "password_hash": pw_hash,
        }
        service = AuthService(db, config=_local_config())
        with self.assertRaises(AccountSuspendedError):
            service.login_with_password("susp@college.edu", "StrongPass@2026", selected_role="student")
        db.create_auth_session.assert_not_called()

        db.get_local_auth_record.return_value = None
        db.consume_invite.return_value = {"assigned_role": "admin"}
        with self.assertRaises(AuthServiceError):
            service.register(
                "attacker@college.edu",
                "StrongPass@2026",
                "Attacker",
                invite_code="ACMF-ADMININVITE",
                confirm_password="StrongPass@2026",
            )

    def test_forgot_and_reset_password_local_and_supabase_workflows(self) -> None:
        db = self._mock_db()
        service = AuthService(db, config=_local_config())

        # Non-enumerating recovery messages for known and unknown emails
        db.get_local_auth_record.return_value = None
        unknown_res = service.request_password_recovery("unknown@college.edu")
        db.get_local_auth_record.return_value = {"user_id": 33}
        known_res = service.request_password_recovery("known@college.edu")
        self.assertEqual(unknown_res["message"], known_res["message"])
        self.assertNotIn("local_reset_token", known_res)

        # Admin-issued reset token validation + single-use consumption + session revocation
        token = service.issue_admin_local_reset_token(1, "known@college.edu")
        db.validate_password_reset_token.return_value = {"reset_id": 5, "user_id": 33}
        self.assertTrue(service.validate_local_reset_token(token))

        with self.assertRaises(AuthServiceError):
            service.reset_local_password_with_token(token, "NewPass@2026", confirm_password="Mismatch@2026")

        db.consume_password_reset_token.return_value = 33
        service.reset_local_password_with_token(token, "NewPass@2026", confirm_password="NewPass@2026")
        db.set_local_password.assert_called_once()
        db.revoke_all_user_sessions.assert_called_once_with(33)

        # Re-using expired/consumed token fails
        db.consume_password_reset_token.return_value = None
        with self.assertRaises(AuthServiceError):
            service.reset_local_password_with_token(token, "NewPass@2026", confirm_password="NewPass@2026")

        # Supabase recovery token verification + password update
        supa_service = AuthService(db, config=_supabase_config())
        with patch.object(
            supa_service._supabase,
            "verify_recovery_token",
            return_value={"access_token": "rec-access-tok", "user": {"id": "supa-u-1"}},
        ) as verify_rec, patch.object(supa_service._supabase, "update_password") as upd_pw:
            db.get_identity_by_subject.return_value = {"user_id": 77}
            supa_service.complete_supabase_password_reset(
                "NewSupa@2026", "NewSupa@2026", token_hash="tok-hash-abc"
            )
        verify_rec.assert_called_once_with("tok-hash-abc")
        upd_pw.assert_called_once_with("rec-access-tok", "NewSupa@2026")
        db.revoke_all_user_sessions.assert_any_call(77)

    def test_google_oauth_rejects_student_selecting_admin_tab(self) -> None:
        db = self._mock_db()
        service = AuthService(db, config=_supabase_config())
        flow = service.start_google_oauth()
        db.consume_pkce_flow.return_value = "pkce-verifier-xyz"
        db.get_identity_by_subject.return_value = {
            "user_id": 101,
            "role": "student",
            "approval_status": "approved",
        }

        with patch.object(
            service._supabase,
            "exchange_pkce_code",
            return_value={
                "access_token": "supa-access-tok",
                "user": {
                    "id": "google-sub-uuid-999",
                    "email": "priya@college.edu",
                    "email_confirmed_at": "2026-12-14T10:00:00Z",
                },
            },
        ):
            with self.assertRaises(AuthServiceError):
                service.complete_google_oauth(
                    "oauth-code-123",
                    signed_flow_cookie=flow["signed_flow_cookie"],
                    selected_role="admin",
                )
        db.create_auth_session.assert_not_called()


if __name__ == "__main__":
    unittest.main()
