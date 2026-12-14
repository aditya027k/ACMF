import io
import json
import os
import unittest
import urllib.error
from unittest.mock import patch

from llm_client import (
    DEFAULT_BASE_URL,
    diagnose_api,
    generate_response,
    generate_response_with_metadata,
    get_configured_provider_info,
    summarize_api_diagnostics,
)


class FakeResponse:
    def __init__(self, payload: object, status: int = 200) -> None:
        self.payload = json.dumps(payload).encode("utf-8")
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def read(self) -> bytes:
        return self.payload

    def getcode(self) -> int:
        return self.status


class LlmClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.environment = patch.dict(
            os.environ,
            {
                "LLM_API_KEY": "test-secret-key",
                "LLM_BASE_URL": "https://api.groq.com/openai/v1/",
                "LLM_MODEL": "openai/gpt-oss-20b",
            },
        )
        self.environment.start()
        self.dotenv = patch("llm_client.load_dotenv")
        self.dotenv.start()
        self.addCleanup(self.environment.stop)
        self.addCleanup(self.dotenv.stop)

    def test_success_posts_to_single_chat_completions_path(self) -> None:
        response_body = {"choices": [{"message": {"content": "Hello"}}]}
        with patch("llm_client.urllib.request.urlopen", return_value=FakeResponse(response_body)) as urlopen:
            answer, error = generate_response("Hello?", [{"content": "Relevant fact"}])

        request = urlopen.call_args.args[0]
        self.assertEqual(answer, "Hello")
        self.assertIsNone(error)
        self.assertEqual(request.full_url, "https://api.groq.com/openai/v1/chat/completions")
        self.assertEqual(request.get_header("Authorization"), "Bearer test-secret-key")
        system_content = json.loads(request.data)["messages"][0]["content"]
        self.assertIn("Relevant fact", system_content)
        self.assertIn("<selected_context>", system_content)

    def test_cloudflare_1010_is_reported_as_intermediary_block_without_secrets(self) -> None:
        error = urllib.error.HTTPError(
            "https://api.groq.com/openai/v1/chat/completions",
            403,
            "Forbidden",
            {"Server": "cloudflare", "CF-Ray": "test-ray"},
            io.BytesIO(b"error code: 1010"),
        )
        with patch("llm_client.urllib.request.urlopen", side_effect=error):
            _, message = generate_response("Hello?", [])

        self.assertIn("intermediary/CDN", message)
        self.assertIn("1010", message)
        self.assertNotIn("test-secret-key", message)

    def test_status_errors_are_actionable_and_do_not_include_api_body(self) -> None:
        cases = {
            401: "rejected authentication",
            403: "Access was denied",
            404: "endpoint or model was not found",
            429: "rate or quota limit",
            503: "server error",
        }
        for status, expected in cases.items():
            with self.subTest(status=status):
                error = urllib.error.HTTPError(
                    "https://api.groq.com/openai/v1/chat/completions",
                    status,
                    "Request failed",
                    {},
                    io.BytesIO(b"private response content"),
                )
                with patch("llm_client.urllib.request.urlopen", side_effect=error):
                    _, message = generate_response("Hello?", [])
                self.assertIn(f"HTTP {status}", message)
                self.assertIn(expected, message)
                self.assertNotIn("private response content", message)
                self.assertNotIn("test-secret-key", message)

    def test_invalid_json_empty_answer_and_timeout_fall_back_safely(self) -> None:
        invalid_json = FakeResponse({})
        invalid_json.payload = b"{invalid-json"
        cases = [
            (invalid_json, "invalid JSON"),
            (FakeResponse({"choices": [{"message": {"content": " "}}]}), "empty or unexpected answer"),
            (TimeoutError(), "Network error or timeout"),
        ]
        for response, expected in cases:
            with self.subTest(expected=expected):
                side_effect = response if isinstance(response, Exception) else None
                with patch(
                    "llm_client.urllib.request.urlopen",
                    side_effect=side_effect,
                    return_value=None if side_effect else response,
                ):
                    answer, message = generate_response("Hello?", [])
                self.assertTrue(answer)
                self.assertIn(expected, message)

    def test_diagnostics_check_models_and_minimal_chat_without_real_network(self) -> None:
        responses = [
            FakeResponse({"data": []}),
            FakeResponse({"choices": [{"message": {"content": "OK"}}]}),
        ]
        with patch("llm_client.urllib.request.urlopen", side_effect=responses) as urlopen:
            results = diagnose_api()

        self.assertTrue(all(result["ok"] for result in results))
        self.assertEqual(urlopen.call_count, 2)
        self.assertEqual(urlopen.call_args_list[0].args[0].full_url, "https://api.groq.com/openai/v1/models")
        chat_request = urlopen.call_args_list[1].args[0]
        self.assertEqual(chat_request.full_url, "https://api.groq.com/openai/v1/chat/completions")
        self.assertEqual(json.loads(chat_request.data)["model"], "openai/gpt-oss-20b")
        self.assertNotIn("test-secret-key", repr(results))

    def test_local_only_never_sends_api_request(self) -> None:
        with patch("llm_client.urllib.request.urlopen") as urlopen:
            answer, error = generate_response("Hello?", [], local_only=True)
        self.assertTrue(answer)
        self.assertIsNone(error)
        urlopen.assert_not_called()

    def test_local_fallback_works_without_api_key_and_uses_inherited_pin(self) -> None:
        with patch.dict(os.environ, {"LLM_API_KEY": ""}, clear=False):
            with patch("llm_client.urllib.request.urlopen") as urlopen:
                answer, error = generate_response(
                    "What about Friday?",
                    [{"content": "Weather for PIN 412213"}],
                    intent_info={"intent": "weather", "pin": "412213"},
                )
        self.assertIsNone(error)
        self.assertIn("412213", answer)
        urlopen.assert_not_called()

    def test_provider_tracking_records_gemini_api_success_without_secrets(self) -> None:
        response_body = {"choices": [{"message": {"content": "Gemini response"}}]}
        with patch.dict(
            os.environ,
            {
                "LLM_API_KEY": "gemini-secret-key",
                "LLM_BASE_URL": DEFAULT_BASE_URL,
                "LLM_MODEL": "gemini-2.5-flash",
            },
            clear=False,
        ):
            with patch("llm_client.urllib.request.urlopen", return_value=FakeResponse(response_body)):
                result = generate_response_with_metadata("Explain ACMF", [])

        self.assertEqual(result["answer"], "Gemini response")
        self.assertEqual(result["provider"], "Gemini API")
        self.assertEqual(result["status"], "api_success")
        self.assertEqual(result["model"], "gemini-2.5-flash")
        self.assertTrue(result["api_used"])
        self.assertFalse(result["fallback_used"])
        self.assertIsNone(result["error"])
        self.assertNotIn("gemini-secret-key", repr(result))

    def test_provider_tracking_records_api_failure_fallback_safely(self) -> None:
        error = urllib.error.HTTPError(
            "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
            503,
            "Service Unavailable",
            {},
            io.BytesIO(b"sensitive internal trace"),
        )
        with patch("llm_client.urllib.request.urlopen", side_effect=error):
            result = generate_response_with_metadata("Hello?", [{"content": "My project uses MySQL"}])

        self.assertEqual(result["provider"], "Local Fallback")
        self.assertEqual(result["status"], "api_fallback")
        self.assertFalse(result["api_used"])
        self.assertTrue(result["fallback_used"])
        self.assertIn("HTTP 503", result["error"])
        self.assertNotIn("sensitive internal trace", repr(result))
        self.assertNotIn("test-secret-key", repr(result))

    def test_provider_tracking_distinguishes_local_mode_and_hides_key(self) -> None:
        with patch("llm_client.urllib.request.urlopen") as urlopen:
            local_result = generate_response_with_metadata("Hello?", [], local_only=True)
        self.assertEqual(local_result["provider"], "Local Fallback")
        self.assertEqual(local_result["status"], "local_mode")
        self.assertFalse(local_result["api_used"])
        self.assertFalse(local_result["fallback_used"])
        self.assertIsNone(local_result["error"])
        urlopen.assert_not_called()

        with patch.dict(
            os.environ,
            {"LLM_API_KEY": "gemini-secret-key", "LLM_BASE_URL": DEFAULT_BASE_URL, "LLM_MODEL": "gemini-2.5-flash"},
            clear=False,
        ):
            cfg = get_configured_provider_info()
        self.assertTrue(cfg["api_configured"])
        self.assertEqual(cfg["provider"], "Gemini API")
        self.assertEqual(cfg["model"], "gemini-2.5-flash")
        self.assertNotIn("gemini-secret-key", repr(cfg))

    def test_summarize_api_diagnostics_success_shows_provider_and_model(self) -> None:
        responses = [
            FakeResponse({"data": [{"id": "gemini-2.5-flash"}]}),
            FakeResponse({"choices": [{"message": {"content": "OK"}}]}),
        ]
        with patch.dict(
            os.environ,
            {
                "LLM_API_KEY": "gemini-secret-key",
                "LLM_BASE_URL": DEFAULT_BASE_URL,
                "LLM_MODEL": "gemini-2.5-flash",
            },
            clear=False,
        ):
            with patch("llm_client.urllib.request.urlopen", side_effect=responses):
                diagnostics = diagnose_api()
                summary = summarize_api_diagnostics(diagnostics)

        self.assertTrue(summary["ok"])
        self.assertEqual(summary["title"], "API Test Succeeded")
        self.assertEqual(summary["provider"], "Gemini API")
        self.assertEqual(summary["model"], "gemini-2.5-flash")
        self.assertIn("Gemini API", summary["summary"])
        self.assertIn("gemini-2.5-flash", summary["summary"])
        self.assertEqual(len(summary["checks"]), 2)
        self.assertTrue(all(check["ok"] for check in summary["checks"]))
        self.assertNotIn("gemini-secret-key", repr(summary))

    def test_summarize_api_diagnostics_failure_sanitizes_error_and_hides_secrets(self) -> None:
        http_401 = urllib.error.HTTPError(
            "https://generativelanguage.googleapis.com/v1beta/openai/models",
            401,
            "Unauthorized",
            {"Authorization": "Bearer gemini-secret-key"},
            io.BytesIO(b"secret raw provider error payload"),
        )
        http_404 = urllib.error.HTTPError(
            "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
            404,
            "Not Found",
            {},
            io.BytesIO(b"secret raw model trace"),
        )
        with patch.dict(
            os.environ,
            {
                "LLM_API_KEY": "gemini-secret-key",
                "LLM_BASE_URL": DEFAULT_BASE_URL,
                "LLM_MODEL": "gemini-2.5-flash",
            },
            clear=False,
        ):
            with patch("llm_client.urllib.request.urlopen", side_effect=[http_401, http_404]):
                diagnostics = diagnose_api()
                summary = summarize_api_diagnostics(diagnostics)

        self.assertFalse(summary["ok"])
        self.assertEqual(summary["title"], "API Test Failed")
        self.assertEqual(summary["provider"], "Gemini API")
        self.assertEqual(summary["model"], "gemini-2.5-flash")
        self.assertIn("HTTP 401", summary["summary"])
        self.assertIn("rejected authentication", summary["summary"])
        self.assertNotIn("gemini-secret-key", repr(summary))
        self.assertNotIn("secret raw", repr(summary))
        self.assertNotIn("Authorization", repr(summary))

    def test_gemini_base_url_normalization_and_sanitized_request_logging(self) -> None:
        for bad_base in (
            "https://generativelanguage.googleapis.com/v1beta/openai/models",
            "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
            "https://generativelanguage.googleapis.com/v1beta/",
        ):
            responses = [
                FakeResponse({"data": [{"id": "models/gemini-3.5-flash-lite"}]}),
                FakeResponse({"choices": [{"message": {"content": "OK"}}]}),
            ]
            with self.subTest(bad_base=bad_base):
                with patch.dict(
                    os.environ,
                    {
                        "LLM_API_KEY": "gemini-secret-key",
                        "LLM_BASE_URL": bad_base,
                        "LLM_MODEL": "gemini-3.5-flash-lite",
                    },
                    clear=False,
                ):
                    with patch("llm_client.urllib.request.urlopen", side_effect=responses) as urlopen:
                        with self.assertLogs("acmf.llm_client", level="INFO") as logs:
                            diagnostics = diagnose_api()
                self.assertEqual(
                    urlopen.call_args_list[0].args[0].full_url,
                    "https://generativelanguage.googleapis.com/v1beta/openai/models",
                )
                self.assertEqual(
                    urlopen.call_args_list[1].args[0].full_url,
                    "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
                )
                self.assertTrue(all(d["ok"] for d in diagnostics))
                self.assertEqual(diagnostics[0]["method"], "GET")
                self.assertEqual(diagnostics[1]["method"], "POST")
                joined_logs = "\n".join(logs.output)
                self.assertIn("method=GET url=https://generativelanguage.googleapis.com/v1beta/openai/models", joined_logs)
                self.assertIn(
                    "method=POST url=https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
                    joined_logs,
                )
                self.assertNotIn("gemini-secret-key", joined_logs)
                self.assertNotIn("Authorization", joined_logs)

    def test_gemini_404_deprecated_model_reports_actionable_hint_and_no_fake_success(self) -> None:
        models_ok = FakeResponse({"data": [{"id": "models/gemini-2.5-flash"}] * 70})
        gemini_404_body = json.dumps([
            {
                "error": {
                    "code": 404,
                    "message": (
                        "This model models/gemini-2.5-flash is no longer available to new users. "
                        "Please update your code to use models/gemini-3.5-flash-lite for the latest features."
                    ),
                    "status": "NOT_FOUND",
                }
            }
        ]).encode("utf-8")
        chat_404 = urllib.error.HTTPError(
            "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
            404,
            "Not Found",
            {},
            io.BytesIO(gemini_404_body),
        )
        with patch.dict(
            os.environ,
            {
                "LLM_API_KEY": "gemini-secret-key",
                "LLM_BASE_URL": DEFAULT_BASE_URL,
                "LLM_MODEL": "gemini-2.5-flash",
            },
            clear=False,
        ):
            with patch("llm_client.urllib.request.urlopen", side_effect=[models_ok, chat_404]) as urlopen:
                diagnostics = diagnose_api()

            chat_req = urlopen.call_args_list[1].args[0]
            self.assertEqual(
                chat_req.full_url,
                "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
            )
            self.assertEqual(json.loads(chat_req.data)["model"], "gemini-2.5-flash")
            self.assertTrue(diagnostics[0]["ok"])
            self.assertFalse(diagnostics[1]["ok"])
            self.assertEqual(diagnostics[1]["status"], 404)
            self.assertIn("no longer available", diagnostics[1]["message"])
            self.assertIn("gemini-3.5-flash-lite", diagnostics[1]["message"])

            chat_404_again = urllib.error.HTTPError(
                "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
                404,
                "Not Found",
                {},
                io.BytesIO(gemini_404_body),
            )
            with patch("llm_client.urllib.request.urlopen", side_effect=chat_404_again):
                result = generate_response_with_metadata("Hello", [])
            self.assertFalse(result["api_used"])
            self.assertTrue(result["fallback_used"])
            self.assertEqual(result["status"], "api_fallback")
            self.assertIn("gemini-3.5-flash-lite", result["error"])


if __name__ == "__main__":
    unittest.main()
