from datetime import datetime, timedelta, timezone
import unittest

from context_manager import (
    build_dashboard_metrics,
    evaluate_context,
    extract_memories,
    identify_intent,
    is_useful_memory,
    select_context,
)


class AdaptiveContextTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 10, 22, tzinfo=timezone.utc)

    def test_weather_pin_scopes_out_other_locations(self) -> None:
        memories = [
            {
                "memory_id": 1,
                "content": "Weather preferences for PIN 412213",
                "frequency": 1,
                "usefulness": 0.5,
                "last_used": self.now,
            },
            {
                "memory_id": 2,
                "content": "Frequent weather checks for PIN 400001",
                "frequency": 50,
                "usefulness": 1.0,
                "last_used": self.now,
            },
            {
                "memory_id": 3,
                "content": "Favorite pasta recipe",
                "frequency": 30,
                "usefulness": 1.0,
                "last_used": self.now,
            },
        ]

        result = select_context("What is the weather for PIN 412213?", memories, 128, self.now)

        self.assertEqual(identify_intent("weather for PIN 412213"), {"intent": "weather", "pin": "412213"})
        self.assertEqual([item["memory_id"] for item in result["selected"]], [1])
        self.assertEqual(result["pin"], "412213")
        excluded = {item["memory_id"]: item["reason"] for item in result["excluded"]}
        self.assertIn("Different location", excluded[2])
        self.assertIn("scoped", excluded[3])

    def test_budget_excludes_low_ranked_memories_and_full_history_costs_more(self) -> None:
        memories = [
            {"content": "My preferred meeting time is 9am", "frequency": 5, "usefulness": 0.8,
             "last_used": self.now},
            {"content": "My preferred meeting place is the main office", "frequency": 1, "usefulness": 0.5,
             "last_used": self.now},
        ]
        result = select_context("What is my preferred meeting time?", memories, 9, self.now)
        history = [
            {"role": "user", "content": "What is my preferred meeting time?"},
            {"role": "assistant", "content": "Earlier unrelated discussion about a pasta recipe."},
            {"role": "user", "content": "My preferred meeting time is 9am"},
        ]

        self.assertLessEqual(result["used_tokens"], 9)
        self.assertTrue(result["excluded"])
        comparison = evaluate_context("What is my preferred meeting time?", result["selected"], history)
        self.assertLess(comparison["adaptive_tokens"], comparison["full_history_tokens"])
        self.assertGreater(comparison["adaptive_relevance"], comparison["full_history_relevance"])

    def test_follow_up_inherits_location_and_selects_recent_turns(self) -> None:
        history = [
            {"role": "user", "content": "What is the weather for PIN 412213?", "created_at": self.now},
            {"role": "assistant", "content": "I cannot verify live weather for PIN 412213.",
             "created_at": self.now},
        ]

        result = select_context("What about Friday?", [], 128, self.now, recent_history=history)

        self.assertEqual(result["intent"], "weather")
        self.assertEqual(result["pin"], "412213")
        self.assertEqual(result["selected"][0]["source"], "conversation")
        self.assertTrue(any("412213" in item["content"] for item in result["selected"]))

    def test_standalone_query_with_and_does_not_inherit_previous_pin(self) -> None:
        history = [
            {"role": "user", "content": "What is the weather for PIN 412213?", "created_at": self.now},
        ]
        memories = [
            {
                "memory_id": 10,
                "content": "Python and JavaScript are popular programming languages",
                "frequency": 2,
                "usefulness": 0.7,
                "last_used": self.now,
            },
        ]

        result = select_context(
            "Tell me about Python and JavaScript",
            memories,
            128,
            self.now,
            recent_history=history,
        )

        self.assertIsNone(result["pin"])
        self.assertEqual([item["memory_id"] for item in result["selected"]], [10])

    def test_follow_up_deduplicates_memory_and_recent_history_and_excludes_self(self) -> None:
        memories = [
            {
                "memory_id": 1,
                "content": "What is the weather for PIN 412213?",
                "frequency": 1,
                "usefulness": 0.5,
                "last_used": self.now,
            },
            {
                "memory_id": 2,
                "content": "What about Friday?",
                "frequency": 1,
                "usefulness": 0.5,
                "last_used": self.now,
            },
        ]
        history = [
            {"role": "user", "content": "What is the weather for PIN 412213?", "created_at": self.now},
        ]

        result = select_context("What about Friday?", memories, 128, self.now, recent_history=history)
        contents = [item["content"] for item in result["selected"]]

        self.assertEqual(contents.count("What is the weather for PIN 412213?"), 1)
        self.assertNotIn("What about Friday?", contents)

    def test_zero_budget_and_recency_decay_scoring(self) -> None:
        older = self.now - timedelta(days=14)
        memories = [
            {
                "memory_id": 1,
                "content": "Project deadline is Monday morning",
                "frequency": 1,
                "usefulness": 0.5,
                "last_used": older.replace(tzinfo=None),
            },
            {
                "memory_id": 2,
                "content": "Project deadline is Monday evening",
                "frequency": 1,
                "usefulness": 0.5,
                "last_used": self.now,
            },
        ]

        ranked_result = select_context("When is the project deadline?", memories, 256, self.now)
        self.assertEqual([item["memory_id"] for item in ranked_result["selected"]], [2, 1])

        zero_budget_result = select_context("When is the project deadline?", memories, 0, self.now)
        self.assertEqual(zero_budget_result["selected"], [])
        self.assertEqual(zero_budget_result["used_tokens"], 0)
        self.assertTrue(all(item["reason"] == "Context budget reached" for item in zero_budget_result["excluded"]))

    def test_is_useful_memory_filters_noise_and_preserves_useful_inputs(self) -> None:
        negative_cases = [
            "",
            "hello",
            "Good morning!",
            "Thanks!",
            "What about Friday?",
            "What is the weather for PIN 412213?",
            "How does feature hashing work?",
            "Where is the lab",
            "Explain neural networks.",
            "Write a Python function to sort a list.",
            "Give me 5 study tips.",
            "Tell me about my project.",
            "I am busy right now.",
            "I am feeling tired today.",
            "Remind me in 10 minutes.",
            "I am fine.",
            "Just checking today's weather.",
        ]
        for text in negative_cases:
            with self.subTest(negative=text):
                self.assertFalse(is_useful_memory(text))
                self.assertEqual(extract_memories(text), [])

        positive_cases = [
            "My name is Aarav and I live in Pune, PIN 412213.",
            "I am a B.Tech CSE student in my final year.",
            "My project guide is Prof. Kulkarni.",
            "My CGPA is 8.9.",
            "Our project uses Python, Streamlit, and MySQL.",
            "My preferred meeting time is 9am",
            "I prefer concise bullet-point explanations.",
            "I am vegetarian and avoid spicy food.",
            "Remember that my API budget limit is 512 tokens.",
            "Weather preferences for PIN 412213",
        ]
        for text in positive_cases:
            with self.subTest(positive=text):
                self.assertTrue(is_useful_memory(text))

    def test_extract_memories_separates_useful_facts_from_mixed_prompt(self) -> None:
        prompt = (
            "Hi! I am Rohan, a B.Tech CSE student at Prof. Rao's lab. "
            "Our project uses MySQL 8.0. "
            "I am Rohan, a B.Tech CSE student at Prof. Rao's lab. "
            "Can you explain feature hashing?"
        )
        extracted = extract_memories(prompt)
        self.assertEqual(
            extracted,
            [
                "I am Rohan, a B.Tech CSE student at Prof. Rao's lab.",
                "Our project uses MySQL 8.0.",
            ],
        )

    def test_extract_memories_strips_greeting_prefix_when_followed_by_fact(self) -> None:
        extracted = extract_memories("Hello, I prefer morning study sessions")
        self.assertEqual(extracted, ["I prefer morning study sessions"])

    def test_evaluate_context_empty_history_avoids_misleading_savings(self) -> None:
        selected = [{"content": "My preferred meeting time is 9am"}]
        comparison = evaluate_context("What is my meeting time?", selected, [])

        self.assertEqual(comparison["full_history_tokens"], 0)
        self.assertFalse(comparison["has_prior_history"])
        self.assertGreater(comparison["full_history_prompt_tokens"], 0)
        self.assertIsNone(comparison["token_savings_pct"])
        self.assertIsNone(comparison["prompt_token_savings_pct"])

    def test_evaluate_context_fair_prompt_comparison_and_valid_savings(self) -> None:
        selected = [{"content": "My preferred meeting time is 9am"}]
        history_before = [
            {"role": "user", "content": "Tell me a long story about pasta and travel plans."},
            {"role": "assistant", "content": "Here is a detailed multi-paragraph response about pasta recipes and Italian cities."},
            {"role": "user", "content": "My preferred meeting time is 9am"},
        ]
        comparison = evaluate_context("What is my meeting time?", selected, history_before)

        self.assertTrue(comparison["has_prior_history"])
        self.assertGreater(comparison["full_history_tokens"], comparison["adaptive_tokens"])
        self.assertGreater(comparison["full_history_prompt_tokens"], comparison["adaptive_prompt_tokens"])
        self.assertIsNotNone(comparison["token_savings_pct"])
        self.assertGreater(comparison["token_savings_pct"], 0.0)
        self.assertIsNotNone(comparison["prompt_token_savings_pct"])
        self.assertGreater(comparison["prompt_token_savings_pct"], 0.0)

    def test_evaluate_context_negative_savings_not_inflated(self) -> None:
        selected = [{"content": "Our project uses Python, Streamlit, MySQL, and deterministic feature hashing."}]
        short_history = [{"role": "user", "content": "Hi"}]
        comparison = evaluate_context("What stack do we use?", selected, short_history)

        self.assertTrue(comparison["has_prior_history"])
        self.assertLess(comparison["token_savings_pct"], 0.0)

    def test_build_dashboard_metrics_computes_utilization_and_provider(self) -> None:
        report = {
            "budget_tokens": 512,
            "used_tokens": 64,
            "selected": [{"content": "Fact 1"}, {"content": "Fact 2"}],
            "excluded": [{"content": "Old fact", "reason": "No meaningful query match"}],
            "comparison": {
                "adaptive_tokens": 64,
                "full_history_tokens": 256,
                "adaptive_prompt_tokens": 74,
                "full_history_prompt_tokens": 266,
                "token_savings_pct": 75.0,
                "prompt_token_savings_pct": 72.2,
            },
        }
        provider_info = {
            "provider": "Gemini API",
            "status": "api_success",
            "model": "gemini-2.5-flash",
        }
        metrics = build_dashboard_metrics(report, provider_info=provider_info)

        self.assertEqual(metrics["budget_tokens"], 512)
        self.assertEqual(metrics["used_tokens"], 64)
        self.assertEqual(metrics["budget_utilization_pct"], 12.5)
        self.assertEqual(metrics["selected_count"], 2)
        self.assertEqual(metrics["excluded_count"], 1)
        self.assertEqual(metrics["adaptive_tokens"], 64)
        self.assertEqual(metrics["full_history_tokens"], 256)
        self.assertEqual(metrics["token_savings_pct"], 75.0)
        self.assertEqual(metrics["provider"], "Gemini API")
        self.assertEqual(metrics["provider_status"], "api_success")


if __name__ == "__main__":
    unittest.main()
