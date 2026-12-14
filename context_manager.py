"""Lightweight intent detection, memory ranking, and context evaluation."""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, Iterable


_TOKEN_RE = re.compile(r"[a-z0-9]+", re.IGNORECASE)
_PIN_RE = re.compile(r"\b[1-9]\d{5}\b")
_EXPLICIT_FOLLOW_UP_RE = re.compile(
    r"\b(what about|how about|what else|tell me more|more details|same for|and for)\b",
    re.I,
)
_LEADING_CONTINUATION_RE = re.compile(
    r"^\s*(and|also|then|again|plus|next)\b",
    re.I,
)
_ANAPHORIC_RE = re.compile(
    r"\b(it|its|that|this|those|these|there|same|above|previous|earlier)\b",
    re.I,
)
_GREETING_OR_FILLER_RE = re.compile(
    r"^\s*(hi|hello|hey|hey there|good morning|good afternoon|good evening|good night|"
    r"how are you|nice to meet you|see you|take care|welcome|ok|okay|k|thanks|"
    r"thank you|thx|bye|goodbye|yes|no|nope|yep|cool|nice|great|sure|got it|"
    r"sounds good|alright|fine|nothing much)[.!?\s]*$",
    re.I,
)
_LEADING_GREETING_PREFIX_RE = re.compile(
    r"^\s*(?:hi|hello|hey|good morning|good afternoon|good evening|thanks|thank you|ok|okay)[,!\s]+",
    re.I,
)
_QUESTION_START_RE = re.compile(
    r"^\s*(?:what|who|whom|whose|which|why|how|"
    r"(?:when|where)\s+(?:is|are|was|were|do|does|did|can|could|will|would|should|shall)|"
    r"(?:is|are|was|were|do|does|did|can|could|will|would|should|shall|may|might)\b)",
    re.I,
)
_GENERIC_REQUEST_RE = re.compile(
    r"^\s*(?:(?:please\s+)?(?:explain|describe|summarize|summarise|tell\s+me|give\s+me|"
    r"show\s+me|write|create|generate|make|build|list|compare|define|help\s+me|"
    r"check|find|search|calculate|compute|convert|translate|solve|fix|debug|"
    r"analyze|analyse|suggest|recommend|outline|draft|teach\s+me|walk\s+me\s+through|"
    r"provide|print|output|run|execute)\b|"
    r"(?:i\s+need\s+help|i\s+want\s+you\s+to|i\s+need\s+you\s+to|could\s+you|"
    r"would\s+you|can\s+you|please\s+help|let'?s)\b)",
    re.I,
)
_TEMPORARY_RE = re.compile(
    r"(?:"
    r"\b(?:right now|at the moment|for a (?:sec|second|minute|moment)|hold on|"
    r"wait a (?:sec|second|minute)|brb|be right back|just checking|"
    r"remind me in \d+|in \d+ (?:seconds?|minutes?|hours?)|for now|temporarily)\b|"
    r"\b(?:today'?s|tomorrow'?s|tonight'?s|current)\s+"
    r"(?:weather|forecast|temperature|rain|humidity|news|score|price|traffic)\b|"
    r"\b(?:i am|i'm|im|feeling)\s+(?:very\s+|a bit\s+|so\s+)?"
    r"(?:tired|sleepy|hungry|thirsty|bored|busy|free|sick|exhausted|stressed|"
    r"fine|good|well|okay|ok|alright|back|here|ready|waiting|driving|walking|"
    r"eating|sleeping|doing (?:fine|good|well))\b|"
    r"\b(?:having (?:lunch|dinner|breakfast|coffee|tea)|going (?:out|to bed|to sleep)|"
    r"heading out|on my way)\b|"
    r"^\s*(?:testing|test)\b"
    r")",
    re.I,
)
_DURABLE_FACT_RE = re.compile(
    r"(?:"
    r"\b(?:my name is|i am|i'm|i live|i stay|i reside|i moved|i'm from|i am from|"
    r"my hometown|my address|my city|my location|my pin|pin code|my job|i work|"
    r"my role|my profession|my hobby|my hobbies|i speak|my native|my birthday|my age)\b|"
    r"\b(?:student|college|university|institute|school|degree|b\.?tech|m\.?tech|"
    r"b\.?e\.?|b\.?sc|m\.?sc|mca|bca|phd|semester|sem|cgpa|gpa|grade|marks|"
    r"percentage|branch|major|minor|course|coursework|subject|syllabus|thesis|"
    r"dissertation|professor|prof\.|faculty|guide|mentor|exam|exams|graduation|"
    r"graduating|batch|enrolled|studying|study at|majoring)\b|"
    r"\b(?:project|framework|acmf|capstone|architecture|module|backend|frontend|"
    r"database|mysql|postgresql|mongodb|streamlit|react|fastapi|django|flask|api|"
    r"pipeline|model|algorithm|feature hashing|dataset|tech stack|repository|repo|"
    r"sprint|milestone|deadline|deployed|deployment|building|developing|implemented|"
    r"we use|our system|our app|my app|our team)\b|"
    r"\b(?:prefer|preference|preferences|preferred|favorite|favourite|dislike|"
    r"allergic|vegetarian|vegan|lactose|gluten|diet|my goal|i like|i love|"
    r"i hate|i don't like|i do not like|i avoid|i enjoy|always use|never use)\b|"
    r"\b(?:remember that|note that|keep in mind|"
    r"my [a-z0-9_-]+ (?:is|are|was|has|uses|runs)|"
    r"our [a-z0-9_-]+ (?:is|are|was|has|uses|runs)|"
    r"i (?:use|have|own|want to build|want to learn|plan to))\b"
    r")",
    re.I,
)
_ABBREVIATION_DOT_RE = re.compile(
    r"\b(dr|prof|mr|mrs|ms|jr|sr|vs|etc|e\.g|i\.e)\.\s+",
    re.I,
)
_STOP_WORDS = {
    "a", "about", "an", "and", "are", "as", "at", "be", "by", "can", "could",
    "do", "for", "from", "give", "i", "in", "is", "it", "me", "my", "of", "on",
    "or", "please", "should", "tell", "that", "the", "this", "to", "was", "what",
    "when", "where", "which", "with", "would", "you", "your",
}
_INTENTS = {
    "weather": re.compile(r"\b(weather|forecast|temperature|rain|sunny|humidity)\b", re.I),
    "travel": re.compile(r"\b(travel|trip|flight|hotel|visit|commute)\b", re.I),
    "food": re.compile(r"\b(food|recipe|restaurant|meal|diet|eat)\b", re.I),
    "work": re.compile(r"\b(work|project|meeting|deadline|job|task)\b", re.I),
}
_VECTOR_SIZE = 128


def normalize_memory_text(text: str) -> str:
    """Normalize text for duplicate detection without altering stored display text."""
    collapsed = " ".join(text.strip().lower().split())
    return collapsed.rstrip(".!?")


def tokenize(text: str) -> list[str]:
    """Return normalized content words for compact lexical matching."""
    return [
        token.lower()
        for token in _TOKEN_RE.findall(text)
        if token.lower() not in _STOP_WORDS and len(token) > 1
    ]


def extract_pins(text: str) -> list[str]:
    """Extract unique valid six-digit Indian PIN codes in order of appearance."""
    return list(dict.fromkeys(_PIN_RE.findall(text)))


def identify_intent(query: str) -> dict[str, str | None]:
    """Detect a small set of useful intents and Indian six-digit PIN codes."""
    intent = next((name for name, pattern in _INTENTS.items() if pattern.search(query)), "general")
    pins = extract_pins(query)
    return {"intent": intent, "pin": pins[0] if pins else None}


def _is_follow_up_query(query: str, query_tokens: list[str]) -> bool:
    """Detect elliptical or anaphoric follow-ups without flagging standalone queries."""
    if _EXPLICIT_FOLLOW_UP_RE.search(query) or _LEADING_CONTINUATION_RE.search(query):
        return True
    words = query.split()
    if _ANAPHORIC_RE.search(query) and len(words) <= 8:
        return True
    return len(query_tokens) <= 1 and len(words) <= 4


def _split_candidate_sentences(text: str) -> list[str]:
    """Split input into sentences while preserving common academic/title abbreviations."""
    sentences: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        protected = _ABBREVIATION_DOT_RE.sub(lambda m: f"{m.group(1)}\x00 ", line)
        for part in re.split(r"(?<=[.!?])\s+", protected):
            restored = part.replace("\x00", ".").strip()
            if restored:
                sentences.append(restored)
    return sentences


def _is_useful_sentence(sentence: str) -> str | None:
    """Return a clean long-term memory sentence or None for ephemeral/non-memory text."""
    cleaned = sentence.strip()
    if not cleaned or _GREETING_OR_FILLER_RE.match(cleaned):
        return None

    stripped = _LEADING_GREETING_PREFIX_RE.sub("", cleaned).strip()
    if stripped and not _GREETING_OR_FILLER_RE.match(stripped):
        cleaned = stripped

    if cleaned.endswith("?") or _QUESTION_START_RE.match(cleaned):
        return None
    if _GENERIC_REQUEST_RE.match(cleaned) or _TEMPORARY_RE.search(cleaned):
        return None

    pins = extract_pins(cleaned)
    tokens = tokenize(cleaned)
    if not tokens and not pins:
        return None
    if _DURABLE_FACT_RE.search(cleaned):
        return cleaned
    if not pins and _is_follow_up_query(cleaned, tokens) and len(tokens) <= 2:
        return None
    if pins and len(tokens) >= 2:
        return cleaned
    return None


def extract_memories(text: str) -> list[str]:
    """Extract deduplicated long-term useful memory statements from user text."""
    extracted: list[str] = []
    seen: set[str] = set()
    for sentence in _split_candidate_sentences(text):
        candidate = _is_useful_sentence(sentence)
        if not candidate:
            continue
        norm = normalize_memory_text(candidate)
        if norm and norm not in seen:
            seen.add(norm)
            extracted.append(candidate)
    return extracted


def is_useful_memory(text: str) -> bool:
    """Return True when the text yields at least one long-term useful memory."""
    return bool(extract_memories(text))


@lru_cache(maxsize=4096)
def _hash_token_bucket(token: str) -> tuple[int, float]:
    """Cache deterministic bucket index and sign per token to minimize CPU overhead."""
    digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest()
    value = int.from_bytes(digest, "big")
    return value % _VECTOR_SIZE, (1.0 if value & 1 else -1.0)


def _embedding_from_tokens(tokens: list[str]) -> tuple[list[float], float]:
    """Create a deterministic signed feature-hash embedding and its L2 norm."""
    vector = [0.0] * _VECTOR_SIZE
    counts = Counter(tokens)
    for token, count in counts.items():
        bucket, sign = _hash_token_bucket(token)
        vector[bucket] += sign * (1.0 + math.log(count))
    norm = math.sqrt(sum(value * value for value in vector))
    return vector, norm


def _embedding(text: str) -> list[float]:
    """Create a deterministic signed feature-hash embedding without model downloads."""
    return _embedding_from_tokens(tokenize(text))[0]


def _cosine(left: list[float], right: list[float]) -> float:
    left_norm = math.sqrt(sum(value * value for value in left))
    right_norm = math.sqrt(sum(value * value for value in right))
    if not left_norm or not right_norm:
        return 0.0
    return max(0.0, sum(a * b for a, b in zip(left, right)) / (left_norm * right_norm))


def _build_query_profile(query: str) -> tuple[set[str], list[float], float]:
    tokens = tokenize(query)
    vector, norm = _embedding_from_tokens(tokens)
    return set(tokens), vector, norm


def _relevance_with_profile(
    query_profile: tuple[set[str], list[float], float], content: str
) -> float:
    query_tokens, query_vec, query_norm = query_profile
    if not query_tokens or not query_norm:
        return 0.0
    memory_token_list = tokenize(content)
    memory_tokens = set(memory_token_list)
    if not memory_tokens:
        return 0.0
    overlap = len(query_tokens & memory_tokens) / len(query_tokens)
    memory_vec, memory_norm = _embedding_from_tokens(memory_token_list)
    if not memory_norm:
        embedding_similarity = 0.0
    else:
        dot = sum(a * b for a, b in zip(query_vec, memory_vec))
        embedding_similarity = max(0.0, dot / (query_norm * memory_norm))
    return min(1.0, 0.65 * overlap + 0.35 * embedding_similarity)


def relevance_score(query: str, content: str) -> float:
    """Blend hashed-vector cosine similarity with direct term coverage."""
    return _relevance_with_profile(_build_query_profile(query), content)


def estimate_tokens(text: str) -> int:
    """Estimate token use cheaply; this is a display/budget approximation."""
    return max(1, math.ceil(len(text) / 4)) if text else 0


def _as_datetime(value: Any, default: datetime | None = None) -> datetime:
    if isinstance(value, datetime):
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return (
                parsed.replace(tzinfo=timezone.utc)
                if parsed.tzinfo is None
                else parsed.astimezone(timezone.utc)
            )
        except ValueError:
            pass
    return default or datetime.now(timezone.utc)


def _recency_score(value: Any, now: datetime) -> float:
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    else:
        now = now.astimezone(timezone.utc)
    last_used = _as_datetime(value, default=now)
    age_hours = max(0.0, (now - last_used).total_seconds() / 3600)
    return math.exp(-age_hours / (24 * 7))


def _memory_score(
    relevance: float, frequency: int, last_used: Any, usefulness: float, now: datetime
) -> float:
    frequency_score = min(1.0, math.log1p(max(0, frequency)) / math.log1p(20))
    recency = _recency_score(last_used, now)
    utility = max(0.0, min(1.0, float(usefulness)))
    return 0.58 * relevance + 0.18 * frequency_score + 0.14 * recency + 0.10 * utility


def select_context(
    query: str,
    memories: Iterable[dict[str, Any]],
    budget_tokens: int,
    now: datetime | None = None,
    recent_history: Iterable[dict[str, Any]] = (),
) -> dict[str, Any]:
    """Rank memories and fit relevant items into a strict approximate-token budget."""
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    budget_tokens = max(0, int(budget_tokens))
    intent = identify_intent(query)
    query_pins = extract_pins(query)
    history = list(recent_history)
    query_tokens = tokenize(query)
    is_follow_up = _is_follow_up_query(query, query_tokens)

    if is_follow_up and not query_pins:
        for turn in reversed(history):
            turn_text = str(turn.get("content", ""))
            previous_intent = identify_intent(turn_text)
            previous_pins = extract_pins(turn_text)
            same_or_general = (
                intent["intent"] == "general"
                or previous_intent["intent"] == "general"
                or intent["intent"] == previous_intent["intent"]
            )
            if same_or_general and (previous_pins or previous_intent["intent"] != "general"):
                intent = {
                    "intent": (
                        previous_intent["intent"]
                        if intent["intent"] == "general"
                        else intent["intent"]
                    ),
                    "pin": previous_pins[0] if previous_pins else None,
                }
                if previous_pins:
                    query_pins = previous_pins
                break

    ranked: list[dict[str, Any]] = []
    excluded: list[dict[str, Any]] = []
    seen_keys: set[str] = set()
    query_norm = normalize_memory_text(query)

    candidates: list[tuple[dict[str, Any], str]] = []
    for memory in memories:
        content = str(memory.get("content", "")).strip()
        if not content:
            continue
        norm_key = normalize_memory_text(content)
        if norm_key == query_norm or norm_key in seen_keys:
            continue
        seen_keys.add(norm_key)
        candidates.append((memory, "memory"))

    if is_follow_up:
        for turn in history:
            content = str(turn.get("content", "")).strip()
            if turn.get("role") not in {"user", "assistant"} or not content:
                continue
            norm_key = normalize_memory_text(content)
            if norm_key == query_norm or norm_key in seen_keys:
                continue
            seen_keys.add(norm_key)
            candidates.append((
                {
                    "content": content,
                    "frequency": 1,
                    "usefulness": 0.65,
                    "last_used": turn.get("created_at", now),
                },
                "conversation",
            ))

    query_profile = _build_query_profile(query)

    for original, source in candidates:
        memory = dict(original)
        content = str(memory.get("content", "")).strip()
        tokens = estimate_tokens(content)
        memory_pins = extract_pins(content)

        if query_pins and memory_pins and not any(pin in query_pins for pin in memory_pins):
            excluded.append({
                **memory,
                "relevance": 0.0,
                "score": 0.0,
                "tokens": tokens,
                "reason": f"Different location (PIN {', '.join(memory_pins)})",
            })
            continue
        if query_pins and not memory_pins:
            excluded.append({
                **memory,
                "relevance": 0.0,
                "score": 0.0,
                "tokens": tokens,
                "reason": "Location query is scoped to the requested PIN",
            })
            continue

        relevance = _relevance_with_profile(query_profile, content)
        if query_pins and any(pin in query_pins for pin in memory_pins):
            relevance = max(relevance, 1.0)
        if source == "conversation" and is_follow_up:
            relevance = max(relevance, 0.25)
        if relevance <= 0.01:
            excluded.append({
                **memory,
                "relevance": relevance,
                "score": 0.0,
                "tokens": tokens,
                "reason": "No meaningful query match",
            })
            continue

        raw_frequency = memory.get("frequency")
        frequency = int(raw_frequency) if raw_frequency is not None else 1
        raw_usefulness = memory.get("usefulness")
        usefulness = float(raw_usefulness) if raw_usefulness is not None else 0.5
        score = _memory_score(
            relevance,
            frequency,
            memory.get("last_used", memory.get("created_at")),
            usefulness,
            now,
        )
        ranked.append({
            **memory,
            "source": source,
            "relevance": relevance,
            "score": score,
            "tokens": tokens,
        })

    ranked.sort(key=lambda item: (-item["score"], -item["relevance"], item["tokens"]))
    selected: list[dict[str, Any]] = []
    used_tokens = 0
    for memory in ranked:
        if used_tokens + memory["tokens"] <= budget_tokens:
            selected.append(memory)
            used_tokens += memory["tokens"]
        else:
            excluded.append({**memory, "reason": "Context budget reached"})

    return {
        "intent": intent["intent"],
        "pin": intent["pin"],
        "budget_tokens": budget_tokens,
        "used_tokens": used_tokens,
        "selected": selected,
        "excluded": excluded,
    }


def evaluate_context(
    query: str,
    selected_memories: Iterable[dict[str, Any]],
    full_history: Iterable[dict[str, Any]],
) -> dict[str, float | int | bool | None]:
    """Compare adaptive memory context fairly against the conversation history baseline."""
    selected = list(selected_memories)
    history = list(full_history)
    query_clean = query.strip()

    adaptive_text = "\n".join(
        str(item.get("content", "")) for item in selected if item.get("content")
    )
    history_text = "\n".join(
        str(item.get("content", "")) for item in history if item.get("content")
    )
    adaptive_tokens = estimate_tokens(adaptive_text)
    full_history_tokens = estimate_tokens(history_text)
    query_tokens = estimate_tokens(query_clean)

    adaptive_prompt_text = "\n".join(
        part for part in (adaptive_text, query_clean) if part
    )
    query_already_in_history = (
        bool(history)
        and bool(query_clean)
        and normalize_memory_text(str(history[-1].get("content", "")))
        == normalize_memory_text(query_clean)
    )
    full_history_prompt_text = (
        history_text
        if query_already_in_history
        else "\n".join(part for part in (history_text, query_clean) if part)
    )
    adaptive_prompt_tokens = estimate_tokens(adaptive_prompt_text)
    full_history_prompt_tokens = estimate_tokens(full_history_prompt_text)

    query_profile = _build_query_profile(query)
    adaptive_relevance = (
        sum(_relevance_with_profile(query_profile, str(item.get("content", ""))) for item in selected) / len(selected)
        if selected else 0.0
    )
    history_relevance = (
        sum(_relevance_with_profile(query_profile, str(item.get("content", ""))) for item in history) / len(history)
        if history else 0.0
    )

    has_prior_history = full_history_tokens > 0
    token_savings_pct = (
        round((full_history_tokens - adaptive_tokens) / full_history_tokens * 100.0, 1)
        if has_prior_history else None
    )
    prompt_token_savings_pct = (
        round(
            (full_history_prompt_tokens - adaptive_prompt_tokens)
            / full_history_prompt_tokens
            * 100.0,
            1,
        )
        if has_prior_history and full_history_prompt_tokens > 0 else None
    )
    return {
        "adaptive_tokens": adaptive_tokens,
        "adaptive_relevance": adaptive_relevance,
        "full_history_tokens": full_history_tokens,
        "full_history_relevance": history_relevance,
        "query_tokens": query_tokens,
        "adaptive_prompt_tokens": adaptive_prompt_tokens,
        "full_history_prompt_tokens": full_history_prompt_tokens,
        "has_prior_history": has_prior_history,
        "token_savings_pct": token_savings_pct,
        "prompt_token_savings_pct": prompt_token_savings_pct,
    }


def build_dashboard_metrics(
    report: dict[str, Any],
    provider_info: dict[str, Any] | None = None,
    api_error: str | None = None,
) -> dict[str, Any]:
    """Compute evaluation dashboard metrics for a turn's context report."""
    budget_tokens = max(0, int(report.get("budget_tokens", 0)))
    used_tokens = max(0, int(report.get("used_tokens", 0)))
    utilization_pct = (
        round(used_tokens / budget_tokens * 100.0, 1) if budget_tokens > 0 else 0.0
    )
    comparison = report.get("comparison") or {}
    selected_count = len(report.get("selected", []))
    excluded_count = len(report.get("excluded", []))

    provider_data = provider_info if isinstance(provider_info, dict) else {}
    provider_name = provider_data.get("provider")
    provider_status = provider_data.get("status")
    model = provider_data.get("model")
    if not provider_name:
        if api_error:
            provider_name = "Local Fallback"
            provider_status = "api_fallback"
        else:
            provider_name = "Unknown"
            provider_status = "unknown"

    return {
        "budget_tokens": budget_tokens,
        "used_tokens": used_tokens,
        "budget_utilization_pct": utilization_pct,
        "selected_count": selected_count,
        "excluded_count": excluded_count,
        "adaptive_tokens": int(comparison.get("adaptive_tokens", used_tokens)),
        "full_history_tokens": int(comparison.get("full_history_tokens", 0)),
        "adaptive_prompt_tokens": int(
            comparison.get("adaptive_prompt_tokens", used_tokens)
        ),
        "full_history_prompt_tokens": int(
            comparison.get("full_history_prompt_tokens", 0)
        ),
        "token_savings_pct": comparison.get("token_savings_pct"),
        "prompt_token_savings_pct": comparison.get("prompt_token_savings_pct"),
        "provider": provider_name,
        "provider_status": provider_status,
        "model": model,
    }
