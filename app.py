"""Streamlit interface for the Adaptive Context Management Framework."""

from __future__ import annotations

import html
import json
from typing import Any

import streamlit as st
import streamlit.components.v1 as components

from auth_service import AccountSuspendedError, AuthService, AuthServiceError
from context_manager import (
    build_dashboard_metrics,
    evaluate_context,
    extract_memories,
    select_context,
)
from database import Database
from llm_client import (
    diagnose_api,
    generate_response_with_metadata,
    get_configured_provider_info,
    summarize_api_diagnostics,
)
from security import evaluate_production_gates, get_logger, sign_value, verify_signed_value


_LOGGER = get_logger("acmf.app")
_SESSION_COOKIE_NAME = "acmf_session"
_PKCE_COOKIE_NAME = "acmf_pkce"

st.set_page_config(
    page_title="Adaptive Context Management Framework",
    page_icon="◉",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    /* ===== GLOBAL TEXT & THEME STYLES ===== */
    .brand-mark {
        font-size: 1.2rem;
        font-weight: 700;
        letter-spacing: 0.04em;
        color: #163029 !important;
    }

    .auth-header {
        text-align: center;
        padding: 0.5rem 0 0.75rem 0;
    }

    .auth-logo {
        font-size: 1.75rem;
        font-weight: 800;
        letter-spacing: 0.05em;
        color: #163029 !important;
    }

    .auth-app-title {
        font-size: 0.95rem;
        color: #4f5e58 !important;
        margin-top: 0.15rem;
    }

    .subtle {
        color: #4f5e58 !important;
        margin-top: -0.5rem;
        margin-bottom: 1rem;
    }

    .status-line {
        display: inline-block;
        padding: 0.15rem 0.5rem;
        border-radius: 999px;
        background-color: #dcebe3;
        color: #174935 !important;
        font-size: 0.82rem;
        font-weight: 600;
    }

    [data-testid="stAppViewContainer"] {
        background-color: #f4f6f1 !important;
        color: #202a27 !important;
    }

    [data-testid="stAppViewContainer"] h1,
    [data-testid="stAppViewContainer"] h2,
    [data-testid="stAppViewContainer"] h3,
    [data-testid="stAppViewContainer"] p,
    [data-testid="stAppViewContainer"] li,
    [data-testid="stAppViewContainer"] label,
    [data-testid="stAppViewContainer"] small,
    [data-testid="stAppViewContainer"] strong {
        color: #202a27 !important;
    }

    /* Main-area inputs & buttons readable in light/dark themes */
    [data-testid="stAppViewContainer"] input,
    [data-testid="stAppViewContainer"] textarea {
        background-color: #ffffff !important;
        color: #202a27 !important;
        -webkit-text-fill-color: #202a27 !important;
    }

    /* Preserve password eye toggle icon contrast */
    [data-testid="stTextInput"] button {
        background-color: transparent !important;
        border: none !important;
        color: #4f5e58 !important;
    }

    [data-testid="stAppViewContainer"] button[kind="secondary"] {
        background-color: #ffffff !important;
        color: #202a27 !important;
        border: 1px solid #cbd5ce !important;
    }

    [data-testid="stAppViewContainer"] button[kind="tertiary"] {
        color: #174935 !important;
    }

    /* Sidebar styling */
    [data-testid="stSidebar"] section,
    [data-testid="stSidebar"] > div {
        background-color: #e8eee8 !important;
    }

    [data-testid="stSidebar"],
    [data-testid="stSidebar"] p,
    [data-testid="stSidebar"] label,
    [data-testid="stSidebar"] span,
    [data-testid="stSidebar"] small,
    [data-testid="stSidebar"] div {
        color: #202a27 !important;
    }

    [data-testid="stSidebar"] button {
        background-color: #ffffff !important;
        color: #202a27 !important;
        border: 1px solid #cbd5ce !important;
    }

    [data-testid="stSidebar"] button p,
    [data-testid="stSidebar"] button span {
        color: #202a27 !important;
    }

    [data-testid="stSidebar"] button[kind="primary"] {
        background-color: #ff4b4b !important;
        color: #ffffff !important;
        border-color: #ff4b4b !important;
    }

    [data-testid="stSidebar"] button[kind="primary"] p,
    [data-testid="stSidebar"] button[kind="primary"] span {
        color: #ffffff !important;
    }

    /* Chat cards and input */
    [data-testid="stChatMessage"] {
        background: #ffffff !important;
        color: #202a27 !important;
    }

    [data-testid="stChatMessage"] p,
    [data-testid="stChatMessage"] span,
    [data-testid="stChatMessage"] li,
    [data-testid="stChatMessage"] strong {
        color: #202a27 !important;
    }

    [data-testid="stChatInput"] textarea {
        background-color: #ffffff !important;
        color: #202a27 !important;
        -webkit-text-fill-color: #202a27 !important;
    }

    [data-testid="stChatInput"] textarea::placeholder {
        color: #66736e !important;
        -webkit-text-fill-color: #66736e !important;
    }

    /* Context Used expander */
    [data-testid="stExpander"],
    [data-testid="stExpander"] summary,
    [data-testid="stExpander"] summary span {
        color: #202a27 !important;
        background-color: #f4f6f1 !important;
    }

    /* Captions */
    [data-testid="stCaptionContainer"],
    [data-testid="stCaptionContainer"] p {
        color: #53615b !important;
    }

    /* Evaluation metric cards */
    [data-testid="stMetric"] {
        background-color: #ffffff !important;
        border: 1px solid #d5ded8 !important;
        border-radius: 0.6rem !important;
        padding: 0.75rem 0.9rem !important;
    }

    [data-testid="stMetricLabel"] p,
    [data-testid="stMetricValue"] div {
        color: #202a27 !important;
    }

    /* High-contrast alerts and sidebar API test result cards (light & dark themes) */
    [data-testid="stSidebar"] [data-testid="stAlert"],
    [data-testid="stAppViewContainer"] [data-testid="stAlert"] {
        background-color: #ffffff !important;
        border: 1px solid #cbd5ce !important;
        color: #202a27 !important;
    }

    [data-testid="stSidebar"] [data-testid="stAlert"] p,
    [data-testid="stSidebar"] [data-testid="stAlert"] div,
    [data-testid="stSidebar"] [data-testid="stAlert"] span,
    [data-testid="stAppViewContainer"] [data-testid="stAlert"] p,
    [data-testid="stAppViewContainer"] [data-testid="stAlert"] div,
    [data-testid="stAppViewContainer"] [data-testid="stAlert"] span {
        color: #202a27 !important;
    }

    .api-test-card {
        border-radius: 0.55rem;
        padding: 0.75rem 0.85rem;
        margin-top: 0.5rem;
        font-size: 0.86rem;
        line-height: 1.45;
    }

    .api-test-success {
        background-color: #eaf6ee !important;
        border: 1px solid #2e7d4f !important;
        border-left: 4px solid #2e7d4f !important;
        color: #123522 !important;
    }

    .api-test-success * {
        color: #123522 !important;
    }

    .api-test-error {
        background-color: #fdeeee !important;
        border: 1px solid #c53939 !important;
        border-left: 4px solid #c53939 !important;
        color: #5c1414 !important;
    }

    .api-test-error * {
        color: #5c1414 !important;
    }

    .api-test-title {
        font-weight: 700;
        font-size: 0.9rem;
        margin-bottom: 0.2rem;
    }

    .api-test-meta {
        font-size: 0.8rem;
        margin-bottom: 0.35rem;
    }

    .api-test-checks {
        margin: 0.35rem 0 0 1rem;
        padding: 0;
        font-size: 0.8rem;
    }

    .google-oauth-btn {
        display: inline-block;
        width: 100%;
        text-align: center;
        padding: 0.55rem 0.9rem;
        border-radius: 0.5rem;
        background-color: #ffffff !important;
        color: #202a27 !important;
        border: 1px solid #cbd5ce !important;
        font-weight: 600;
        text-decoration: none !important;
        margin-top: 0.35rem;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_resource
def _get_database() -> Database:
    database = Database.from_environment()
    database.initialize()
    return database


def _sync_browser_cookies(app_base_url: str) -> None:
    """Apply pending cookie updates via small script tags without storing secrets."""
    secure_flag = "; Secure" if app_base_url.lower().startswith("https://") else ""
    scripts: list[str] = []

    if st.session_state.get("pending_cookie_clear"):
        scripts.append(
            f"document.cookie = '{_SESSION_COOKIE_NAME}=; Path=/; Max-Age=0; SameSite=Lax{secure_flag}';"
        )
        st.session_state.pending_cookie_clear = False

    pending_session = st.session_state.pop("pending_cookie_set", None)
    if isinstance(pending_session, dict) and pending_session.get("value"):
        max_age = "; Max-Age=604800" if pending_session.get("remember_me") else ""
        scripts.append(
            f"document.cookie = '{_SESSION_COOKIE_NAME}={pending_session['value']}; Path=/{max_age}; SameSite=Lax{secure_flag}';"
        )

    pending_pkce = st.session_state.pop("pending_pkce_cookie", None)
    if pending_pkce:
        scripts.append(
            f"document.cookie = '{_PKCE_COOKIE_NAME}={pending_pkce}; Path=/; Max-Age=300; SameSite=Lax{secure_flag}';"
        )

    if scripts:
        components.html(f"<script>{' '.join(scripts)}</script>", height=0)


def _clear_auth_session_state() -> None:
    for key in (
        "auth_token",
        "supabase_access_token",
        "active_chat_id",
        "api_diagnostics",
        "pkce_flow",
        "oauth_selected_role",
        "oauth_remember_me",
    ):
        st.session_state.pop(key, None)


def _store_authenticated_login(result: dict[str, Any], remember_me: bool = False) -> None:
    raw_token = result.get("session_token")
    if raw_token:
        st.session_state.auth_token = raw_token
        st.session_state.pending_cookie_set = {
            "value": sign_value(str(raw_token)),
            "remember_me": bool(remember_me),
        }
    st.session_state.supabase_access_token = result.get("supabase_access_token")
    st.session_state.active_chat_id = None
    st.session_state.pop("auth_page", None)
    st.session_state.pop("access_denied_reason", None)


def _read_active_session_token() -> str | None:
    in_mem = st.session_state.get("auth_token")
    if isinstance(in_mem, str) and in_mem:
        return in_mem
    cookie_val = st.context.cookies.get(_SESSION_COOKIE_NAME)
    if cookie_val:
        verified = verify_signed_value(cookie_val)
        if verified:
            st.session_state.auth_token = verified
            return verified
    return None


def _format_provider_label(
    provider_info: dict[str, Any] | None, api_error: str | None = None
) -> str:
    if isinstance(provider_info, dict) and provider_info.get("provider"):
        provider = str(provider_info["provider"])
        status = provider_info.get("status")
        model = provider_info.get("model")
        if status == "api_success":
            return f"{provider} ({model})" if model else provider
        if status == "api_fallback":
            return f"{provider} (API fallback)"
        if status == "local_mode":
            return f"{provider} (local mode)"
        return provider
    if api_error:
        return "Local Fallback (API fallback)"
    return "Local / Legacy"


def _format_savings(savings_pct: float | None) -> str:
    if savings_pct is None:
        return "N/A (no prior history)"
    return f"{savings_pct:.1f}%"


def _show_context_report(
    report: dict[str, Any],
    provider_info: dict[str, Any] | None = None,
    api_error: str | None = None,
) -> None:
    selected = report.get("selected", [])
    excluded = report.get("excluded", [])
    metrics = build_dashboard_metrics(report, provider_info=provider_info, api_error=api_error)
    st.caption(
        f"Intent: {report.get('intent', 'general')}  ·  "
        f"Context: {metrics['used_tokens']} / {metrics['budget_tokens']} tokens "
        f"({metrics['budget_utilization_pct']:.1f}%)  ·  "
        f"Provider: {_format_provider_label(provider_info, api_error)}"
    )
    left, right = st.columns(2)
    with left:
        st.markdown(f"**Selected context ({len(selected)})**")
        if selected:
            for memory in selected:
                source = (
                    "recent conversation"
                    if memory.get("source") == "conversation"
                    else "persistent memory"
                )
                st.markdown(
                    f"- {memory['content']}  "
                    f"\n  _{source} · score {memory['score']:.2f} · "
                    f"relevance {memory['relevance']:.2f}_"
                )
        else:
            st.caption("No context fit this query and budget.")

    with right:
        st.markdown(f"**Excluded context ({len(excluded)})**")
        if excluded:
            for memory in excluded:
                st.markdown(f"- {memory['content']}  \n  _{memory['reason']}_")
        else:
            st.caption("No other memories were available.")

    comparison = report.get("comparison")
    if comparison:
        adaptive_prompt_tokens = comparison.get(
            "adaptive_prompt_tokens", comparison.get("adaptive_tokens", 0)
        )
        full_prompt_tokens = comparison.get(
            "full_history_prompt_tokens", comparison.get("full_history_tokens", 0)
        )
        st.markdown("**Adaptive context vs. full history**")
        st.dataframe(
            [
                {
                    "Strategy": "Adaptive context",
                    "Context tokens": comparison.get("adaptive_tokens", 0),
                    "Total input w/ query": adaptive_prompt_tokens,
                    "Relevance": f"{comparison.get('adaptive_relevance', 0.0):.2f}",
                },
                {
                    "Strategy": "Full history",
                    "Context tokens": comparison.get("full_history_tokens", 0),
                    "Total input w/ query": full_prompt_tokens,
                    "Relevance": f"{comparison.get('full_history_relevance', 0.0):.2f}",
                },
            ],
            hide_index=True,
            width="stretch",
        )
        st.caption(
            f"Context token savings: {_format_savings(comparison.get('token_savings_pct'))}  ·  "
            f"Total input savings: {_format_savings(comparison.get('prompt_token_savings_pct'))}"
        )


def _show_evaluation_dashboard(messages: list[dict[str, Any]]) -> None:
    turn_rows: list[dict[str, Any]] = []
    turn_number = 0
    visible_messages = messages
    if len(messages) > 40:
        show_all = st.checkbox(
            f"Show all {len(messages)} messages (recent 40 shown by default for speed)",
            key=f"show_all_{active_chat_id}",
        )
        if not show_all:
            visible_messages = messages[-40:]

    for message in visible_messages:
        if message.get("role") != "assistant":
            continue
        metadata = _decode_metadata(message.get("context_metadata"))
        report = metadata.get("context_report")
        if not isinstance(report, dict):
            continue
        turn_number += 1
        provider_info = metadata.get("provider")
        api_error = metadata.get("api_error")
        metrics = build_dashboard_metrics(
            report, provider_info=provider_info, api_error=api_error
        )
        turn_rows.append(
            {
                "Turn": turn_number,
                "Budget": metrics["budget_tokens"],
                "Used": metrics["used_tokens"],
                "Utilization %": metrics["budget_utilization_pct"],
                "Selected": metrics["selected_count"],
                "Excluded": metrics["excluded_count"],
                "Adaptive tokens": metrics["adaptive_tokens"],
                "Full-history tokens": metrics["full_history_tokens"],
                "Adaptive input tokens": metrics["adaptive_prompt_tokens"],
                "Full-history input tokens": metrics["full_history_prompt_tokens"],
                "Savings %": metrics["token_savings_pct"],
                "Prompt savings %": metrics["prompt_token_savings_pct"],
                "Provider": _format_provider_label(provider_info, api_error),
                "Status": (
                    "API Success"
                    if metrics["provider_status"] == "api_success"
                    else "API Fallback"
                    if metrics["provider_status"] == "api_fallback"
                    else "Local Mode"
                    if metrics["provider_status"] == "local_mode"
                    else "Legacy"
                ),
            }
        )

    with st.expander("Evaluation Dashboard", expanded=bool(turn_rows)):
        if not turn_rows:
            st.caption(
                "Send a message to view context budget utilization, adaptive vs. "
                "full-history token comparisons, token savings, and LLM provider status."
            )
            return

        latest = turn_rows[-1]
        row1 = st.columns(4)
        row1[0].metric("Context Budget", f"{latest['Budget']} tok")
        row1[1].metric("Tokens Used", f"{latest['Used']} tok")
        row1[2].metric("Budget Utilization", f"{latest['Utilization %']:.1f}%")
        row1[3].metric(
            "Selected / Excluded", f"{latest['Selected']} / {latest['Excluded']}"
        )

        row2 = st.columns(4)
        row2[0].metric(
            "Adaptive Context",
            f"{latest['Adaptive tokens']} tok",
            delta=f"{latest['Adaptive input tokens']} w/ query",
            delta_color="off",
        )
        row2[1].metric(
            "Full History",
            f"{latest['Full-history tokens']} tok",
            delta=f"{latest['Full-history input tokens']} w/ query",
            delta_color="off",
        )
        row2[2].metric("Token Savings", _format_savings(latest["Savings %"]))
        row2[3].metric("LLM Provider", latest["Provider"], delta=latest["Status"], delta_color="off")

        recent_rows = turn_rows[-25:]
        chart_rows = [
            {
                "Turn": f"Turn {row['Turn']}",
                "Adaptive Context": row["Adaptive tokens"],
                "Full History": row["Full-history tokens"],
            }
            for row in recent_rows
        ]
        st.markdown("**Token comparison across conversation turns**")
        st.bar_chart(chart_rows, x="Turn", y=["Adaptive Context", "Full History"])

        display_rows = [
            {
                "Turn": row["Turn"],
                "Budget": row["Budget"],
                "Used": row["Used"],
                "Utilization %": f"{row['Utilization %']:.1f}%",
                "Selected": row["Selected"],
                "Excluded": row["Excluded"],
                "Adaptive": row["Adaptive tokens"],
                "Full History": row["Full-history tokens"],
                "Savings": _format_savings(row["Savings %"]),
                "Provider": row["Provider"],
                "Status": row["Status"],
            }
            for row in recent_rows
        ]
        st.dataframe(display_rows, hide_index=True, width="stretch")


def _render_api_test_result(
    diagnostics: list[dict[str, Any]], provider_cfg: dict[str, Any]
) -> None:
    summary = summarize_api_diagnostics(diagnostics, provider_info=provider_cfg)
    card_class = "api-test-success" if summary["ok"] else "api-test-error"
    icon = "✓" if summary["ok"] else "✕"
    checks_html = "".join(
        f"<li><strong>{'Pass' if check['ok'] else 'Fail'}</strong> · "
        f"{html.escape(check['name'])}: {html.escape(check['message'])}</li>"
        for check in summary["checks"]
    )
    st.markdown(
        f'<div class="api-test-card {card_class}" role="status">'
        f'<div class="api-test-title">{icon} {html.escape(summary["title"])}</div>'
        f'<div class="api-test-meta">'
        f'<strong>Provider:</strong> {html.escape(summary["provider"])} &nbsp;|&nbsp; '
        f'<strong>Model:</strong> {html.escape(summary["model"])}'
        f'</div>'
        f'<div>{html.escape(summary["summary"])}</div>'
        f'<ul class="api-test-checks">{checks_html}</ul>'
        f'</div>',
        unsafe_allow_html=True,
    )


def _decode_metadata(raw_metadata: Any) -> dict[str, Any]:
    if not raw_metadata:
        return {}
    if isinstance(raw_metadata, dict):
        return raw_metadata
    try:
        parsed = json.loads(raw_metadata)
    except (TypeError, json.JSONDecodeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _render_auth_header(heading: str, subtitle: str | None = None) -> None:
    st.markdown(
        '<div class="auth-header">'
        '<div class="auth-logo">◉ ACMF</div>'
        '<div class="auth-app-title">Adaptive Context Management Framework</div>'
        "</div>",
        unsafe_allow_html=True,
    )
    st.markdown(f"### {heading}")
    if subtitle:
        st.caption(subtitle)


def _render_login_page(auth_service: AuthService) -> None:
    _, center, _ = st.columns([1, 1.45, 1])
    with center:
        _render_auth_header(
            "Welcome Back",
            "Sign in with your college account to access your workspace.",
        )

        flash = st.session_state.pop("auth_flash_success", None)
        if flash:
            st.success(flash)

        selected_role = st.session_state.get("login_role", "student")
        if selected_role not in {"student", "admin"}:
            selected_role = "student"

        role_col1, role_col2 = st.columns(2)
        if role_col1.button(
            "Student",
            key="role_btn_student",
            type="primary" if selected_role == "student" else "secondary",
            use_container_width=True,
        ):
            st.session_state.login_role = "student"
            st.rerun()
        if role_col2.button(
            "Admin",
            key="role_btn_admin",
            type="primary" if selected_role == "admin" else "secondary",
            use_container_width=True,
        ):
            st.session_state.login_role = "admin"
            st.rerun()

        st.caption(
            f"Signing in as **{selected_role.title()}** · "
            f"Provider: {'Supabase Auth' if auth_service.provider_mode == 'supabase' else 'Local scrypt auth'}"
        )

        email = st.text_input(
            "Email address",
            placeholder="you@college.edu",
            key="login_email",
        )
        password = st.text_input(
            "Password",
            type="password",
            placeholder="Enter your password",
            key="login_password",
        )

        opt_col1, opt_col2 = st.columns([1.2, 1])
        remember_me = opt_col1.checkbox("Remember me", key="login_remember")
        if opt_col2.button("Forgot Password?", key="goto_forgot_password", type="tertiary", use_container_width=True):
            st.session_state.auth_page = "forgot_password"
            st.rerun()

        if st.button("Sign In", key="submit_sign_in", type="primary", use_container_width=True):
            try:
                result = auth_service.login_with_password(
                    email,
                    password,
                    selected_role=selected_role,
                    remember_me=remember_me,
                )
                _store_authenticated_login(result, remember_me=remember_me)
                st.rerun()
            except AccountSuspendedError as exc:
                st.session_state.auth_page = "access_denied"
                st.session_state.access_denied_reason = str(exc)
                st.rerun()
            except (AuthServiceError, ValueError) as exc:
                st.error(str(exc))

        if auth_service.config.google_ready:
            st.session_state.oauth_selected_role = selected_role
            st.session_state.oauth_remember_me = bool(remember_me)
            if "pkce_flow" not in st.session_state:
                try:
                    flow = auth_service.start_google_oauth()
                    st.session_state.pkce_flow = flow
                    st.session_state.pending_pkce_cookie = flow["signed_flow_cookie"]
                except AuthServiceError as exc:
                    st.warning(str(exc))
            flow_data = st.session_state.get("pkce_flow")
            if isinstance(flow_data, dict):
                st.markdown(
                    f'<a class="google-oauth-btn" href="{html.escape(flow_data["authorize_url"])}" target="_self">'
                    "Continue with Google</a>",
                    unsafe_allow_html=True,
                )
        elif auth_service.provider_mode == "supabase":
            st.caption(
                "Google Sign-In is disabled until GOOGLE_OAUTH_ENABLED=true and Google OAuth credentials are configured."
            )

        st.divider()
        st.caption("New to ACMF? Student accounts require approval or a college invitation code.")
        if st.button("Create Student Account / Register", key="goto_register", use_container_width=True):
            st.session_state.auth_page = "register"
            st.rerun()


def _render_register_page(auth_service: AuthService) -> None:
    _, center, _ = st.columns([1, 1.45, 1])
    with center:
        _render_auth_header(
            "Create Student Account",
            "Student accounts default to pending administrator approval unless activated with a student invitation code.",
        )

        with st.form("register_student_form"):
            display_name = st.text_input("Full name", max_chars=80)
            reg_email = st.text_input("College email", placeholder="student@college.edu")
            reg_password = st.text_input(
                "Password (10+ chars, upper/lower/digit/special)",
                type="password",
            )
            reg_confirm = st.text_input("Confirm password", type="password")
            invite_code = st.text_input("Student invitation code (optional)")
            submitted = st.form_submit_button(
                "Create Student Account", type="primary", use_container_width=True
            )

        if submitted:
            try:
                result = auth_service.register(
                    reg_email,
                    reg_password,
                    display_name,
                    invite_code=invite_code,
                    confirm_password=reg_confirm,
                )
                if result["needs_email_confirmation"]:
                    st.session_state.auth_flash_success = (
                        "Student account created. Confirm your email address before signing in."
                    )
                    st.session_state.auth_page = "login"
                    st.rerun()
                else:
                    _store_authenticated_login(result, remember_me=False)
                    st.rerun()
            except (AuthServiceError, ValueError) as exc:
                st.error(str(exc))

        if st.button("Back to Sign In", key="reg_back_login", use_container_width=True):
            st.session_state.auth_page = "login"
            st.rerun()


def _render_forgot_password_page(auth_service: AuthService) -> None:
    _, center, _ = st.columns([1, 1.45, 1])
    with center:
        _render_auth_header(
            "Forgot Password",
            "Enter your registered email address to receive password recovery instructions.",
        )

        with st.form("forgot_password_form"):
            rec_email = st.text_input("Registered email", placeholder="you@college.edu")
            submitted = st.form_submit_button(
                "Send Reset Instructions", type="primary", use_container_width=True
            )
        if submitted:
            try:
                res = auth_service.request_password_recovery(rec_email)
                st.success(res["message"])
            except (AuthServiceError, ValueError) as exc:
                st.error(str(exc))

        c1, c2 = st.columns(2)
        if c1.button("Enter Reset Token", key="goto_reset_page", use_container_width=True):
            st.session_state.auth_page = "reset_password"
            st.rerun()
        if c2.button("Back to Sign In", key="forgot_back_login", use_container_width=True):
            st.session_state.auth_page = "login"
            st.rerun()


def _render_reset_password_page(auth_service: AuthService) -> None:
    _, center, _ = st.columns([1, 1.45, 1])
    with center:
        _render_auth_header(
            "Reset Password",
            "Validate your recovery token and choose a new strong password.",
        )

        qp_token_hash = st.query_params.get("token_hash")
        qp_reset_token = st.query_params.get("reset_token")
        qp_access_token = st.query_params.get("access_token")

        if auth_service.provider_mode == "supabase":
            token_hash_val = st.text_input(
                "Recovery token hash (from email link)",
                value=str(qp_token_hash or ""),
                disabled=bool(qp_access_token),
            )
            new_pw = st.text_input(
                "New password (10+ chars, upper/lower/digit/special)",
                type="password",
                key="reset_supa_pw",
            )
            confirm_pw = st.text_input(
                "Confirm new password",
                type="password",
                key="reset_supa_confirm",
            )
            if st.button("Update Password", key="reset_supa_submit", type="primary", use_container_width=True):
                try:
                    auth_service.complete_supabase_password_reset(
                        new_password=new_pw,
                        confirm_password=confirm_pw,
                        token_hash=token_hash_val.strip() or None,
                        access_token=str(qp_access_token) if qp_access_token else None,
                    )
                    st.query_params.clear()
                    st.session_state.auth_flash_success = (
                        "Password reset successful. Please sign in with your new password."
                    )
                    st.session_state.auth_page = "login"
                    st.rerun()
                except (AuthServiceError, ValueError) as exc:
                    st.error(str(exc))
        else:
            token_val = st.text_input(
                "Single-use reset token",
                value=str(qp_reset_token or ""),
                key="local_reset_token_input",
            )
            if token_val.strip():
                if auth_service.validate_local_reset_token(token_val):
                    st.caption("Reset token verified (valid and unexpired).")
                else:
                    st.error("Reset token is invalid or has expired.")

            new_pw = st.text_input(
                "New password (10+ chars, upper/lower/digit/special)",
                type="password",
                key="reset_local_pw",
            )
            confirm_pw = st.text_input(
                "Confirm new password",
                type="password",
                key="reset_local_confirm",
            )
            if st.button("Reset Password", key="reset_local_submit", type="primary", use_container_width=True):
                try:
                    auth_service.reset_local_password_with_token(
                        token_val, new_pw, confirm_password=confirm_pw
                    )
                    st.query_params.clear()
                    st.session_state.auth_flash_success = (
                        "Password reset successful. Please sign in with your new password."
                    )
                    st.session_state.auth_page = "login"
                    st.rerun()
                except (AuthServiceError, ValueError) as exc:
                    st.error(str(exc))

        if st.button("Back to Sign In", key="reset_back_login", use_container_width=True):
            st.query_params.clear()
            st.session_state.auth_page = "login"
            st.rerun()


def _render_access_denied_page(reason: str) -> None:
    _, center, _ = st.columns([1, 1.45, 1])
    with center:
        _render_auth_header("Access Denied")
        st.error(
            reason
            or "Access denied: Your account has been suspended or rejected by an administrator."
        )
        if st.button("Back to Sign In", key="denied_back_login", type="primary", use_container_width=True):
            st.session_state.pop("access_denied_reason", None)
            st.session_state.auth_page = "login"
            st.rerun()


def _render_auth_gate(auth_service: AuthService) -> None:
    page_param = str(st.query_params.get("page") or "").lower()
    recovery_type = str(st.query_params.get("type") or "").lower()
    if (
        page_param == "reset-password"
        or recovery_type == "recovery"
        or st.query_params.get("token_hash")
        or st.query_params.get("reset_token")
    ):
        st.session_state.auth_page = "reset_password"

    auth_page = st.session_state.get("auth_page", "login")
    if auth_page == "register":
        _render_register_page(auth_service)
    elif auth_page == "forgot_password":
        _render_forgot_password_page(auth_service)
    elif auth_page == "reset_password":
        _render_reset_password_page(auth_service)
    elif auth_page == "access_denied":
        _render_access_denied_page(str(st.session_state.get("access_denied_reason") or ""))
    else:
        _render_login_page(auth_service)


def _render_pending_approval(user: dict[str, Any], auth_service: AuthService) -> None:
    _, center, _ = st.columns([1, 1.45, 1])
    with center:
        _render_auth_header("Account Pending Administrator Approval")
        st.info(
            f"Signed in as {user.get('display_name') or user.get('email')}. "
            "Your student account is awaiting administrator approval before you can access chats or memories."
        )
        with st.form("redeem_invite_form"):
            code = st.text_input("Have a student invitation code? Enter it to activate immediately:")
            submitted = st.form_submit_button("Activate with Invite Code", type="primary", use_container_width=True)
        if submitted:
            try:
                auth_service.redeem_invite_for_pending_user(
                    int(user["user_id"]), str(user.get("email") or ""), code
                )
                st.success("Account approved! Reloading workspace...")
                st.rerun()
            except (AuthServiceError, ValueError) as exc:
                st.error(str(exc))

        if st.button("Sign Out", key="pending_sign_out", use_container_width=True):
            auth_service.logout(
                st.session_state.get("auth_token"),
                st.session_state.get("supabase_access_token"),
            )
            _clear_auth_session_state()
            st.session_state.pending_cookie_clear = True
            st.rerun()


def _render_memories_and_privacy(database: Database, user_id: int) -> None:
    st.header("Memories & Data Privacy")
    st.caption("View, edit, or delete your persistent memories, clear chat history, or export your data.")

    export_payload = json.dumps(
        database.export_user_data(user_id), indent=2, ensure_ascii=False, default=str
    )
    st.download_button(
        "Export My Data (JSON)",
        data=export_payload,
        file_name=f"acmf_user_{user_id}_export.json",
        mime="application/json",
        use_container_width=False,
    )

    st.divider()
    st.subheader("Saved Memories")
    memories = database.get_memories(user_id)
    search_term = st.text_input("Filter memories", placeholder="Search saved memories...").strip().lower()
    filtered = [
        mem for mem in memories if not search_term or search_term in str(mem["content"]).lower()
    ]
    if not filtered:
        st.caption("No saved memories match this filter.")
    for mem in filtered:
        mid = int(mem["memory_id"])
        with st.expander(f"{str(mem['content'])[:80]}"):
            st.caption(
                f"Frequency: {mem['frequency']} · Usefulness: {float(mem['usefulness']):.2f} · "
                f"Last used: {mem['last_used']}"
            )
            edited = st.text_area(
                "Edit memory",
                value=str(mem["content"]),
                key=f"edit_mem_{mid}",
                max_chars=1000,
            )
            col_save, col_del = st.columns(2)
            if col_save.button("Save changes", key=f"save_mem_{mid}"):
                try:
                    database.update_memory(mid, user_id, edited)
                    st.success("Memory updated.")
                    st.rerun()
                except ValueError as exc:
                    st.error(str(exc))
            if col_del.button("Delete memory", key=f"del_mem_{mid}"):
                database.delete_memory(mid, user_id)
                st.success("Memory deleted.")
                st.rerun()

    if memories:
        with st.expander("Delete all saved memories"):
            confirm_clear_mem = st.checkbox(
                "Confirm permanent deletion of all my saved memories",
                key="confirm_clear_memories",
            )
            if st.button("Delete All Memories", disabled=not confirm_clear_mem):
                count = database.delete_all_memories(user_id)
                st.success(f"Deleted {count} memories.")
                st.rerun()

    st.divider()
    st.subheader("Chat History")
    sessions = database.list_sessions(user_id)
    if not sessions:
        st.caption("No chat sessions stored.")
    for session in sessions:
        sid = int(session["session_id"])
        col_title, col_del_s = st.columns([4, 1])
        col_title.markdown(f"**{session['title']}**  \n_Updated: {session['updated_at']}_")
        if col_del_s.button("Delete", key=f"del_session_{sid}"):
            database.delete_session(sid, user_id)
            if st.session_state.get("active_chat_id") == sid:
                st.session_state.active_chat_id = None
            st.success("Chat deleted.")
            st.rerun()

    if sessions:
        with st.expander("Delete all chat history"):
            confirm_clear_chats = st.checkbox(
                "Confirm permanent deletion of all my chat sessions and messages",
                key="confirm_clear_chats",
            )
            if st.button("Delete All Chat History", disabled=not confirm_clear_chats):
                count = database.delete_all_sessions(user_id)
                st.session_state.active_chat_id = None
                st.success(f"Deleted {count} chat sessions.")
                st.rerun()


def _render_account_and_security(
    user: dict[str, Any], database: Database, auth_service: AuthService
) -> None:
    user_id = int(user["user_id"])
    st.header("Account & Security")
    active_sessions = database.count_active_sessions(user_id)
    st.markdown(
        f"**Name:** {user.get('display_name') or 'User'}  \n"
        f"**Email:** {user.get('email') or 'N/A'}  \n"
        f"**Role:** {user.get('role')}  \n"
        f"**Status:** {user.get('approval_status')}  \n"
        f"**Active sessions:** {active_sessions}"
    )

    st.divider()
    st.subheader("Change Password")
    with st.form("change_pw_form"):
        curr_pw = (
            st.text_input("Current password", type="password")
            if auth_service.provider_mode == "local"
            else ""
        )
        new_pw = st.text_input("New password (10+ chars, upper/lower/digit/special)", type="password")
        pw_btn = st.form_submit_button("Update Password")
    if pw_btn:
        try:
            auth_service.change_authenticated_password(
                user_id=user_id,
                new_password=new_pw,
                current_password=curr_pw,
                supabase_access_token=st.session_state.get("supabase_access_token"),
            )
            st.success("Password updated.")
        except (AuthServiceError, ValueError) as exc:
            st.error(str(exc))

    st.divider()
    if st.button("Sign Out of All Devices"):
        database.revoke_all_user_sessions(user_id)
        _clear_auth_session_state()
        st.session_state.pending_cookie_clear = True
        st.rerun()

    if user.get("role") != "admin":
        st.divider()
        st.subheader("Delete Account")
        st.warning(
            "Deleting your account permanently removes your profile, chat sessions, messages, "
            "and saved memories from MySQL."
        )
        confirm_text = st.text_input("Type DELETE to confirm account deletion")
        confirm_box = st.checkbox("I understand this action cannot be undone")
        if st.button(
            "Permanently Delete My Account",
            type="primary",
            disabled=not (confirm_box and confirm_text.strip() == "DELETE"),
        ):
            try:
                res = auth_service.delete_account_and_cleanup(user_id)
                _clear_auth_session_state()
                st.session_state.pending_cookie_clear = True
                if auth_service.provider_mode == "supabase" and not res["supabase_deleted"]:
                    st.info(
                        "Local MySQL data deleted. Contact an administrator if remote Supabase Auth "
                        "record removal is required (SUPABASE_SERVICE_ROLE_KEY not configured)."
                    )
                st.rerun()
            except (AuthServiceError, ValueError) as exc:
                st.error(str(exc))


def _render_admin_dashboard(
    admin_user: dict[str, Any],
    database: Database,
    auth_service: AuthService,
    section: str,
) -> None:
    if admin_user.get("role") != "admin" or admin_user.get("approval_status") != "approved":
        st.error("Access denied: Administrator privileges are required.")
        return

    admin_id = int(admin_user["user_id"])

    if section == "Admin Dashboard":
        st.header("Admin Dashboard — User Access & Approvals")
        users = database.list_users()
        managed = [u for u in users if u["approval_status"] != "legacy"]
        pending_count = sum(1 for u in managed if u["approval_status"] == "pending")
        approved_count = sum(1 for u in managed if u["approval_status"] == "approved")
        suspended_count = sum(1 for u in managed if u["approval_status"] == "suspended")

        kpi = st.columns(4)
        kpi[0].metric("Total Managed Users", len(managed))
        kpi[1].metric("Approved Users", approved_count)
        kpi[2].metric("Pending Approval", pending_count)
        kpi[3].metric("Suspended Users", suspended_count)

        st.divider()
        for u in managed:
            uid = int(u["user_id"])
            col1, col2, col3 = st.columns([4, 2, 2])
            col1.markdown(
                f"**{u.get('display_name') or u['username']}** (`{u.get('email') or 'no email'}`)  \n"
                f"_Role: {u['role']} · Status: {u['approval_status']} · Provider: {u.get('provider') or 'unknown'}_"
            )
            if uid != admin_id:
                if u["approval_status"] != "approved":
                    if col2.button("Approve", key=f"approve_u_{uid}"):
                        database.update_user_access(uid, "approved")
                        database.log_audit_event(admin_id, "admin_approve", "success", f"target_user_id={uid}")
                        st.rerun()
                else:
                    if col2.button("Suspend", key=f"suspend_u_{uid}"):
                        database.update_user_access(uid, "suspended")
                        database.log_audit_event(admin_id, "admin_suspend", "success", f"target_user_id={uid}")
                        st.rerun()
                next_role = "admin" if u["role"] == "student" else "student"
                if col3.button(f"Set {next_role}", key=f"role_u_{uid}"):
                    database.update_user_access(uid, str(u["approval_status"]), role=next_role)
                    database.log_audit_event(admin_id, "admin_role", "success", f"target_user_id={uid}, role={next_role}")
                    st.rerun()
        return

    if section == "College Invitations":
        st.header("College Invitation Codes")
        with st.form("create_invite_form"):
            inv_email = st.text_input("Restrict to specific email (optional)")
            inv_role = st.selectbox("Assigned role", ["student", "admin"])
            inv_uses = st.number_input("Max uses", min_value=1, max_value=500, value=1)
            inv_days = st.number_input("Expires in (days)", min_value=1, max_value=365, value=7)
            inv_submit = st.form_submit_button("Generate Invitation Code", type="primary")
        if inv_submit:
            try:
                code = auth_service.create_college_invite(
                    admin_user_id=admin_id,
                    allowed_email=inv_email or None,
                    assigned_role=str(inv_role),
                    max_uses=int(inv_uses),
                    expires_days=int(inv_days),
                )
                st.success("Invitation code created (copy now — stored hashed only):")
                st.code(code)
            except (AuthServiceError, ValueError) as exc:
                st.error(str(exc))

        st.divider()
        invites = database.list_invites()
        for inv in invites:
            iid = int(inv["invite_id"])
            status = "Revoked" if inv["revoked_at"] else f"{inv['uses_count']}/{inv['max_uses']} used"
            c1, c2 = st.columns([4, 1])
            c1.caption(
                f"Code ****{inv['code_hint']} · Role: {inv['assigned_role']} · "
                f"Email: {inv['allowed_email'] or 'Any'} · {status} · Expires: {inv['expires_at']}"
            )
            if not inv["revoked_at"] and c2.button("Revoke", key=f"revoke_inv_{iid}"):
                database.revoke_invite(iid)
                st.rerun()
        return

    if section == "Legacy Data & Audit":
        st.header("Legacy Data Ownership & Security Audit")

        if auth_service.provider_mode == "local":
            st.subheader("Issue Local Password Reset Token")
            with st.form("admin_issue_reset_form"):
                target_email = st.text_input("User email requiring local password reset")
                issue_btn = st.form_submit_button("Generate Single-Use Reset Token")
            if issue_btn:
                try:
                    token = auth_service.issue_admin_local_reset_token(admin_id, target_email)
                    st.success("Single-use reset token generated (valid 30 minutes):")
                    st.code(token)
                except (AuthServiceError, ValueError) as exc:
                    st.error(str(exc))
            st.divider()

        st.subheader("Legacy Pre-Auth Data Ownership")
        legacy_users = database.list_legacy_users()
        managed = [u for u in database.list_users() if u["approval_status"] == "approved"]
        if not legacy_users:
            st.caption("No unowned legacy profiles remaining.")
        elif not managed:
            st.caption("No approved verified users available to receive legacy data.")
        else:
            legacy_map = {
                f"{lu['username']} (id={lu['user_id']}, {lu['session_count']} chats, {lu['memory_count']} memories)": int(lu["user_id"])
                for lu in legacy_users
            }
            target_map = {
                f"{tu.get('display_name') or tu['username']} ({tu.get('email')}, id={tu['user_id']})": int(tu["user_id"])
                for tu in managed
            }
            selected_legacy = st.selectbox("Legacy unowned account", list(legacy_map.keys()))
            selected_target = st.selectbox("Transfer to verified owner", list(target_map.keys()))
            confirm_transfer = st.checkbox("Confirm manual ownership transfer of legacy data")
            if st.button("Transfer Legacy Data", disabled=not confirm_transfer):
                moved = database.claim_legacy_user_data(
                    legacy_map[selected_legacy], target_map[selected_target], admin_user_id=admin_id
                )
                st.success(
                    f"Transferred {moved['sessions']} chats and {moved['memories']} memories."
                )
                st.rerun()

        st.divider()
        st.subheader("Recent Security Audit Logs")
        logs = database.list_audit_logs(limit=30)
        if logs:
            st.dataframe(logs, hide_index=True, width="stretch")
        else:
            st.caption("No audit events logged yet.")


def _render_student_chat(
    database: Database,
    user_id: int,
    budget: int,
    use_llm: bool,
    api_key_available: bool,
) -> None:
    st.title("Adaptive Context")
    st.markdown(
        '<p class="subtle">A conversation that brings forward only what matters now.</p>',
        unsafe_allow_html=True,
    )

    active_chat_id = st.session_state.get("active_chat_id")
    if active_chat_id is not None:
        messages = database.get_messages(active_chat_id, user_id)
    else:
        messages = []

    if messages:
        _show_evaluation_dashboard(messages)
    else:
        st.markdown("### What would you like to work through?")
        st.markdown(
            "Try a focused question, or start with a location so the context selector can "
            "keep unrelated details out of the active prompt."
        )
        st.caption("Example: What should I know about the weather for PIN 412213?")

    visible_messages = messages
    if len(messages) > 40:
        show_all = st.checkbox(
            f"Show all {len(messages)} messages (recent 40 shown by default for speed)",
            key=f"show_all_{active_chat_id}",
        )
        if not show_all:
            visible_messages = messages[-40:]

    for message in visible_messages:
        role = message["role"] if message["role"] in {"user", "assistant"} else "assistant"
        with st.chat_message(role):
            st.markdown(message["content"])
            metadata = _decode_metadata(message.get("context_metadata"))
            report = metadata.get("context_report")
            provider_info = metadata.get("provider")
            api_error = metadata.get("api_error")
            if role == "assistant":
                if api_error:
                    st.warning(
                        f"Provider: {_format_provider_label(provider_info, api_error)} — {api_error}"
                    )
                elif provider_info:
                    st.caption(f"Provider: {_format_provider_label(provider_info)}")
            if role == "assistant" and report:
                with st.expander("Context Used"):
                    _show_context_report(
                        report, provider_info=provider_info, api_error=api_error
                    )

    prompt = st.chat_input("Message Adaptive Context")
    if prompt:
        if active_chat_id is None:
            active_chat_id = database.create_session(user_id, prompt[:80])
            st.session_state.active_chat_id = active_chat_id

        history_before = database.get_messages(active_chat_id, user_id)
        all_memories = database.get_memories(user_id)
        context = select_context(
            prompt, all_memories, budget, recent_history=history_before[-6:]
        )
        comparison = evaluate_context(prompt, context["selected"], history_before)
        report = {**context, "comparison": comparison}

        database.add_message(active_chat_id, user_id, "user", prompt)
        for memory_text in extract_memories(prompt):
            database.add_memory(user_id, memory_text)

        intent_info = {"intent": context["intent"], "pin": context["pin"]}
        llm_result = generate_response_with_metadata(
            prompt,
            context["selected"],
            local_only=not (use_llm and api_key_available),
            intent_info=intent_info,
        )
        response = llm_result["answer"]
        api_error = llm_result["error"]
        provider_metadata = {
            "provider": llm_result["provider"],
            "status": llm_result["status"],
            "model": llm_result["model"],
            "api_used": llm_result["api_used"],
            "fallback_used": llm_result["fallback_used"],
        }

        selected_ids = [
            memory["memory_id"]
            for memory in context["selected"]
            if memory.get("memory_id") is not None
        ]
        database.mark_memories_used(selected_ids, user_id=user_id)
        metadata: dict[str, Any] = {
            "context_report": report,
            "provider": provider_metadata,
        }
        if api_error:
            metadata["api_error"] = api_error
        database.add_message(
            active_chat_id,
            user_id,
            "assistant",
            response,
            json.dumps(metadata, ensure_ascii=True, default=str),
        )
        st.rerun()


def _check_startup_gates() -> None:
    """Log production gate warnings and enforce strict gate failure if configured."""
    import os

    if os.getenv("APP_ENV", "development").strip().lower() != "production":
        return
    gates = evaluate_production_gates()
    critical_failures = [g for g in gates if not g["ok"] and g["critical"]]
    for gate in critical_failures:
        _LOGGER.error("Production gate failed [%s]: %s", gate["name"], gate["message"])
    if critical_failures and os.getenv("STRICT_PRODUCTION_GATES", "false").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }:
        st.error("Application blocked by failed production security gates.")
        for gate in critical_failures:
            st.warning(f"{gate['name']}: {gate['message']}")
        st.stop()


def main() -> None:
    _check_startup_gates()
    try:
        database = _get_database()
    except Exception as exc:
        _LOGGER.error("Database initialization failure: %s", exc)
        st.error("Could not connect to or initialize the application database.")
        if "supabase" in str(exc).lower() or "supabase_schema.sql" in str(exc).lower():
            st.code(
                f"{exc}\n\n"
                "Verify SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are set, and run "
                "supabase_schema.sql once in Supabase Dashboard -> SQL Editor."
            )
        else:
            st.code(
                "Check your database settings (SUPABASE_URL + SUPABASE_SERVICE_ROLE_KEY for "
                "unified Supabase mode, or MYSQL_HOST/USER/PASSWORD/DATABASE for MySQL). "
                "Connection secrets are hidden to protect credentials."
            )
        st.stop()

    auth_service = AuthService(database)
    _sync_browser_cookies(auth_service.config.app_base_url)

    # Handle OAuth callback query parameters if present.
    oauth_error = st.query_params.get("error")
    oauth_code = st.query_params.get("code")
    if oauth_error:
        st.query_params.clear()
        st.error("Google sign-in could not be completed. Please try again.")
    elif oauth_code:
        pkce_cookie = st.context.cookies.get(_PKCE_COOKIE_NAME)
        fallback_flow = (
            st.session_state.get("pkce_flow", {}).get("flow_id")
            if isinstance(st.session_state.get("pkce_flow"), dict)
            else None
        )
        oauth_role = st.session_state.get("oauth_selected_role")
        oauth_remember = bool(st.session_state.get("oauth_remember_me", False))
        try:
            result = auth_service.complete_google_oauth(
                str(oauth_code),
                signed_flow_cookie=pkce_cookie,
                fallback_flow_id=fallback_flow,
                selected_role=oauth_role,
                remember_me=oauth_remember,
            )
            st.query_params.clear()
            _store_authenticated_login(result, remember_me=oauth_remember)
            st.rerun()
        except AccountSuspendedError as exc:
            st.query_params.clear()
            st.session_state.auth_page = "access_denied"
            st.session_state.access_denied_reason = str(exc)
            st.rerun()
        except (AuthServiceError, ValueError) as exc:
            st.query_params.clear()
            st.error(str(exc))

    # Validate opaque token against MySQL auth_sessions on EVERY request.
    raw_token = _read_active_session_token()
    current_user = auth_service.validate_session(raw_token)
    if not current_user:
        _clear_auth_session_state()
        _render_auth_gate(auth_service)
        _sync_browser_cookies(auth_service.config.app_base_url)
        return

    approval_status = str(current_user.get("approval_status") or "")
    if approval_status == "suspended":
        auth_service.logout(raw_token, st.session_state.get("supabase_access_token"))
        _clear_auth_session_state()
        st.session_state.pending_cookie_clear = True
        _render_access_denied_page(
            "Access denied: Your account has been suspended or rejected by an administrator."
        )
        return

    if approval_status != "approved":
        _render_pending_approval(current_user, auth_service)
        return

    user_id = int(current_user["user_id"])
    actual_role = str(current_user.get("role") or "student")
    requested_page = str(st.query_params.get("page") or "").lower()

    # Enforce strict role-based separation even on direct URL query access.
    if actual_role != "admin" and requested_page == "admin":
        st.error("Access denied: Administrator privileges are required for this page.")

    if actual_role == "admin":
        with st.sidebar:
            st.markdown('<span class="brand-mark">◉ ACMF Admin</span>', unsafe_allow_html=True)
            st.caption("College Administration Console")
            st.markdown(
                f"**{current_user.get('display_name') or current_user['username']}**  \n"
                f"_{current_user.get('email') or ''} · Administrator_"
            )
            if st.button("Sign out", key="admin_sign_out", use_container_width=True):
                auth_service.logout(raw_token, st.session_state.get("supabase_access_token"))
                _clear_auth_session_state()
                st.session_state.pending_cookie_clear = True
                st.rerun()

            st.divider()
            admin_view = st.radio(
                "Admin Navigation",
                ["Admin Dashboard", "College Invitations", "Legacy Data & Audit", "Account & Security"],
                label_visibility="collapsed",
            )

        if admin_view == "Account & Security":
            _render_account_and_security(current_user, database, auth_service)
        else:
            _render_admin_dashboard(current_user, database, auth_service, admin_view)
        return

    # Approved Student workspace (completely separate from Admin navigation).
    with st.sidebar:
        st.markdown('<span class="brand-mark">◉ ACMF</span>', unsafe_allow_html=True)
        st.caption("Student Workspace")
        st.markdown(
            f"**{current_user.get('display_name') or current_user['username']}**  \n"
            f"_{current_user.get('email') or ''} · Student_"
        )
        if st.button("Sign out", key="student_sign_out", use_container_width=True):
            auth_service.logout(raw_token, st.session_state.get("supabase_access_token"))
            _clear_auth_session_state()
            st.session_state.pending_cookie_clear = True
            st.rerun()

        student_view = st.radio(
            "Student Navigation",
            ["Student Chat", "Memories & Privacy", "Account & Security"],
            label_visibility="collapsed",
        )

        st.divider()
        budget = st.slider(
            "Context budget (approx. tokens)",
            min_value=128,
            max_value=2048,
            value=512,
            step=64,
        )

        provider_cfg = get_configured_provider_info()
        api_key_available = bool(provider_cfg["api_configured"])
        use_llm = st.checkbox("Use optional LLM API", value=api_key_available)
        if use_llm and not api_key_available:
            st.caption("Set LLM_API_KEY in the project .env file to enable API generation.")
        elif use_llm:
            model_suffix = f" ({provider_cfg['model']})" if provider_cfg.get("model") else ""
            st.markdown(
                f'<span class="status-line">{provider_cfg["provider"]}{model_suffix} enabled</span>',
                unsafe_allow_html=True,
            )
        else:
            st.caption("Local Fallback · no API key required")

        if st.button(
            "Test LLM API",
            disabled=not api_key_available,
            use_container_width=True,
        ):
            status_slot = st.empty()
            with status_slot:
                with st.spinner("Checking LLM API connectivity and model access..."):
                    st.session_state.api_diagnostics = diagnose_api()
            status_slot.empty()

        diagnostics = st.session_state.get("api_diagnostics")
        if diagnostics:
            _render_api_test_result(diagnostics, provider_cfg)

        if student_view == "Student Chat":
            st.divider()
            if st.button("＋  New chat", use_container_width=True, type="primary"):
                st.session_state.active_chat_id = None
                st.rerun()

            sessions = database.list_sessions(user_id)
            session_ids = {session["session_id"] for session in sessions}
            active_chat_id = st.session_state.get("active_chat_id")
            if active_chat_id is not None and active_chat_id not in session_ids:
                active_chat_id = None
                st.session_state.active_chat_id = None

            st.markdown("**Recent chats**")
            for session in sessions:
                title = session["title"] or "New conversation"
                if st.button(
                    title[:34],
                    key=f"session_{session['session_id']}",
                    use_container_width=True,
                    type="secondary" if session["session_id"] != active_chat_id else "primary",
                ):
                    st.session_state.active_chat_id = session["session_id"]
                    st.rerun()

    if student_view == "Memories & Privacy":
        _render_memories_and_privacy(database, user_id)
        return
    if student_view == "Account & Security":
        _render_account_and_security(current_user, database, auth_service)
        return

    _render_student_chat(database, user_id, budget, use_llm, api_key_available)


if __name__ == "__main__":
    main()
