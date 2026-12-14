# Adaptive Context Management Framework (ACMF) — College Edition

A secure, multi-user Streamlit chat application backed by **unified Supabase (Authentication + PostgreSQL Database)** — with optional legacy MySQL support — that persists full conversation histories while selecting a concise, query-relevant set of persistent memories per turn. Features deterministic feature-hash embeddings, relevance/frequency/recency/usefulness scoring, Indian 6-digit PIN filtering, automatic long-term memory extraction, an evaluation dashboard, Gemini / OpenAI-compatible API integration with local fallback, Supabase Auth + Google OAuth (PKCE), college invite/approval access control, and user privacy management.

---

## Security & Architecture Highlights

- **Single Unified Backend (Supabase Auth + Supabase Postgres)**: No separate MySQL database hosting is required on Railway or in production. Both Authentication and Data Persistence run inside one Supabase project (`DB_BACKEND=supabase`, `AUTH_PROVIDER=supabase`). Row Level Security (RLS) is enabled on every table with no public `anon` policies; the backend accesses tables server-side via `SUPABASE_SERVICE_ROLE_KEY` over HTTPS.
- **Single Role-Verified Login Page**: Both Students and Admins sign in through one unified page (`Welcome Back`, Student / Admin role tabs, email, password with show/hide toggle, Remember Me, Forgot Password, Student Registration, and optional Google Sign-In). Role selection never modifies server-side privileges; Students attempting Admin login are rejected, and Admin accounts selecting Student follow `ADMIN_STUDENT_LOGIN_POLICY` (`reject` by default, or `redirect_admin`).
- **Authentication**: Supports **Supabase Auth** (email/password, email password recovery + reset page, and Google OAuth 2.0 PKCE) and an optional offline **local scrypt password** fallback (`AUTH_PROVIDER=local`). No plaintext passwords are ever stored.
- **Authorization & Strict Dashboard Separation**: Authenticated users are mapped to internal `user_id` values via stable `(provider, provider_subject_id)` keys in `user_identities`, never by email matching or browser-supplied usernames. Admins are routed exclusively to the Admin Dashboard, Approved Students to the Student Workspace, Pending Students to Pending Approval, and Suspended/Rejected accounts to Access Denied. Every session is validated against server-side SHA-256 hashed tokens in `auth_sessions`.
- **College Access Control**: Public registration is restricted to Student accounts only (defaulting to `pending` unless activated by a valid Student invitation code; no public admin registration). Supports `invite_or_approval` (default), `invite_only`, or `approval_required`, optional `ALLOWED_EMAIL_DOMAINS`, hashed college invitation codes, an administrator approval queue, and security audit logging.
- **Privacy Controls**: Users can view, search, edit, and delete saved memories; delete individual or all chat sessions; export their data as JSON; sign out of all devices; and delete their account.
- **Secret Protection**: Redacting logger (`security.py`), sanitized error messages, XSRF protection, and strict separation of `.env` secrets.

---

## Requirements

- Windows 10/11 (or Linux / Railway)
- Python 3.11+
- A Supabase project (provides both **Authentication** and **PostgreSQL Database**)
- Optional: Gemini / OpenAI-compatible API key (`LLM_API_KEY`)

---

## 1. Windows Installation & Dependencies

Open PowerShell in the project folder (`C:\Users\ak198\Downloads\FINAL PROJECT\Bappa_Morya`):

```powershell
py -3.11 -m venv .venv311
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv311\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
pip check
```

---

## 2. Unified Supabase Setup (Auth + Database in One Place)

### Step A: Push Schema & Enable RLS (via Supabase CLI or SQL Editor)
The repository is already initialized for the Supabase CLI ([`supabase/config.jsonc`](supabase/config.jsonc) and [`supabase/migrations/20261214220709_acmf_initial_schema.sql`](supabase/migrations/20261214220709_acmf_initial_schema.sql)).

- **Option 1 — Supabase CLI (`supabase` v3.6.0+)**:
  ```powershell
  supabase login
  supabase link --project-ref <YOUR_PROJECT_REF>
  supabase db push
  ```
- **Option 2 — Supabase Dashboard SQL Editor**:
  1. Open your **Supabase Dashboard -> SQL Editor -> New Query**.
  2. Paste the entire contents of [`supabase_schema.sql`](supabase_schema.sql) and click **Run**.

Either option creates all 12 tables (`users`, `chat_sessions`, `messages`, `memories`, `user_identities`, `local_credentials`, `auth_sessions`, `oauth_pkce_flows`, `college_invites`, `password_reset_tokens`, `audit_logs`, `rate_limit_events`) and enables **Row Level Security (RLS)** on all of them.

### Step B: Supabase Auth Settings
1. **Project API Keys (`Project Settings -> API`)**:
   - Copy **Project URL** -> `SUPABASE_URL`
   - Copy **anon / public key** -> `SUPABASE_ANON_KEY`
   - Copy **service_role / secret key** -> `SUPABASE_SERVICE_ROLE_KEY` (keep strictly server-side; never expose in client code!)
2. **URL Configuration (`Authentication -> URL Configuration`)**:
   - Set **Site URL** to `https://<your-railway-domain>.up.railway.app` (or `http://localhost:8501` locally).
   - Add **Redirect URLs**: `https://<your-railway-domain>.up.railway.app` and `http://localhost:8501`.
3. **Email Provider & Password Recovery (`Authentication -> Providers -> Email` & `Email Templates -> Reset Password`)**:
   - Ensure Email provider is enabled.
   - Update the Reset Password email template link to pass `token_hash` cleanly:
     `{{ .SiteURL }}?token_hash={{ .TokenHash }}&type=recovery`
   - *(Tip for college onboarding)*: Keep **Confirm email** enabled for production so `ADMIN_EMAILS` bootstrap verifies email ownership cleanly.
4. **Google Sign-In (`Authentication -> Providers -> Google`)** *(Optional)*:
   - Create OAuth 2.0 Web Client credentials in Google Cloud Console with Authorized Redirect URI `https://<project-ref>.supabase.co/auth/v1/callback`.
   - Enable **Google** in Supabase Dashboard and paste Client ID & Secret.
   - Set `GOOGLE_OAUTH_ENABLED=true`.

---

## 3. Environment Configuration (`.env` / Railway Variables)

Generate a strong `APP_SESSION_SECRET`:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

Copy `.env.example` to `.env` for local runs (`Copy-Item .env.example .env`) and fill in:
- `DB_BACKEND=supabase`
- `AUTH_PROVIDER=supabase`
- `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`
- `APP_SESSION_SECRET`, `APP_BASE_URL`, `SUPABASE_REDIRECT_URL`
- `LLM_API_KEY` (optional Gemini key), `ADMIN_EMAILS`, `ACCESS_MODE`, `GOOGLE_OAUTH_ENABLED`

---

## 4. Admin & College User Access Setup

1. **Bootstrap Admin**: Set `ADMIN_EMAILS=admin@yourcollege.edu` in `.env` / Railway Variables. When you sign in with that confirmed email via Supabase Auth (or Google), you are automatically granted `role=admin, approval_status=approved` and routed to the **Admin Dashboard**.
2. **Generate College Invitation Codes**:
   - Inside the **Admin Dashboard -> College Invitations**, or from PowerShell:
     ```powershell
     python migrate_db.py --create-invite --role student --max-uses 50 --expires-days 14
     ```
   - Or approve pending students directly from **Admin Dashboard**.

---

## 5. Running Tests & Production Gate Preflight

```powershell
.\.venv311\Scripts\python.exe -m py_compile app.py auth_client.py auth_service.py context_manager.py database.py llm_client.py migrate_db.py security.py supabase_db.py
.\.venv311\Scripts\python.exe -m unittest discover -s tests -v
.\.venv311\Scripts\python.exe migrate_db.py --check-prod
.\.venv311\Scripts\python.exe -m pip check
```

---

## 6. Running Locally & Railway Production Deployment

### Local Development (Loopback)
```powershell
.\.venv311\Scripts\Activate.ps1
streamlit run app.py --server.address 127.0.0.1 --server.port 8501
```

### Railway Production Deployment (Single Supabase Service — No Railway MySQL Needed!)
1. Push your repository to GitHub (`.env` and `.env.local` are excluded by `.gitignore`).
2. Create a Railway service from your GitHub repo (`aditya027k/ACMF`).
3. Open **Service -> Variables** in Railway and paste the template from [`.env.railway.example`](.env.railway.example), filling in:
   - `APP_ENV=production` and `STRICT_PRODUCTION_GATES=true`
   - `DB_BACKEND=supabase` and `AUTH_PROVIDER=supabase`
   - `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`
   - `APP_BASE_URL=https://${{RAILWAY_PUBLIC_DOMAIN}}`
   - `SUPABASE_REDIRECT_URL=https://${{RAILWAY_PUBLIC_DOMAIN}}`
   - `APP_SESSION_SECRET`, `LLM_API_KEY`, `ADMIN_EMAILS`, `GOOGLE_OAUTH_ENABLED`
4. Run [`supabase_schema.sql`](supabase_schema.sql) once in Supabase SQL Editor.
5. Railway uses [`railway.json`](railway.json) to start Streamlit on `0.0.0.0:$PORT` with `/_stcore/health` healthcheck.

> *(Optional Legacy MySQL Mode)*: If you prefer self-hosted MySQL instead of Supabase DB, set `DB_BACKEND=mysql`, provide `MYSQL_HOST`/`MYSQL_USER`/`MYSQL_PASSWORD`/`MYSQL_DATABASE`, and run `python migrate_db.py` (see [`scripts/mysql_least_privilege.sql`](scripts/mysql_least_privilege.sql)).
