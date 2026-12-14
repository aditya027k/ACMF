# Adaptive Context Management Framework (ACMF) — College Edition

A secure, multi-user Streamlit chat application backed by MySQL that persists full conversation histories while selecting a concise, query-relevant set of persistent memories per turn. Features deterministic feature-hash embeddings, relevance/frequency/recency/usefulness scoring, Indian 6-digit PIN filtering, automatic long-term memory extraction, an evaluation dashboard, Gemini / OpenAI-compatible API integration with local fallback, Supabase / local scrypt authentication, Google OAuth (PKCE), college invite/approval access control, and user privacy management.

---

## Security & Architecture Highlights

- **Single Role-Verified Login Page**: Both Students and Admins sign in through one unified page (`Welcome Back`, Student / Admin role tabs, email, password with show/hide toggle, Remember Me, Forgot Password, Student Registration, and optional Google Sign-In). Role selection never modifies server-side privileges; Students attempting Admin login are rejected, and Admin accounts selecting Student follow `ADMIN_STUDENT_LOGIN_POLICY` (`reject` by default, or `redirect_admin`).
- **Authentication**: Supports **Supabase Auth** (email/password, email password recovery + reset page, and Google OAuth 2.0 PKCE) and an offline **local scrypt password** fallback (`AUTH_PROVIDER=auto|supabase|local`) with single-use expiring recovery tokens and non-enumerating recovery responses. No plaintext passwords are ever stored.
- **Authorization & Strict Dashboard Separation**: Authenticated users are mapped to internal MySQL `user_id` values via stable `(provider, provider_subject_id)` keys in `user_identities`, never by email matching or browser-supplied usernames. Admins are routed exclusively to the Admin Dashboard, Approved Students to the Student Workspace, Pending Students to Pending Approval, and Suspended/Rejected accounts to Access Denied. Every session is validated against server-side SHA-256 hashed tokens in `auth_sessions`.
- **College Access Control**: Public registration is restricted to Student accounts only (defaulting to `pending` unless activated by a valid Student invitation code; no public admin registration). Supports `invite_or_approval` (default), `invite_only`, or `approval_required`, optional `ALLOWED_EMAIL_DOMAINS`, hashed college invitation codes, an administrator approval queue, and security audit logging.
- **Legacy Data Preservation**: Pre-existing unowned rows (`guest`, `student1`, etc.) are preserved as `approval_status = 'legacy'` during migration and are never auto-assigned to new logins. Administrators can manually transfer legacy data via the Admin Panel or `migrate_db.py`.
- **Privacy Controls**: Users can view, search, edit, and delete saved memories; delete individual or all chat sessions; export their data as JSON; sign out of all devices; and delete their account.
- **Database Security**: Parameterized SQL everywhere, least-privilege runtime account support (`MYSQL_SKIP_DDL=true` + `scripts/mysql_least_privilege.sql`), non-destructive idempotent migrations (`migrate_db.py`), optional MySQL TLS (`MYSQL_SSL_CA`), and safe auth-table rollback.
- **Secret Protection**: Redacting logger (`security.py`), sanitized error messages, XSRF protection, and strict separation of `.env` secrets.

---

## Requirements

- Windows 10/11 (or Linux behind TLS reverse proxy for production)
- Python 3.11+ (or 3.10+)
- MySQL Server 8.0
- Optional: Gemini / OpenAI-compatible API key (`LLM_API_KEY`)
- Optional (recommended for deployment): Supabase project for managed Auth & Google Sign-In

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

## 2. Environment Configuration (`.env`)

Copy `.env.example` to `.env` (never overwrite an existing `.env` with secrets) and fill in your values:

```powershell
Copy-Item .env.example .env
```

Generate a strong `APP_SESSION_SECRET`:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

Key environment variables in `.env`:
- **MySQL**: `MYSQL_HOST`, `MYSQL_PORT`, `MYSQL_USER`, `MYSQL_PASSWORD`, `MYSQL_DATABASE`, `MYSQL_SKIP_DDL`, `MYSQL_SSL_CA`
- **LLM API (optional)**: `LLM_API_KEY`, `LLM_BASE_URL`, `LLM_MODEL`
- **Auth**: `AUTH_PROVIDER` (`auto`, `supabase`, or `local`), `APP_SESSION_SECRET`, `APP_BASE_URL`
- **Supabase Auth**: `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_REDIRECT_URL`, `GOOGLE_OAUTH_ENABLED`, optional `SUPABASE_SERVICE_ROLE_KEY` (only for remote user removal on account deletion)
- **College Access**: `ACCESS_MODE` (`invite_or_approval`, `invite_only`, `approval_required`), `ALLOWED_EMAIL_DOMAINS`, `ADMIN_EMAILS`, `ADMIN_STUDENT_LOGIN_POLICY` (`reject` or `redirect_admin`)

---

## 3. MySQL Setup & Non-Destructive Migrations

### Option A: Automated Schema & Migration (Admin / Root Account)
With an elevated MySQL user configured in `.env`, run the safe, non-destructive migration script:

```powershell
python migrate_db.py
python migrate_db.py --status
```

This preserves all existing `users`, `chat_sessions`, `messages`, and `memories` rows and marks any pre-existing unowned accounts as `legacy`.

### Option B: Least-Privilege Runtime User (Recommended for Deployment)
1. Run [`scripts/mysql_least_privilege.sql`](scripts/mysql_least_privilege.sql) once as MySQL `root` (after changing the password inside the script).
2. Run migrations once with admin credentials (`python migrate_db.py`).
3. Switch `.env` to the least-privilege app user:
   ```ini
   MYSQL_USER=acmf_app
   MYSQL_PASSWORD=your-strong-app-db-password
   MYSQL_SKIP_DDL=true
   ```

### Safe Auth Migration Rollback (If Needed)
Drops only the auth extension tables without touching `users`, `chat_sessions`, `messages`, or `memories`:

```powershell
python migrate_db.py --rollback-auth --confirm
```

---

## 4. Supabase Auth & Google OAuth Setup

1. Create a project in [Supabase](https://supabase.com/).
2. Copy your **Project URL** (`SUPABASE_URL`) and **Anon/Publishable Key** (`SUPABASE_ANON_KEY`) into `.env`.
3. In **Supabase Dashboard -> Authentication -> URL Configuration**:
   - Set **Site URL** to your app URL (`http://localhost:8501` locally, or `https://acmf.yourcollege.edu` in production).
   - Add the same URL to **Redirect URLs**.
4. **To enable Google Sign-In**:
   - Create OAuth 2.0 Web Client credentials in Google Cloud Console with the Authorized Redirect URI shown in Supabase (`https://<project-ref>.supabase.co/auth/v1/callback`).
   - Enable **Google** in **Supabase Dashboard -> Authentication -> Providers** and paste the Google Client ID & Secret.
   - Set `GOOGLE_OAUTH_ENABLED=true` and `AUTH_PROVIDER=supabase` in `.env`.

> **Note:** Until `SUPABASE_URL`, `SUPABASE_ANON_KEY`, and Google OAuth credentials are configured, the app runs in **local scrypt password mode** and keeps Google Sign-In disabled.

---

## 5. Admin & College User Access Setup

### Creating an Admin & Inviting Students
1. **Create an initial college invite** (for yourself as admin or for students) from PowerShell:
   ```powershell
   python migrate_db.py --create-invite --role admin --max-uses 1 --expires-days 3
   python migrate_db.py --create-invite --role student --max-uses 50 --expires-days 14
   ```
2. Or **promote an existing verified user** to admin:
   ```powershell
   python migrate_db.py --promote-admin-id 2
   ```
3. Inside the app, admins see the **Admin Dashboard** (separate from Student navigation) to approve/suspend pending users, generate or revoke invite codes, issue single-use local password reset tokens (`python migrate_db.py --issue-reset-token student@college.edu`), inspect security audit logs, and manually transfer legacy unowned profiles (`guest`, `student1`):
   ```powershell
   python migrate_db.py --list-legacy
   python migrate_db.py --claim-legacy 1 --to-user-id 2 --confirm
   ```

---

## 6. Running Tests

```powershell
.\.venv311\Scripts\python.exe -m py_compile app.py auth_client.py auth_service.py context_manager.py database.py llm_client.py migrate_db.py security.py
.\.venv311\Scripts\python.exe -m unittest discover -s tests -v
.\.venv311\Scripts\python.exe -m pip check
```

---

## 7. Running Locally & Production HTTPS Deployment

### Local Development (Loopback Only)
```powershell
.\.venv311\Scripts\Activate.ps1
streamlit run app.py --server.address 127.0.0.1 --server.port 8501
```

### College Production Deployment (Railway & HTTPS)

Railway deployment files (`railway.json`, `Procfile`, `.python-version`, and `.env.railway.example`) are included in the repository:

1. Push the repository to GitHub (`.env` and `.env.local` are excluded by `.gitignore`).
2. Create a Railway project from your GitHub repo (`aditya027k/ACMF`) and add a **MySQL** service in the same Railway project.
3. Open your Railway web service **Variables** tab and copy the template from [`.env.railway.example`](.env.railway.example):
   - MySQL variables automatically bind via `${{MySQL.MYSQLHOST}}`, `${{MySQL.MYSQLPORT}}`, `${{MySQL.MYSQLUSER}}`, `${{MySQL.MYSQLPASSWORD}}`, `${{MySQL.MYSQLDATABASE}}` (or Railway's `MYSQLHOST` / `MYSQL_URL` fallback).
   - Set `APP_BASE_URL=https://${{RAILWAY_PUBLIC_DOMAIN}}` and `SUPABASE_REDIRECT_URL=https://${{RAILWAY_PUBLIC_DOMAIN}}` (automatically enables `; Secure` cookies).
   - Add your `APP_SESSION_SECRET`, `LLM_API_KEY`, `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `ADMIN_EMAILS`, and `GOOGLE_OAUTH_ENABLED`.
4. In **Supabase Dashboard -> Authentication -> URL Configuration**, set **Site URL** and **Redirect URLs** to `https://<your-railway-domain>.up.railway.app`.
5. Railway uses `railway.json` to run `python migrate_db.py` non-destructively on startup and launch Streamlit on `0.0.0.0:$PORT` with healthcheck `/_stcore/health`.

### Self-Hosted Reverse Proxy (Nginx / Caddy / IIS)
If deploying on your own VM instead of Railway, bind Streamlit to loopback (`--server.address 127.0.0.1 --server.port 8501`) and terminate TLS at your reverse proxy (forwarding WebSocket upgrades for `/_stcore/stream`). Set `APP_BASE_URL=https://...`, `APP_SESSION_SECRET`, `MYSQL_USER=acmf_app`, `MYSQL_SKIP_DDL=true`, and `MYSQL_SSL_CA` if MySQL runs remotely.
