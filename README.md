# AgentShield – Authenticated AI Security Middleware

AgentShield protects tool-calling AI agents against prompt injection, data exfiltration, and unauthorized tool misuse.

## Authoritative Architecture Decision

- **Clerk** is the **single source of truth** for user identity, profile data, authentication, sessions, and roles (`Employee`, `Manager`, `Admin` stored strictly in backend-controlled `publicMetadata.role`).
- **SQLite** (`agentshield.db`) stores immutable security audit logs, one-time Gmail OAuth states, and encrypted per-user Gmail refresh tokens. It does not contain a `users` table or email message content.

> The original offline 6-scenario CLI demo (`python main.py`) remains completely intact.

---

## 1. Project Architecture

```text
React + Vite Frontend (Clerk @clerk/react)
   │  Authorization: Bearer <Clerk Session Token>
   ▼
FastAPI Backend (api_server.py)
   ├── Clerk Token Verification & User/Role API (agentshield/authentication/clerk_auth.py)
   ├── Centralized RBAC + ClerkAuthAdapter      (agentshield/authentication/role_manager.py)
   ├── Input Screening                          (agentshield/screening/input_screener.py)
   ├── Existing AI Agent & Tools                (agent.py + tools.py)
   ├── Existing Middleware                      (agentshield/interceptor.py, policy_engine.py,
   │                                             provenance.py, sensitivity.py)
   ├── Gmail OAuth + read-only Gmail API         (agentshield/gmail.py + api/gmail_routes.py)
   └── SQLite audit + encrypted Gmail tokens     (agentshield/audit/audit_logger.py + database/database.py)
```

## 2. How Each Piece Works

- **What Clerk does:** Manages user signup, email verification, login, passwords, session tokens, user profile info, and trusted roles inside `publicMetadata.role`.
- **How signup & login work:** The React frontend renders Clerk's `<SignUp />`, `<SignIn />`, `<UserProfile />`, and `<UserButton />` components (`@clerk/react`).
- **How Python verifies Clerk tokens:** Every protected API call extracts `Authorization: Bearer <token>` and verifies it using Clerk's official `clerk-backend-api` SDK (`authenticate_request` with `accepts_token=["session_token"]` and `authorized_parties`). Missing, invalid, expired, or tampered tokens return `401 Unauthorized`.
- **How roles are assigned:** On a user's first verified request, the backend reads their user object from the Clerk Backend API. If `publicMetadata.role` is unset, it assigns **`Employee`** via `sdk.users.update_metadata(..., public_metadata={"role": "Employee"})`. `unsafeMetadata` and frontend-supplied roles/IDs are **never** trusted.
- **How AgentShield enforces permissions:** `ClerkAuthAdapter` plugs directly into the existing `AgentShieldInterceptor`. The trusted `UserContext` is passed separately from LLM-generated arguments so the AI agent can never override the user's identity or role.
- **How tool calls are intercepted:** Every proposed tool call is evaluated before execution and returns `ALLOW`, `BLOCK`, or `REVIEW`. Only `ALLOW` runs the tool. `REVIEW` pauses without executing.
- **How audit logs are stored & accessed:** Authentication, authorization, screening, and tool decisions are appended to SQLite `audit_logs` with `user_id` set to the verified Clerk user ID, and passwords, bearer tokens, JWTs, API keys, and detected secrets redacted. Admins view all logs; Employees/Managers view only their own.
- **How Gmail is connected:** Each signed-in user grants Google read-only Gmail access using OAuth. Refresh tokens are encrypted at rest with `GMAIL_TOKEN_ENCRYPTION_KEY`; only message IDs and screening metadata are audited, not message content.
- **How email is processed:** The user chooses an inbox message. AgentShield screens it with deterministic and semantic checks; suspicious, non-LOW-risk, or incomplete results are never sent to the AI. On user confirmation, the backend fetches and screens it again, then asks the configured Gemini model for a summary with no tools enabled and explicit untrusted-data instructions.

---

## 3. Set Up Clerk (Create Application & Keys)

1. Go to [https://dashboard.clerk.com](https://dashboard.clerk.com) and create a new application.
2. Enable Email sign-in/sign-up (and verification).
3. Open **API Keys** in the Clerk Dashboard.
4. Copy:
   - **Publishable Key** (`pk_test_...`) → **`frontend/.env.local`** ONLY.
   - **Secret Key** (`sk_test_...`) → **`AgentShield/.env`** ONLY. **Never** put the secret key in React!

---

## 4. Configure Environment Variables (Windows PowerShell)

```powershell
cd D:\Incursion\AgentShield

# Backend env
Copy-Item .env.example .env

# Frontend env
Copy-Item frontend\.env.example frontend\.env.local
```

Edit **`AgentShield/.env`**:
```env
CLERK_SECRET_KEY=sk_test_your_real_key
CLERK_AUTHORIZED_PARTY=http://localhost:5173
FRONTEND_ORIGIN=http://localhost:5173
DATABASE_PATH=agentshield.db
INITIAL_ADMIN_CLERK_USER_ID=
GEMINI_API_KEY=
GOOGLE_CLIENT_ID=
GOOGLE_CLIENT_SECRET=
GOOGLE_REDIRECT_URI=http://localhost:8000/api/gmail/oauth/callback
GMAIL_TOKEN_ENCRYPTION_KEY=
```

Edit **`AgentShield/frontend/.env.local`**:
```env
VITE_CLERK_PUBLISHABLE_KEY=pk_test_your_real_key
VITE_API_BASE_URL=http://localhost:8000
```

> Leave `GEMINI_API_KEY` blank if you want to test the web UI in safe offline simulated-tool mode. Clerk authentication does not depend on Gemini.

To enable Gmail, create a Google Cloud OAuth **Web application**, enable the Gmail API, register `http://localhost:8000/api/gmail/oauth/callback` as an authorized redirect URI, and set its client ID and secret above. Generate an encryption key and keep it stable and secret (losing it requires users to reconnect):

```powershell
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Paste that output into `GMAIL_TOKEN_ENCRYPTION_KEY`. Email screening and AI processing require a configured Gemini API key; processing is denied if screening is incomplete.

---

## 5. Install Dependencies

```powershell
# Python backend
cd D:\Incursion\AgentShield
python -m pip install -r requirements.txt

# React frontend
cd D:\Incursion\AgentShield\frontend
npm install
```

---

## 6. Run Backend & Frontend

**Terminal 1 – FastAPI Backend (`http://localhost:8000`):**
```powershell
cd D:\Incursion\AgentShield
python -m uvicorn api_server:app --reload --port 8000
```

**Terminal 2 – React + Vite Frontend (`http://localhost:5173`):**
```powershell
cd D:\Incursion\AgentShield\frontend
npm run dev
```

Open **`http://localhost:5173`** in your browser.

---

## 7. Promote Your First Admin Account in Clerk

**Option A – Environment variable (before first login):**
Set `INITIAL_ADMIN_CLERK_USER_ID=user_...` in `AgentShield/.env`. On that user's first verified request, the backend writes `{"role": "Admin"}` into their Clerk `publicMetadata`.

**Option B – Clerk Dashboard:**
In Clerk Dashboard → **Users** → select your user → **Metadata** → **Public metadata**, set:
```json
{
  "role": "Admin"
}
```

**Option C – Protected local CLI (updates Clerk `publicMetadata` & logs to SQLite `audit_logs`):**
```powershell
cd D:\Incursion\AgentShield
python -m agentshield.authentication.role_manager list-users
python -m agentshield.authentication.role_manager set-role <your_clerk_user_id> Admin
```

There is no public endpoint allowing users to promote themselves.

---

## 8. API Endpoints

| Method | Endpoint | Access | Purpose |
|---|---|---|---|
| `GET` | `/api/health` | Public | Backend health & configuration flags |
| `GET` | `/api/auth/me` | Authenticated | Verified Clerk identity, `publicMetadata.role` & permissions |
| `POST` | `/api/agent/chat` | Authenticated | Screen prompt → run agent + AgentShield → SQLite audit log |
| `GET` | `/api/audit-logs` | Authenticated | Admin sees all; Employee/Manager sees own only |
| `GET` | `/api/auth/users` | Admin only | List users directly from Clerk Backend API |
| `PATCH` | `/api/auth/users/{clerk_user_id}/role` | Admin only | Update another user's Clerk `publicMetadata.role` (cannot self-modify) |
| `GET` | `/api/gmail/status` | Authenticated | Check the caller's Gmail connection |
| `POST` | `/api/gmail/connect` | Authenticated | Start Google OAuth with read-only Gmail scope |
| `GET` | `/api/gmail/messages` | Authenticated | List recent inbox messages |
| `POST` | `/api/gmail/messages/{id}/screen` | Authenticated | Fetch and screen a selected email |
| `POST` | `/api/gmail/messages/{id}/process` | Authenticated | Re-screen, then summarize with Gemini only when safe |
| `DELETE` | `/api/gmail/connection` | Authenticated | Remove the caller's locally stored Gmail connection |

---

## 9. Run the Offline Demo & All Tests

```powershell
cd D:\Incursion\AgentShield

# Existing 6-scenario offline demo (unchanged)
python main.py

# Complete test suite (original 20 + auth, RBAC, audit, API tests)
python -m pytest -v
```
