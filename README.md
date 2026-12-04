# CyberGuard — Cybersecurity Incident & Vulnerability Management Platform

CyberGuard is a full-stack enterprise cybersecurity operations platform built with React, TypeScript, Tailwind CSS, Express, and Supabase (Auth + PostgreSQL with Row Level Security). It covers end-to-end authentication, strict Role-Based Access Control (RBAC), user governance, incident triage, vulnerability & CVE intelligence, targeted notifications, scoped analytics, and an immutable forensic audit trail.

---

## Implemented Modules (Phases 1–7)

1. **Authentication & User Provisioning**
   - Supabase Auth sign-in, self-registration (`Employee` role enforced atomically), session hydration, token refresh, and token revocation on sign-out.
   - Login enforcement for email confirmation (`403 EMAIL_NOT_CONFIRMED`) and account suspension (`403 ACCOUNT_SUSPENDED`).
   - Rate-limit handling (`429 EMAIL_RATE_LIMIT_EXCEEDED`) and privilege-escalation blocking on self-registration and `/api/v1/auth/me`.

2. **Role-Based Access Control (RBAC) & Zero-Trust Hardening**
   - Three authoritative server-validated roles stored in `public.profiles`:
     - **Admin:** Full platform governance, user provisioning/role/status management, organization analytics, audit log inspection/export, and incident deletion.
     - **Security Analyst:** Incident triage, internal investigation notes, vulnerability management, NVD/OSV CVE intelligence lookups, and security operations analytics.
     - **Employee:** Self-service incident reporting (scoped to `Corporate` assets via `list_employee_reportable_assets()`), tracking own reported incidents/public comments, personal notifications, and personal analytics.
   - Multi-layer defense: Express route middleware (`authenticate`, `requireRole`), strict CORS allowlist, Helmet security headers, Zod payload validation, PostgreSQL RLS policies, column-level `UPDATE` grants, and database trigger guards.

3. **User Management (`/users`)**
   - Admin-only directory search, role/status filtering, pagination, user creation/invitation, role assignment, MFA visibility, and account suspension/reactivation synced with Supabase Auth ban state.

4. **Incident Management (`/incidents`)**
   - Role-scoped incident listing, filtering, SLA countdown tracking, incident creation, analyst/admin triage updates, public vs. internal investigation comments, and admin-only deletion.

5. **Vulnerability Management & NVD/OSV Integration (`/vulnerabilities`)**
   - CVE tracking with CVSS scoring, patch status lifecycle (`Unpatched`, `In Remediation`, `Mitigated`, `Patched`), asset-vulnerability linking, and live CVE intelligence enrichment via NVD API v2 (with OSV fallback).

6. **Notifications (`/notifications`)**
   - User-isolated alert inbox, unread counters, read/unread state updates enforced by column grants and trigger guards, and role-restricted alert dispatch (`Admin` / `Security Analyst`).

7. **Analytics & Executive Dashboards (`/analytics`, `/dashboard`)**
   - Role-scoped metrics (`organization`, `security`, `personal`), interactive time-series charts, vulnerability posture views (Admin/Analyst only), and audited CSV exports.

8. **Immutable Audit Logs (`/audit-logs`)**
   - Append-only `public.audit_logs` table protected against `UPDATE`, `DELETE`, and `TRUNCATE` by PostgreSQL triggers (`trg_audit_logs_no_update`, `trg_audit_logs_no_truncate`).
   - Admin-only read/filter/inspect/CSV export endpoints (`POST`/`PUT`/`PATCH`/`DELETE` return `405 AUDIT_LOGS_IMMUTABLE`).

---

## Tech Stack

- **Frontend:** React 19, TypeScript, Vite, Tailwind CSS v4, React Router v7, Lucide Icons, Motion
- **Backend:** Node.js, Express, TypeScript (`tsx`), Zod, Helmet, CORS, `express-rate-limit`
- **Database & Auth:** Supabase Auth (`@supabase/supabase-js`), PostgreSQL (`pg`), Row Level Security (RLS), PL/pgSQL triggers
- **Testing:** Vitest, Supertest, Testing Library (`@testing-library/react`, `@testing-library/jest-dom`), JSDOM

---

## Project Structure

```text
├── server.ts                         # Express entry point + Vite dev middleware / static prod serving
├── server/
│   ├── config/                       # Env validation & Supabase/PostgreSQL clients
│   ├── middleware/                   # Auth, RBAC, Zod validation, rate limiting, error handling
│   ├── routes/                       # API v1 routers (health, auth, users, incidents, vulnerabilities, notifications, analytics, auditLogs)
│   ├── services/                     # Audit logging, analytics, CVE intel, notifications
│   └── types/                        # Backend auth & role types
├── src/
│   ├── components/                   # Auth guard, charts, drawers, layout, UI primitives
│   ├── context/                      # AuthContext session management & auto-refresh
│   ├── lib/                          # API client, RBAC helpers, Supabase browser client
│   ├── pages/                        # Dashboards & feature pages
│   └── types/                        # Shared frontend TypeScript models
├── supabase/
│   └── migrations/
│       ├── 001_initial_schema.sql    # 8 relational tables, indexes, updated_at & audit triggers
│       ├── 002_rls_policies.sql      # Initial RLS policies across all 8 tables
│       ├── 003_seed_data.sql         # Demonstration assets, CVEs, and asset-vulnerability mappings
│       ├── 004_security_hardening.sql# Privilege lockdown, column grants, trigger guards, split policies
│       └── 005_handle_new_user_atomic.sql # Atomic handle_new_user() Employee provisioning trigger
└── tests/
    ├── backend/                      # 7 Express API & RBAC integration test suites
    ├── frontend/                     # 7 React UI & config test suites
    └── setup/                        # Vitest DOM setup
```

---

## Setup & Configuration

### 1. Prerequisites
- Node.js 20+ (tested on Node 22)
- A Supabase project (PostgreSQL + Auth)

### 2. Environment Variables
Copy `.env.example` to `.env` (never commit `.env` or any real keys):

```bash
cp .env.example .env
```

Fill in your project values in `.env`:
- `APP_URL` — Hosted origin allowed by CORS (default `http://localhost:3000`)
- `SUPABASE_URL` & `VITE_SUPABASE_URL` — Supabase project URL
- `SUPABASE_ANON_KEY` & `VITE_SUPABASE_ANON_KEY` — Supabase public anon/publishable key
- `SUPABASE_SERVICE_ROLE_KEY` — Server-only Supabase service role / secret key (never prefix with `VITE_`)
- `DATABASE_URL` — PostgreSQL connection string for server-side health checks and fallbacks
- `NVD_API_KEY` — Optional NVD API v2 key for higher CVE lookup rate limits (server-only)

### 3. Database Migrations
Run the SQL files in `supabase/migrations/` in numeric order (`001` through `005`) against your Supabase PostgreSQL database:
1. `001_initial_schema.sql`
2. `002_rls_policies.sql`
3. `003_seed_data.sql`
4. `004_security_hardening.sql`
5. `005_handle_new_user_atomic.sql`

### 4. Install Dependencies & Run

```bash
npm install
npm run dev
```

The application and API listen on `http://localhost:3000`.

---

## Verification Scripts

```bash
npm test       # Run all backend and frontend Vitest suites
npm run lint   # TypeScript type-checking (tsc --noEmit)
npm run build  # Production Vite frontend bundle (outputs to dist/)
npm start      # Run production server serving dist/ and /api/v1/*
```

---

## API Overview (`/api/v1`)

| Prefix | Purpose |
| :--- | :--- |
| `GET /api/v1/health` | Independent Supabase Auth & PostgreSQL health diagnostics |
| `/api/v1/auth` | Login, self-registration, session refresh, logout, profile self-service (`/me`) |
| `/api/v1/users` | Admin-only user directory, creation, role/status management |
| `/api/v1/incidents` | Role-scoped incidents, metadata, triage updates, comments |
| `/api/v1/vulnerabilities` | Admin/Analyst vulnerability catalog, asset links, NVD/OSV CVE lookup |
| `/api/v1/notifications` | User alert inbox, read state, and Admin/Analyst alert dispatch |
| `/api/v1/analytics` | Scoped posture analytics, vulnerability summary, audited CSV export |
| `/api/v1/audit-logs` | Admin-only immutable audit log query, detail inspection, CSV export |
