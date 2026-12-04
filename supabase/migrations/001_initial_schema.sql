-- CyberGuard Initial Relational Schema (8 Entities)
-- Execute in Supabase SQL Editor or via Supabase CLI during Phase 2.

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- Helper trigger function for automatic updated_at maintenance
CREATE OR REPLACE FUNCTION public.set_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  NEW.updated_at = NOW();
  RETURN NEW;
END;
$$;

-- 1. PROFILES (Linked to Supabase auth.users; zero passwords stored)
CREATE TABLE IF NOT EXISTS public.profiles (
  id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  email TEXT NOT NULL UNIQUE,
  full_name TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'Employee'
    CHECK (role IN ('Admin', 'Security Analyst', 'Employee')),
  department TEXT NOT NULL DEFAULT 'General',
  status TEXT NOT NULL DEFAULT 'Active'
    CHECK (status IN ('Active', 'Suspended')),
  mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  last_active_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_profiles_role ON public.profiles(role);
CREATE INDEX IF NOT EXISTS idx_profiles_status ON public.profiles(status);

CREATE TRIGGER trg_profiles_updated_at
  BEFORE UPDATE ON public.profiles
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

-- Automatically provision an Employee profile on new Supabase Auth user creation.
-- Never trust client-supplied metadata for elevated roles.
CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  INSERT INTO public.profiles (id, email, full_name, role)
  VALUES (
    NEW.id,
    NEW.email,
    COALESCE(NULLIF(TRIM(NEW.raw_user_meta_data ->> 'full_name'), ''), split_part(NEW.email, '@', 1)),
    'Employee'
  )
  ON CONFLICT (id) DO NOTHING;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created
  AFTER INSERT ON auth.users
  FOR EACH ROW EXECUTE FUNCTION public.handle_new_user();

-- 2. ASSETS (Organization infrastructure and criticality)
CREATE TABLE IF NOT EXISTS public.assets (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  hostname TEXT NOT NULL UNIQUE,
  environment TEXT NOT NULL DEFAULT 'Production'
    CHECK (environment IN ('Production', 'Staging', 'Corporate', 'Development')),
  asset_type TEXT NOT NULL DEFAULT 'Server'
    CHECK (asset_type IN ('Server', 'Database', 'Gateway', 'Workstation', 'Container Cluster', 'Cloud Storage')),
  owner_team TEXT NOT NULL,
  criticality TEXT NOT NULL DEFAULT 'High'
    CHECK (criticality IN ('Critical', 'High', 'Medium', 'Low')),
  ip_address TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_assets_criticality ON public.assets(criticality);
CREATE INDEX IF NOT EXISTS idx_assets_environment ON public.assets(environment);

CREATE TRIGGER trg_assets_updated_at
  BEFORE UPDATE ON public.assets
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

-- 3. INCIDENTS (Security incident reports and SLA tracking)
CREATE TABLE IF NOT EXISTS public.incidents (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  incident_code TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  severity TEXT NOT NULL
    CHECK (severity IN ('Critical', 'High', 'Medium', 'Low')),
  status TEXT NOT NULL DEFAULT 'Open'
    CHECK (status IN ('Open', 'Investigating', 'Contained', 'Resolved')),
  vector TEXT NOT NULL,
  mitre_tactic TEXT,
  source_ip TEXT,
  summary TEXT NOT NULL,
  evidence_path TEXT,
  asset_id UUID REFERENCES public.assets(id) ON DELETE SET NULL,
  reporter_id UUID NOT NULL REFERENCES public.profiles(id) ON DELETE RESTRICT,
  assignee_id UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
  sla_due_at TIMESTAMPTZ NOT NULL,
  resolved_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_incidents_status ON public.incidents(status);
CREATE INDEX IF NOT EXISTS idx_incidents_severity ON public.incidents(severity);
CREATE INDEX IF NOT EXISTS idx_incidents_reporter ON public.incidents(reporter_id);
CREATE INDEX IF NOT EXISTS idx_incidents_assignee ON public.incidents(assignee_id);
CREATE INDEX IF NOT EXISTS idx_incidents_sla_due ON public.incidents(sla_due_at);
CREATE INDEX IF NOT EXISTS idx_incidents_created_at ON public.incidents(created_at DESC);

CREATE TRIGGER trg_incidents_updated_at
  BEFORE UPDATE ON public.incidents
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

-- 4. INCIDENT_COMMENTS (Investigation updates and discussions)
CREATE TABLE IF NOT EXISTS public.incident_comments (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  incident_id UUID NOT NULL REFERENCES public.incidents(id) ON DELETE CASCADE,
  author_id UUID NOT NULL REFERENCES public.profiles(id) ON DELETE RESTRICT,
  body TEXT NOT NULL CHECK (char_length(trim(body)) > 0),
  is_internal BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_incident_comments_incident ON public.incident_comments(incident_id, created_at ASC);

-- 5. VULNERABILITIES (CVE records and CVSS scores)
CREATE TABLE IF NOT EXISTS public.vulnerabilities (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  cve TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  severity TEXT NOT NULL
    CHECK (severity IN ('Critical', 'High', 'Medium', 'Low')),
  cvss NUMERIC(3,1) NOT NULL CHECK (cvss >= 0.0 AND cvss <= 10.0),
  status TEXT NOT NULL DEFAULT 'Unpatched'
    CHECK (status IN ('Unpatched', 'In Remediation', 'Mitigated', 'Patched')),
  affected_package TEXT NOT NULL,
  owner_team TEXT NOT NULL,
  recommendation TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'Manual'
    CHECK (source IN ('NVD', 'OSV', 'Scanner', 'Manual')),
  discovered_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  due_date TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_vulnerabilities_severity ON public.vulnerabilities(severity);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_status ON public.vulnerabilities(status);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_cvss ON public.vulnerabilities(cvss DESC);

CREATE TRIGGER trg_vulnerabilities_updated_at
  BEFORE UPDATE ON public.vulnerabilities
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

-- 6. ASSET_VULNERABILITIES (Many-to-many join between assets and vulnerabilities)
CREATE TABLE IF NOT EXISTS public.asset_vulnerabilities (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  asset_id UUID NOT NULL REFERENCES public.assets(id) ON DELETE CASCADE,
  vulnerability_id UUID NOT NULL REFERENCES public.vulnerabilities(id) ON DELETE CASCADE,
  patch_status TEXT NOT NULL DEFAULT 'Unpatched'
    CHECK (patch_status IN ('Unpatched', 'In Remediation', 'Mitigated', 'Patched')),
  detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  patched_at TIMESTAMPTZ,
  CONSTRAINT uq_asset_vulnerability UNIQUE (asset_id, vulnerability_id)
);

CREATE INDEX IF NOT EXISTS idx_asset_vuln_asset ON public.asset_vulnerabilities(asset_id);
CREATE INDEX IF NOT EXISTS idx_asset_vuln_vuln ON public.asset_vulnerabilities(vulnerability_id);

-- 7. NOTIFICATIONS (User-specific security and SLA alerts)
CREATE TABLE IF NOT EXISTS public.notifications (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  severity TEXT NOT NULL
    CHECK (severity IN ('Critical', 'High', 'Medium', 'Low')),
  category TEXT NOT NULL
    CHECK (category IN ('Threat Alert', 'Vulnerability', 'Access Control', 'SLA Escalation', 'System')),
  is_read BOOLEAN NOT NULL DEFAULT FALSE,
  target_resource TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_notifications_user_unread
  ON public.notifications(user_id, is_read, created_at DESC);

-- 8. AUDIT_LOGS (Append-only immutable forensic record)
CREATE TABLE IF NOT EXISTS public.audit_logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  actor_id UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
  actor_name TEXT NOT NULL,
  actor_role TEXT NOT NULL,
  action TEXT NOT NULL,
  resource TEXT NOT NULL,
  ip_address TEXT,
  outcome TEXT NOT NULL
    CHECK (outcome IN ('Success', 'Blocked', 'Warning')),
  detail TEXT NOT NULL,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON public.audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_actor ON public.audit_logs(actor_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_outcome ON public.audit_logs(outcome);

-- Enforce append-only immutability on audit_logs at the database level
CREATE OR REPLACE FUNCTION public.prevent_audit_log_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'audit_logs is append-only and cannot be modified or deleted';
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_logs_no_update ON public.audit_logs;
CREATE TRIGGER trg_audit_logs_no_update
  BEFORE UPDATE OR DELETE ON public.audit_logs
  FOR EACH ROW EXECUTE FUNCTION public.prevent_audit_log_mutation();
