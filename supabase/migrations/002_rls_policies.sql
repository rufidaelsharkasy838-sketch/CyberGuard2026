-- CyberGuard Row Level Security (RLS) Policies
-- Enforce least-privilege access across Admin, Security Analyst, and Employee roles.
-- Safe to run after 001_initial_schema.sql in Supabase SQL Editor.

-- Helper function to look up the authenticated active user's authoritative role
CREATE OR REPLACE FUNCTION public.current_user_role()
RETURNS TEXT
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT role FROM public.profiles WHERE id = auth.uid() AND status = 'Active';
$$;

-- Enable RLS on all 8 tables
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.assets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.incident_comments ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.vulnerabilities ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.asset_vulnerabilities ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.notifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;

-- 1. PROFILES
DROP POLICY IF EXISTS profiles_select_own_or_admin_analyst ON public.profiles;
CREATE POLICY profiles_select_own_or_admin_analyst
  ON public.profiles FOR SELECT
  USING (
    auth.uid() = id
    OR public.current_user_role() IN ('Admin', 'Security Analyst')
  );

DROP POLICY IF EXISTS profiles_update_own_safe_fields ON public.profiles;
CREATE POLICY profiles_update_own_safe_fields
  ON public.profiles FOR UPDATE
  USING (auth.uid() = id AND public.current_user_role() IS NOT NULL)
  WITH CHECK (
    auth.uid() = id
    AND role = (SELECT p.role FROM public.profiles p WHERE p.id = auth.uid())
    AND status = (SELECT p.status FROM public.profiles p WHERE p.id = auth.uid())
  );

DROP POLICY IF EXISTS profiles_admin_all ON public.profiles;
CREATE POLICY profiles_admin_all
  ON public.profiles FOR ALL
  USING (public.current_user_role() = 'Admin')
  WITH CHECK (public.current_user_role() = 'Admin');

-- 2. ASSETS
DROP POLICY IF EXISTS assets_select_authenticated ON public.assets;
CREATE POLICY assets_select_authenticated
  ON public.assets FOR SELECT
  USING (public.current_user_role() IN ('Admin', 'Security Analyst', 'Employee'));

DROP POLICY IF EXISTS assets_admin_manage ON public.assets;
CREATE POLICY assets_admin_manage
  ON public.assets FOR ALL
  USING (public.current_user_role() = 'Admin')
  WITH CHECK (public.current_user_role() = 'Admin');

-- 3. INCIDENTS (Employees can only view/create their own incidents; Analysts & Admins manage triage)
DROP POLICY IF EXISTS incidents_select_by_role ON public.incidents;
CREATE POLICY incidents_select_by_role
  ON public.incidents FOR SELECT
  USING (
    public.current_user_role() IN ('Admin', 'Security Analyst')
    OR (public.current_user_role() = 'Employee' AND reporter_id = auth.uid())
  );

DROP POLICY IF EXISTS incidents_insert_authenticated ON public.incidents;
CREATE POLICY incidents_insert_authenticated
  ON public.incidents FOR INSERT
  WITH CHECK (
    public.current_user_role() IN ('Admin', 'Security Analyst', 'Employee')
    AND reporter_id = auth.uid()
  );

DROP POLICY IF EXISTS incidents_update_admin_or_analyst ON public.incidents;
CREATE POLICY incidents_update_admin_or_analyst
  ON public.incidents FOR UPDATE
  USING (public.current_user_role() IN ('Admin', 'Security Analyst'))
  WITH CHECK (public.current_user_role() IN ('Admin', 'Security Analyst'));

DROP POLICY IF EXISTS incidents_delete_admin_only ON public.incidents;
CREATE POLICY incidents_delete_admin_only
  ON public.incidents FOR DELETE
  USING (public.current_user_role() = 'Admin');

-- 4. INCIDENT_COMMENTS (Employees see/add only non-internal comments on their own incidents)
DROP POLICY IF EXISTS incident_comments_select_by_access ON public.incident_comments;
CREATE POLICY incident_comments_select_by_access
  ON public.incident_comments FOR SELECT
  USING (
    public.current_user_role() IN ('Admin', 'Security Analyst')
    OR (
      public.current_user_role() = 'Employee'
      AND is_internal = FALSE
      AND EXISTS (
        SELECT 1 FROM public.incidents i
        WHERE i.id = incident_id AND i.reporter_id = auth.uid()
      )
    )
  );

DROP POLICY IF EXISTS incident_comments_insert_permitted ON public.incident_comments;
CREATE POLICY incident_comments_insert_permitted
  ON public.incident_comments FOR INSERT
  WITH CHECK (
    author_id = auth.uid()
    AND (
      public.current_user_role() IN ('Admin', 'Security Analyst')
      OR (
        public.current_user_role() = 'Employee'
        AND is_internal = FALSE
        AND EXISTS (
          SELECT 1 FROM public.incidents i
          WHERE i.id = incident_id AND i.reporter_id = auth.uid()
        )
      )
    )
  );

-- 5. VULNERABILITIES (Admin and Security Analyst only)
DROP POLICY IF EXISTS vulnerabilities_select_admin_analyst ON public.vulnerabilities;
CREATE POLICY vulnerabilities_select_admin_analyst
  ON public.vulnerabilities FOR SELECT
  USING (public.current_user_role() IN ('Admin', 'Security Analyst'));

DROP POLICY IF EXISTS vulnerabilities_manage_admin_analyst ON public.vulnerabilities;
CREATE POLICY vulnerabilities_manage_admin_analyst
  ON public.vulnerabilities FOR ALL
  USING (public.current_user_role() IN ('Admin', 'Security Analyst'))
  WITH CHECK (public.current_user_role() IN ('Admin', 'Security Analyst'));

-- 6. ASSET_VULNERABILITIES (Admin and Security Analyst only)
DROP POLICY IF EXISTS asset_vuln_select_admin_analyst ON public.asset_vulnerabilities;
CREATE POLICY asset_vuln_select_admin_analyst
  ON public.asset_vulnerabilities FOR SELECT
  USING (public.current_user_role() IN ('Admin', 'Security Analyst'));

DROP POLICY IF EXISTS asset_vuln_manage_admin_analyst ON public.asset_vulnerabilities;
CREATE POLICY asset_vuln_manage_admin_analyst
  ON public.asset_vulnerabilities FOR ALL
  USING (public.current_user_role() IN ('Admin', 'Security Analyst'))
  WITH CHECK (public.current_user_role() IN ('Admin', 'Security Analyst'));

-- 7. NOTIFICATIONS (Strictly isolated to the owning user)
DROP POLICY IF EXISTS notifications_select_own ON public.notifications;
CREATE POLICY notifications_select_own
  ON public.notifications FOR SELECT
  USING (public.current_user_role() IS NOT NULL AND user_id = auth.uid());

DROP POLICY IF EXISTS notifications_update_own ON public.notifications;
CREATE POLICY notifications_update_own
  ON public.notifications FOR UPDATE
  USING (public.current_user_role() IS NOT NULL AND user_id = auth.uid())
  WITH CHECK (public.current_user_role() IS NOT NULL AND user_id = auth.uid());

DROP POLICY IF EXISTS notifications_insert_admin_analyst ON public.notifications;
CREATE POLICY notifications_insert_admin_analyst
  ON public.notifications FOR INSERT
  WITH CHECK (public.current_user_role() IN ('Admin', 'Security Analyst'));

-- 8. AUDIT_LOGS (Append-only; Admin read-only; no UPDATE/DELETE/TRUNCATE for anon or authenticated)
DROP POLICY IF EXISTS audit_logs_select_admin_only ON public.audit_logs;
CREATE POLICY audit_logs_select_admin_only
  ON public.audit_logs FOR SELECT
  USING (public.current_user_role() = 'Admin');

DROP POLICY IF EXISTS audit_logs_insert_privileged ON public.audit_logs;
CREATE POLICY audit_logs_insert_privileged
  ON public.audit_logs FOR INSERT
  WITH CHECK (
    public.current_user_role() IN ('Admin', 'Security Analyst')
    AND actor_id = auth.uid()
  );

REVOKE UPDATE, DELETE, TRUNCATE ON public.audit_logs FROM anon, authenticated;
