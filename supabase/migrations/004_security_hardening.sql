-- CyberGuard Security Hardening Migration (004)
-- Resolves all 7 findings and additional security review hardening items.
-- Execute AFTER 001_initial_schema.sql, 002_rls_policies.sql, and 003_seed_data.sql.
-- Safe and idempotent: leaves migrations 001, 002, and 003 untouched.

-- ============================================================================
-- 1. SQL FUNCTION HARDENING (Fixed search_path & least-privilege EXECUTE)
-- ============================================================================

CREATE OR REPLACE FUNCTION public.set_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public
AS $$
BEGIN
  NEW.updated_at = NOW();
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.prevent_audit_log_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public
AS $$
BEGIN
  RAISE EXCEPTION 'audit_logs is append-only and cannot be modified, deleted, or truncated';
END;
$$;

REVOKE ALL ON FUNCTION public.set_updated_at() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.prevent_audit_log_mutation() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.handle_new_user() FROM PUBLIC, anon, authenticated;

REVOKE ALL ON FUNCTION public.current_user_role() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.current_user_role() TO authenticated, service_role;

-- ============================================================================
-- 2. TABLE-LEVEL PRIVILEGE LOCKDOWN (Revoke PUBLIC & anon across all 8 tables)
-- ============================================================================

REVOKE ALL ON public.profiles FROM PUBLIC, anon;
REVOKE ALL ON public.assets FROM PUBLIC, anon;
REVOKE ALL ON public.incidents FROM PUBLIC, anon;
REVOKE ALL ON public.incident_comments FROM PUBLIC, anon;
REVOKE ALL ON public.vulnerabilities FROM PUBLIC, anon;
REVOKE ALL ON public.asset_vulnerabilities FROM PUBLIC, anon;
REVOKE ALL ON public.notifications FROM PUBLIC, anon;
REVOKE ALL ON public.audit_logs FROM PUBLIC, anon;

-- Ensure trusted Express backend (service_role) retains required privileges
GRANT ALL ON public.profiles TO service_role;
GRANT ALL ON public.assets TO service_role;
GRANT ALL ON public.incidents TO service_role;
GRANT ALL ON public.incident_comments TO service_role;
GRANT ALL ON public.vulnerabilities TO service_role;
GRANT ALL ON public.asset_vulnerabilities TO service_role;
GRANT ALL ON public.notifications TO service_role;
GRANT SELECT, INSERT ON public.audit_logs TO service_role;

-- ============================================================================
-- 3. ASSET PROTECTION (Admin & Analyst direct access; safe Employee RPC only)
-- ============================================================================

DROP POLICY IF EXISTS assets_select_authenticated ON public.assets;
DROP POLICY IF EXISTS assets_select_admin_analyst ON public.assets;
DROP POLICY IF EXISTS assets_admin_manage ON public.assets;
DROP POLICY IF EXISTS assets_insert_admin_only ON public.assets;
DROP POLICY IF EXISTS assets_update_admin_only ON public.assets;
DROP POLICY IF EXISTS assets_delete_admin_only ON public.assets;

CREATE POLICY assets_select_admin_analyst
  ON public.assets FOR SELECT
  USING (public.current_user_role() IN ('Admin', 'Security Analyst'));

CREATE POLICY assets_insert_admin_only
  ON public.assets FOR INSERT
  WITH CHECK (public.current_user_role() = 'Admin');

CREATE POLICY assets_update_admin_only
  ON public.assets FOR UPDATE
  USING (public.current_user_role() = 'Admin')
  WITH CHECK (public.current_user_role() = 'Admin');

CREATE POLICY assets_delete_admin_only
  ON public.assets FOR DELETE
  USING (public.current_user_role() = 'Admin');

REVOKE TRUNCATE ON public.assets FROM authenticated;

-- Safe minimal RPC projection for Employees reporting incidents (no IPs, no Production inventory, no criticality)
CREATE OR REPLACE FUNCTION public.list_employee_reportable_assets()
RETURNS TABLE (id UUID, hostname TEXT)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT a.id, a.hostname
  FROM public.assets a
  WHERE public.current_user_role() IS NOT NULL
    AND a.environment = 'Corporate'
  ORDER BY a.hostname ASC;
$$;

REVOKE ALL ON FUNCTION public.list_employee_reportable_assets() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.list_employee_reportable_assets() TO authenticated, service_role;

-- ============================================================================
-- 4. NOTIFICATION PROTECTION (Authenticated users update ONLY own is_read)
-- ============================================================================

DROP POLICY IF EXISTS notifications_insert_admin_analyst ON public.notifications;

REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.notifications FROM authenticated;
GRANT SELECT ON public.notifications TO authenticated;
GRANT UPDATE (is_read) ON public.notifications TO authenticated;

CREATE OR REPLACE FUNCTION public.guard_notification_update()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public
AS $$
DECLARE
  jwt_role TEXT;
BEGIN
  jwt_role := COALESCE(NULLIF(auth.role(), ''), '');

  -- Allow ONLY trusted service_role or direct DB superuser/owner administration
  IF jwt_role = 'service_role'
     OR current_user IN ('service_role', 'postgres', 'supabase_admin') THEN
    RETURN NEW;
  END IF;

  -- Explicitly reject anonymous or non-authenticated contexts
  IF jwt_role <> 'authenticated' OR auth.uid() IS NULL THEN
    RAISE EXCEPTION 'Authenticated session required to update notifications';
  END IF;

  IF NEW.id IS DISTINCT FROM OLD.id
    OR NEW.user_id IS DISTINCT FROM OLD.user_id
    OR NEW.title IS DISTINCT FROM OLD.title
    OR NEW.description IS DISTINCT FROM OLD.description
    OR NEW.severity IS DISTINCT FROM OLD.severity
    OR NEW.category IS DISTINCT FROM OLD.category
    OR NEW.target_resource IS DISTINCT FROM OLD.target_resource
    OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'Only is_read may be updated on notifications';
  END IF;

  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.guard_notification_update() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS trg_notifications_guard_update ON public.notifications;
CREATE TRIGGER trg_notifications_guard_update
  BEFORE UPDATE ON public.notifications
  FOR EACH ROW EXECUTE FUNCTION public.guard_notification_update();

-- ============================================================================
-- 5. AUDIT LOG PROTECTION (Append-only; service_role/triggers only for INSERT)
-- ============================================================================

DROP POLICY IF EXISTS audit_logs_insert_authenticated ON public.audit_logs;
DROP POLICY IF EXISTS audit_logs_insert_privileged ON public.audit_logs;

REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.audit_logs FROM authenticated;
GRANT SELECT ON public.audit_logs TO authenticated;

DROP TRIGGER IF EXISTS trg_audit_logs_no_truncate ON public.audit_logs;
CREATE TRIGGER trg_audit_logs_no_truncate
  BEFORE TRUNCATE ON public.audit_logs
  FOR EACH STATEMENT EXECUTE FUNCTION public.prevent_audit_log_mutation();

-- ============================================================================
-- 6. PROFILE PROTECTION (Non-recursive RLS + column & trigger lockdown)
-- ============================================================================

-- Route privileged Admin role/status changes through Express backend (service_role)
DROP POLICY IF EXISTS profiles_admin_all ON public.profiles;
DROP POLICY IF EXISTS profiles_update_own_safe_fields ON public.profiles;

CREATE POLICY profiles_update_own_safe_fields
  ON public.profiles FOR UPDATE
  USING (auth.uid() = id AND public.current_user_role() IS NOT NULL)
  WITH CHECK (auth.uid() = id);

REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.profiles FROM authenticated;
GRANT SELECT ON public.profiles TO authenticated;
GRANT UPDATE (full_name, department, last_active_at) ON public.profiles TO authenticated;

CREATE OR REPLACE FUNCTION public.guard_profile_sensitive_fields()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public
AS $$
DECLARE
  jwt_role TEXT;
BEGIN
  jwt_role := COALESCE(NULLIF(auth.role(), ''), '');

  -- Allow ONLY trusted service_role or direct DB superuser/owner administration
  IF jwt_role = 'service_role'
     OR current_user IN ('service_role', 'postgres', 'supabase_admin') THEN
    RETURN NEW;
  END IF;

  -- Explicitly reject anonymous or non-authenticated contexts
  IF jwt_role <> 'authenticated' OR auth.uid() IS NULL THEN
    RAISE EXCEPTION 'Authenticated session required to update profile';
  END IF;

  IF NEW.id IS DISTINCT FROM OLD.id
    OR NEW.role IS DISTINCT FROM OLD.role
    OR NEW.status IS DISTINCT FROM OLD.status
    OR NEW.email IS DISTINCT FROM OLD.email
    OR NEW.mfa_enabled IS DISTINCT FROM OLD.mfa_enabled THEN
    RAISE EXCEPTION 'Unauthorized modification of protected profile fields';
  END IF;

  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.guard_profile_sensitive_fields() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS trg_profiles_guard_sensitive_fields ON public.profiles;
CREATE TRIGGER trg_profiles_guard_sensitive_fields
  BEFORE UPDATE ON public.profiles
  FOR EACH ROW EXECUTE FUNCTION public.guard_profile_sensitive_fields();

-- ============================================================================
-- 7. INCIDENT & COMMENT LOCKDOWN (Employees restricted to Open + unassigned)
-- ============================================================================

REVOKE TRUNCATE ON public.incidents FROM authenticated;
REVOKE UPDATE, DELETE, TRUNCATE ON public.incident_comments FROM authenticated;

DROP POLICY IF EXISTS incidents_insert_authenticated ON public.incidents;
CREATE POLICY incidents_insert_authenticated
  ON public.incidents FOR INSERT
  WITH CHECK (
    reporter_id = auth.uid()
    AND (
      public.current_user_role() IN ('Admin', 'Security Analyst')
      OR (
        public.current_user_role() = 'Employee'
        AND status = 'Open'
        AND assignee_id IS NULL
        AND resolved_at IS NULL
      )
    )
  );

-- ============================================================================
-- 8. VULNERABILITY PERMISSIONS (Split CRUD; Admin-only DELETE; no duplicates)
-- ============================================================================

REVOKE TRUNCATE ON public.vulnerabilities FROM authenticated;
REVOKE TRUNCATE ON public.asset_vulnerabilities FROM authenticated;

-- vulnerabilities
DROP POLICY IF EXISTS vulnerabilities_select_admin_analyst ON public.vulnerabilities;
DROP POLICY IF EXISTS vulnerabilities_manage_admin_analyst ON public.vulnerabilities;
DROP POLICY IF EXISTS vulnerabilities_insert_admin_analyst ON public.vulnerabilities;
DROP POLICY IF EXISTS vulnerabilities_update_admin_analyst ON public.vulnerabilities;
DROP POLICY IF EXISTS vulnerabilities_delete_admin_only ON public.vulnerabilities;

CREATE POLICY vulnerabilities_select_admin_analyst
  ON public.vulnerabilities FOR SELECT
  USING (public.current_user_role() IN ('Admin', 'Security Analyst'));

CREATE POLICY vulnerabilities_insert_admin_analyst
  ON public.vulnerabilities FOR INSERT
  WITH CHECK (public.current_user_role() IN ('Admin', 'Security Analyst'));

CREATE POLICY vulnerabilities_update_admin_analyst
  ON public.vulnerabilities FOR UPDATE
  USING (public.current_user_role() IN ('Admin', 'Security Analyst'))
  WITH CHECK (public.current_user_role() IN ('Admin', 'Security Analyst'));

CREATE POLICY vulnerabilities_delete_admin_only
  ON public.vulnerabilities FOR DELETE
  USING (public.current_user_role() = 'Admin');

-- asset_vulnerabilities
DROP POLICY IF EXISTS asset_vuln_select_admin_analyst ON public.asset_vulnerabilities;
DROP POLICY IF EXISTS asset_vuln_manage_admin_analyst ON public.asset_vulnerabilities;
DROP POLICY IF EXISTS asset_vuln_insert_admin_analyst ON public.asset_vulnerabilities;
DROP POLICY IF EXISTS asset_vuln_update_admin_analyst ON public.asset_vulnerabilities;
DROP POLICY IF EXISTS asset_vuln_delete_admin_only ON public.asset_vulnerabilities;

CREATE POLICY asset_vuln_select_admin_analyst
  ON public.asset_vulnerabilities FOR SELECT
  USING (public.current_user_role() IN ('Admin', 'Security Analyst'));

CREATE POLICY asset_vuln_insert_admin_analyst
  ON public.asset_vulnerabilities FOR INSERT
  WITH CHECK (public.current_user_role() IN ('Admin', 'Security Analyst'));

CREATE POLICY asset_vuln_update_admin_analyst
  ON public.asset_vulnerabilities FOR UPDATE
  USING (public.current_user_role() IN ('Admin', 'Security Analyst'))
  WITH CHECK (public.current_user_role() IN ('Admin', 'Security Analyst'));

CREATE POLICY asset_vuln_delete_admin_only
  ON public.asset_vulnerabilities FOR DELETE
  USING (public.current_user_role() = 'Admin');
