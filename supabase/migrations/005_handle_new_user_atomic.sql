-- CyberGuard Migration 005: Atomic handle_new_user() profile provisioning
-- Ensures email normalization, department metadata extraction, and strict Employee defaults
-- are applied atomically inside the auth.users INSERT trigger.

CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  normalized_email TEXT;
  resolved_name TEXT;
  resolved_department TEXT;
BEGIN
  normalized_email := LOWER(TRIM(COALESCE(NEW.email, '')));
  resolved_name := COALESCE(
    NULLIF(TRIM(NEW.raw_user_meta_data ->> 'full_name'), ''),
    NULLIF(split_part(normalized_email, '@', 1), ''),
    'Employee User'
  );
  resolved_department := COALESCE(
    NULLIF(TRIM(NEW.raw_user_meta_data ->> 'department'), ''),
    'General'
  );

  INSERT INTO public.profiles (
    id,
    email,
    full_name,
    role,
    department,
    status,
    mfa_enabled
  )
  VALUES (
    NEW.id,
    normalized_email,
    resolved_name,
    'Employee',
    resolved_department,
    'Active',
    FALSE
  )
  ON CONFLICT (id) DO NOTHING;

  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.handle_new_user() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created
  AFTER INSERT ON auth.users
  FOR EACH ROW EXECUTE FUNCTION public.handle_new_user();
