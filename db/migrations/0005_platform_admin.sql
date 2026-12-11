-- 0005_platform_admin: the Platform Administrator environment (spec Part E.4 and E.5).
--
-- DESIGN
--   * A separate identity (platform_admins), separate sessions, separate 2FA tables and a separate database
--     role (elan_platform). Nothing here is reachable by elan_app and vice versa.
--   * elan_platform is granted NOTHING on business data (users, businesses, memberships, storefronts,
--     orders...). Administrator privacy is therefore enforced by the database, not by remembering to filter.
--   * Everything an administrator may do to business data goes through SECURITY DEFINER functions that
--       1. require a specific permission,
--       2. require the SESSION to have proven a second factor (mandatory 2FA), and for high-impact actions
--          to have proven it recently,
--       3. write to the platform audit trail (and, where the business is affected, to ITS audit trail).
--   * Exceptional access to private data needs a justification, a SECOND administrator's approval, and is
--     time-limited; every read under it is audited in both trails.

CREATE FUNCTION elan.current_admin_id() RETURNS uuid
LANGUAGE sql STABLE
AS $$ SELECT nullif(current_setting('elan.admin_id', true), '')::uuid $$;

CREATE FUNCTION elan.current_admin_session_id() RETURNS uuid
LANGUAGE sql STABLE
AS $$ SELECT nullif(current_setting('elan.admin_session_id', true), '')::uuid $$;

GRANT USAGE ON SCHEMA elan TO elan_platform;
GRANT EXECUTE ON FUNCTION elan.current_admin_id() TO elan_platform;
GRANT EXECUTE ON FUNCTION elan.current_admin_session_id() TO elan_platform;

-- ---------------------------------------------------------------------------
-- platform_admins
-- ---------------------------------------------------------------------------
CREATE TABLE public.platform_admins (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email              text NOT NULL,
  full_name          text NOT NULL CHECK (length(btrim(full_name)) BETWEEN 1 AND 200),
  password_hash      text NOT NULL,
  permissions        text[] NOT NULL,
  status             text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  failed_login_count integer NOT NULL DEFAULT 0 CHECK (failed_login_count >= 0),
  locked_until       timestamptz,
  created_by         uuid REFERENCES public.platform_admins (id),
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT platform_admins_email_normalized CHECK (email = lower(btrim(email))),
  CONSTRAINT platform_admins_permissions_valid CHECK (
    cardinality(permissions) >= 1 AND permissions <@ ARRAY[
      'admin.invite', 'admin.manage', 'directory.read', 'business.suspend',
      'access.request', 'access.approve', 'platform_audit.read']::text[]
  )
);
CREATE UNIQUE INDEX platform_admins_email_key ON public.platform_admins (email);
CREATE TRIGGER platform_admins_touch BEFORE UPDATE ON public.platform_admins
  FOR EACH ROW EXECUTE FUNCTION elan.touch_updated_at();
ALTER TABLE public.platform_admins ENABLE ROW LEVEL SECURITY;
CREATE POLICY platform_admins_select_self ON public.platform_admins FOR SELECT TO elan_platform
  USING (id = elan.current_admin_id());
GRANT SELECT (id, email, full_name, permissions, status, created_at) ON public.platform_admins TO elan_platform;

-- ---------------------------------------------------------------------------
-- admin_invitations: the ONLY way an administrator account comes into existence.
-- ---------------------------------------------------------------------------
CREATE TABLE public.admin_invitations (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email             text NOT NULL CHECK (email = lower(btrim(email))),
  permissions       text[] NOT NULL CHECK (cardinality(permissions) >= 1),
  token_hash        bytea NOT NULL UNIQUE,
  invited_by        uuid REFERENCES public.platform_admins (id),   -- NULL: created by the bootstrap script
  expires_at        timestamptz NOT NULL,
  accepted_at       timestamptz,
  accepted_admin_id uuid REFERENCES public.platform_admins (id),
  revoked_at        timestamptz,
  created_at        timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT admin_invitations_permissions_valid CHECK (permissions <@ ARRAY[
      'admin.invite', 'admin.manage', 'directory.read', 'business.suspend',
      'access.request', 'access.approve', 'platform_audit.read']::text[])
);
ALTER TABLE public.admin_invitations ENABLE ROW LEVEL SECURITY;   -- functions only

-- ---------------------------------------------------------------------------
-- admin_sessions. mfa_verified_at IS NULL means "enrolment-only": the session may enrol a second factor
-- and do nothing else. Privileged functions refuse such a session.
-- ---------------------------------------------------------------------------
CREATE TABLE public.admin_sessions (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  admin_id        uuid NOT NULL REFERENCES public.platform_admins (id) ON DELETE CASCADE,
  token_hash      bytea NOT NULL UNIQUE,
  created_at      timestamptz NOT NULL DEFAULT now(),
  last_seen_at    timestamptz NOT NULL DEFAULT now(),
  expires_at      timestamptz NOT NULL,
  revoked_at      timestamptz,
  ip              text,
  user_agent      text,
  mfa_verified_at timestamptz
);
CREATE INDEX admin_sessions_admin_idx ON public.admin_sessions (admin_id) WHERE revoked_at IS NULL;
ALTER TABLE public.admin_sessions ENABLE ROW LEVEL SECURITY;
CREATE POLICY admin_sessions_select ON public.admin_sessions FOR SELECT TO elan_platform
  USING (admin_id = elan.current_admin_id());
CREATE POLICY admin_sessions_insert ON public.admin_sessions FOR INSERT TO elan_platform
  WITH CHECK (admin_id = elan.current_admin_id());
CREATE POLICY admin_sessions_update ON public.admin_sessions FOR UPDATE TO elan_platform
  USING (admin_id = elan.current_admin_id()) WITH CHECK (admin_id = elan.current_admin_id());
GRANT SELECT (id, admin_id, created_at, last_seen_at, expires_at, revoked_at, ip, user_agent, mfa_verified_at)
  ON public.admin_sessions TO elan_platform;
GRANT INSERT (admin_id, token_hash, expires_at, ip, user_agent, mfa_verified_at) ON public.admin_sessions TO elan_platform;
GRANT UPDATE (revoked_at, mfa_verified_at) ON public.admin_sessions TO elan_platform;

-- ---------------------------------------------------------------------------
-- Administrator two-factor authentication (same shape as 0004, separate tables and functions)
-- ---------------------------------------------------------------------------
CREATE TABLE public.admin_mfa (
  admin_id       uuid PRIMARY KEY REFERENCES public.platform_admins (id) ON DELETE CASCADE,
  secret_enc     bytea NOT NULL,
  confirmed_at   timestamptz,
  disabled_at    timestamptz,
  last_used_step bigint NOT NULL DEFAULT 0,
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER admin_mfa_touch BEFORE UPDATE ON public.admin_mfa
  FOR EACH ROW EXECUTE FUNCTION elan.touch_updated_at();
ALTER TABLE public.admin_mfa ENABLE ROW LEVEL SECURITY;
CREATE POLICY admin_mfa_select ON public.admin_mfa FOR SELECT TO elan_platform USING (admin_id = elan.current_admin_id());
CREATE POLICY admin_mfa_insert ON public.admin_mfa FOR INSERT TO elan_platform WITH CHECK (admin_id = elan.current_admin_id());
CREATE POLICY admin_mfa_update ON public.admin_mfa FOR UPDATE TO elan_platform
  USING (admin_id = elan.current_admin_id()) WITH CHECK (admin_id = elan.current_admin_id());
GRANT SELECT (admin_id, secret_enc, confirmed_at, disabled_at, last_used_step) ON public.admin_mfa TO elan_platform;
GRANT INSERT (admin_id, secret_enc) ON public.admin_mfa TO elan_platform;
GRANT UPDATE (secret_enc, confirmed_at, disabled_at, last_used_step) ON public.admin_mfa TO elan_platform;

CREATE TABLE public.admin_mfa_recovery_codes (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  admin_id   uuid NOT NULL REFERENCES public.platform_admins (id) ON DELETE CASCADE,
  code_hash  bytea NOT NULL,
  used_at    timestamptz,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (admin_id, code_hash)
);
ALTER TABLE public.admin_mfa_recovery_codes ENABLE ROW LEVEL SECURITY;
CREATE POLICY admin_codes_select ON public.admin_mfa_recovery_codes FOR SELECT TO elan_platform USING (admin_id = elan.current_admin_id());
CREATE POLICY admin_codes_insert ON public.admin_mfa_recovery_codes FOR INSERT TO elan_platform WITH CHECK (admin_id = elan.current_admin_id());
CREATE POLICY admin_codes_update ON public.admin_mfa_recovery_codes FOR UPDATE TO elan_platform
  USING (admin_id = elan.current_admin_id()) WITH CHECK (admin_id = elan.current_admin_id());
GRANT SELECT (id, admin_id, used_at, revoked_at, created_at) ON public.admin_mfa_recovery_codes TO elan_platform;
GRANT INSERT (admin_id, code_hash) ON public.admin_mfa_recovery_codes TO elan_platform;
GRANT UPDATE (revoked_at) ON public.admin_mfa_recovery_codes TO elan_platform;

CREATE TABLE public.admin_mfa_challenges (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  admin_id    uuid NOT NULL REFERENCES public.platform_admins (id) ON DELETE CASCADE,
  token_hash  bytea NOT NULL UNIQUE,
  expires_at  timestamptz NOT NULL,
  attempts    integer NOT NULL DEFAULT 0,
  consumed_at timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.admin_mfa_challenges ENABLE ROW LEVEL SECURITY;   -- functions only

CREATE FUNCTION elan.admin_use_recovery_code(p_code_hash bytea) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
  v_admin uuid := elan.current_admin_id();
  v_id    uuid;
BEGIN
  IF v_admin IS NULL THEN
    RAISE EXCEPTION 'no administrator context' USING ERRCODE = 'EL010';
  END IF;
  UPDATE public.admin_mfa_recovery_codes SET used_at = now()
   WHERE admin_id = v_admin AND code_hash = p_code_hash AND used_at IS NULL AND revoked_at IS NULL
  RETURNING id INTO v_id;
  RETURN v_id IS NOT NULL;
END
$$;

CREATE FUNCTION elan.admin_create_mfa_challenge(p_admin uuid, p_token_hash bytea, p_ttl interval) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
  INSERT INTO public.admin_mfa_challenges (admin_id, token_hash, expires_at)
  SELECT a.id, p_token_hash, now() + p_ttl FROM public.platform_admins a WHERE a.id = p_admin AND a.status = 'active'
$$;

CREATE FUNCTION elan.admin_begin_mfa_attempt(p_token_hash bytea, p_max_attempts integer)
RETURNS TABLE (out_admin_id uuid, out_locked boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
  v public.admin_mfa_challenges%ROWTYPE;
  v_locked boolean;
BEGIN
  SELECT * INTO v FROM public.admin_mfa_challenges WHERE token_hash = p_token_hash FOR UPDATE;
  IF NOT FOUND OR v.consumed_at IS NOT NULL OR v.expires_at <= now() OR v.attempts >= p_max_attempts
     OR NOT EXISTS (SELECT 1 FROM public.platform_admins WHERE id = v.admin_id AND status = 'active') THEN
    RAISE EXCEPTION 'invalid challenge' USING ERRCODE = 'EL003';
  END IF;
  UPDATE public.admin_mfa_challenges SET attempts = attempts + 1 WHERE id = v.id;
  SELECT (locked_until IS NOT NULL AND locked_until > now()) INTO v_locked FROM public.platform_admins WHERE id = v.admin_id;
  out_admin_id := v.admin_id;
  out_locked := v_locked;
  RETURN NEXT;
END
$$;

CREATE FUNCTION elan.admin_complete_mfa_challenge(p_token_hash bytea) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
BEGIN
  UPDATE public.admin_mfa_challenges SET consumed_at = now()
   WHERE token_hash = p_token_hash AND admin_id = elan.current_admin_id()
     AND consumed_at IS NULL AND expires_at > now();
  IF NOT FOUND THEN
    RAISE EXCEPTION 'invalid challenge' USING ERRCODE = 'EL003';
  END IF;
END
$$;

CREATE FUNCTION elan.admin_account_locked() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
  SELECT coalesce((SELECT locked_until > now() FROM public.platform_admins WHERE id = elan.current_admin_id()), false)
$$;

-- ---------------------------------------------------------------------------
-- Platform audit trail (append-only). Written by the functions below and, for authentication events,
-- directly by the application. NOT readable by the application role: read through admin_platform_audit().
-- ---------------------------------------------------------------------------
CREATE TABLE public.platform_audit_events (
  id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  occurred_at   timestamptz NOT NULL DEFAULT now(),
  admin_id      uuid REFERENCES public.platform_admins (id),
  action        text NOT NULL,
  resource_type text NOT NULL,
  resource_id   text,
  business_id   uuid REFERENCES public.legal_businesses (id),
  outcome       text NOT NULL CHECK (outcome IN ('success', 'denied', 'failure')),
  request_id    text,
  metadata      jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX platform_audit_business_idx ON public.platform_audit_events (business_id, occurred_at DESC);
CREATE TRIGGER platform_audit_no_change BEFORE UPDATE OR DELETE ON public.platform_audit_events
  FOR EACH ROW EXECUTE FUNCTION elan.audit_events_immutable();
CREATE TRIGGER platform_audit_no_truncate BEFORE TRUNCATE ON public.platform_audit_events
  FOR EACH STATEMENT EXECUTE FUNCTION elan.audit_events_immutable();
ALTER TABLE public.platform_audit_events ENABLE ROW LEVEL SECURITY;
CREATE POLICY platform_audit_insert ON public.platform_audit_events FOR INSERT TO elan_platform
  WITH CHECK (admin_id IS NULL OR admin_id = elan.current_admin_id());
GRANT INSERT (admin_id, action, resource_type, resource_id, outcome, request_id, metadata)
  ON public.platform_audit_events TO elan_platform;

-- Business audit events can now be attributed to a platform administrator, so a business owner can SEE
-- what the platform did to their business. The app role may not write that column.
ALTER TABLE public.audit_events ADD COLUMN actor_admin_id uuid REFERENCES public.platform_admins (id);
REVOKE INSERT ON public.audit_events FROM elan_app;
GRANT INSERT (business_id, actor_user_id, action, resource_type, resource_id, outcome, request_id, metadata)
  ON public.audit_events TO elan_app;

-- Internal helpers (executable only by the function owner, i.e. by the definer functions below).
CREATE FUNCTION elan.platform_audit(
  p_action text, p_resource_type text, p_resource_id text, p_business uuid, p_outcome text, p_metadata jsonb
) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
  INSERT INTO public.platform_audit_events
    (admin_id, action, resource_type, resource_id, business_id, outcome, request_id, metadata)
  VALUES (elan.current_admin_id(), p_action, p_resource_type, p_resource_id, p_business, p_outcome,
          nullif(current_setting('elan.request_id', true), ''), coalesce(p_metadata, '{}'::jsonb))
$$;

CREATE FUNCTION elan.business_audit(
  p_business uuid, p_action text, p_resource_type text, p_resource_id text, p_metadata jsonb
) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
  INSERT INTO public.audit_events
    (business_id, actor_admin_id, action, resource_type, resource_id, outcome, request_id, metadata)
  VALUES (p_business, elan.current_admin_id(), p_action, p_resource_type, p_resource_id, 'success',
          nullif(current_setting('elan.request_id', true), ''), coalesce(p_metadata, '{}'::jsonb))
$$;
REVOKE ALL ON FUNCTION elan.platform_audit(text, text, text, uuid, text, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION elan.business_audit(uuid, text, text, text, jsonb) FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- The privilege gate used by every privileged function.
--   EL010: no such permission / no administrator / session has not proven a second factor
--   EL013: a recent second-factor confirmation is required (high-impact action, session is stale)
-- ---------------------------------------------------------------------------
CREATE FUNCTION elan.admin_require(p_permission text, p_high_impact boolean DEFAULT false) RETURNS uuid
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
  v_admin   uuid := elan.current_admin_id();
  v_session uuid := elan.current_admin_session_id();
  v_mfa     timestamptz;
  v_fresh   numeric := nullif(current_setting('elan.admin_fresh_minutes', true), '')::numeric;
BEGIN
  IF v_admin IS NULL OR v_session IS NULL THEN
    RAISE EXCEPTION 'no administrator context' USING ERRCODE = 'EL010';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM public.platform_admins
                  WHERE id = v_admin AND status = 'active' AND p_permission = ANY (permissions)) THEN
    RAISE EXCEPTION 'permission denied' USING ERRCODE = 'EL010';
  END IF;
  SELECT s.mfa_verified_at INTO v_mfa FROM public.admin_sessions s
   WHERE s.id = v_session AND s.admin_id = v_admin AND s.revoked_at IS NULL AND s.expires_at > now();
  IF v_mfa IS NULL THEN
    RAISE EXCEPTION 'two-factor authentication required' USING ERRCODE = 'EL010';
  END IF;
  IF p_high_impact AND (v_fresh IS NULL OR v_mfa < now() - make_interval(secs => v_fresh * 60)) THEN
    RAISE EXCEPTION 'recent two-factor confirmation required' USING ERRCODE = 'EL013';
  END IF;
  RETURN v_admin;
END
$$;
REVOKE ALL ON FUNCTION elan.admin_require(text, boolean) FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- Pre-authentication
-- ---------------------------------------------------------------------------
CREATE FUNCTION elan.admin_find_for_login(p_email text) RETURNS SETOF public.platform_admins
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public
AS $$ SELECT * FROM public.platform_admins WHERE email = lower(btrim(p_email)) $$;

CREATE FUNCTION elan.admin_record_login_attempt(p_admin uuid, p_success boolean, p_max_failures integer, p_lock interval)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
BEGIN
  IF p_success THEN
    UPDATE public.platform_admins SET failed_login_count = 0, locked_until = NULL WHERE id = p_admin;
  ELSE
    UPDATE public.platform_admins
       SET failed_login_count = CASE WHEN failed_login_count + 1 >= p_max_failures THEN 0 ELSE failed_login_count + 1 END,
           locked_until       = CASE WHEN failed_login_count + 1 >= p_max_failures THEN now() + p_lock ELSE locked_until END
     WHERE id = p_admin;
  END IF;
END
$$;

CREATE FUNCTION elan.admin_authenticate_session(p_token_hash bytea, p_idle interval)
RETURNS TABLE (
  out_session_id uuid, out_admin_id uuid, out_mfa_age_seconds double precision,
  out_permissions text[], out_mfa_enrolled boolean
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
  v public.admin_sessions%ROWTYPE;
BEGIN
  SELECT s.* INTO v
    FROM public.admin_sessions s JOIN public.platform_admins a ON a.id = s.admin_id
   WHERE s.token_hash = p_token_hash AND s.revoked_at IS NULL AND s.expires_at > now()
     AND s.last_seen_at > now() - p_idle AND a.status = 'active';
  IF NOT FOUND THEN
    RETURN;
  END IF;
  IF v.last_seen_at < now() - interval '30 seconds' THEN
    UPDATE public.admin_sessions SET last_seen_at = now() WHERE id = v.id;
  END IF;
  out_session_id := v.id;
  out_admin_id := v.admin_id;
  out_mfa_age_seconds := extract(epoch FROM (now() - v.mfa_verified_at));
  SELECT a.permissions INTO out_permissions FROM public.platform_admins a WHERE a.id = v.admin_id;
  out_mfa_enrolled := EXISTS (SELECT 1 FROM public.admin_mfa m WHERE m.admin_id = v.admin_id
                               AND m.confirmed_at IS NOT NULL AND m.disabled_at IS NULL);
  RETURN NEXT;
END
$$;

-- Creates the administrator account from a valid invitation. Every failure raises the same error.
CREATE FUNCTION elan.admin_accept_invitation(p_token_hash bytea, p_full_name text, p_password_hash text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
  v_inv public.admin_invitations%ROWTYPE;
  v_id  uuid;
BEGIN
  SELECT * INTO v_inv FROM public.admin_invitations WHERE token_hash = p_token_hash FOR UPDATE;
  IF NOT FOUND OR v_inv.accepted_at IS NOT NULL OR v_inv.revoked_at IS NOT NULL OR v_inv.expires_at <= now()
     OR EXISTS (SELECT 1 FROM public.platform_admins WHERE email = v_inv.email) THEN
    RAISE EXCEPTION 'invalid invitation' USING ERRCODE = 'EL003';
  END IF;
  INSERT INTO public.platform_admins (email, full_name, password_hash, permissions, created_by)
  VALUES (v_inv.email, btrim(p_full_name), p_password_hash, v_inv.permissions, v_inv.invited_by)
  RETURNING id INTO v_id;
  UPDATE public.admin_invitations SET accepted_at = now(), accepted_admin_id = v_id WHERE id = v_inv.id;
  INSERT INTO public.platform_audit_events (admin_id, action, resource_type, resource_id, outcome, metadata)
  VALUES (v_id, 'admin.invitation_accepted', 'admin_invitation', v_inv.id::text, 'success',
          jsonb_build_object('permissions', v_inv.permissions));
  RETURN v_id;
END
$$;

-- ---------------------------------------------------------------------------
-- Routine, privacy-preserving visibility (spec E.5): owner identity, registration date, account status,
-- verification information. NO revenue, orders, customers, products, inventory or financial data.
-- (Subscription status will be added here when subscriptions exist.)
-- ---------------------------------------------------------------------------
CREATE FUNCTION elan.admin_directory(p_query text, p_limit integer, p_offset integer)
RETURNS TABLE (
  out_business_id uuid, out_legal_name text, out_trading_name text, out_country_code text, out_status text,
  out_registered_at timestamptz, out_owner_user_id uuid, out_owner_email text, out_owner_name text,
  out_owner_email_verified boolean
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
  v_q text := nullif(lower(btrim(coalesce(p_query, ''))), '');
BEGIN
  PERFORM elan.admin_require('directory.read');
  PERFORM elan.platform_audit('directory.search', 'directory', NULL, NULL, 'success',
                              jsonb_build_object('hasQuery', v_q IS NOT NULL));
  RETURN QUERY
    SELECT b.id, b.legal_name, b.trading_name, b.country_code::text, b.status, b.created_at,
           u.id, u.email, u.full_name, u.email_verified_at IS NOT NULL
      FROM public.legal_businesses b
      JOIN public.memberships m ON m.business_id = b.id AND m.role = 'owner' AND m.status = 'active'
      JOIN public.users u ON u.id = m.user_id
     WHERE v_q IS NULL
        OR position(v_q IN lower(b.legal_name)) > 0
        OR position(v_q IN lower(coalesce(b.trading_name, ''))) > 0
        OR position(v_q IN u.email) > 0
     ORDER BY b.created_at DESC, b.id
     LIMIT least(greatest(p_limit, 1), 100) OFFSET greatest(p_offset, 0);
END
$$;

CREATE FUNCTION elan.admin_set_business_status(p_business uuid, p_status text, p_reason text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
  v_old text;
BEGIN
  PERFORM elan.admin_require('business.suspend', true);
  IF p_status NOT IN ('active', 'suspended') OR length(btrim(coalesce(p_reason, ''))) < 10 THEN
    RAISE EXCEPTION 'a valid status and a reason of at least 10 characters are required' USING ERRCODE = 'EL011';
  END IF;
  SELECT status INTO v_old FROM public.legal_businesses WHERE id = p_business FOR UPDATE;
  IF NOT FOUND OR v_old NOT IN ('active', 'suspended') THEN
    RAISE EXCEPTION 'business cannot change status' USING ERRCODE = 'EL011';
  END IF;
  UPDATE public.legal_businesses SET status = p_status WHERE id = p_business;
  PERFORM elan.platform_audit('business.status_change', 'legal_business', p_business::text, p_business, 'success',
                              jsonb_build_object('from', v_old, 'to', p_status, 'reason', btrim(p_reason)));
  PERFORM elan.business_audit(p_business, 'platform.business_status_change', 'legal_business', p_business::text,
                              jsonb_build_object('from', v_old, 'to', p_status, 'reason', btrim(p_reason)));
  RETURN p_status;
END
$$;

-- ---------------------------------------------------------------------------
-- Exceptional access (spec E.5): justified, limited, time-bound, four-eyes, audited in BOTH trails.
-- ---------------------------------------------------------------------------
CREATE TABLE public.exceptional_access_grants (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  business_id      uuid NOT NULL REFERENCES public.legal_businesses (id),
  requested_by     uuid NOT NULL REFERENCES public.platform_admins (id),
  justification    text NOT NULL CHECK (length(btrim(justification)) >= 30),
  scope            text NOT NULL CHECK (scope IN ('read_storefronts', 'read_audit')),
  duration_minutes integer NOT NULL CHECK (duration_minutes BETWEEN 5 AND 1440),
  approved_by      uuid REFERENCES public.platform_admins (id),
  approved_at      timestamptz,
  expires_at       timestamptz,
  revoked_at       timestamptz,
  revoked_by       uuid REFERENCES public.platform_admins (id),
  created_at       timestamptz NOT NULL DEFAULT now(),
  -- Four eyes, enforced by the database: nobody approves their own request.
  CONSTRAINT access_grants_four_eyes CHECK (approved_by IS NULL OR approved_by <> requested_by),
  CONSTRAINT access_grants_approval_complete CHECK ((approved_by IS NULL) = (approved_at IS NULL) AND (approved_at IS NULL) = (expires_at IS NULL))
);
ALTER TABLE public.exceptional_access_grants ENABLE ROW LEVEL SECURITY;   -- functions only

CREATE FUNCTION elan.admin_request_access(p_business uuid, p_scope text, p_justification text, p_minutes integer) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
  v_admin uuid := elan.admin_require('access.request');
  v_id uuid;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM public.legal_businesses WHERE id = p_business) THEN
    RAISE EXCEPTION 'unknown business' USING ERRCODE = 'EL011';
  END IF;
  INSERT INTO public.exceptional_access_grants (business_id, requested_by, justification, scope, duration_minutes)
  VALUES (p_business, v_admin, btrim(p_justification), p_scope, p_minutes) RETURNING id INTO v_id;
  PERFORM elan.platform_audit('access.requested', 'access_grant', v_id::text, p_business, 'success',
                              jsonb_build_object('scope', p_scope, 'minutes', p_minutes));
  RETURN v_id;
END
$$;

CREATE FUNCTION elan.admin_approve_access(p_grant uuid) RETURNS timestamptz
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
  v_admin uuid := elan.admin_require('access.approve', true);
  g public.exceptional_access_grants%ROWTYPE;
  v_expires timestamptz;
BEGIN
  SELECT * INTO g FROM public.exceptional_access_grants WHERE id = p_grant FOR UPDATE;
  IF NOT FOUND OR g.approved_at IS NOT NULL OR g.revoked_at IS NOT NULL THEN
    RAISE EXCEPTION 'request cannot be approved' USING ERRCODE = 'EL011';
  END IF;
  IF g.requested_by = v_admin THEN
    RAISE EXCEPTION 'a request must be approved by a different administrator' USING ERRCODE = 'EL011';
  END IF;
  v_expires := now() + make_interval(mins => g.duration_minutes);
  UPDATE public.exceptional_access_grants SET approved_by = v_admin, approved_at = now(), expires_at = v_expires WHERE id = p_grant;
  PERFORM elan.platform_audit('access.approved', 'access_grant', p_grant::text, g.business_id, 'success',
                              jsonb_build_object('scope', g.scope, 'requestedBy', g.requested_by, 'expiresAt', v_expires));
  -- The business is told, with the stated justification.
  PERFORM elan.business_audit(g.business_id, 'platform.exceptional_access_granted', 'access_grant', p_grant::text,
                              jsonb_build_object('scope', g.scope, 'justification', g.justification, 'expiresAt', v_expires));
  RETURN v_expires;
END
$$;

CREATE FUNCTION elan.admin_revoke_access(p_grant uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
  v_admin uuid := elan.current_admin_id();
  g public.exceptional_access_grants%ROWTYPE;
BEGIN
  SELECT * INTO g FROM public.exceptional_access_grants WHERE id = p_grant FOR UPDATE;
  IF NOT FOUND OR g.revoked_at IS NOT NULL THEN
    RAISE EXCEPTION 'grant cannot be revoked' USING ERRCODE = 'EL011';
  END IF;
  -- The requester may withdraw their own access without any special permission; anyone else needs
  -- the approval permission.
  IF g.requested_by IS DISTINCT FROM v_admin THEN
    PERFORM elan.admin_require('access.approve');
  ELSE
    PERFORM elan.admin_require('access.request');
  END IF;
  UPDATE public.exceptional_access_grants SET revoked_at = now(), revoked_by = v_admin WHERE id = p_grant;
  PERFORM elan.platform_audit('access.revoked', 'access_grant', p_grant::text, g.business_id, 'success', '{}'::jsonb);
  IF g.approved_at IS NOT NULL THEN
    PERFORM elan.business_audit(g.business_id, 'platform.exceptional_access_revoked', 'access_grant', p_grant::text, '{}'::jsonb);
  END IF;
END
$$;

CREATE FUNCTION elan.admin_list_access_grants()
RETURNS TABLE (
  out_id uuid, out_business_id uuid, out_requested_by uuid, out_justification text, out_scope text,
  out_duration_minutes integer, out_approved_by uuid, out_approved_at timestamptz, out_expires_at timestamptz,
  out_revoked_at timestamptz, out_created_at timestamptz
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM public.platform_admins WHERE id = elan.current_admin_id() AND status = 'active'
                   AND (permissions && ARRAY['access.request', 'access.approve']::text[])) THEN
    RAISE EXCEPTION 'permission denied' USING ERRCODE = 'EL010';
  END IF;
  PERFORM elan.admin_require(CASE WHEN elan.admin_has('access.approve') THEN 'access.approve' ELSE 'access.request' END);
  RETURN QUERY
    SELECT g.id, g.business_id, g.requested_by, g.justification, g.scope, g.duration_minutes, g.approved_by,
           g.approved_at, g.expires_at, g.revoked_at, g.created_at
      FROM public.exceptional_access_grants g ORDER BY g.created_at DESC LIMIT 200;
END
$$;

CREATE FUNCTION elan.admin_has(p_permission text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
  SELECT EXISTS (SELECT 1 FROM public.platform_admins
                  WHERE id = elan.current_admin_id() AND status = 'active' AND p_permission = ANY (permissions))
$$;
REVOKE ALL ON FUNCTION elan.admin_has(text) FROM PUBLIC;

-- Validates that the grant is approved, unexpired, unrevoked, of the right scope and OWNED by the caller.
CREATE FUNCTION elan.admin_check_grant(p_grant uuid, p_scope text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
  g public.exceptional_access_grants%ROWTYPE;
BEGIN
  PERFORM elan.admin_require('access.request');
  SELECT * INTO g FROM public.exceptional_access_grants WHERE id = p_grant;
  IF NOT FOUND OR g.requested_by <> elan.current_admin_id() OR g.scope <> p_scope OR g.approved_at IS NULL
     OR g.revoked_at IS NOT NULL OR g.expires_at <= now() THEN
    PERFORM elan.platform_audit('access.denied', 'access_grant', p_grant::text, NULL, 'denied',
                                jsonb_build_object('scope', p_scope));
    RAISE EXCEPTION 'no valid access grant' USING ERRCODE = 'EL012';
  END IF;
  RETURN g.business_id;
END
$$;
REVOKE ALL ON FUNCTION elan.admin_check_grant(uuid, text) FROM PUBLIC;

CREATE FUNCTION elan.admin_read_storefronts(p_grant uuid)
RETURNS TABLE (out_id uuid, out_name text, out_slug text, out_status text, out_created_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
  v_biz uuid := elan.admin_check_grant(p_grant, 'read_storefronts');
BEGIN
  PERFORM elan.platform_audit('access.used', 'access_grant', p_grant::text, v_biz, 'success', jsonb_build_object('scope', 'read_storefronts'));
  PERFORM elan.business_audit(v_biz, 'platform.exceptional_access_used', 'access_grant', p_grant::text, jsonb_build_object('scope', 'read_storefronts'));
  RETURN QUERY SELECT s.id, s.name, s.slug, s.status, s.created_at FROM public.storefronts s WHERE s.business_id = v_biz ORDER BY s.created_at;
END
$$;

CREATE FUNCTION elan.admin_read_business_audit(p_grant uuid)
RETURNS TABLE (out_id bigint, out_occurred_at timestamptz, out_action text, out_resource_type text, out_outcome text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
  v_biz uuid := elan.admin_check_grant(p_grant, 'read_audit');
BEGIN
  PERFORM elan.platform_audit('access.used', 'access_grant', p_grant::text, v_biz, 'success', jsonb_build_object('scope', 'read_audit'));
  PERFORM elan.business_audit(v_biz, 'platform.exceptional_access_used', 'access_grant', p_grant::text, jsonb_build_object('scope', 'read_audit'));
  RETURN QUERY SELECT e.id, e.occurred_at, e.action, e.resource_type, e.outcome
                 FROM public.audit_events e WHERE e.business_id = v_biz ORDER BY e.id DESC LIMIT 100;
END
$$;

-- ---------------------------------------------------------------------------
-- Administering administrators. Least privilege: nobody can grant, change or disable more than they hold.
-- ---------------------------------------------------------------------------
CREATE FUNCTION elan.admin_invite(p_email text, p_permissions text[], p_token_hash bytea, p_ttl interval) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
  v_admin uuid := elan.admin_require('admin.invite', true);
  v_mine text[];
  v_id uuid;
BEGIN
  SELECT permissions INTO v_mine FROM public.platform_admins WHERE id = v_admin;
  IF cardinality(p_permissions) < 1 OR NOT (p_permissions <@ v_mine) THEN
    RAISE EXCEPTION 'cannot grant permissions you do not hold' USING ERRCODE = 'EL010';
  END IF;
  IF EXISTS (SELECT 1 FROM public.platform_admins WHERE email = lower(btrim(p_email))) THEN
    RAISE EXCEPTION 'already an administrator' USING ERRCODE = 'EL011';
  END IF;
  INSERT INTO public.admin_invitations (email, permissions, token_hash, invited_by, expires_at)
  VALUES (lower(btrim(p_email)), p_permissions, p_token_hash, v_admin, now() + p_ttl) RETURNING id INTO v_id;
  PERFORM elan.platform_audit('admin.invited', 'admin_invitation', v_id::text, NULL, 'success',
                              jsonb_build_object('permissions', p_permissions));
  RETURN v_id;
END
$$;

CREATE FUNCTION elan.admin_list_admins()
RETURNS TABLE (out_id uuid, out_email text, out_full_name text, out_permissions text[], out_status text, out_created_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
BEGIN
  PERFORM elan.admin_require('admin.manage');
  RETURN QUERY SELECT a.id, a.email, a.full_name, a.permissions, a.status, a.created_at FROM public.platform_admins a ORDER BY a.created_at;
END
$$;

CREATE FUNCTION elan.admin_set_admin_status(p_admin uuid, p_status text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
  v_me uuid := elan.admin_require('admin.manage', true);
  v_mine text[];
  v_theirs text[];
BEGIN
  IF p_status NOT IN ('active', 'disabled') OR p_admin = v_me THEN
    RAISE EXCEPTION 'invalid request' USING ERRCODE = 'EL011';
  END IF;
  SELECT permissions INTO v_mine FROM public.platform_admins WHERE id = v_me;
  SELECT permissions INTO v_theirs FROM public.platform_admins WHERE id = p_admin FOR UPDATE;
  IF v_theirs IS NULL THEN
    RAISE EXCEPTION 'unknown administrator' USING ERRCODE = 'EL011';
  END IF;
  IF NOT (v_theirs <@ v_mine) THEN
    RAISE EXCEPTION 'cannot act on an administrator more powerful than you' USING ERRCODE = 'EL010';
  END IF;
  UPDATE public.platform_admins SET status = p_status WHERE id = p_admin;
  IF p_status = 'disabled' THEN
    UPDATE public.admin_sessions SET revoked_at = now() WHERE admin_id = p_admin AND revoked_at IS NULL;
  END IF;
  PERFORM elan.platform_audit('admin.status_change', 'platform_admin', p_admin::text, NULL, 'success', jsonb_build_object('to', p_status));
END
$$;

CREATE FUNCTION elan.admin_set_permissions(p_admin uuid, p_permissions text[]) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
  v_me uuid := elan.admin_require('admin.manage', true);
  v_mine text[];
  v_theirs text[];
BEGIN
  IF p_admin = v_me OR cardinality(p_permissions) < 1 THEN
    RAISE EXCEPTION 'invalid request' USING ERRCODE = 'EL011';
  END IF;
  SELECT permissions INTO v_mine FROM public.platform_admins WHERE id = v_me;
  SELECT permissions INTO v_theirs FROM public.platform_admins WHERE id = p_admin FOR UPDATE;
  IF v_theirs IS NULL THEN
    RAISE EXCEPTION 'unknown administrator' USING ERRCODE = 'EL011';
  END IF;
  IF NOT (v_theirs <@ v_mine) OR NOT (p_permissions <@ v_mine) THEN
    RAISE EXCEPTION 'cannot grant or change permissions you do not hold' USING ERRCODE = 'EL010';
  END IF;
  UPDATE public.platform_admins SET permissions = p_permissions WHERE id = p_admin;
  PERFORM elan.platform_audit('admin.permissions_change', 'platform_admin', p_admin::text, NULL, 'success',
                              jsonb_build_object('from', v_theirs, 'to', p_permissions));
END
$$;

CREATE FUNCTION elan.admin_platform_audit(p_limit integer, p_before bigint)
RETURNS TABLE (
  out_id bigint, out_occurred_at timestamptz, out_admin_id uuid, out_action text, out_resource_type text,
  out_resource_id text, out_business_id uuid, out_outcome text, out_request_id text, out_metadata jsonb
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
BEGIN
  PERFORM elan.admin_require('platform_audit.read');
  RETURN QUERY
    SELECT e.id, e.occurred_at, e.admin_id, e.action, e.resource_type, e.resource_id, e.business_id, e.outcome, e.request_id, e.metadata
      FROM public.platform_audit_events e WHERE p_before IS NULL OR e.id < p_before
     ORDER BY e.id DESC LIMIT least(greatest(p_limit, 1), 200);
END
$$;

-- ---------------------------------------------------------------------------
-- Grants: only elan_platform, only what the administrator API needs.
-- ---------------------------------------------------------------------------
DO $$
DECLARE
  f text;
BEGIN
  FOREACH f IN ARRAY ARRAY[
    'elan.admin_use_recovery_code(bytea)', 'elan.admin_create_mfa_challenge(uuid, bytea, interval)',
    'elan.admin_begin_mfa_attempt(bytea, integer)', 'elan.admin_complete_mfa_challenge(bytea)',
    'elan.admin_account_locked()', 'elan.admin_find_for_login(text)',
    'elan.admin_record_login_attempt(uuid, boolean, integer, interval)',
    'elan.admin_authenticate_session(bytea, interval)', 'elan.admin_accept_invitation(bytea, text, text)',
    'elan.admin_directory(text, integer, integer)', 'elan.admin_set_business_status(uuid, text, text)',
    'elan.admin_request_access(uuid, text, text, integer)', 'elan.admin_approve_access(uuid)',
    'elan.admin_revoke_access(uuid)', 'elan.admin_list_access_grants()', 'elan.admin_read_storefronts(uuid)',
    'elan.admin_read_business_audit(uuid)', 'elan.admin_invite(text, text[], bytea, interval)',
    'elan.admin_list_admins()', 'elan.admin_set_admin_status(uuid, text)',
    'elan.admin_set_permissions(uuid, text[])', 'elan.admin_platform_audit(integer, bigint)'
  ] LOOP
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO elan_platform', f);
  END LOOP;
END
$$;
