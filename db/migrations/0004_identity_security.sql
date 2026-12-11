-- 0004_identity_security: email verification, two-factor authentication (TOTP + recovery codes),
-- step-up verification and password recovery for customer/owner accounts (spec Part E.2).
--
-- Pattern, same as 0001-0003:
--   * Tables the signed-in user manages for themself: RLS "user_id = elan.current_user_id()".
--   * Pre-authentication flows (no user context can exist yet): narrow SECURITY DEFINER functions.
--   * Secrets are never stored in the clear: tokens are SHA-256 hashed, recovery codes are HMAC'd by the
--     application, and TOTP secrets are AES-256-GCM encrypted by the application.

-- ---------------------------------------------------------------------------
-- Sessions: record when the session last proved a second factor (step-up).
-- ---------------------------------------------------------------------------
ALTER TABLE public.sessions ADD COLUMN step_up_at timestamptz;
GRANT SELECT (step_up_at), INSERT (step_up_at), UPDATE (step_up_at) ON public.sessions TO elan_app;

-- ---------------------------------------------------------------------------
-- user_mfa: one TOTP enrolment per user. secret_enc is ciphertext; the key lives only in the app.
-- ---------------------------------------------------------------------------
CREATE TABLE public.user_mfa (
  user_id        uuid PRIMARY KEY REFERENCES public.users (id) ON DELETE CASCADE,
  secret_enc     bytea NOT NULL,
  confirmed_at   timestamptz,
  disabled_at    timestamptz,
  -- Highest TOTP time-step already accepted: a code can never be used twice (replay protection).
  last_used_step bigint NOT NULL DEFAULT 0,
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER user_mfa_touch BEFORE UPDATE ON public.user_mfa
  FOR EACH ROW EXECUTE FUNCTION elan.touch_updated_at();
ALTER TABLE public.user_mfa ENABLE ROW LEVEL SECURITY;
CREATE POLICY user_mfa_select ON public.user_mfa FOR SELECT TO elan_app
  USING (user_id = elan.current_user_id());
CREATE POLICY user_mfa_insert ON public.user_mfa FOR INSERT TO elan_app
  WITH CHECK (user_id = elan.current_user_id());
CREATE POLICY user_mfa_update ON public.user_mfa FOR UPDATE TO elan_app
  USING (user_id = elan.current_user_id()) WITH CHECK (user_id = elan.current_user_id());
GRANT SELECT (user_id, secret_enc, confirmed_at, disabled_at, last_used_step) ON public.user_mfa TO elan_app;
GRANT INSERT (user_id, secret_enc) ON public.user_mfa TO elan_app;
GRANT UPDATE (secret_enc, confirmed_at, disabled_at, last_used_step) ON public.user_mfa TO elan_app;

-- ---------------------------------------------------------------------------
-- mfa_recovery_codes: single-use. Only keyed hashes are stored and the hash column is unreadable by
-- the app role; codes are consumed through elan.use_recovery_code().
-- ---------------------------------------------------------------------------
CREATE TABLE public.mfa_recovery_codes (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id    uuid NOT NULL REFERENCES public.users (id) ON DELETE CASCADE,
  code_hash  bytea NOT NULL,
  used_at    timestamptz,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (user_id, code_hash)
);
ALTER TABLE public.mfa_recovery_codes ENABLE ROW LEVEL SECURITY;
CREATE POLICY recovery_codes_select ON public.mfa_recovery_codes FOR SELECT TO elan_app
  USING (user_id = elan.current_user_id());
CREATE POLICY recovery_codes_insert ON public.mfa_recovery_codes FOR INSERT TO elan_app
  WITH CHECK (user_id = elan.current_user_id());
CREATE POLICY recovery_codes_update ON public.mfa_recovery_codes FOR UPDATE TO elan_app
  USING (user_id = elan.current_user_id()) WITH CHECK (user_id = elan.current_user_id());
GRANT SELECT (id, user_id, used_at, revoked_at, created_at) ON public.mfa_recovery_codes TO elan_app;
GRANT INSERT (user_id, code_hash) ON public.mfa_recovery_codes TO elan_app;
GRANT UPDATE (revoked_at) ON public.mfa_recovery_codes TO elan_app;

CREATE FUNCTION elan.use_recovery_code(p_code_hash bytea) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
  v_user uuid := elan.current_user_id();
  v_id   uuid;
BEGIN
  IF v_user IS NULL THEN
    RAISE EXCEPTION 'no authenticated user context' USING ERRCODE = 'EL000';
  END IF;
  UPDATE public.mfa_recovery_codes SET used_at = now()
   WHERE user_id = v_user AND code_hash = p_code_hash AND used_at IS NULL AND revoked_at IS NULL
  RETURNING id INTO v_id;
  RETURN v_id IS NOT NULL;
END
$$;

-- ---------------------------------------------------------------------------
-- mfa_challenges: issued after the password is verified for an account that has MFA. Pre-auth, so the
-- table has RLS enabled and NO policies/grants for the app role: only the functions below touch it.
-- ---------------------------------------------------------------------------
CREATE TABLE public.mfa_challenges (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id     uuid NOT NULL REFERENCES public.users (id) ON DELETE CASCADE,
  token_hash  bytea NOT NULL UNIQUE,
  expires_at  timestamptz NOT NULL,
  attempts    integer NOT NULL DEFAULT 0,
  consumed_at timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.mfa_challenges ENABLE ROW LEVEL SECURITY;

CREATE FUNCTION elan.create_mfa_challenge(p_user uuid, p_token_hash bytea, p_ttl interval) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
  INSERT INTO public.mfa_challenges (user_id, token_hash, expires_at)
  SELECT u.id, p_token_hash, now() + p_ttl FROM public.users u WHERE u.id = p_user AND u.status = 'active'
$$;

-- Counts an attempt BEFORE the code is checked (the caller commits this first), so a guess cannot be
-- retried without being counted. Every failure mode raises the same error.
CREATE FUNCTION elan.begin_mfa_attempt(p_token_hash bytea, p_max_attempts integer)
RETURNS TABLE (out_user_id uuid, out_locked boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
  v public.mfa_challenges%ROWTYPE;
  v_locked boolean;
BEGIN
  SELECT * INTO v FROM public.mfa_challenges WHERE token_hash = p_token_hash FOR UPDATE;
  IF NOT FOUND OR v.consumed_at IS NOT NULL OR v.expires_at <= now() OR v.attempts >= p_max_attempts
     OR NOT EXISTS (SELECT 1 FROM public.users WHERE id = v.user_id AND status = 'active') THEN
    RAISE EXCEPTION 'invalid challenge' USING ERRCODE = 'EL003';
  END IF;
  UPDATE public.mfa_challenges SET attempts = attempts + 1 WHERE id = v.id;
  SELECT (locked_until IS NOT NULL AND locked_until > now()) INTO v_locked FROM public.users WHERE id = v.user_id;
  out_user_id := v.user_id;
  out_locked := v_locked;
  RETURN NEXT;
END
$$;

CREATE FUNCTION elan.complete_mfa_challenge(p_token_hash bytea) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
BEGIN
  UPDATE public.mfa_challenges SET consumed_at = now()
   WHERE token_hash = p_token_hash AND user_id = elan.current_user_id()
     AND consumed_at IS NULL AND expires_at > now();
  IF NOT FOUND THEN
    RAISE EXCEPTION 'invalid challenge' USING ERRCODE = 'EL003';
  END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- Email verification
-- ---------------------------------------------------------------------------
CREATE TABLE public.email_verification_tokens (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id    uuid NOT NULL REFERENCES public.users (id) ON DELETE CASCADE,
  email      text NOT NULL,   -- the address being verified; a token for an old address is void
  token_hash bytea NOT NULL UNIQUE,
  expires_at timestamptz NOT NULL,
  used_at    timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX email_verification_user_idx ON public.email_verification_tokens (user_id, created_at DESC);
ALTER TABLE public.email_verification_tokens ENABLE ROW LEVEL SECURITY;
CREATE POLICY email_verification_select ON public.email_verification_tokens FOR SELECT TO elan_app
  USING (user_id = elan.current_user_id());
CREATE POLICY email_verification_insert ON public.email_verification_tokens FOR INSERT TO elan_app
  WITH CHECK (user_id = elan.current_user_id());
GRANT SELECT (id, user_id, email, expires_at, used_at, created_at) ON public.email_verification_tokens TO elan_app;
GRANT INSERT (user_id, email, token_hash, expires_at) ON public.email_verification_tokens TO elan_app;

-- The link is followed from an inbox, possibly with no session, so this works from the token alone.
CREATE FUNCTION elan.verify_email(p_token_hash bytea) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
  v public.email_verification_tokens%ROWTYPE;
BEGIN
  SELECT * INTO v FROM public.email_verification_tokens WHERE token_hash = p_token_hash FOR UPDATE;
  IF NOT FOUND OR v.used_at IS NOT NULL OR v.expires_at <= now()
     OR NOT EXISTS (SELECT 1 FROM public.users u WHERE u.id = v.user_id AND u.email = v.email AND u.status = 'active')
  THEN
    RAISE EXCEPTION 'invalid token' USING ERRCODE = 'EL003';
  END IF;
  UPDATE public.users SET email_verified_at = coalesce(email_verified_at, now()) WHERE id = v.user_id;
  UPDATE public.email_verification_tokens SET used_at = now() WHERE user_id = v.user_id AND used_at IS NULL;
  INSERT INTO public.audit_events (actor_user_id, action, resource_type, resource_id, outcome)
  VALUES (v.user_id, 'auth.email_verified', 'user', v.user_id::text, 'success');
  RETURN v.user_id;
END
$$;

-- ---------------------------------------------------------------------------
-- Password recovery
-- ---------------------------------------------------------------------------
CREATE TABLE public.password_reset_tokens (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id    uuid NOT NULL REFERENCES public.users (id) ON DELETE CASCADE,
  token_hash bytea NOT NULL UNIQUE,
  expires_at timestamptz NOT NULL,
  used_at    timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX password_reset_user_idx ON public.password_reset_tokens (user_id, created_at DESC);
ALTER TABLE public.password_reset_tokens ENABLE ROW LEVEL SECURITY;   -- no policies: functions only

-- Returns the address to mail, or NULL when there is nothing to send. The caller must behave identically
-- in both cases so the endpoint cannot be used to discover which emails are registered.
CREATE FUNCTION elan.request_password_reset(
  p_email text, p_token_hash bytea, p_ttl interval, p_max_per_hour integer
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
  v_id    uuid;
  v_email text;
BEGIN
  SELECT id, email INTO v_id, v_email FROM public.users
   WHERE email = lower(btrim(p_email)) AND status = 'active';
  IF NOT FOUND THEN
    RETURN NULL;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('pwreset:' || v_id::text, 0));
  IF (SELECT count(*) FROM public.password_reset_tokens
       WHERE user_id = v_id AND created_at > now() - interval '1 hour') >= p_max_per_hour THEN
    RETURN NULL;
  END IF;
  INSERT INTO public.password_reset_tokens (user_id, token_hash, expires_at)
  VALUES (v_id, p_token_hash, now() + p_ttl);
  INSERT INTO public.audit_events (actor_user_id, action, resource_type, resource_id, outcome)
  VALUES (v_id, 'auth.password_reset_requested', 'user', v_id::text, 'success');
  RETURN v_email;
END
$$;

-- Validates a reset token WITHOUT consuming it, so the application can demand a second factor first.
CREATE FUNCTION elan.peek_password_reset(p_token_hash bytea)
RETURNS TABLE (out_user_id uuid, out_locked boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
  v public.password_reset_tokens%ROWTYPE;
  v_locked boolean;
BEGIN
  SELECT * INTO v FROM public.password_reset_tokens WHERE token_hash = p_token_hash;
  IF NOT FOUND OR v.used_at IS NOT NULL OR v.expires_at <= now()
     OR NOT EXISTS (SELECT 1 FROM public.users WHERE id = v.user_id AND status = 'active') THEN
    RAISE EXCEPTION 'invalid token' USING ERRCODE = 'EL003';
  END IF;
  SELECT (locked_until IS NOT NULL AND locked_until > now()) INTO v_locked FROM public.users WHERE id = v.user_id;
  out_user_id := v.user_id;
  out_locked := v_locked;
  RETURN NEXT;
END
$$;

-- Single use. Sets the new password, clears lockout, revokes EVERY session and outstanding token.
CREATE FUNCTION elan.complete_password_reset(p_token_hash bytea, p_new_password_hash text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
  v public.password_reset_tokens%ROWTYPE;
  v_revoked integer;
BEGIN
  SELECT * INTO v FROM public.password_reset_tokens WHERE token_hash = p_token_hash FOR UPDATE;
  IF NOT FOUND OR v.used_at IS NOT NULL OR v.expires_at <= now()
     OR NOT EXISTS (SELECT 1 FROM public.users WHERE id = v.user_id AND status = 'active') THEN
    RAISE EXCEPTION 'invalid token' USING ERRCODE = 'EL003';
  END IF;
  UPDATE public.users
     SET password_hash = p_new_password_hash, failed_login_count = 0, locked_until = NULL,
         email_verified_at = coalesce(email_verified_at, now())   -- the token proved control of the inbox
   WHERE id = v.user_id;
  UPDATE public.password_reset_tokens SET used_at = now() WHERE user_id = v.user_id AND used_at IS NULL;
  UPDATE public.mfa_challenges SET consumed_at = now() WHERE user_id = v.user_id AND consumed_at IS NULL;
  UPDATE public.sessions SET revoked_at = now() WHERE user_id = v.user_id AND revoked_at IS NULL;
  GET DIAGNOSTICS v_revoked = ROW_COUNT;
  INSERT INTO public.audit_events (actor_user_id, action, resource_type, resource_id, outcome, metadata)
  VALUES (v.user_id, 'auth.password_reset', 'user', v.user_id::text, 'success',
          jsonb_build_object('sessions_revoked', v_revoked));
  RETURN v.user_id;
END
$$;

-- ---------------------------------------------------------------------------
-- authenticate_session now also reports step-up time, email verification and MFA status, so every
-- request is authorised from one trusted lookup.
-- ---------------------------------------------------------------------------
DROP FUNCTION elan.authenticate_session(bytea, interval);
CREATE FUNCTION elan.authenticate_session(p_token_hash bytea, p_idle interval)
RETURNS TABLE (
  out_session_id uuid, out_user_id uuid, out_step_up_age_seconds double precision,
  out_email_verified boolean, out_mfa_enabled boolean
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
  v_session public.sessions%ROWTYPE;
BEGIN
  SELECT s.* INTO v_session
    FROM public.sessions s
    JOIN public.users u ON u.id = s.user_id
   WHERE s.token_hash = p_token_hash
     AND s.revoked_at IS NULL
     AND s.expires_at > now()
     AND s.last_seen_at > now() - p_idle
     AND u.status = 'active';

  IF NOT FOUND THEN
    RETURN;
  END IF;

  IF v_session.last_seen_at < now() - interval '1 minute' THEN
    UPDATE public.sessions SET last_seen_at = now() WHERE id = v_session.id;
  END IF;

  out_session_id := v_session.id;
  out_user_id := v_session.user_id;
  -- Age is computed with the database clock (the same clock that wrote step_up_at), never the app's.
  out_step_up_age_seconds := extract(epoch FROM (now() - v_session.step_up_at));
  SELECT u.email_verified_at IS NOT NULL INTO out_email_verified FROM public.users u WHERE u.id = v_session.user_id;
  out_mfa_enabled := EXISTS (SELECT 1 FROM public.user_mfa m
                              WHERE m.user_id = v_session.user_id AND m.confirmed_at IS NOT NULL
                                AND m.disabled_at IS NULL);
  RETURN NEXT;
END
$$;

-- Accepting an invitation now also requires a VERIFIED email: an unverified address proves nothing.
CREATE OR REPLACE FUNCTION elan.accept_invitation(p_token_hash bytea)
RETURNS TABLE (out_business_id uuid, out_role text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
  v_user     uuid := elan.current_user_id();
  v_email    text;
  v_inv      public.invitations%ROWTYPE;
  v_existing public.memberships%ROWTYPE;
BEGIN
  IF v_user IS NULL THEN
    RAISE EXCEPTION 'no authenticated user context' USING ERRCODE = 'EL000';
  END IF;

  SELECT email INTO v_email FROM public.users
   WHERE id = v_user AND status = 'active' AND email_verified_at IS NOT NULL;

  SELECT * INTO v_inv FROM public.invitations WHERE token_hash = p_token_hash FOR UPDATE;

  IF NOT FOUND
     OR v_email IS NULL
     OR v_inv.accepted_at IS NOT NULL
     OR v_inv.revoked_at IS NOT NULL
     OR v_inv.expires_at <= now()
     OR v_inv.email <> v_email
     OR NOT EXISTS (SELECT 1 FROM public.legal_businesses b
                     WHERE b.id = v_inv.business_id AND b.status = 'active')
  THEN
    RAISE EXCEPTION 'invalid invitation' USING ERRCODE = 'EL002';
  END IF;

  SELECT * INTO v_existing FROM public.memberships
   WHERE business_id = v_inv.business_id AND user_id = v_user FOR UPDATE;

  IF FOUND AND v_existing.status = 'active' THEN
    RAISE EXCEPTION 'invalid invitation' USING ERRCODE = 'EL002';
  END IF;

  IF FOUND THEN
    UPDATE public.memberships SET role = v_inv.role, status = 'active'
     WHERE business_id = v_inv.business_id AND user_id = v_user;
  ELSE
    INSERT INTO public.memberships (business_id, user_id, role)
    VALUES (v_inv.business_id, v_user, v_inv.role);
  END IF;

  UPDATE public.invitations SET accepted_at = now(), accepted_by = v_user WHERE id = v_inv.id;

  INSERT INTO public.audit_events (business_id, actor_user_id, action, resource_type, resource_id, outcome, metadata)
  VALUES (v_inv.business_id, v_user, 'invitation.accept', 'invitation', v_inv.id::text, 'success',
          jsonb_build_object('role', v_inv.role));

  out_business_id := v_inv.business_id;
  out_role := v_inv.role;
  RETURN NEXT;
END
$$;

-- Lockout state of the CURRENT user (the locked_until column itself is not readable by the app role).
CREATE FUNCTION elan.current_account_locked() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
  SELECT coalesce((SELECT locked_until > now() FROM public.users WHERE id = elan.current_user_id()), false)
$$;

-- ---------------------------------------------------------------------------
-- Grants: nothing is executable by default.
-- ---------------------------------------------------------------------------
REVOKE ALL ON FUNCTION elan.use_recovery_code(bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION elan.create_mfa_challenge(uuid, bytea, interval) FROM PUBLIC;
REVOKE ALL ON FUNCTION elan.begin_mfa_attempt(bytea, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION elan.complete_mfa_challenge(bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION elan.verify_email(bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION elan.request_password_reset(text, bytea, interval, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION elan.peek_password_reset(bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION elan.complete_password_reset(bytea, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION elan.authenticate_session(bytea, interval) FROM PUBLIC;
REVOKE ALL ON FUNCTION elan.current_account_locked() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION elan.current_account_locked() TO elan_app;
GRANT EXECUTE ON FUNCTION elan.use_recovery_code(bytea) TO elan_app;
GRANT EXECUTE ON FUNCTION elan.create_mfa_challenge(uuid, bytea, interval) TO elan_app;
GRANT EXECUTE ON FUNCTION elan.begin_mfa_attempt(bytea, integer) TO elan_app;
GRANT EXECUTE ON FUNCTION elan.complete_mfa_challenge(bytea) TO elan_app;
GRANT EXECUTE ON FUNCTION elan.verify_email(bytea) TO elan_app;
GRANT EXECUTE ON FUNCTION elan.request_password_reset(text, bytea, interval, integer) TO elan_app;
GRANT EXECUTE ON FUNCTION elan.peek_password_reset(bytea) TO elan_app;
GRANT EXECUTE ON FUNCTION elan.complete_password_reset(bytea, text) TO elan_app;
GRANT EXECUTE ON FUNCTION elan.authenticate_session(bytea, interval) TO elan_app;
