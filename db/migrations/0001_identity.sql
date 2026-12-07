-- 0001_identity: global identity (users, sessions) and the request-context helpers
-- used by every row-level-security policy.
--
-- Executed as the schema owner role (elan_owner). The application connects as elan_app, which is
-- NOT the owner and therefore IS subject to row-level security.

CREATE SCHEMA IF NOT EXISTS elan;

-- ---------------------------------------------------------------------------
-- Request context
-- ---------------------------------------------------------------------------
-- The API sets these as transaction-local settings (set_config(..., true)) at the start of every
-- request transaction. When unset they evaluate to NULL, so every policy fails CLOSED.

CREATE FUNCTION elan.current_user_id() RETURNS uuid
LANGUAGE sql STABLE
AS $$ SELECT nullif(current_setting('elan.user_id', true), '')::uuid $$;

CREATE FUNCTION elan.current_business_id() RETURNS uuid
LANGUAGE sql STABLE
AS $$ SELECT nullif(current_setting('elan.business_id', true), '')::uuid $$;

CREATE FUNCTION elan.touch_updated_at() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  NEW.updated_at := now();
  RETURN NEW;
END
$$;

-- ---------------------------------------------------------------------------
-- users
-- ---------------------------------------------------------------------------
CREATE TABLE public.users (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email              text NOT NULL,
  full_name          text NOT NULL,
  password_hash      text NOT NULL,
  email_verified_at  timestamptz,
  status             text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  failed_login_count integer NOT NULL DEFAULT 0 CHECK (failed_login_count >= 0),
  locked_until       timestamptz,
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT users_email_normalized CHECK (email = lower(btrim(email))),
  CONSTRAINT users_full_name_length CHECK (length(btrim(full_name)) BETWEEN 1 AND 200)
);
CREATE UNIQUE INDEX users_email_key ON public.users (email);
CREATE TRIGGER users_touch BEFORE UPDATE ON public.users
  FOR EACH ROW EXECUTE FUNCTION elan.touch_updated_at();

ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;

-- A user can always see themself. Visibility of co-members of the current business is added in
-- 0002_tenancy once memberships exist. With no context, NO user row is visible to the app role.
CREATE POLICY users_select_self ON public.users FOR SELECT TO elan_app
  USING (id = elan.current_user_id());

-- The app role may read only non-secret columns. password_hash, lockout counters: never.
GRANT SELECT (id, email, full_name, email_verified_at, status, created_at) ON public.users TO elan_app;

-- ---------------------------------------------------------------------------
-- sessions
-- ---------------------------------------------------------------------------
-- Only a SHA-256 hash of the bearer token is stored; a database leak does not yield usable tokens.
CREATE TABLE public.sessions (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id      uuid NOT NULL REFERENCES public.users (id) ON DELETE CASCADE,
  token_hash   bytea NOT NULL UNIQUE,
  created_at   timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  expires_at   timestamptz NOT NULL,
  revoked_at   timestamptz,
  ip           text,
  user_agent   text
);
CREATE INDEX sessions_user_idx ON public.sessions (user_id) WHERE revoked_at IS NULL;

ALTER TABLE public.sessions ENABLE ROW LEVEL SECURITY;

CREATE POLICY sessions_select_own ON public.sessions FOR SELECT TO elan_app
  USING (user_id = elan.current_user_id());
CREATE POLICY sessions_insert_own ON public.sessions FOR INSERT TO elan_app
  WITH CHECK (user_id = elan.current_user_id());
CREATE POLICY sessions_update_own ON public.sessions FOR UPDATE TO elan_app
  USING (user_id = elan.current_user_id())
  WITH CHECK (user_id = elan.current_user_id());

GRANT SELECT (id, user_id, created_at, last_seen_at, expires_at, revoked_at, ip, user_agent)
  ON public.sessions TO elan_app;
GRANT INSERT (user_id, token_hash, expires_at, ip, user_agent) ON public.sessions TO elan_app;
GRANT UPDATE (revoked_at) ON public.sessions TO elan_app;

-- ---------------------------------------------------------------------------
-- Pre-authentication operations
-- ---------------------------------------------------------------------------
-- Before a user is authenticated there is no user context, so RLS (correctly) hides every user.
-- These narrowly scoped SECURITY DEFINER functions are the ONLY pre-auth doorways. They run as the
-- table owner (which is exempt from RLS because RLS is not FORCEd) and pin search_path.

CREATE FUNCTION elan.register_user(p_email text, p_full_name text, p_password_hash text)
RETURNS uuid
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
  INSERT INTO public.users (email, full_name, password_hash)
  VALUES (lower(btrim(p_email)), btrim(p_full_name), p_password_hash)
  RETURNING id
$$;

CREATE FUNCTION elan.find_user_for_login(p_email text)
RETURNS SETOF public.users
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public
AS $$ SELECT * FROM public.users WHERE email = lower(btrim(p_email)) $$;

CREATE FUNCTION elan.record_login_attempt(
  p_user_id uuid, p_success boolean, p_max_failures integer, p_lock interval
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
BEGIN
  IF p_success THEN
    UPDATE public.users SET failed_login_count = 0, locked_until = NULL WHERE id = p_user_id;
  ELSE
    UPDATE public.users
       SET failed_login_count = CASE WHEN failed_login_count + 1 >= p_max_failures THEN 0
                                     ELSE failed_login_count + 1 END,
           locked_until       = CASE WHEN failed_login_count + 1 >= p_max_failures THEN now() + p_lock
                                     ELSE locked_until END
     WHERE id = p_user_id;
  END IF;
END
$$;

-- Resolves a bearer-token hash to a live session. Enforces absolute expiry, idle expiry,
-- revocation and disabled accounts in one place.
CREATE FUNCTION elan.authenticate_session(p_token_hash bytea, p_idle interval)
RETURNS TABLE (out_session_id uuid, out_user_id uuid)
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
  RETURN NEXT;
END
$$;

-- Nothing is executable by default; grant exactly what the application needs.
REVOKE ALL ON FUNCTION elan.register_user(text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION elan.find_user_for_login(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION elan.record_login_attempt(uuid, boolean, integer, interval) FROM PUBLIC;
REVOKE ALL ON FUNCTION elan.authenticate_session(bytea, interval) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION elan.register_user(text, text, text) TO elan_app;
GRANT EXECUTE ON FUNCTION elan.find_user_for_login(text) TO elan_app;
GRANT EXECUTE ON FUNCTION elan.record_login_attempt(uuid, boolean, integer, interval) TO elan_app;
GRANT EXECUTE ON FUNCTION elan.authenticate_session(bytea, interval) TO elan_app;
GRANT USAGE ON SCHEMA elan TO elan_app;
GRANT EXECUTE ON FUNCTION elan.current_user_id() TO elan_app;
GRANT EXECUTE ON FUNCTION elan.current_business_id() TO elan_app;
