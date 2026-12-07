-- 0002_tenancy: legal businesses, memberships, audit trail, and the tenant-isolation gate.
--
-- ISOLATION MODEL (see docs/tenant-isolation.md)
--   * Every tenant-owned table carries business_id and has row-level security enabled.
--   * Policies compare business_id to elan.current_business_id(), a transaction-local setting.
--   * The ONLY sanctioned way to set that context is elan.enter_business(), which verifies that the
--     authenticated user has an active membership in an active legal business, or raises EL001.
--   * With no context set, policies evaluate to NULL and return/accept zero rows (fail closed).

-- ---------------------------------------------------------------------------
-- legal_businesses
-- ---------------------------------------------------------------------------
CREATE TABLE public.legal_businesses (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  legal_name   text NOT NULL CHECK (length(btrim(legal_name)) BETWEEN 2 AND 200),
  trading_name text CHECK (trading_name IS NULL OR length(btrim(trading_name)) BETWEEN 1 AND 200),
  country_code char(2) NOT NULL DEFAULT 'KE' CHECK (country_code ~ '^[A-Z]{2}$'),
  status       text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'closed')),
  created_by   uuid NOT NULL REFERENCES public.users (id),
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER legal_businesses_touch BEFORE UPDATE ON public.legal_businesses
  FOR EACH ROW EXECUTE FUNCTION elan.touch_updated_at();

-- ---------------------------------------------------------------------------
-- memberships
-- ---------------------------------------------------------------------------
CREATE TABLE public.memberships (
  business_id uuid NOT NULL REFERENCES public.legal_businesses (id),
  user_id     uuid NOT NULL REFERENCES public.users (id),
  role        text NOT NULL CHECK (role IN ('owner', 'admin', 'staff')),
  status      text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'removed')),
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (business_id, user_id)
);
-- Exactly one active owner per legal business.
CREATE UNIQUE INDEX memberships_single_owner
  ON public.memberships (business_id) WHERE role = 'owner' AND status = 'active';
CREATE INDEX memberships_user_idx ON public.memberships (user_id) WHERE status = 'active';
CREATE TRIGGER memberships_touch BEFORE UPDATE ON public.memberships
  FOR EACH ROW EXECUTE FUNCTION elan.touch_updated_at();

-- Database-level guard: ownership can never be created, removed or demoted by an UPDATE.
-- Transfer of ownership is a distinct, explicitly audited workflow (not yet implemented).
CREATE FUNCTION elan.memberships_guard() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF NEW.business_id <> OLD.business_id OR NEW.user_id <> OLD.user_id THEN
    RAISE EXCEPTION 'membership identity is immutable' USING ERRCODE = 'EL901';
  END IF;
  IF OLD.role = 'owner' AND (NEW.role <> 'owner' OR NEW.status <> 'active') THEN
    RAISE EXCEPTION 'the owner membership cannot be changed or removed' USING ERRCODE = 'EL902';
  END IF;
  IF NEW.role = 'owner' AND OLD.role <> 'owner' THEN
    RAISE EXCEPTION 'ownership cannot be granted by update' USING ERRCODE = 'EL902';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER memberships_guard BEFORE UPDATE ON public.memberships
  FOR EACH ROW EXECUTE FUNCTION elan.memberships_guard();

-- ---------------------------------------------------------------------------
-- audit_events (append-only)
-- ---------------------------------------------------------------------------
CREATE TABLE public.audit_events (
  id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  occurred_at   timestamptz NOT NULL DEFAULT now(),
  business_id   uuid REFERENCES public.legal_businesses (id),
  actor_user_id uuid REFERENCES public.users (id),
  action        text NOT NULL,
  resource_type text NOT NULL,
  resource_id   text,
  outcome       text NOT NULL CHECK (outcome IN ('success', 'denied', 'failure')),
  request_id    text,
  metadata      jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX audit_events_business_idx ON public.audit_events (business_id, occurred_at DESC);

CREATE FUNCTION elan.audit_events_immutable() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'audit_events is append-only' USING ERRCODE = 'EL900';
END
$$;
CREATE TRIGGER audit_events_no_change BEFORE UPDATE OR DELETE ON public.audit_events
  FOR EACH ROW EXECUTE FUNCTION elan.audit_events_immutable();
CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON public.audit_events
  FOR EACH STATEMENT EXECUTE FUNCTION elan.audit_events_immutable();

-- ---------------------------------------------------------------------------
-- Row-level security
-- ---------------------------------------------------------------------------
ALTER TABLE public.legal_businesses ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.memberships      ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_events     ENABLE ROW LEVEL SECURITY;

-- A user sees the businesses they actively belong to, plus the current business context.
CREATE POLICY legal_businesses_select ON public.legal_businesses FOR SELECT TO elan_app
  USING (
    id = elan.current_business_id()
    OR id IN (SELECT m.business_id FROM public.memberships m
               WHERE m.user_id = elan.current_user_id() AND m.status = 'active')
  );
-- Updates only inside the entered business context. Creation is via elan.create_business().
CREATE POLICY legal_businesses_update ON public.legal_businesses FOR UPDATE TO elan_app
  USING (id = elan.current_business_id())
  WITH CHECK (id = elan.current_business_id());

-- A user sees their own memberships (to list/enter their businesses) and, inside a business
-- context, every membership of that business. Never memberships of any other business.
CREATE POLICY memberships_select ON public.memberships FOR SELECT TO elan_app
  USING (user_id = elan.current_user_id() OR business_id = elan.current_business_id());
CREATE POLICY memberships_update ON public.memberships FOR UPDATE TO elan_app
  USING (business_id = elan.current_business_id())
  WITH CHECK (business_id = elan.current_business_id());

-- Audit: readable only inside the business context. Writable globally (business_id NULL, for
-- authentication events) or inside the business context. Actor must be the current user, if any.
CREATE POLICY audit_events_select ON public.audit_events FOR SELECT TO elan_app
  USING (business_id = elan.current_business_id());
CREATE POLICY audit_events_insert ON public.audit_events FOR INSERT TO elan_app
  WITH CHECK (
    (business_id IS NULL OR business_id = elan.current_business_id())
    AND (actor_user_id IS NULL OR actor_user_id = elan.current_user_id())
  );

-- Co-members of the current business become visible (for the member list).
CREATE POLICY users_select_business_members ON public.users FOR SELECT TO elan_app
  USING (
    EXISTS (SELECT 1 FROM public.memberships m
             WHERE m.user_id = users.id
               AND m.business_id = elan.current_business_id()
               AND m.status = 'active')
  );

-- ---------------------------------------------------------------------------
-- Privileges (least privilege; no DELETE anywhere)
-- ---------------------------------------------------------------------------
GRANT SELECT ON public.legal_businesses TO elan_app;
GRANT UPDATE (legal_name, trading_name) ON public.legal_businesses TO elan_app;
GRANT SELECT ON public.memberships TO elan_app;
GRANT UPDATE (role, status) ON public.memberships TO elan_app;
GRANT SELECT, INSERT ON public.audit_events TO elan_app;

-- ---------------------------------------------------------------------------
-- The gate: enter a business context
-- ---------------------------------------------------------------------------
-- SECURITY INVOKER on purpose: the membership lookup itself is subject to RLS, so a user can only
-- ever discover their own memberships. Returns the caller's role in that business.
CREATE FUNCTION elan.enter_business(p_business_id uuid) RETURNS text
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_user uuid := elan.current_user_id();
  v_role text;
BEGIN
  IF v_user IS NULL THEN
    RAISE EXCEPTION 'no authenticated user context' USING ERRCODE = 'EL000';
  END IF;

  SELECT m.role INTO v_role
    FROM public.memberships m
    JOIN public.legal_businesses b ON b.id = m.business_id
   WHERE m.business_id = p_business_id
     AND m.user_id = v_user
     AND m.status = 'active'
     AND b.status = 'active';

  IF v_role IS NULL THEN
    RAISE EXCEPTION 'not an active member of this business' USING ERRCODE = 'EL001';
  END IF;

  PERFORM set_config('elan.business_id', p_business_id::text, true);
  RETURN v_role;
END
$$;

-- Creates a legal business and makes the caller its owner, atomically. SECURITY DEFINER because
-- a brand-new business has no membership yet, so no RLS policy could admit the first rows.
CREATE FUNCTION elan.create_business(p_legal_name text, p_trading_name text, p_country_code text)
RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
  v_user uuid := elan.current_user_id();
  v_id   uuid;
BEGIN
  IF v_user IS NULL THEN
    RAISE EXCEPTION 'no authenticated user context' USING ERRCODE = 'EL000';
  END IF;

  INSERT INTO public.legal_businesses (legal_name, trading_name, country_code, created_by)
  VALUES (btrim(p_legal_name), nullif(btrim(p_trading_name), ''), upper(p_country_code), v_user)
  RETURNING id INTO v_id;

  INSERT INTO public.memberships (business_id, user_id, role) VALUES (v_id, v_user, 'owner');

  INSERT INTO public.audit_events (business_id, actor_user_id, action, resource_type, resource_id, outcome)
  VALUES (v_id, v_user, 'business.create', 'legal_business', v_id::text, 'success');

  RETURN v_id;
END
$$;

REVOKE ALL ON FUNCTION elan.enter_business(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION elan.create_business(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION elan.enter_business(uuid) TO elan_app;
GRANT EXECUTE ON FUNCTION elan.create_business(text, text, text) TO elan_app;
