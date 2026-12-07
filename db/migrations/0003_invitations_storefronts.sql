-- 0003_invitations_storefronts: team invitations and the first tenant-owned catalogue object.

-- ---------------------------------------------------------------------------
-- invitations
-- ---------------------------------------------------------------------------
-- Only a hash of the invitation token is stored. The raw token exists only in the email sent to
-- the invitee. Invitations can grant 'admin' or 'staff' only; ownership is never invitable.
CREATE TABLE public.invitations (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  business_id uuid NOT NULL REFERENCES public.legal_businesses (id),
  email       text NOT NULL CHECK (email = lower(btrim(email))),
  role        text NOT NULL CHECK (role IN ('admin', 'staff')),
  token_hash  bytea NOT NULL UNIQUE,
  invited_by  uuid NOT NULL REFERENCES public.users (id),
  expires_at  timestamptz NOT NULL,
  accepted_at timestamptz,
  accepted_by uuid REFERENCES public.users (id),
  revoked_at  timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX invitations_business_idx ON public.invitations (business_id);

ALTER TABLE public.invitations ENABLE ROW LEVEL SECURITY;
CREATE POLICY invitations_select ON public.invitations FOR SELECT TO elan_app
  USING (business_id = elan.current_business_id());
CREATE POLICY invitations_insert ON public.invitations FOR INSERT TO elan_app
  WITH CHECK (business_id = elan.current_business_id() AND invited_by = elan.current_user_id());
CREATE POLICY invitations_update ON public.invitations FOR UPDATE TO elan_app
  USING (business_id = elan.current_business_id())
  WITH CHECK (business_id = elan.current_business_id());

-- token_hash is write-only for the app role.
GRANT SELECT (id, business_id, email, role, invited_by, expires_at, accepted_at, accepted_by,
              revoked_at, created_at) ON public.invitations TO elan_app;
GRANT INSERT (business_id, email, role, token_hash, invited_by, expires_at) ON public.invitations TO elan_app;
GRANT UPDATE (revoked_at) ON public.invitations TO elan_app;

-- Invitee is not yet a member, so acceptance cannot go through tenant RLS. SECURITY DEFINER, and
-- every failure mode raises the SAME error so callers cannot probe which condition failed.
CREATE FUNCTION elan.accept_invitation(p_token_hash bytea)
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

  SELECT email INTO v_email FROM public.users WHERE id = v_user AND status = 'active';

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
REVOKE ALL ON FUNCTION elan.accept_invitation(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION elan.accept_invitation(bytea) TO elan_app;

-- ---------------------------------------------------------------------------
-- storefronts
-- ---------------------------------------------------------------------------
-- UNIQUE (business_id, id) lets future child tables use COMPOSITE foreign keys
-- (business_id, storefront_id) so a child row can never reference another tenant's parent.
CREATE TABLE public.storefronts (
  id          uuid NOT NULL DEFAULT gen_random_uuid(),
  business_id uuid NOT NULL REFERENCES public.legal_businesses (id),
  name        text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 120),
  slug        text NOT NULL CHECK (slug ~ '^[a-z0-9]([a-z0-9-]{1,38}[a-z0-9])$'),
  description text CHECK (description IS NULL OR length(description) <= 2000),
  status      text NOT NULL DEFAULT 'draft'
              CHECK (status IN ('draft', 'private_preview', 'published', 'paused', 'unpublished')),
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (id),
  UNIQUE (business_id, id)
);
-- Storefront URLs are globally unique (public subdomain/path).
CREATE UNIQUE INDEX storefronts_slug_key ON public.storefronts (slug);
CREATE TRIGGER storefronts_touch BEFORE UPDATE ON public.storefronts
  FOR EACH ROW EXECUTE FUNCTION elan.touch_updated_at();

ALTER TABLE public.storefronts ENABLE ROW LEVEL SECURITY;
CREATE POLICY storefronts_select ON public.storefronts FOR SELECT TO elan_app
  USING (business_id = elan.current_business_id());
CREATE POLICY storefronts_insert ON public.storefronts FOR INSERT TO elan_app
  WITH CHECK (business_id = elan.current_business_id());
CREATE POLICY storefronts_update ON public.storefronts FOR UPDATE TO elan_app
  USING (business_id = elan.current_business_id())
  WITH CHECK (business_id = elan.current_business_id());

GRANT SELECT ON public.storefronts TO elan_app;
GRANT INSERT (business_id, name, slug, description) ON public.storefronts TO elan_app;
GRANT UPDATE (name, description) ON public.storefronts TO elan_app;
