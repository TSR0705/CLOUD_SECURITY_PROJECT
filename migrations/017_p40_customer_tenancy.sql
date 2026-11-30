-- Up Migration
-- Phase P40: self-service customers, organisations, projects and API-key lifecycle (ADR 0011).
--
-- Model
--   * Platform staff (admin / analyst / auditor) keep using the operator dashboard. The platform
--     owner is a staff admin. Customers are users with the NEW role 'customer'; staff JWT
--     verification already rejects any role outside admin/analyst/auditor, and customers get a
--     separate token audience (sug-console).
--   * organizations      - the tenant. Holds the developer-beta limits.
--   * organization_members - users in an organisation with owner / admin / developer / viewer.
--   * applications       - become PROJECTS of an organisation (organization_id). Existing rows
--                          keep organization_id NULL (platform-owned, e.g. the dashboard console app).
-- Every customer write goes through a SECURITY DEFINER function that re-checks membership and
-- role in the database and appends an audit event in the same transaction. sug_api still has no
-- INSERT on users, applications or api_keys.

ALTER TYPE user_role ADD VALUE IF NOT EXISTS 'customer';

CREATE TABLE organizations (
    id                   uuid PRIMARY KEY DEFAULT uuidv7(),
    name                 text NOT NULL CHECK (length(btrim(name)) BETWEEN 2 AND 80),
    slug                 citext NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$'),
    status               text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    plan                 text NOT NULL DEFAULT 'developer-beta' CHECK (plan IN ('developer-beta')),
    max_projects         integer NOT NULL DEFAULT 3 CHECK (max_projects BETWEEN 1 AND 100),
    max_active_api_keys  integer NOT NULL DEFAULT 10 CHECK (max_active_api_keys BETWEEN 1 AND 500),
    max_monthly_uploads  integer NOT NULL DEFAULT 1000 CHECK (max_monthly_uploads BETWEEN 1 AND 10000000),
    max_file_bytes       bigint NOT NULL DEFAULT 26214400 CHECK (max_file_bytes BETWEEN 1 AND 52428800),
    created_by           uuid NOT NULL REFERENCES users(id),
    created_at           timestamptz NOT NULL DEFAULT now(),
    suspended_at         timestamptz,
    suspended_reason     text CHECK (suspended_reason IS NULL OR length(suspended_reason) <= 500)
);

CREATE TABLE organization_members (
    organization_id  uuid NOT NULL REFERENCES organizations(id),
    user_id          uuid NOT NULL REFERENCES users(id),
    role             text NOT NULL CHECK (role IN ('owner', 'admin', 'developer', 'viewer')),
    added_by         uuid NOT NULL REFERENCES users(id),
    created_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, user_id)
);
CREATE INDEX organization_members_user_idx ON organization_members (user_id);

ALTER TABLE applications ADD COLUMN organization_id uuid REFERENCES organizations(id);
ALTER TABLE applications ADD COLUMN display_name text
    CHECK (display_name IS NULL OR length(btrim(display_name)) BETWEEN 2 AND 40);
CREATE INDEX applications_org_idx ON applications (organization_id) WHERE organization_id IS NOT NULL;

GRANT SELECT ON organizations, organization_members TO sug_api, sug_auditor;
GRANT ALL ON organizations, organization_members TO sug_admin;
-- Owner console (operations view): read-only queue state. Job rows hold ids, statuses, attempts
-- and error text only - no file content, keys or customer secrets.
GRANT SELECT ON promotion_jobs, replication_jobs TO sug_api;

-- A customer account can never become staff and staff can never become a customer, whichever
-- function or role performs the update. New customer rows can only come from console_register.
CREATE OR REPLACE FUNCTION users_guard_customer_boundary()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.role::text = 'customer' AND COALESCE(current_setting('sug.console_registration', true), '') <> 'on' THEN
            RAISE EXCEPTION 'customer accounts are created only through self-service registration' USING ERRCODE = '42501';
        END IF;
    ELSIF (OLD.role::text = 'customer') <> (NEW.role::text = 'customer') THEN
        RAISE EXCEPTION 'cannot convert between customer and staff accounts' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER users_customer_boundary
    BEFORE INSERT OR UPDATE OF role ON users
    FOR EACH ROW EXECUTE FUNCTION users_guard_customer_boundary();

-- ------------------------------------------------------------------ helpers
CREATE OR REPLACE FUNCTION console_role_rank(p_role text)
RETURNS integer
LANGUAGE sql IMMUTABLE
AS $$ SELECT CASE p_role WHEN 'owner' THEN 4 WHEN 'admin' THEN 3 WHEN 'developer' THEN 2 WHEN 'viewer' THEN 1 ELSE 0 END $$;

-- Raises 42501 unless p_actor is an active customer and a member of an ACTIVE organisation with
-- at least p_min_role. Returns the actor's role.
CREATE OR REPLACE FUNCTION console_assert_member(p_actor uuid, p_org uuid, p_min_role text)
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_role text;
BEGIN
    SELECT m.role INTO v_role
      FROM organization_members m
      JOIN users u ON u.id = m.user_id
      JOIN organizations o ON o.id = m.organization_id
     WHERE m.user_id = p_actor AND m.organization_id = p_org
       AND u.role::text = 'customer' AND u.is_active AND u.deleted_at IS NULL
       AND o.status = 'active';
    IF v_role IS NULL OR console_role_rank(v_role) < console_role_rank(p_min_role) THEN
        RAISE EXCEPTION 'not permitted in this organization' USING ERRCODE = '42501';
    END IF;
    RETURN v_role;
END;
$$;

CREATE OR REPLACE FUNCTION console_project_org(p_project uuid)
RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = public, pg_temp
AS $$ SELECT organization_id FROM applications WHERE id = p_project $$;

-- ------------------------------------------------------------------ registration
CREATE OR REPLACE FUNCTION console_register(
    p_email text, p_password_hash text, p_display_name text, p_org_name text, p_org_slug text)
RETURNS TABLE (user_id uuid, organization_id uuid)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_user uuid;
    v_org uuid;
BEGIN
    IF p_password_hash IS NULL OR p_password_hash NOT LIKE '$argon2%' THEN
        RAISE EXCEPTION 'password must be stored as an Argon2 hash' USING ERRCODE = '22023';
    END IF;
    IF EXISTS (SELECT 1 FROM users WHERE email = p_email::citext) THEN
        RAISE EXCEPTION 'email already registered' USING ERRCODE = '23505';
    END IF;
    PERFORM set_config('sug.console_registration', 'on', true);
    INSERT INTO users (email, password_hash, role, is_active, display_name)
    VALUES (p_email, p_password_hash, 'customer', true, p_display_name)
    RETURNING id INTO v_user;
    PERFORM set_config('sug.console_registration', 'off', true);
    INSERT INTO organizations (name, slug, created_by) VALUES (btrim(p_org_name), p_org_slug, v_user)
    RETURNING id INTO v_org;
    INSERT INTO organization_members (organization_id, user_id, role, added_by)
    VALUES (v_org, v_user, 'owner', v_user);
    PERFORM audit_append('user', v_user::text, 'console.account_registered', '{}'::jsonb,
        jsonb_build_object('userId', v_user, 'organizationId', v_org, 'organizationSlug', p_org_slug));
    RETURN QUERY SELECT v_user, v_org;
END;
$$;

CREATE OR REPLACE FUNCTION console_org_create(p_actor uuid, p_name text, p_slug text)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_org uuid;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM users WHERE id = p_actor AND role::text = 'customer' AND is_active AND deleted_at IS NULL) THEN
        RAISE EXCEPTION 'not permitted' USING ERRCODE = '42501';
    END IF;
    IF (SELECT count(*) FROM organization_members WHERE user_id = p_actor AND role = 'owner') >= 5 THEN
        RAISE EXCEPTION 'organization limit reached (5 per account during the developer beta)' USING ERRCODE = '53400';
    END IF;
    INSERT INTO organizations (name, slug, created_by) VALUES (btrim(p_name), p_slug, p_actor) RETURNING id INTO v_org;
    INSERT INTO organization_members (organization_id, user_id, role, added_by) VALUES (v_org, p_actor, 'owner', p_actor);
    PERFORM audit_append('user', p_actor::text, 'console.organization_created', '{}'::jsonb,
        jsonb_build_object('organizationId', v_org, 'slug', p_slug));
    RETURN v_org;
END;
$$;

-- ------------------------------------------------------------------ members
CREATE OR REPLACE FUNCTION console_member_add(p_actor uuid, p_org uuid, p_email text, p_role text)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_actor_role text;
    v_target uuid;
BEGIN
    v_actor_role := console_assert_member(p_actor, p_org, 'admin');
    IF p_role NOT IN ('owner', 'admin', 'developer', 'viewer') THEN
        RAISE EXCEPTION 'invalid role' USING ERRCODE = '22023';
    END IF;
    IF console_role_rank(p_role) > console_role_rank(v_actor_role) THEN
        RAISE EXCEPTION 'cannot grant a role above your own' USING ERRCODE = '42501';
    END IF;
    SELECT id INTO v_target FROM users
     WHERE email = p_email::citext AND role::text = 'customer' AND is_active AND deleted_at IS NULL;
    IF v_target IS NULL THEN
        RAISE EXCEPTION 'no registered customer account with that email' USING ERRCODE = 'P0002';
    END IF;
    INSERT INTO organization_members (organization_id, user_id, role, added_by)
    VALUES (p_org, v_target, p_role, p_actor);
    PERFORM audit_append('user', p_actor::text, 'console.member_added', '{}'::jsonb,
        jsonb_build_object('organizationId', p_org, 'userId', v_target, 'role', p_role));
    RETURN v_target;
END;
$$;

CREATE OR REPLACE FUNCTION console_member_set_role(p_actor uuid, p_org uuid, p_target uuid, p_role text)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_actor_role text;
    v_old text;
BEGIN
    v_actor_role := console_assert_member(p_actor, p_org, 'admin');
    IF p_role NOT IN ('owner', 'admin', 'developer', 'viewer') THEN
        RAISE EXCEPTION 'invalid role' USING ERRCODE = '22023';
    END IF;
    SELECT role INTO v_old FROM organization_members WHERE organization_id = p_org AND user_id = p_target FOR UPDATE;
    IF v_old IS NULL THEN
        RAISE EXCEPTION 'member not found' USING ERRCODE = 'P0002';
    END IF;
    IF (v_old = 'owner' OR p_role = 'owner') AND v_actor_role <> 'owner' THEN
        RAISE EXCEPTION 'only an owner can change ownership' USING ERRCODE = '42501';
    END IF;
    IF v_old = 'owner' AND p_role <> 'owner'
       AND NOT EXISTS (SELECT 1 FROM organization_members WHERE organization_id = p_org AND role = 'owner' AND user_id <> p_target) THEN
        RAISE EXCEPTION 'an organization must keep at least one owner' USING ERRCODE = '23514';
    END IF;
    UPDATE organization_members SET role = p_role WHERE organization_id = p_org AND user_id = p_target;
    PERFORM audit_append('user', p_actor::text, 'console.member_role_changed', '{}'::jsonb,
        jsonb_build_object('organizationId', p_org, 'userId', p_target, 'from', v_old, 'to', p_role));
END;
$$;

CREATE OR REPLACE FUNCTION console_member_remove(p_actor uuid, p_org uuid, p_target uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_actor_role text;
    v_old text;
BEGIN
    -- Members may leave on their own; removing someone else needs admin (owner for an owner).
    v_actor_role := console_assert_member(p_actor, p_org, CASE WHEN p_actor = p_target THEN 'viewer' ELSE 'admin' END);
    SELECT role INTO v_old FROM organization_members WHERE organization_id = p_org AND user_id = p_target FOR UPDATE;
    IF v_old IS NULL THEN
        RAISE EXCEPTION 'member not found' USING ERRCODE = 'P0002';
    END IF;
    IF v_old = 'owner' AND p_actor <> p_target AND v_actor_role <> 'owner' THEN
        RAISE EXCEPTION 'only an owner can remove an owner' USING ERRCODE = '42501';
    END IF;
    IF v_old = 'owner'
       AND NOT EXISTS (SELECT 1 FROM organization_members WHERE organization_id = p_org AND role = 'owner' AND user_id <> p_target) THEN
        RAISE EXCEPTION 'an organization must keep at least one owner' USING ERRCODE = '23514';
    END IF;
    DELETE FROM organization_members WHERE organization_id = p_org AND user_id = p_target;
    PERFORM audit_append('user', p_actor::text, 'console.member_removed', '{}'::jsonb,
        jsonb_build_object('organizationId', p_org, 'userId', p_target, 'role', v_old));
END;
$$;

-- ------------------------------------------------------------------ projects and policies
CREATE OR REPLACE FUNCTION console_policy_insert(p_actor uuid, p_project uuid, p_document jsonb, p_sha bytea)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_org uuid := console_project_org(p_project);
    v_limit bigint;
    v_policy uuid;
    v_version integer;
BEGIN
    SELECT max_file_bytes INTO v_limit FROM organizations WHERE id = v_org;
    IF (p_document->>'maxFileSize')::bigint > v_limit THEN
        RAISE EXCEPTION 'policy maxFileSize exceeds the organization limit of % bytes', v_limit USING ERRCODE = '53400';
    END IF;
    IF p_sha IS NULL OR octet_length(p_sha) <> 32 THEN
        RAISE EXCEPTION 'policy hash must be SHA-256' USING ERRCODE = '22023';
    END IF;
    SELECT COALESCE(max(version), 0) + 1 INTO v_version FROM security_policies WHERE application_id = p_project;
    INSERT INTO security_policies (application_id, version, document, document_sha256, created_by)
    VALUES (p_project, v_version, p_document, p_sha, p_actor) RETURNING id INTO v_policy;
    UPDATE applications SET active_policy_id = v_policy WHERE id = p_project;
    PERFORM audit_append('user', p_actor::text, 'policy.created',
        jsonb_build_object('application_id', p_project),
        jsonb_build_object('policyId', v_policy, 'version', v_version, 'document_sha256', encode(p_sha, 'hex'), 'is_active', true));
    RETURN v_policy;
END;
$$;
REVOKE ALL ON FUNCTION console_policy_insert(uuid, uuid, jsonb, bytea) FROM PUBLIC;

CREATE OR REPLACE FUNCTION console_project_create(
    p_actor uuid, p_org uuid, p_display_name text, p_document jsonb, p_sha bytea)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_project uuid;
    v_slug text;
    v_max integer;
BEGIN
    PERFORM console_assert_member(p_actor, p_org, 'admin');
    SELECT slug::text, max_projects INTO v_slug, v_max FROM organizations WHERE id = p_org FOR UPDATE;
    IF (SELECT count(*) FROM applications WHERE organization_id = p_org AND is_active) >= v_max THEN
        RAISE EXCEPTION 'project limit reached (% during the developer beta)', v_max USING ERRCODE = '53400';
    END IF;
    INSERT INTO applications (name, owner_user_id, organization_id, display_name)
    VALUES (left(v_slug || '/' || lower(regexp_replace(btrim(p_display_name), '[^A-Za-z0-9]+', '-', 'g')), 40)
              || '-' || substr(md5(random()::text), 1, 6),
            p_actor, p_org, btrim(p_display_name))
    RETURNING id INTO v_project;
    PERFORM audit_append('user', p_actor::text, 'console.project_created',
        jsonb_build_object('application_id', v_project),
        jsonb_build_object('organizationId', p_org, 'name', btrim(p_display_name)));
    PERFORM console_policy_insert(p_actor, v_project, p_document, p_sha);
    RETURN v_project;
END;
$$;

CREATE OR REPLACE FUNCTION console_policy_set(p_actor uuid, p_project uuid, p_document jsonb, p_sha bytea)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_org uuid := console_project_org(p_project);
BEGIN
    IF v_org IS NULL THEN
        RAISE EXCEPTION 'not permitted in this organization' USING ERRCODE = '42501';
    END IF;
    PERFORM console_assert_member(p_actor, v_org, 'admin');
    RETURN console_policy_insert(p_actor, p_project, p_document, p_sha);
END;
$$;

-- ------------------------------------------------------------------ API keys
CREATE OR REPLACE FUNCTION console_api_key_create(
    p_actor uuid, p_project uuid, p_prefix text, p_hmac bytea, p_scopes text[], p_expires_at timestamptz)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_org uuid := console_project_org(p_project);
    v_key uuid;
    v_max integer;
BEGIN
    IF v_org IS NULL THEN
        RAISE EXCEPTION 'not permitted in this organization' USING ERRCODE = '42501';
    END IF;
    PERFORM console_assert_member(p_actor, v_org, 'developer');
    IF p_scopes IS NULL OR cardinality(p_scopes) = 0
       OR NOT (p_scopes <@ ARRAY['upload', 'read', 'files:delete']::text[]) THEN
        RAISE EXCEPTION 'scopes must be a non-empty subset of upload, read, files:delete' USING ERRCODE = '22023';
    END IF;
    IF p_expires_at IS NOT NULL AND p_expires_at <= now() THEN
        RAISE EXCEPTION 'expiry must be in the future' USING ERRCODE = '22023';
    END IF;
    SELECT max_active_api_keys INTO v_max FROM organizations WHERE id = v_org FOR UPDATE;
    IF (SELECT count(*) FROM api_keys k JOIN applications a ON a.id = k.application_id
         WHERE a.organization_id = v_org AND k.revoked_at IS NULL
           AND (k.expires_at IS NULL OR k.expires_at > now())) >= v_max THEN
        RAISE EXCEPTION 'active API key limit reached (% during the developer beta)', v_max USING ERRCODE = '53400';
    END IF;
    INSERT INTO api_keys (application_id, key_prefix, key_hmac, scopes, created_by, expires_at)
    VALUES (p_project, p_prefix, p_hmac, p_scopes, p_actor, p_expires_at)
    RETURNING id INTO v_key;
    PERFORM audit_append('user', p_actor::text, 'api_key.created',
        jsonb_build_object('application_id', p_project),
        jsonb_build_object('apiKeyId', v_key, 'keyPrefix', p_prefix, 'scopes', to_jsonb(p_scopes), 'expiresAt', p_expires_at));
    RETURN v_key;
END;
$$;

CREATE OR REPLACE FUNCTION console_api_key_revoke(p_actor uuid, p_key uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_project uuid;
    v_prefix text;
BEGIN
    SELECT application_id, key_prefix INTO v_project, v_prefix FROM api_keys WHERE id = p_key FOR UPDATE;
    IF v_project IS NULL OR console_project_org(v_project) IS NULL THEN
        RAISE EXCEPTION 'not permitted in this organization' USING ERRCODE = '42501';
    END IF;
    PERFORM console_assert_member(p_actor, console_project_org(v_project), 'developer');
    UPDATE api_keys SET revoked_at = now() WHERE id = p_key AND revoked_at IS NULL;
    IF FOUND THEN
        PERFORM audit_append('user', p_actor::text, 'api_key.revoked',
            jsonb_build_object('application_id', v_project),
            jsonb_build_object('apiKeyId', p_key, 'keyPrefix', v_prefix));
    END IF;
END;
$$;

-- ------------------------------------------------------------------ platform owner actions
CREATE OR REPLACE FUNCTION admin_org_set_status(p_actor uuid, p_org uuid, p_status text, p_reason text)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_old text;
BEGIN
    PERFORM dashboard_assert_admin(p_actor);
    IF p_status NOT IN ('active', 'suspended') THEN
        RAISE EXCEPTION 'invalid status' USING ERRCODE = '22023';
    END IF;
    IF p_status = 'suspended' AND (p_reason IS NULL OR length(btrim(p_reason)) < 3) THEN
        RAISE EXCEPTION 'a reason is required to suspend an organization' USING ERRCODE = '22023';
    END IF;
    SELECT status INTO v_old FROM organizations WHERE id = p_org FOR UPDATE;
    IF v_old IS NULL THEN
        RAISE EXCEPTION 'organization not found' USING ERRCODE = 'P0002';
    END IF;
    UPDATE organizations
       SET status = p_status,
           suspended_at = CASE WHEN p_status = 'suspended' THEN now() ELSE NULL END,
           suspended_reason = CASE WHEN p_status = 'suspended' THEN btrim(p_reason) ELSE NULL END
     WHERE id = p_org;
    PERFORM audit_append('user', p_actor::text, 'admin.organization_status_changed', '{}'::jsonb,
        jsonb_build_object('organizationId', p_org, 'from', v_old, 'to', p_status, 'reason', p_reason));
END;
$$;

DO $$
DECLARE f text;
BEGIN
  FOREACH f IN ARRAY ARRAY[
    'console_assert_member(uuid, uuid, text)', 'console_project_org(uuid)',
    'console_register(text, text, text, text, text)', 'console_org_create(uuid, text, text)',
    'console_member_add(uuid, uuid, text, text)', 'console_member_set_role(uuid, uuid, uuid, text)',
    'console_member_remove(uuid, uuid, uuid)', 'console_project_create(uuid, uuid, text, jsonb, bytea)',
    'console_policy_set(uuid, uuid, jsonb, bytea)',
    'console_api_key_create(uuid, uuid, text, bytea, text[], timestamptz)',
    'console_api_key_revoke(uuid, uuid)', 'admin_org_set_status(uuid, uuid, text, text)']
  LOOP
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
  END LOOP;
  FOREACH f IN ARRAY ARRAY[
    'console_register(text, text, text, text, text)', 'console_org_create(uuid, text, text)',
    'console_member_add(uuid, uuid, text, text)', 'console_member_set_role(uuid, uuid, uuid, text)',
    'console_member_remove(uuid, uuid, uuid)', 'console_project_create(uuid, uuid, text, jsonb, bytea)',
    'console_policy_set(uuid, uuid, jsonb, bytea)',
    'console_api_key_create(uuid, uuid, text, bytea, text[], timestamptz)',
    'console_api_key_revoke(uuid, uuid)', 'admin_org_set_status(uuid, uuid, text, text)']
  LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO sug_api', f);
  END LOOP;
END $$;
GRANT EXECUTE ON FUNCTION console_role_rank(text) TO sug_api;

-- Down Migration
DROP FUNCTION IF EXISTS admin_org_set_status(uuid, uuid, text, text);
DROP FUNCTION IF EXISTS console_api_key_revoke(uuid, uuid);
DROP FUNCTION IF EXISTS console_api_key_create(uuid, uuid, text, bytea, text[], timestamptz);
DROP FUNCTION IF EXISTS console_policy_set(uuid, uuid, jsonb, bytea);
DROP FUNCTION IF EXISTS console_project_create(uuid, uuid, text, jsonb, bytea);
DROP FUNCTION IF EXISTS console_policy_insert(uuid, uuid, jsonb, bytea);
DROP FUNCTION IF EXISTS console_member_remove(uuid, uuid, uuid);
DROP FUNCTION IF EXISTS console_member_set_role(uuid, uuid, uuid, text);
DROP FUNCTION IF EXISTS console_member_add(uuid, uuid, text, text);
DROP FUNCTION IF EXISTS console_org_create(uuid, text, text);
DROP FUNCTION IF EXISTS console_register(text, text, text, text, text);
DROP FUNCTION IF EXISTS console_project_org(uuid);
DROP FUNCTION IF EXISTS console_assert_member(uuid, uuid, text);
DROP FUNCTION IF EXISTS console_role_rank(text);
DROP TRIGGER IF EXISTS users_customer_boundary ON users;
DROP FUNCTION IF EXISTS users_guard_customer_boundary();
REVOKE SELECT ON promotion_jobs, replication_jobs FROM sug_api;
REVOKE SELECT ON organizations, organization_members FROM sug_api, sug_auditor;
DROP INDEX IF EXISTS applications_org_idx;
ALTER TABLE applications DROP COLUMN IF EXISTS display_name;
ALTER TABLE applications DROP COLUMN IF EXISTS organization_id;
DROP TABLE IF EXISTS organization_members;
DROP TABLE IF EXISTS organizations;
-- The 'customer' enum value cannot be removed from user_role in PostgreSQL; it stays unused.
-- Rolling back with customer users present fails on purpose (their rows reference the value).
