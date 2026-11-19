-- Up Migration
-- Phase P31–P34: Dashboard foundation (Track 5).
-- Adds the persistence the operator dashboard needs, with least-privilege grants:
--   * user profile fields + soft delete for user administration, changed only through
--     audited SECURITY DEFINER functions (sug_api keeps no INSERT/UPDATE on role,
--     password_hash or is_active — P22 invariant)
--   * generated report snapshots
--   * persisted system settings (non-policy switches)
--   * service heartbeats written by the background workers
--   * health samples + system events recorded by the API telemetry sampler
--   * integrity verification results for trusted (clean) objects
--   * a SECURITY DEFINER function for human review, so sug_api still cannot INSERT
--     security_decisions directly (P22 invariant) but an analyst review can supersede one.

-- 1. Users: display name, username, soft delete --------------------------------------
ALTER TABLE users ADD COLUMN IF NOT EXISTS display_name text
    CHECK (display_name IS NULL OR length(display_name) BETWEEN 1 AND 80);
ALTER TABLE users ADD COLUMN IF NOT EXISTS username citext
    CHECK (username IS NULL OR username ~ '^[a-z0-9][a-z0-9._-]{1,38}[a-z0-9]$');
ALTER TABLE users ADD COLUMN IF NOT EXISTS deleted_at timestamptz;
CREATE UNIQUE INDEX IF NOT EXISTS users_username_uidx ON users(username) WHERE username IS NOT NULL;

GRANT SELECT (id, email, role, is_active, failed_logins, locked_until, created_at, last_login_at,
              display_name, username, deleted_at) ON users TO sug_auditor;

-- 2. Reports ------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS reports (
    id              uuid PRIMARY KEY DEFAULT uuidv7(),
    name            text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    report_type     text NOT NULL CHECK (report_type IN ('Activity', 'Security', 'Quarantine', 'Storage', 'Audit')),
    period          text NOT NULL CHECK (period IN ('Last 24 Hours', 'Last 7 Days', 'Last 30 Days', 'Last 90 Days')),
    period_start    timestamptz NOT NULL,
    period_end      timestamptz NOT NULL,
    status          text NOT NULL DEFAULT 'Completed' CHECK (status IN ('Generating', 'Completed', 'Failed')),
    content         jsonb NOT NULL DEFAULT '{}',
    content_sha256  bytea CHECK (content_sha256 IS NULL OR octet_length(content_sha256) = 32),
    created_by      uuid NOT NULL REFERENCES users(id),
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS reports_created_idx ON reports(created_at DESC);
GRANT SELECT, INSERT ON reports TO sug_api;
GRANT SELECT ON reports TO sug_auditor;

-- 3. System settings (switches that are not part of a per-application policy) -------
CREATE TABLE IF NOT EXISTS system_settings (
    key         text PRIMARY KEY CHECK (key ~ '^[a-z][a-z0-9_.]{1,63}$'),
    value       jsonb NOT NULL,
    updated_by  uuid REFERENCES users(id),
    updated_at  timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT, INSERT, UPDATE, DELETE ON system_settings TO sug_api;
GRANT SELECT ON system_settings TO sug_auditor;

-- 4. Worker heartbeats ----------------------------------------------------------------
CREATE TABLE IF NOT EXISTS service_heartbeats (
    service      text NOT NULL CHECK (service IN ('scanner', 'decision', 'promotion')),
    instance_id  text NOT NULL CHECK (length(instance_id) BETWEEN 1 AND 128),
    last_seen    timestamptz NOT NULL DEFAULT now(),
    started_at   timestamptz NOT NULL DEFAULT now(),
    details      jsonb NOT NULL DEFAULT '{}',
    PRIMARY KEY (service, instance_id)
);
GRANT SELECT, INSERT, UPDATE ON service_heartbeats TO sug_scanner;
GRANT SELECT, INSERT, UPDATE ON service_heartbeats TO sug_promoter;
GRANT SELECT ON service_heartbeats TO sug_api, sug_auditor;

-- The decision worker runs as sug_promoter and must know when a scan job has finished.
GRANT SELECT ON scan_jobs TO sug_promoter;

-- The promotion transaction upserts its clean cloud_objects row (INSERT … ON CONFLICT DO UPDATE)
-- so that a retried promotion reconciles an orphan object from a crashed attempt. Under the P22
-- least-privilege roles that needs UPDATE on exactly the columns the upsert rewrites; without it
-- every promotion run as sug_promoter failed with "permission denied for table cloud_objects".
GRANT UPDATE (bucket, object_key, storage_version_id, etag, size_bytes, sha256_plain, sha256_cipher)
    ON cloud_objects TO sug_promoter;

-- 5. Health samples & system events (written by the API telemetry sampler) ------------
CREATE TABLE IF NOT EXISTS health_samples (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    sampled_at       timestamptz NOT NULL DEFAULT now(),
    cpu_percent      real NOT NULL CHECK (cpu_percent BETWEEN 0 AND 100),
    memory_percent   real NOT NULL CHECK (memory_percent BETWEEN 0 AND 100),
    services         jsonb NOT NULL,
    all_healthy      boolean NOT NULL
);
CREATE INDEX IF NOT EXISTS health_samples_time_idx ON health_samples(sampled_at DESC);
CREATE TABLE IF NOT EXISTS system_events (
    id           uuid PRIMARY KEY DEFAULT uuidv7(),
    occurred_at  timestamptz NOT NULL DEFAULT now(),
    component    text NOT NULL,
    event        text NOT NULL,
    details      text NOT NULL,
    severity     text NOT NULL CHECK (severity IN ('Info', 'Warning', 'Critical')),
    status       text NOT NULL CHECK (status IN ('Resolved', 'Monitoring'))
);
CREATE INDEX IF NOT EXISTS system_events_time_idx ON system_events(occurred_at DESC);
GRANT SELECT, INSERT, DELETE ON health_samples TO sug_api;
GRANT SELECT, INSERT, UPDATE ON system_events TO sug_api;
GRANT SELECT ON health_samples, system_events TO sug_auditor;

-- 6. Integrity verification of trusted objects -----------------------------------------
CREATE TABLE IF NOT EXISTS integrity_checks (
    id               uuid PRIMARY KEY DEFAULT uuidv7(),
    cloud_object_id  uuid NOT NULL REFERENCES cloud_objects(id),
    verified_at      timestamptz NOT NULL DEFAULT now(),
    ok               boolean NOT NULL,
    reason           text NOT NULL,
    verified_by      uuid REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS integrity_checks_obj_idx ON integrity_checks(cloud_object_id, verified_at DESC);
GRANT SELECT, INSERT ON integrity_checks TO sug_api;
GRANT SELECT ON integrity_checks TO sug_auditor;

-- 7. Human review without a direct INSERT grant ----------------------------------------
-- Copies the bound artifact identity from the superseded decision, refuses to supersede
-- a decision twice, and re-enforces the fail-closed review invariants in the database.
CREATE OR REPLACE FUNCTION sd_record_human_review(
    p_supersedes_id        uuid,
    p_decision             decision_type,
    p_primary_reason       text,
    p_severity             severity_level,
    p_confidence           confidence_level,
    p_risk_score           smallint,
    p_policy_result        text,
    p_scanner_result       text,
    p_integrity_result     text,
    p_authorization_result text,
    p_record               jsonb,
    p_engine_version       text,
    p_decided_by           text
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_prior security_decisions%ROWTYPE;
    v_id uuid;
BEGIN
    IF p_decision NOT IN ('ALLOW', 'BLOCK') THEN
        RAISE EXCEPTION 'human review may only produce ALLOW or BLOCK' USING ERRCODE = '22023';
    END IF;
    IF p_decided_by IS NULL OR p_decided_by NOT LIKE 'human:%' THEN
        RAISE EXCEPTION 'human review must be attributed to a human reviewer' USING ERRCODE = '22023';
    END IF;

    SELECT * INTO v_prior FROM security_decisions WHERE id = p_supersedes_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'superseded decision does not exist' USING ERRCODE = 'P0002';
    END IF;
    IF EXISTS (SELECT 1 FROM security_decisions WHERE supersedes_id = p_supersedes_id) THEN
        RAISE EXCEPTION 'decision has already been superseded' USING ERRCODE = '23505';
    END IF;
    IF p_decision = 'ALLOW' AND v_prior.decision = 'ERROR' THEN
        RAISE EXCEPTION 'an ERROR decision cannot be overridden to ALLOW' USING ERRCODE = '42501';
    END IF;
    IF p_decision = 'ALLOW' AND v_prior.decision = 'BLOCK' AND (
         v_prior.severity = 'CRITICAL' OR v_prior.primary_reason IN (
           'RESULT_IDENTITY_MISMATCH', 'MALWARE_DETECTED', 'ARCHIVE_BOMB_DETECTED',
           'OVERLAPPING_ENTRIES', 'UNSAFE_PATH', 'ZIP_SLIP_DETECTED',
           'EMBEDDED_EXECUTABLE_DETECTED', 'POLYGLOT_DETECTED')) THEN
        RAISE EXCEPTION 'a critical BLOCK decision cannot be overridden to ALLOW' USING ERRCODE = '42501';
    END IF;

    INSERT INTO security_decisions (
        file_version_id, scan_job_id, policy_id, decision, primary_reason, severity, confidence,
        risk_score, policy_result, scanner_result, integrity_result, authorization_result,
        bound_bucket, bound_key, bound_storage_version_id, bound_sha256, bound_size,
        record, engine_version, decided_by, supersedes_id)
    VALUES (
        v_prior.file_version_id, v_prior.scan_job_id, v_prior.policy_id, p_decision, p_primary_reason,
        p_severity, p_confidence, p_risk_score, p_policy_result, p_scanner_result, p_integrity_result,
        p_authorization_result, v_prior.bound_bucket, v_prior.bound_key, v_prior.bound_storage_version_id,
        v_prior.bound_sha256, v_prior.bound_size, p_record, p_engine_version, p_decided_by, v_prior.id)
    RETURNING id INTO v_id;
    RETURN v_id;
END;
$$;
REVOKE ALL ON FUNCTION sd_record_human_review(uuid, decision_type, text, severity_level, confidence_level,
    smallint, text, text, text, text, jsonb, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sd_record_human_review(uuid, decision_type, text, severity_level, confidence_level,
    smallint, text, text, text, text, jsonb, text, text) TO sug_api;

-- 7b. User administration without direct write grants ----------------------------------
-- The API validates input and hashes passwords; these functions re-check that the actor is an
-- active administrator, enforce "no self-demotion / self-lock / self-delete" and "at least one
-- active administrator", apply the change and append the audit event in the same transaction.
CREATE OR REPLACE FUNCTION dashboard_assert_admin(p_actor uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM users WHERE id = p_actor AND role = 'admin' AND is_active AND deleted_at IS NULL) THEN
        RAISE EXCEPTION 'actor is not an active administrator' USING ERRCODE = '42501';
    END IF;
END;
$$;
REVOKE ALL ON FUNCTION dashboard_assert_admin(uuid) FROM PUBLIC;

CREATE OR REPLACE FUNCTION dashboard_user_create(
    p_actor uuid, p_email text, p_password_hash text, p_role user_role, p_display_name text, p_username text)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_id uuid;
BEGIN
    PERFORM dashboard_assert_admin(p_actor);
    IF p_password_hash IS NULL OR p_password_hash NOT LIKE '$argon2%' THEN
        RAISE EXCEPTION 'password must be stored as an Argon2 hash' USING ERRCODE = '22023';
    END IF;
    INSERT INTO users (email, password_hash, role, is_active, display_name, username)
    VALUES (p_email, p_password_hash, p_role, true, p_display_name, p_username)
    RETURNING id INTO v_id;
    PERFORM audit_append('user', p_actor::text, 'user.created', '{}'::jsonb,
        jsonb_build_object('userId', v_id, 'email', p_email, 'username', p_username, 'role', p_role));
    RETURN v_id;
END;
$$;
REVOKE ALL ON FUNCTION dashboard_user_create(uuid, text, text, user_role, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dashboard_user_create(uuid, text, text, user_role, text, text) TO sug_api;

-- NULL parameters mean "leave unchanged". p_unlock clears a lockout (failed logins).
CREATE OR REPLACE FUNCTION dashboard_user_update(
    p_actor uuid, p_target uuid, p_display_name text, p_username text, p_role user_role,
    p_is_active boolean, p_password_hash text, p_unlock boolean)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_user users%ROWTYPE;
    v_fields text[] := '{}';
BEGIN
    PERFORM dashboard_assert_admin(p_actor);
    SELECT * INTO v_user FROM users WHERE id = p_target AND deleted_at IS NULL FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'user not found' USING ERRCODE = 'P0002';
    END IF;
    IF p_actor = p_target AND ((p_role IS NOT NULL AND p_role <> 'admin') OR p_is_active = false) THEN
        RAISE EXCEPTION 'administrators cannot demote or lock their own account' USING ERRCODE = '22023';
    END IF;
    IF p_password_hash IS NOT NULL AND p_password_hash NOT LIKE '$argon2%' THEN
        RAISE EXCEPTION 'password must be stored as an Argon2 hash' USING ERRCODE = '22023';
    END IF;
    IF v_user.role = 'admin' AND v_user.is_active
       AND ((p_role IS NOT NULL AND p_role <> 'admin') OR p_is_active = false) THEN
        PERFORM 1 FROM users WHERE role = 'admin' AND is_active AND deleted_at IS NULL FOR UPDATE;
        IF NOT EXISTS (SELECT 1 FROM users WHERE role = 'admin' AND is_active AND deleted_at IS NULL AND id <> p_target) THEN
            RAISE EXCEPTION 'at least one active administrator must remain' USING ERRCODE = '23514';
        END IF;
    END IF;

    IF p_display_name IS NOT NULL AND p_display_name IS DISTINCT FROM v_user.display_name THEN v_fields := array_append(v_fields, 'name'); END IF;
    IF p_username IS NOT NULL AND p_username::citext IS DISTINCT FROM v_user.username THEN v_fields := array_append(v_fields, 'username'); END IF;
    IF p_role IS NOT NULL AND p_role <> v_user.role THEN v_fields := array_append(v_fields, 'role'); END IF;
    IF p_is_active IS NOT NULL AND p_is_active <> v_user.is_active THEN v_fields := array_append(v_fields, 'status'); END IF;
    IF p_password_hash IS NOT NULL THEN v_fields := array_append(v_fields, 'password'); END IF;
    IF COALESCE(p_unlock, false) AND (v_user.locked_until IS NOT NULL OR v_user.failed_logins > 0) THEN v_fields := array_append(v_fields, 'unlocked'); END IF;

    UPDATE users SET
        display_name  = COALESCE(p_display_name, display_name),
        username      = COALESCE(p_username::citext, username),
        role          = COALESCE(p_role, role),
        is_active     = COALESCE(p_is_active, is_active),
        password_hash = COALESCE(p_password_hash, password_hash),
        locked_until  = CASE WHEN COALESCE(p_unlock, false) THEN NULL ELSE locked_until END,
        failed_logins = CASE WHEN COALESCE(p_unlock, false) THEN 0 ELSE failed_logins END
    WHERE id = p_target;

    -- Sessions end when the account is locked, re-roled or its password changes.
    IF p_is_active = false OR p_password_hash IS NOT NULL OR (p_role IS NOT NULL AND p_role <> v_user.role) THEN
        UPDATE refresh_tokens SET revoked_at = now() WHERE user_id = p_target AND revoked_at IS NULL;
    END IF;

    PERFORM audit_append('user', p_actor::text, 'user.updated', '{}'::jsonb,
        jsonb_build_object('userId', p_target, 'fields', to_jsonb(v_fields))
        || CASE WHEN p_role IS NOT NULL THEN jsonb_build_object('role', p_role) ELSE '{}'::jsonb END
        || CASE WHEN p_is_active IS NOT NULL THEN jsonb_build_object('active', p_is_active) ELSE '{}'::jsonb END);
END;
$$;
REVOKE ALL ON FUNCTION dashboard_user_update(uuid, uuid, text, text, user_role, boolean, text, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dashboard_user_update(uuid, uuid, text, text, user_role, boolean, text, boolean) TO sug_api;

-- Soft delete: accounts stay referenced by applications, keys, policies and the audit chain.
CREATE OR REPLACE FUNCTION dashboard_user_delete(p_actor uuid, p_target uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_user users%ROWTYPE;
BEGIN
    PERFORM dashboard_assert_admin(p_actor);
    IF p_actor = p_target THEN
        RAISE EXCEPTION 'administrators cannot delete their own account' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO v_user FROM users WHERE id = p_target AND deleted_at IS NULL FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'user not found' USING ERRCODE = 'P0002';
    END IF;
    IF v_user.role = 'admin' AND v_user.is_active THEN
        PERFORM 1 FROM users WHERE role = 'admin' AND is_active AND deleted_at IS NULL FOR UPDATE;
        IF NOT EXISTS (SELECT 1 FROM users WHERE role = 'admin' AND is_active AND deleted_at IS NULL AND id <> p_target) THEN
            RAISE EXCEPTION 'at least one active administrator must remain' USING ERRCODE = '23514';
        END IF;
    END IF;
    UPDATE users SET is_active = false, deleted_at = now() WHERE id = p_target;
    UPDATE refresh_tokens SET revoked_at = now() WHERE user_id = p_target AND revoked_at IS NULL;
    PERFORM audit_append('user', p_actor::text, 'user.deleted', '{}'::jsonb,
        jsonb_build_object('userId', p_target, 'email', v_user.email));
END;
$$;
REVOKE ALL ON FUNCTION dashboard_user_delete(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dashboard_user_delete(uuid, uuid) TO sug_api;

-- 8. Settings screen shows when the schema was first deployed.
DO $$ BEGIN
  IF to_regclass('public.pgmigrations') IS NOT NULL THEN
    EXECUTE 'GRANT SELECT ON pgmigrations TO sug_api';
  END IF;
END $$;

-- 9. citext operators: migration 009 revokes EXECUTE on all public-schema functions from PUBLIC,
--    which also strips the citext comparison functions used by users.email / users.username.
--    Grant them back to the application roles only (no-op where already granted).
DO $$
DECLARE r record;
BEGIN
  FOR r IN
    SELECT p.oid::regprocedure AS fn
      FROM pg_proc p
      JOIN pg_depend d ON d.objid = p.oid AND d.deptype = 'e'
      JOIN pg_extension e ON e.oid = d.refobjid AND e.extname = 'citext'
  LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO sug_api, sug_auditor, sug_admin', r.fn);
  END LOOP;
END $$;

-- Down Migration
DROP FUNCTION IF EXISTS dashboard_user_delete(uuid, uuid);
DROP FUNCTION IF EXISTS dashboard_user_update(uuid, uuid, text, text, user_role, boolean, text, boolean);
DROP FUNCTION IF EXISTS dashboard_user_create(uuid, text, text, user_role, text, text);
DROP FUNCTION IF EXISTS dashboard_assert_admin(uuid);
REVOKE EXECUTE ON FUNCTION sd_record_human_review(uuid, decision_type, text, severity_level, confidence_level,
    smallint, text, text, text, text, jsonb, text, text) FROM sug_api;
DROP FUNCTION IF EXISTS sd_record_human_review(uuid, decision_type, text, severity_level, confidence_level,
    smallint, text, text, text, text, jsonb, text, text);
DROP TABLE IF EXISTS integrity_checks;
DROP TABLE IF EXISTS system_events;
DROP TABLE IF EXISTS health_samples;
REVOKE SELECT ON scan_jobs FROM sug_promoter;
REVOKE UPDATE (bucket, object_key, storage_version_id, etag, size_bytes, sha256_plain, sha256_cipher)
    ON cloud_objects FROM sug_promoter;
DROP TABLE IF EXISTS service_heartbeats;
DROP TABLE IF EXISTS system_settings;
DROP TABLE IF EXISTS reports;
DROP INDEX IF EXISTS users_username_uidx;
ALTER TABLE users DROP COLUMN IF EXISTS deleted_at;
ALTER TABLE users DROP COLUMN IF EXISTS username;
ALTER TABLE users DROP COLUMN IF EXISTS display_name;
