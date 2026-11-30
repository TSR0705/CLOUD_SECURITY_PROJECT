-- Up Migration
-- Phase P27: cross-cloud replication worker (AWS S3 clean -> GCS replica).
--   * the replication worker reports liveness like the other workers
--   * the replicator may read the job queue index it claims from (already SELECT/UPDATE)
--   * index for claiming due jobs and for re-claiming expired leases
-- No existing grant is widened: sug_replicator still cannot read or write files, decisions,
-- quarantine metadata or the KEK, and may INSERT cloud_objects only with zone = 'replica' (RLS).

ALTER TABLE service_heartbeats DROP CONSTRAINT IF EXISTS service_heartbeats_service_check;
ALTER TABLE service_heartbeats
    ADD CONSTRAINT service_heartbeats_service_check
    CHECK (service IN ('scanner', 'decision', 'promotion', 'replication'));
GRANT SELECT, INSERT, UPDATE ON service_heartbeats TO sug_replicator;

CREATE INDEX IF NOT EXISTS replication_jobs_claim_idx
    ON replication_jobs (status, run_after, created_at);

-- Down Migration
DROP INDEX IF EXISTS replication_jobs_claim_idx;
REVOKE SELECT, INSERT, UPDATE ON service_heartbeats FROM sug_replicator;
DELETE FROM service_heartbeats WHERE service = 'replication';
ALTER TABLE service_heartbeats DROP CONSTRAINT IF EXISTS service_heartbeats_service_check;
ALTER TABLE service_heartbeats
    ADD CONSTRAINT service_heartbeats_service_check
    CHECK (service IN ('scanner', 'decision', 'promotion'));
