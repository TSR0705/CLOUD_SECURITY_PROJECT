\pset pager off
\echo '=== Q1. Security decisions by type (all rows in local DB) ==='
SELECT decision, count(*) AS n FROM security_decisions GROUP BY 1 ORDER BY 1;
\echo '=== Q2. Latest decisions with bound artifact identity (bucket, key, version_id, SHA-256, size) ==='
SELECT decision, primary_reason, risk_score AS risk, bound_bucket,
       left(bound_key, 28) || '...' AS bound_key,
       left(bound_storage_version_id, 18) || '...' AS version_id,
       left(encode(bound_sha256,'hex'), 20) || '...' AS sha256, bound_size AS size
FROM security_decisions ORDER BY created_at DESC LIMIT 8;
\echo '=== Q3. ClamAV / YARA-X findings that failed or were suspicious (latest 10) ==='
SELECT engine, engine_version, check_id, outcome, reason_code, severity,
       left(encode(scanned_sha256,'hex'),16) || '...' AS scanned_sha256, duration_ms
FROM scan_results
WHERE engine IN ('clamav','yara-x','yara') OR check_id ILIKE '%clam%' OR check_id ILIKE '%yara%'
ORDER BY created_at DESC LIMIT 10;
\echo '=== Q4. Findings by engine / outcome ==='
SELECT engine, outcome, count(*) AS n FROM scan_results GROUP BY 1,2 ORDER BY 1,2;
\echo '=== Q5. Clean-zone objects (encrypted, version-bound) latest 6 ==='
SELECT zone, provider, bucket, left(object_key,24) || '...' AS object_key,
       left(storage_version_id,16) || '...' AS version_id, size_bytes, enc_alg, kek_id,
       left(encode(sha256_plain,'hex'),12) || '...' AS sha256_plain,
       left(encode(sha256_cipher,'hex'),12) || '...' AS sha256_cipher
FROM cloud_objects WHERE zone = 'clean' ORDER BY created_at DESC LIMIT 6;
\echo '=== Q6. Promotion job outcomes ==='
SELECT status, coalesce(outcome,'-') AS outcome, coalesce(left(last_error,60),'-') AS last_error, count(*) AS n
FROM promotion_jobs GROUP BY 1,2,3 ORDER BY 4 DESC LIMIT 15;
\echo '=== Q7. File status distribution ==='
SELECT status, count(*) AS n FROM files GROUP BY 1 ORDER BY 1;
\echo '=== Q8. Audit hash chain tail (latest 12 events) ==='
SELECT seq, to_char(occurred_at,'YYYY-MM-DD HH24:MI:SS') AS occurred_at, actor_type, action,
       left(encode(prev_hash,'hex'),12) || '...' AS prev_hash,
       left(encode(event_hash,'hex'),12) || '...' AS event_hash
FROM audit_events ORDER BY seq DESC LIMIT 12;
\echo '=== Q9. Audit actions (top 15) ==='
SELECT action, count(*) AS n FROM audit_events GROUP BY 1 ORDER BY 2 DESC LIMIT 15;
\echo '=== Q10. Signed audit checkpoints (latest 3) ==='
SELECT last_seq, left(encode(chain_hash,'hex'),16) || '...' AS chain_hash,
       octet_length(signature) AS sig_bytes, s3_version_id IS NOT NULL AS stored_in_s3, created_at
FROM audit_checkpoints ORDER BY created_at DESC LIMIT 3;
