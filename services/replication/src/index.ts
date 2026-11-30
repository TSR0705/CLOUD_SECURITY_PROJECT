/**
 * @sug/service-replication
 * Cross-cloud write-once ciphertext replication service (P27): AWS S3 clean -> GCS replica,
 * authenticated to Google Cloud with Workload Identity Federation from the AWS role.
 */

export const Service_ReplicationPackageName = '@sug/service-replication' as const;

export interface Service_ReplicationInfo {
  name: typeof Service_ReplicationPackageName;
  version: string;
}

export const Service_ReplicationInfo: Service_ReplicationInfo = {
  name: Service_ReplicationPackageName,
  version: '0.2.0',
};

export {
  ReplicationService,
  replicationBackoffMs,
  type ClaimedReplicationJob,
  type ReplicationOutcome,
  type ReplicationServiceOptions,
  type ReplicationLogger,
} from './replicator.js';
export {
  createAwsFederatedAuthClient,
  validateWifConfig,
  wifAudience,
  wifConfigFromEnv,
  type WifConfig,
} from './gcp-auth.js';
