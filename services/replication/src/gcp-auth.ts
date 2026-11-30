/**
 * AWS -> Google Cloud Workload Identity Federation for the replication worker (DEC-015).
 *
 * No Google key file exists anywhere. The worker's AWS identity (the sug-replicator role, assumed
 * through the AWS SDK default credential chain - profile with role_arn locally, task/instance role
 * in AWS) signs an sts:GetCallerIdentity request; Google STS verifies that signed request against
 * the workload identity pool provider (which only accepts the sug-replicator role through its
 * attribute condition) and returns a short-lived federated token, which is exchanged for a
 * one-hour access token of the sug-replicator service account. Every token is short-lived and
 * refreshed automatically; the AWS credentials are re-read from the chain on each exchange, so
 * rotated or refreshed role sessions are picked up.
 */
import { AwsClient, type AwsSecurityCredentials } from 'google-auth-library';
import { defaultProvider } from '@aws-sdk/credential-provider-node';
import type { AwsCredentialIdentityProvider } from '@aws-sdk/types';

export interface WifConfig {
  /** Google project NUMBER that owns the workload identity pool. */
  projectNumber: string;
  poolId: string;
  providerId: string;
  /** Service account to impersonate, e.g. sug-replicator@<project>.iam.gserviceaccount.com */
  serviceAccountEmail: string;
  awsRegion: string;
  /** Optional token lifetime for the impersonated service account (default 3600 s). */
  tokenLifetimeSeconds?: number | undefined;
  /** Override for tests; defaults to the AWS SDK default provider chain. */
  awsCredentials?: AwsCredentialIdentityProvider | undefined;
}

const NUMERIC = /^[0-9]{6,20}$/;
const ID = /^[a-z][a-z0-9-]{2,31}$/;
const SA = /^[a-z][a-z0-9-]{4,28}[a-z0-9]@[a-z0-9-]+\.iam\.gserviceaccount\.com$/;

export function wifAudience(c: Pick<WifConfig, 'projectNumber' | 'poolId' | 'providerId'>): string {
  return `//iam.googleapis.com/projects/${c.projectNumber}/locations/global/workloadIdentityPools/${c.poolId}/providers/${c.providerId}`;
}

export function validateWifConfig(c: WifConfig): void {
  if (!NUMERIC.test(c.projectNumber))
    throw new Error('GCP_PROJECT_NUMBER must be the numeric project number');
  if (!ID.test(c.poolId)) throw new Error('GCP_WIF_POOL_ID is not a valid pool id');
  if (!ID.test(c.providerId)) throw new Error('GCP_WIF_PROVIDER_ID is not a valid provider id');
  if (!SA.test(c.serviceAccountEmail))
    throw new Error('GCP_SERVICE_ACCOUNT is not a service account e-mail');
  if (!/^[a-z]{2}-[a-z]+-[0-9]$/.test(c.awsRegion)) throw new Error('AWS region is not valid');
}

/** Builds the google-auth-library client; pass it to new Storage({ authClient }). */
export function createAwsFederatedAuthClient(c: WifConfig): AwsClient {
  validateWifConfig(c);
  const chain = c.awsCredentials ?? defaultProvider();
  return new AwsClient({
    type: 'external_account',
    audience: wifAudience(c),
    subject_token_type: 'urn:ietf:params:aws:token-type:aws4_request',
    token_url: 'https://sts.googleapis.com/v1/token',
    service_account_impersonation_url: `https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/${c.serviceAccountEmail}:generateAccessToken`,
    service_account_impersonation: { token_lifetime_seconds: c.tokenLifetimeSeconds ?? 3600 },
    aws_security_credentials_supplier: {
      getAwsRegion: async () => c.awsRegion,
      getAwsSecurityCredentials: async (): Promise<AwsSecurityCredentials> => {
        const id = await chain();
        return {
          accessKeyId: id.accessKeyId,
          secretAccessKey: id.secretAccessKey,
          ...(id.sessionToken ? { token: id.sessionToken } : {}),
        };
      },
    },
  });
}

/** Reads the WIF settings from the environment (see docs/track4 and infrastructure/gcp outputs). */
export function wifConfigFromEnv(env: Record<string, string | undefined> = process.env): WifConfig {
  return {
    projectNumber: env.GCP_PROJECT_NUMBER ?? '',
    poolId: env.GCP_WIF_POOL_ID ?? 'sug-aws-pool',
    providerId: env.GCP_WIF_PROVIDER_ID ?? 'sug-aws',
    serviceAccountEmail: env.GCP_SERVICE_ACCOUNT ?? '',
    awsRegion: env.AWS_REGION ?? env.AWS_DEFAULT_REGION ?? '',
  };
}
