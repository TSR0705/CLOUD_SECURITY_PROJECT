/**
 * @sug/dashboard - Security Policies console (versioned, hash-pinned policy documents).
 */
import { apiClient } from './client';
import type {
  PoliciesOverview,
  PolicyChangeResult,
  PolicyVersion,
  PolicyVersionDetail,
} from '../types/domain';

export class PoliciesService {
  getOverview(): Promise<PoliciesOverview> {
    return apiClient.get<PoliciesOverview>('/api/v1/dashboard/policies');
  }

  getVersions(
    applicationId: string,
  ): Promise<{ applicationId: string; applicationName: string; versions: PolicyVersion[] }> {
    return apiClient.get(
      `/api/v1/dashboard/policies/applications/${encodeURIComponent(applicationId)}`,
    );
  }

  getVersion(policyId: string): Promise<PolicyVersionDetail> {
    return apiClient.get<PolicyVersionDetail>(
      `/api/v1/dashboard/policies/${encodeURIComponent(policyId)}`,
    );
  }

  saveDocument(
    applicationId: string,
    document: Record<string, unknown>,
  ): Promise<PolicyChangeResult> {
    return apiClient.put<PolicyChangeResult>(
      `/api/v1/dashboard/policies/applications/${encodeURIComponent(applicationId)}`,
      { document },
    );
  }

  restore(policyId: string): Promise<PolicyChangeResult> {
    return apiClient.post<PolicyChangeResult>(
      `/api/v1/dashboard/policies/${encodeURIComponent(policyId)}/restore`,
    );
  }
}

export const policiesService = new PoliciesService();
