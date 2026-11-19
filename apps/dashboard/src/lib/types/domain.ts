/**
 * @sug/dashboard - Domain types for the operator dashboard.
 * These mirror the JSON returned by the gateway API (services/api/src/dashboard/*).
 * Every value is computed server-side from PostgreSQL / object storage; nothing here is sample data.
 */

export type ChangeString = string; // "+12.4%", "-3.0%", "0.0%" or "—" when there is no prior data

// ==========================================
// Overview
// ==========================================

export interface OverviewEvent {
  id: string;
  time: string;
  fileId: string;
  fileName: string;
  fileSize?: string | undefined;
  mimeType?: string | undefined;
  sha256?: string | undefined;
  decision: string; // ALLOW | BLOCK | QUARANTINE | ERROR | PENDING
  status: 'Clean' | 'Threat' | 'Review' | 'Pending' | 'Error';
  finding: string;
}

export interface SeriesPoint {
  label: string;
  value: number;
}

export interface OverviewData {
  kpis: {
    totalUploads: number;
    totalUploadsChange: ChangeString;
    threatsDetected: number;
    threatsDetectedChange: ChangeString;
    quarantinedFiles: number;
    quarantinedFilesChange: ChangeString;
    periodLabel: string;
  };
  scanSuccess: { rate: number; successCount: number; totalCount: number };
  uploadActivity: { months: SeriesPoint[]; total: number };
  scanTrend: Record<'Day' | 'Week' | 'Month', { scanned: SeriesPoint[]; threats: SeriesPoint[] }>;
  processingOperations: { total: number; totalLabel: string; series: SeriesPoint[] };
  recentEvents: OverviewEvent[];
}

export interface NotificationItem {
  id: string;
  title: string;
  detail: string;
  severity: string;
  at: string;
  href: string;
}

export interface DashboardProfile {
  id: string;
  email: string;
  role: 'admin' | 'analyst' | 'auditor';
  name: string;
  username: string;
  lastLoginAt: string | null;
}

export interface ApplicationOption {
  id: string;
  name: string;
  isActive: boolean;
  policyVersion: number | null;
  canUpload: boolean;
}

// ==========================================
// 1. Analytics & Reports
// ==========================================

export interface AnalyticsKpiMetrics {
  totalUploads: number;
  cleanFiles: number;
  threatsDetected: number;
  blockingRate: number;
  totalUploadsChange: ChangeString;
  cleanFilesChange: ChangeString;
  threatsDetectedChange: ChangeString;
  blockingRateChange: ChangeString;
}

export interface UploadActivityPoint {
  label: string;
  value: number;
}

export interface ThreatTypeSegment {
  label: string;
  value: number;
  count: number;
  color: string;
}

export interface RiskDistributionBar {
  label: 'Low' | 'Medium' | 'High';
  percentage: number;
  count: number;
  color: string;
}

export interface AnalyticsSummaryData {
  range: string;
  rangeLabel: string;
  generatedAt: string;
  metrics: AnalyticsKpiMetrics;
  uploadActivity: {
    heroValue: string;
    peakValue: number;
    peakLabel: string;
    data: UploadActivityPoint[];
    yTicks: number[];
  };
  threatsByType: {
    totalThreats: string;
    centerLabel: string;
    segments: ThreatTypeSegment[];
  };
  riskDistribution: {
    decided: number;
    bars: RiskDistributionBar[];
  };
}

export type ReportType = 'Activity' | 'Security' | 'Quarantine' | 'Storage' | 'Audit';

export interface ReportItem {
  id: string;
  name: string;
  type: ReportType;
  period: string;
  generatedOn: string;
  generatedAt: string;
  status: 'Completed' | 'Generating' | 'Failed';
  createdBy: string | null;
  downloadUrl: string;
  viewUrl: string;
}

export interface ReportDetail extends ReportItem {
  contentSha256: string | null;
  content: {
    summary: Record<string, string | number>;
    columns: string[];
    rows: (string | number | null)[][];
    totalRows: number;
  };
}

export interface ReportQueryParams {
  search?: string | undefined;
  type?: string | undefined;
  page?: number | undefined;
  pageSize?: number | undefined;
}

export interface PaginatedReports {
  reports: ReportItem[];
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
}

// ==========================================
// 2. User Management
// ==========================================

export interface UserKpiMetrics {
  totalUsers: number;
  activeUsers: number;
  administrators: number;
  lockedAccounts: number;
  pendingUsers: number;
  totalUsersChange: ChangeString;
  activeUsersChange: ChangeString;
  administratorsChange: ChangeString;
  lockedAccountsChange: ChangeString;
}

/** The gateway's RBAC roles (P7): admin, analyst, auditor. */
export type UserRole = 'Admin' | 'Analyst' | 'Auditor';
export type UserStatus = 'Active' | 'Pending' | 'Locked';

export interface User {
  id: string;
  initials: string;
  name: string;
  username: string;
  email: string;
  role: UserRole;
  status: UserStatus;
  lastLogin: string;
  createdAt: string;
  deactivated: boolean;
  lockedUntil: string | null;
}

export interface UserQueryParams {
  search?: string | undefined;
  role?: string | undefined;
  status?: string | undefined;
  page?: number | undefined;
  pageSize?: number | undefined;
}

export interface PaginatedUsers {
  users: User[];
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
  metrics: UserKpiMetrics;
  activityTrend: {
    heroValue: string;
    peakValue: number;
    data: { label: string; value: number }[];
    yTicks: number[];
    caption: string;
  };
  rolesDistribution: {
    centerValue: string;
    centerLabel: string;
    segments: { label: UserRole; value: number; count: number; color: string }[];
  };
  statusDistribution: {
    bars: { label: UserStatus; value: number; color: string }[];
  };
}

export interface AddUserInput {
  name: string;
  username: string;
  email: string;
  role: UserRole;
  password: string;
}

export interface UpdateUserInput {
  name?: string | undefined;
  username?: string | undefined;
  role?: UserRole | undefined;
  status?: 'Active' | 'Locked' | undefined;
  password?: string | undefined;
}

// ==========================================
// 3. Threat Detection
// ==========================================

export interface ThreatKpiMetrics {
  filesScanned: number;
  threatsDetected: number;
  yaraMatches: number;
  malwareDetected: number;
  filesScannedChange: ChangeString;
  threatsDetectedChange: ChangeString;
  yaraMatchesChange: ChangeString;
  malwareDetectedChange: ChangeString;
}

export interface EngineResultChip {
  engine: 'ClamAV' | 'YARA-X' | 'Archive';
  status: 'pass' | 'fail' | 'warn' | 'none';
  label: string;
  outcome?: string | undefined;
}

export type RiskLevel = 'Low' | 'Medium' | 'High';
export type ScanDecision = 'ALLOW' | 'BLOCK' | 'QUARANTINE' | 'ERROR' | 'PENDING';

export interface ScanResultRecord {
  id: string;
  fileId: string;
  time: string;
  timestamp: string;
  fileName: string;
  scannerResults: EngineResultChip[];
  overallFinding: string;
  riskLevel: RiskLevel | null;
  decision: ScanDecision;
  scanStatus: string;
  sha256: string;
}

export interface ThreatMetricsData {
  timeframe: string;
  metrics: ThreatKpiMetrics;
  detectionRate: {
    ratePercent: number;
    ratioLabel: string;
    floatingPill: string;
  };
  sevenDayResults: {
    bars: { label: string; value: number }[];
    peakIndex: number;
    peakLabel: string;
  };
  threatTrend: {
    timeframe: string;
    filesScanned: { label: string; value: number }[];
    threatsDetected: { label: string; value: number }[];
    peakLabel: string;
  };
}

export interface ScanResultQueryParams {
  search?: string | undefined;
  riskLevel?: string | undefined;
  decision?: string | undefined;
  timeframe?: string | undefined;
  page?: number | undefined;
  pageSize?: number | undefined;
}

export interface PaginatedScanResults {
  results: ScanResultRecord[];
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
}

export interface RescannableFile {
  id: string;
  fileId: string;
  fileName: string;
  status: string;
  lastScan: string | null;
  uploaded: string;
}

export interface FileInspection {
  id: string;
  fileId: string;
  fileName: string;
  status: string;
  application: { id: string; name: string };
  uploadedAt: string;
  declaredMime: string;
  sizeBytes: number;
  policyVersion: number | null;
  identity: {
    bucket: string;
    objectKey: string;
    storageVersionId: string;
    sha256: string;
    sizeBytes: number;
  };
  scanJobs: {
    id: string;
    status: string;
    attempts: number;
    createdAt: string;
    finishedAt: string | null;
    lastError: string | null;
  }[];
  findings: {
    checkId: string;
    engine: string;
    engineVersion: string | null;
    signatureVersion: string | null;
    outcome: string;
    reasonCode: string | null;
    severity: string;
    confidence: string;
    evidence: unknown;
    durationMs: number | null;
    scannedAt: string;
    boundToCurrentVersion: boolean;
  }[];
  decisions: {
    id: string;
    decision: string;
    rule: string | null;
    primaryReason: string;
    riskScore: number;
    severity: string;
    decidedBy: string;
    decidedAt: string;
    supersedesId: string | null;
    superseded: boolean;
  }[];
  effectiveDecision: {
    id: string;
    decision: string;
    riskScore: number;
    primaryReason: string;
    riskLevel: RiskLevel;
  } | null;
  overallFinding: string;
  trustedObject: {
    bucket: string;
    storageVersionId: string;
    encryption: string | null;
    promotedAt: string;
  } | null;
}

// ==========================================
// 4. Trusted Storage
// ==========================================

export interface StorageKpiMetrics {
  trustedFiles: number;
  storageUsedBytes: number;
  storageUsedGb: number;
  storageUsedLabel: string;
  storageUsedPercent: number;
  totalVersions: number;
  integrityVerifiedCount: number;
  integrityFailedCount: number;
  integrityCheckedCount: number;
  integrityVerifiedPercent: number;
  trustedFilesChange: ChangeString;
  totalVersionsChange: ChangeString;
}

export interface TrustedFileRecord {
  id: string;
  fileId: string;
  fileName: string;
  fileType: 'pdf' | 'doc' | 'png' | 'xlsx' | 'zip' | 'other';
  extension: string;
  sizeBytes: number;
  formattedSize: string;
  storedBytes: number;
  versions: string;
  versionCount: number;
  encryption: string;
  sha256: string;
  sha256Short: string;
  integrityVerified: boolean | null;
  integrityCheckedAt: string | null;
  uploadedTime: string;
  promotedAt: string;
  cleanStorageVersionId: string;
  quarantineStorageVersionId: string;
}

export interface StorageMetricsData {
  metrics: StorageKpiMetrics;
  usageGauge: {
    usedBytes: number;
    quotaBytes: number;
    usedGb: number;
    capacityGb: number;
    usedLabel: string;
    capacityLabel: string;
    availableLabel: string;
    usedPercent: number;
    pillText: string;
    availableGb: number;
  };
  uploadTrend: {
    bars: { label: string; value: number }[];
    peakIndex: number;
    peakLabel: string;
  };
  fileTypeDistribution: {
    totalFiles: string;
    centerLabel: string;
    segments: { label: string; value: number; count: number; color: string }[];
  };
}

export interface TrustedFilesQueryParams {
  search?: string | undefined;
  fileType?: string | undefined;
  timeframe?: string | undefined;
  page?: number | undefined;
  pageSize?: number | undefined;
}

export interface PaginatedTrustedFiles {
  files: TrustedFileRecord[];
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
}

export interface IntegrityResult {
  fileId: string;
  verified: boolean;
  matched: boolean;
  reason: string;
  sha256: string;
  checkedAt: string;
}

// ==========================================
// 5. System Audit Log
// ==========================================

export interface AuditKpiMetrics {
  totalEvents: number;
  userActivities: number;
  securityEvents: number;
  failedOperations: number;
  totalEventsChange: ChangeString;
  userActivitiesChange: ChangeString;
  securityEventsChange: ChangeString;
  failedOperationsChange: ChangeString;
}

export type AuditSeverity = 'Info' | 'Warning' | 'Critical';

export interface AuditLogEntry {
  id: string;
  seq: number;
  time: string;
  timestamp: string;
  user: string;
  actorType: string;
  event: string;
  action: string;
  category: string;
  resource: string;
  details: string;
  severity: AuditSeverity;
  eventHash: string;
  prevHash: string;
  rawDetails: Record<string, unknown>;
}

export interface AuditMetricsData {
  range: string;
  metrics: AuditKpiMetrics;
  activityTrend: {
    heroValue: string;
    peakValue: number;
    peakLabel: string;
    data: { label: string; value: number }[];
    yTicks: number[];
  };
  categoriesDistribution: {
    centerValue: string;
    centerLabel: string;
    segments: { label: string; value: number; count: number; color: string }[];
  };
  severityDistribution: {
    bars: { label: AuditSeverity; percentage: string; value: number; color: string }[];
  };
  chain: {
    headSeq: number;
    headHash: string | null;
    lastCheckpointSeq: number | null;
    lastCheckpointAt: string | null;
  };
}

export interface AuditLogQueryParams {
  search?: string | undefined;
  severity?: string | undefined;
  category?: string | undefined;
  range?: string | undefined;
  page?: number | undefined;
  pageSize?: number | undefined;
}

export interface PaginatedAuditLogs {
  logs: AuditLogEntry[];
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
}

/** Shape returned by GET /api/v1/audit/verify (P21). */
export interface AuditVerifyResult {
  status: 'VALID' | 'INVALID' | string;
  valid: boolean;
  totalEvents?: number | string | undefined;
  fromSeq?: string | undefined;
  toSeq?: string | undefined;
  failedSeq?: string | undefined;
  error?: string | undefined;
  failureCategory?: string | undefined;
  checkpoint?: Record<string, unknown> | null | undefined;
  [key: string]: unknown;
}

// ==========================================
// 6 & 7. Quarantine
// ==========================================

export interface QuarantineOperationalMetrics {
  metrics: {
    quarantinedFiles: number;
    highRisk: number;
    underAnalysis: number;
    eligibleForRelease: number;
    quarantinedChange: ChangeString;
    highRiskChange: ChangeString;
    underAnalysisChange: ChangeString;
    eligibleForReleaseChange: ChangeString;
  };
  trend: {
    heroValue: string;
    peakValue: number;
    peakLabel: string;
    data: { label: string; value: number }[];
    yTicks: number[];
    caption: string;
  };
  riskDistribution: {
    centerValue: string;
    centerLabel: string;
    segments: { label: string; value: number; count: number; color: string }[];
  };
  actionsBreakdown: {
    period: string;
    bars: { label: string; value: number; color: string }[];
  };
}

/** One row of the quarantine tables (both views share the server shape). */
export interface QuarantineFile {
  id: string;
  fileId: string;
  time: string;
  timestamp: string;
  uploaded: string;
  fileName: string;
  size: string;
  sizeBytes: number;
  scanStatus: string;
  threatType: string;
  threatFinding: string;
  riskLevel: 'High' | 'Medium' | 'Low' | '—';
  status: string;
  managementStatus: string;
  fileStatus: string;
  decision: string | null;
  decisionId: string | null;
  riskScore: number | null;
  eligibleForRelease: boolean;
  releaseReason: string;
}

export type QuarantineOperationalFile = QuarantineFile;
export type QuarantineManagementFile = QuarantineFile;

export interface QuarantineManagementMetrics {
  metrics: {
    quarantinedFiles: number;
    pendingScan: number;
    awaitingReview: number;
    blockedInQuarantine: number;
    quarantinedChange: ChangeString;
    pendingScanChange: ChangeString;
    awaitingReviewChange: ChangeString;
    blockedChange: ChangeString;
  };
}

export interface QuarantineQueryParams {
  search?: string | undefined;
  riskLevel?: string | undefined;
  status?: string | undefined;
  scanStatus?: string | undefined;
  fileType?: string | undefined;
  dateRange?: string | undefined;
  page?: number | undefined;
  pageSize?: number | undefined;
}

export type QuarantineManagementQueryParams = QuarantineQueryParams;

export interface PaginatedQuarantineFiles<T = QuarantineFile> {
  files: T[];
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
}

export interface ReviewResult {
  id: string;
  decision: string;
  primaryReason: string;
  [key: string]: unknown;
}

// ==========================================
// 8. Settings & Configuration
// ==========================================

export interface SystemConfigurationToggles {
  allowFileUploads: boolean;
  quarantineSuspiciousFiles: boolean;
  requireFileScan: boolean;
  enableEmailNotifications: boolean;
}

export interface UploadLimitsConfig {
  maxFileSizeBytes: number;
  maxFileSizeLabel: string;
  maxFileSizeOptions: { bytes: number; label: string }[];
  gatewayCeilingBytes: number;
  allowedFileTypes: string[];
  otherAllowedExtensions: string[];
  fileTypeCatalog: string[];
}

export interface ScanningPolicyConfig {
  scanMode: string;
  scanModeOptions: string[];
  actionOnThreat: 'Quarantine' | 'Block Immediately';
  actionOnThreatOptions: string[];
  malwareAction: string;
  requiredChecks: string[];
}

export interface IntegrationServiceStatus {
  id: string;
  name: string;
  description: string;
  status: 'Connected' | 'Not Configured' | 'Error';
  detail: string;
}

export interface DataRetentionConfig {
  retainScanLogsDays: number;
  retainQuarantinedFilesDays: number | null;
  scanLogOptions: number[];
  quarantineOptions: number[];
  note: string;
}

export interface SystemInformation {
  name: string;
  tagline: string;
  version: string;
  environment: string;
  deployedOn: string;
  lastUpdated: string;
  policyScope: {
    applicationId: string;
    applicationName: string;
    policyId: string | null;
    policyVersion: number | null;
    policySha256: string | null;
  } | null;
}

export interface SystemSettings {
  systemInfo: SystemInformation;
  applications: { id: string; name: string; hasPolicy: boolean; isActive: boolean }[];
  configuration: SystemConfigurationToggles;
  capabilities: {
    requireFileScanLocked: boolean;
    requireFileScanReason: string;
    emailNotificationsAvailable: boolean;
    emailNotificationsReason: string;
    policyEditable: boolean;
  };
  uploadLimits: UploadLimitsConfig;
  scanningPolicy: ScanningPolicyConfig;
  integrations: IntegrationServiceStatus[];
  retention: DataRetentionConfig;
  storage: {
    quotaBytes: number;
    quotaLabel: string;
    quotaOptions: { bytes: number; label: string }[];
  };
}

export interface SettingsUpdate {
  applicationId?: string | undefined;
  configuration?: Partial<SystemConfigurationToggles> | undefined;
  uploadLimits?: { maxFileSizeBytes?: number; allowedFileTypes?: string[] };
  scanningPolicy?: { scanMode?: string; actionOnThreat?: string };
  retention?: { retainScanLogsDays?: number; retainQuarantinedFilesDays?: number };
  storage?: { quotaBytes?: number };
}

export interface SaveResult {
  success: boolean;
  message: string;
  updatedAt: string;
  changed?: string[] | undefined;
  settings: SystemSettings;
}

// ==========================================
// 9. System Health & Monitoring
// ==========================================

export interface HealthKpiMetrics {
  uptimePercent: number | null;
  uptimeLabel: string;
  uptimeChange: ChangeString;
  uptimeSince: string | null;
  healthyServicesRatio: string;
  healthyServicesStatus: string;
  processingRatePerMin: number;
  processingRateLabel: string;
  processingRateChange: ChangeString;
  avgScanTimeSeconds: number | null;
  avgScanTimeLabel: string;
  avgScanTimeChange: ChangeString;
  scansLast24h: number;
}

export interface SystemLoadTimePoint {
  time: string;
  cpuPercent: number;
  memoryPercent: number;
}

export interface ServiceStatusItem {
  id: string;
  name: string;
  icon: 'api' | 'scanner' | 'quarantine' | 'analyzer' | 'database' | 'notification';
  status: 'Healthy' | 'Degraded' | 'Offline';
  detail: string;
}

export interface ResourceUsageGauges {
  cpu: { percentage: number; label: string; detail: string };
  memory: { percentage: number; label: string; detail: string };
  storage: { percentage: number; label: string; detail: string };
}

export interface SystemEventItem {
  id: string;
  time: string;
  component: string;
  event: string;
  details: string;
  severity: 'Info' | 'Warning' | 'Critical';
  status: 'Resolved' | 'Monitoring';
}

export interface HealthTelemetryData {
  sampledAt: string;
  host: string;
  metrics: HealthKpiMetrics;
  systemLoad: {
    data: SystemLoadTimePoint[];
    currentCpu: number;
    currentMemory: number;
  };
  services: ServiceStatusItem[];
  resourceUsage: ResourceUsageGauges;
  processingOverview: {
    bars: { label: string; value: number }[];
    peakValue: number;
    peakLabel: string;
    yTicks: number[];
  };
  recentEvents: SystemEventItem[];
}

export interface PaginatedSystemEvents {
  events: SystemEventItem[];
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
}

// ==========================================
// Security Policies
// ==========================================

export interface PolicySummary {
  name: string;
  description: string | null;
  maxFileSize: number;
  maxFileSizeLabel: string;
  allowedExtensions: string[];
  allowedMimeTypes: string[];
  blockedExtensions: string[];
  requiredChecks: string[];
  onSuspicious: string;
  archiveAllowed: boolean;
  scanRequired: boolean;
  quarantineDays: number | null;
}

export interface PolicyVersion {
  id: string;
  applicationId: string;
  version: number;
  sha256: string;
  createdAt: string;
  createdBy: string | null;
  isActive: boolean;
  uploadSessions: number;
  files: number;
  summary: PolicySummary;
}

export interface PolicyVersionDetail extends PolicyVersion {
  document: Record<string, unknown>;
  previousVersion: number | null;
  changes: { path: string; before: unknown; after: unknown }[];
}

export interface PoliciesOverview {
  metrics: {
    applications: number;
    withActivePolicy: number;
    totalVersions: number;
    changesLast30Days: number;
    lastChange: string | null;
  };
  applications: {
    id: string;
    name: string;
    isActive: boolean;
    versions: number;
    lastChange: string | null;
    activePolicy: PolicyVersion | null;
  }[];
}

export interface PolicyChangeResult {
  id: string;
  version: number;
  previousVersion: number;
  restoredFrom?: number | undefined;
  sha256: string;
}
