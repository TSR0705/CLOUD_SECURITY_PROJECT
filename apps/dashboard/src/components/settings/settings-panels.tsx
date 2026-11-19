'use client';

/**
 * Settings panels (reference layout). Values come from GET /api/v1/settings; edits are held in a
 * draft by SettingsView and only applied when the API accepts them. Features this build does not
 * implement are shown as unavailable instead of as working switches.
 */
import React, { useState } from 'react';
import { Shield, X, Plus, Info, Lock } from 'lucide-react';
import { Card, CardHeader, CardTitle, CardContent } from '../ui/card';
import { ChartMenu } from '../ui/chart-menu';
import { cn } from '../../lib/utils';
import { formatBytes } from '../../lib/files/file-utils';
import type { SystemSettings } from '../../lib/types/domain';

export interface SettingsDraft {
  applicationId?: string | undefined;
  allowFileUploads: boolean;
  quarantineSuspiciousFiles: boolean;
  maxFileSizeBytes: number;
  allowedFileTypes: string[];
  scanMode: string;
  actionOnThreat: string;
  retainScanLogsDays: number;
  retainQuarantinedFilesDays: number | null;
  quotaBytes: number;
}

export function draftFrom(s: SystemSettings): SettingsDraft {
  return {
    applicationId: s.systemInfo.policyScope?.applicationId,
    allowFileUploads: s.configuration.allowFileUploads,
    quarantineSuspiciousFiles: s.configuration.quarantineSuspiciousFiles,
    maxFileSizeBytes: s.uploadLimits.maxFileSizeBytes,
    allowedFileTypes: [...s.uploadLimits.allowedFileTypes],
    scanMode: s.scanningPolicy.scanMode,
    actionOnThreat: s.scanningPolicy.actionOnThreat,
    retainScanLogsDays: s.retention.retainScanLogsDays,
    retainQuarantinedFilesDays: s.retention.retainQuarantinedFilesDays,
    quotaBytes: s.storage.quotaBytes,
  };
}

const SELECT =
  'w-full appearance-none rounded-xl border border-[#242724] bg-[#101210] px-3 py-2 text-xs text-white outline-none focus:border-[#d2f84b] transition-colors cursor-pointer disabled:opacity-60 disabled:cursor-not-allowed';

export function Panel({
  title,
  children,
  className,
  menu,
}: {
  title: string;
  children: React.ReactNode;
  className?: string;
  menu?: React.ReactNode;
}) {
  return (
    <Card className={cn('border-[#242724] bg-[#141614] rounded-2xl p-5 flex flex-col', className)}>
      <CardHeader className="p-0 pb-4 flex flex-row items-center justify-between space-y-0">
        <CardTitle className="text-sm sm:text-base font-semibold text-white">{title}</CardTitle>
        {menu}
      </CardHeader>
      <CardContent className="p-0 space-y-4">{children}</CardContent>
    </Card>
  );
}

function Toggle({
  id,
  label,
  description,
  checked,
  onToggle,
  disabled,
  reason,
}: {
  id: string;
  label: string;
  description: string;
  checked: boolean;
  onToggle?: (v: boolean) => void;
  disabled?: boolean;
  reason?: string;
}) {
  return (
    <div className="flex items-center justify-between gap-4 py-1" title={reason}>
      <div className="min-w-0 flex-1">
        <label
          htmlFor={id}
          className="text-xs sm:text-sm font-semibold text-white block cursor-pointer select-none"
        >
          {label}
          {disabled && <Lock className="ml-1.5 inline h-3 w-3 text-neutral-500" />}
        </label>
        <p className="text-[11px] text-neutral-400 mt-0.5 leading-snug">
          {disabled && reason ? reason : description}
        </p>
      </div>
      <button
        id={id}
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={label}
        disabled={disabled}
        onClick={() => onToggle?.(!checked)}
        className={cn(
          'relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 focus:outline-none focus-visible:ring-2 focus-visible:ring-[#d2f84b] disabled:cursor-not-allowed disabled:opacity-60',
          checked ? 'bg-[#d2f84b]' : 'bg-[#242724]',
        )}
      >
        <span
          aria-hidden="true"
          className={cn(
            'pointer-events-none inline-block h-5 w-5 rounded-full bg-white shadow-md transform transition duration-200',
            checked ? 'translate-x-5' : 'translate-x-0',
          )}
        />
      </button>
    </div>
  );
}

export function SystemInfoPanel({
  s,
  onApplicationChange,
  canEdit,
  draft,
}: {
  s: SystemSettings;
  draft: SettingsDraft;
  canEdit: boolean;
  onApplicationChange: (id: string) => void;
}) {
  const info = s.systemInfo;
  return (
    <Panel
      title="System Information"
      menu={
        <ChartMenu
          label="System Information"
          columns={['Field', 'Value']}
          rows={[
            ['Version', info.version],
            ['Environment', info.environment],
            ['Deployed On', info.deployedOn],
            ['Last Updated', info.lastUpdated],
            ['Policy SHA-256', info.policyScope?.policySha256 ?? ''],
          ]}
        />
      }
    >
      <div className="flex items-center gap-4">
        <div className="w-14 h-14 rounded-2xl bg-[#191c19] border border-[#2e332e] flex items-center justify-center shrink-0">
          <Shield className="h-8 w-8 text-[#d2f84b] stroke-[2.2]" />
        </div>
        <div className="min-w-0 flex-1">
          <h3 className="text-base sm:text-lg font-bold text-white tracking-tight truncate">
            {info.name}
          </h3>
          <p className="text-xs text-neutral-400 mt-0.5 truncate">{info.tagline}</p>
          <span className="mt-1.5 inline-block rounded-full bg-[#d2f84b] px-2.5 py-0.5 font-mono text-[11px] font-bold text-[#0b0c0b]">
            {info.version}
          </span>
        </div>
      </div>
      <div className="space-y-2.5 pt-3 border-t border-[#1e231e] text-xs">
        <Row k="Environment" v={info.environment} />
        <Row k="Deployed On" v={info.deployedOn} mono />
        <Row k="Last Updated" v={info.lastUpdated} mono />
        <div className="flex items-center justify-between gap-3 py-0.5">
          <span className="text-neutral-400">Policy scope</span>
          {s.applications.length > 1 ? (
            <select
              aria-label="Application whose policy is edited"
              value={draft.applicationId ?? ''}
              disabled={!canEdit}
              onChange={(e) => onApplicationChange(e.target.value)}
              className="max-w-[60%] rounded-lg border border-[#242724] bg-[#101210] px-2 py-1 text-xs text-white"
            >
              {s.applications.map((a) => (
                <option key={a.id} value={a.id} disabled={!a.hasPolicy}>
                  {a.name}
                </option>
              ))}
            </select>
          ) : (
            <span className="text-neutral-200">
              {info.policyScope?.applicationName ?? 'No application'}
            </span>
          )}
        </div>
        <Row
          k="Active policy"
          v={info.policyScope?.policyVersion ? `v${info.policyScope.policyVersion}` : '—'}
          mono
        />
      </div>
    </Panel>
  );
}

function Row({ k, v, mono }: { k: string; v: string; mono?: boolean }) {
  return (
    <div className="flex items-center justify-between py-0.5 gap-3">
      <span className="text-neutral-400">{k}</span>
      <span className={cn('text-neutral-200 text-right', mono && 'font-mono')}>{v}</span>
    </div>
  );
}

export function SystemConfigPanel({
  s,
  draft,
  set,
  canEdit,
}: {
  s: SystemSettings;
  draft: SettingsDraft;
  set: (p: Partial<SettingsDraft>) => void;
  canEdit: boolean;
}) {
  return (
    <Panel title="System Configuration">
      <Toggle
        id="toggle-allow-uploads"
        label="Allow File Uploads"
        description="Enable or disable file uploads through the gateway (new upload sessions are refused when off)"
        checked={draft.allowFileUploads}
        disabled={!canEdit}
        onToggle={(v) => set({ allowFileUploads: v })}
      />
      <Toggle
        id="toggle-quarantine-suspicious"
        label="Quarantine Suspicious Files"
        description="Suspicious (medium) findings are held for review; when off they are blocked"
        checked={draft.quarantineSuspiciousFiles}
        disabled={!canEdit || !s.capabilities.policyEditable}
        onToggle={(v) =>
          set({
            quarantineSuspiciousFiles: v,
            actionOnThreat: v ? 'Quarantine' : 'Block Immediately',
          })
        }
      />
      <Toggle
        id="toggle-require-file-scan"
        label="Require File Scan (All Uploads)"
        description="Scan every uploaded file for threats and policy violations"
        checked
        disabled
        reason={s.capabilities.requireFileScanReason}
      />
      <Toggle
        id="toggle-email"
        label="Enable Email Notifications"
        description="Send alerts for critical events and scan results"
        checked={false}
        disabled
        reason={s.capabilities.emailNotificationsReason}
      />
    </Panel>
  );
}

export function UploadLimitsPanel({
  s,
  draft,
  set,
  canEdit,
}: {
  s: SystemSettings;
  draft: SettingsDraft;
  set: (p: Partial<SettingsDraft>) => void;
  canEdit: boolean;
}) {
  const [adding, setAdding] = useState(false);
  const available = s.uploadLimits.fileTypeCatalog.filter(
    (t) => !draft.allowedFileTypes.includes(t),
  );
  const editable = canEdit && s.capabilities.policyEditable;
  return (
    <Panel title="Upload Limits">
      <div className="grid grid-cols-1 sm:grid-cols-[1fr_2fr] gap-4">
        <div>
          <label
            htmlFor="select-max-file-size"
            className="text-xs text-neutral-400 font-medium mb-1.5 block"
          >
            Max File Size
          </label>
          <select
            id="select-max-file-size"
            className={cn(SELECT, 'font-mono font-bold text-[#d2f84b]')}
            value={draft.maxFileSizeBytes}
            disabled={!editable}
            onChange={(e) => set({ maxFileSizeBytes: Number(e.target.value) })}
          >
            {!s.uploadLimits.maxFileSizeOptions.some((o) => o.bytes === draft.maxFileSizeBytes) && (
              <option value={draft.maxFileSizeBytes}>{s.uploadLimits.maxFileSizeLabel}</option>
            )}
            {s.uploadLimits.maxFileSizeOptions.map((o) => (
              <option key={o.bytes} value={o.bytes} className="bg-[#141614] text-white">
                {o.label}
              </option>
            ))}
          </select>
          <p className="mt-1 text-[10px] text-neutral-500">
            Gateway ceiling {formatBytes(s.uploadLimits.gatewayCeilingBytes)}
          </p>
        </div>
        <div>
          <span className="text-xs text-neutral-400 font-medium mb-1.5 block">
            Allowed File Types
          </span>
          <div className="flex flex-wrap items-center gap-1.5 min-h-[38px] p-1 rounded-xl border border-[#242724] bg-[#101210]">
            {draft.allowedFileTypes.map((t) => (
              <span
                key={t}
                className="inline-flex items-center gap-1 rounded-lg bg-[#1a201a] border border-[#2e3d2a] px-2 py-0.5 text-xs font-mono font-bold text-[#d2f84b]"
              >
                {t}
                {editable && (
                  <button
                    type="button"
                    aria-label={`Remove ${t}`}
                    onClick={() =>
                      set({ allowedFileTypes: draft.allowedFileTypes.filter((x) => x !== t) })
                    }
                    className="text-neutral-400 hover:text-white cursor-pointer"
                  >
                    <X className="h-3 w-3" />
                  </button>
                )}
              </span>
            ))}
            {editable &&
              (adding ? (
                <select
                  autoFocus
                  aria-label="Add file type"
                  onBlur={() => setAdding(false)}
                  onChange={(e) => {
                    if (e.target.value)
                      set({ allowedFileTypes: [...draft.allowedFileTypes, e.target.value] });
                    setAdding(false);
                  }}
                  className="rounded-lg border border-[#d2f84b] bg-[#191c19] px-1 py-0.5 text-xs text-white"
                  defaultValue=""
                >
                  <option value="">Add…</option>
                  {available.map((t) => (
                    <option key={t} value={t}>
                      {t}
                    </option>
                  ))}
                </select>
              ) : (
                available.length > 0 && (
                  <button
                    type="button"
                    aria-label="Add file type"
                    onClick={() => setAdding(true)}
                    className="inline-flex h-6 w-6 items-center justify-center rounded-lg border border-[#2e332e] text-neutral-300 hover:text-white cursor-pointer"
                  >
                    <Plus className="h-3.5 w-3.5" />
                  </button>
                )
              ))}
          </div>
          {s.uploadLimits.otherAllowedExtensions.length > 0 && (
            <p className="mt-1 text-[10px] text-neutral-500">
              Also allowed by the policy: {s.uploadLimits.otherAllowedExtensions.join(', ')}
            </p>
          )}
        </div>
      </div>
    </Panel>
  );
}

export function ScanningPolicyPanel({
  s,
  draft,
  set,
  canEdit,
}: {
  s: SystemSettings;
  draft: SettingsDraft;
  set: (p: Partial<SettingsDraft>) => void;
  canEdit: boolean;
}) {
  const editable = canEdit && s.capabilities.policyEditable;
  return (
    <Panel title="Scanning Policy">
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
        <div>
          <label htmlFor="scan-mode" className="text-xs text-neutral-400 font-medium mb-1.5 block">
            Scan Mode
          </label>
          <select
            id="scan-mode"
            className={SELECT}
            value={draft.scanMode}
            disabled={!editable}
            onChange={(e) => set({ scanMode: e.target.value })}
          >
            {s.scanningPolicy.scanModeOptions.map((o) => (
              <option key={o} value={o}>
                {o}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label
            htmlFor="action-on-threat"
            className="text-xs text-neutral-400 font-medium mb-1.5 block"
          >
            Action on Suspicious
          </label>
          <select
            id="action-on-threat"
            className={SELECT}
            value={draft.actionOnThreat}
            disabled={!editable}
            onChange={(e) =>
              set({
                actionOnThreat: e.target.value,
                quarantineSuspiciousFiles: e.target.value === 'Quarantine',
              })
            }
          >
            {s.scanningPolicy.actionOnThreatOptions.map((o) => (
              <option key={o} value={o}>
                {o}
              </option>
            ))}
          </select>
        </div>
      </div>
      <p className="flex items-start gap-1.5 text-[11px] text-neutral-500">
        <Info className="mt-0.5 h-3 w-3 shrink-0" /> Malware: {s.scanningPolicy.malwareAction}.
        Required checks: {s.scanningPolicy.requiredChecks.join(', ') || '—'}
      </p>
    </Panel>
  );
}

export function IntegrationPanel({ s }: { s: SystemSettings }) {
  return (
    <Panel
      title="Integration"
      menu={
        <ChartMenu
          label="Integration"
          columns={['Integration', 'Status', 'Detail']}
          rows={s.integrations.map((i) => [i.name, i.status, i.detail])}
        />
      }
    >
      <div className="space-y-2">
        {s.integrations.map((i) => (
          <div
            key={i.id}
            className="flex items-center justify-between gap-3 rounded-xl bg-[#171917] px-3 py-2.5"
            title={i.detail}
          >
            <div className="min-w-0">
              <div className="text-xs sm:text-sm font-semibold text-white">{i.name}</div>
              <div className="text-[11px] text-neutral-400 truncate">{i.description}</div>
              <div className="text-[10px] text-neutral-500 truncate">{i.detail}</div>
            </div>
            <span
              className={cn(
                'shrink-0 rounded-md px-2 py-0.5 text-[10px] font-semibold',
                i.status === 'Connected'
                  ? 'bg-[#19331e] text-[#24c875] border border-[#24c875]/30'
                  : i.status === 'Error'
                    ? 'bg-[#331616] text-[#ef5555]'
                    : 'bg-[#242724] text-neutral-300',
              )}
            >
              {i.status}
            </span>
          </div>
        ))}
      </div>
    </Panel>
  );
}

export function RetentionPanel({
  s,
  draft,
  set,
  canEdit,
}: {
  s: SystemSettings;
  draft: SettingsDraft;
  set: (p: Partial<SettingsDraft>) => void;
  canEdit: boolean;
}) {
  return (
    <Panel title="Data Retention">
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
        <div>
          <label
            htmlFor="retain-logs"
            className="text-xs text-neutral-400 font-medium mb-1.5 block"
          >
            Retain Scan Logs For
          </label>
          <select
            id="retain-logs"
            className={SELECT}
            value={draft.retainScanLogsDays}
            disabled={!canEdit}
            onChange={(e) => set({ retainScanLogsDays: Number(e.target.value) })}
          >
            {[...new Set([...s.retention.scanLogOptions, draft.retainScanLogsDays])]
              .sort((a, b) => a - b)
              .map((d) => (
                <option key={d} value={d}>
                  {d} Days
                </option>
              ))}
          </select>
        </div>
        <div>
          <label
            htmlFor="retain-quarantine"
            className="text-xs text-neutral-400 font-medium mb-1.5 block"
          >
            Retain Quarantined Files For
          </label>
          <select
            id="retain-quarantine"
            className={SELECT}
            value={draft.retainQuarantinedFilesDays ?? ''}
            disabled={!canEdit || !s.capabilities.policyEditable}
            onChange={(e) => set({ retainQuarantinedFilesDays: Number(e.target.value) })}
          >
            {draft.retainQuarantinedFilesDays === null && <option value="">—</option>}
            {[
              ...new Set([
                ...s.retention.quarantineOptions,
                ...(draft.retainQuarantinedFilesDays ? [draft.retainQuarantinedFilesDays] : []),
              ]),
            ]
              .sort((a, b) => a - b)
              .map((d) => (
                <option key={d} value={d}>
                  {d} Days
                </option>
              ))}
          </select>
        </div>
      </div>
      <p className="flex items-start gap-1.5 rounded-xl bg-[#171917] px-3 py-2 text-[11px] text-neutral-400">
        <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" />
        {s.retention.note}
      </p>
    </Panel>
  );
}

export function StoragePanel({
  s,
  draft,
  set,
  canEdit,
}: {
  s: SystemSettings;
  draft: SettingsDraft;
  set: (p: Partial<SettingsDraft>) => void;
  canEdit: boolean;
}) {
  return (
    <Panel title="Storage Quota">
      <div>
        <label htmlFor="quota" className="text-xs text-neutral-400 font-medium mb-1.5 block">
          Trusted storage quota (used by Storage Usage and System Health)
        </label>
        <select
          id="quota"
          className={SELECT}
          value={draft.quotaBytes}
          disabled={!canEdit}
          onChange={(e) => set({ quotaBytes: Number(e.target.value) })}
        >
          {!s.storage.quotaOptions.some((o) => o.bytes === draft.quotaBytes) && (
            <option value={draft.quotaBytes}>{s.storage.quotaLabel}</option>
          )}
          {s.storage.quotaOptions.map((o) => (
            <option key={o.bytes} value={o.bytes}>
              {o.label}
            </option>
          ))}
        </select>
      </div>
      <p className="text-[11px] text-neutral-500">
        S3 buckets are unbounded; the quota is a reporting threshold, not an enforced limit. Files
        reach the clean bucket only through exact-artifact promotion (AES-256-GCM, versioned,
        write-once).
      </p>
    </Panel>
  );
}

export function SecurityPanel() {
  const rows: [string, string][] = [
    ['Password hashing', 'Argon2id (64 MB, t=3, p=4)'],
    ['Access token', 'EdDSA JWT, 15 minutes, in memory only'],
    ['Refresh token', 'HttpOnly cookie, 7 days, rotated on use, reuse detection'],
    ['Lockout', '5 failed sign-ins → locked for 15 minutes'],
    ['Roles', 'admin (all) · analyst (operate & review) · auditor (read & audit)'],
    [
      'Database roles',
      'Six least-privilege roles; the scanner cannot write decisions or clean objects',
    ],
  ];
  return (
    <Panel title="Security (enforced by the gateway)">
      <div className="space-y-2 text-xs">
        {rows.map(([k, v]) => (
          <Row key={k} k={k} v={v} />
        ))}
      </div>
      <p className="text-[11px] text-neutral-500">
        These controls are implemented in code (P7, P22) and are not runtime-configurable.
      </p>
    </Panel>
  );
}

export function NotificationsPanel({ s }: { s: SystemSettings }) {
  return (
    <Panel title="Notifications">
      <Toggle
        id="toggle-email-n"
        label="Enable Email Notifications"
        description=""
        checked={false}
        disabled
        reason={s.capabilities.emailNotificationsReason}
      />
      <p className="text-[11px] text-neutral-400">
        In-app alerts are available: the bell in the header lists every warning and critical audit
        or health event from the last 24 hours.
      </p>
    </Panel>
  );
}
