'use client';

import React, { useEffect, useMemo, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { toast } from 'sonner';
import { TwoToneHeader } from '../ui/two-tone-header';
import { SettingsTabs } from './settings-tabs';
import { SettingsActions } from './settings-actions';
import {
  draftFrom,
  IntegrationPanel,
  NotificationsPanel,
  RetentionPanel,
  ScanningPolicyPanel,
  SecurityPanel,
  StoragePanel,
  SystemConfigPanel,
  SystemInfoPanel,
  UploadLimitsPanel,
  type SettingsDraft,
} from './settings-panels';
import { LoadingBlock, ErrorBlock } from '../ui/state-panels';
import { settingsService } from '../../lib/api/settings-service';
import { errorMessage } from '../../lib/api/client';
import { useAuth } from '../../lib/auth/context';
import type { SettingsUpdate, SystemSettings } from '../../lib/types/domain';

function diff(base: SettingsDraft, d: SettingsDraft): SettingsUpdate {
  const u: SettingsUpdate = {};
  if (d.applicationId && d.applicationId !== base.applicationId) u.applicationId = d.applicationId;
  const conf: SettingsUpdate['configuration'] = {};
  if (d.allowFileUploads !== base.allowFileUploads) conf.allowFileUploads = d.allowFileUploads;
  if (d.quarantineSuspiciousFiles !== base.quarantineSuspiciousFiles)
    conf.quarantineSuspiciousFiles = d.quarantineSuspiciousFiles;
  if (Object.keys(conf).length) u.configuration = conf;
  const lim: NonNullable<SettingsUpdate['uploadLimits']> = {};
  if (d.maxFileSizeBytes !== base.maxFileSizeBytes) lim.maxFileSizeBytes = d.maxFileSizeBytes;
  if (
    JSON.stringify([...d.allowedFileTypes].sort()) !==
    JSON.stringify([...base.allowedFileTypes].sort())
  )
    lim.allowedFileTypes = d.allowedFileTypes;
  if (Object.keys(lim).length) u.uploadLimits = lim;
  const sp: NonNullable<SettingsUpdate['scanningPolicy']> = {};
  if (d.scanMode !== base.scanMode) sp.scanMode = d.scanMode;
  if (d.actionOnThreat !== base.actionOnThreat) sp.actionOnThreat = d.actionOnThreat;
  if (Object.keys(sp).length) u.scanningPolicy = sp;
  const ret: NonNullable<SettingsUpdate['retention']> = {};
  if (d.retainScanLogsDays !== base.retainScanLogsDays)
    ret.retainScanLogsDays = d.retainScanLogsDays;
  if (
    d.retainQuarantinedFilesDays !== null &&
    d.retainQuarantinedFilesDays !== base.retainQuarantinedFilesDays
  )
    ret.retainQuarantinedFilesDays = d.retainQuarantinedFilesDays;
  if (Object.keys(ret).length) u.retention = ret;
  if (d.quotaBytes !== base.quotaBytes) u.storage = { quotaBytes: d.quotaBytes };
  return u;
}

export function SettingsView({ defaultTab = 'general' }: { defaultTab?: string }) {
  const { user } = useAuth();
  const canEdit = user?.role === 'admin';
  const qc = useQueryClient();
  const [activeTab, setActiveTab] = useState(defaultTab);
  const [appId, setAppId] = useState<string | undefined>(undefined);
  const q = useQuery({
    queryKey: ['settings', appId],
    queryFn: () => settingsService.getSettings(appId),
  });
  const [draft, setDraft] = useState<SettingsDraft | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (q.data) setDraft(draftFrom(q.data));
  }, [q.data]);

  const base = useMemo(() => (q.data ? draftFrom(q.data) : null), [q.data]);
  const changes = useMemo(() => (base && draft ? diff(base, draft) : {}), [base, draft]);
  const isDirty = Object.keys(changes).length > 0;
  const set = (p: Partial<SettingsDraft>) => setDraft((d) => (d ? { ...d, ...p } : d));

  const apply = (s: SystemSettings) => {
    qc.setQueryData(['settings', appId], s);
    setDraft(draftFrom(s));
  };

  const save = async () => {
    if (!isDirty) return;
    if (draft && draft.allowedFileTypes.length === 0) {
      toast.error('At least one file type must stay allowed');
      return;
    }
    setSaving(true);
    try {
      const res = await settingsService.saveSettings(changes);
      apply(res.settings);
      toast.success(res.message);
      void qc.invalidateQueries({ queryKey: ['applications'] });
    } catch (err) {
      toast.error(`Not saved: ${errorMessage(err)}`);
    } finally {
      setSaving(false);
    }
  };

  const reset = async () => {
    if (
      !window.confirm(
        'Restore system settings (upload switch, storage quota, scan-log retention) to their defaults? Policy settings are versioned and stay unchanged.',
      )
    )
      return;
    try {
      const res = await settingsService.resetDefaults();
      apply(res.settings);
      toast.success(res.message);
    } catch (err) {
      toast.error(`Reset failed: ${errorMessage(err)}`);
    }
  };

  const s = q.data;
  const actions = canEdit ? (
    <SettingsActions
      onReset={() => void reset()}
      onSave={() => void save()}
      isSaving={saving}
      isDirty={isDirty}
    />
  ) : (
    <p className="pt-4 text-xs text-neutral-500">
      Read-only: only administrators can change settings.
    </p>
  );

  return (
    <div className="space-y-6" data-testid="settings-screen">
      <TwoToneHeader
        primaryTitle="Settings &"
        accentTitle="Configuration"
        subtitle="Manage system settings, security policies and integration configurations"
      />
      <SettingsTabs activeTab={activeTab} onTabChange={setActiveTab} />

      {q.isLoading || (s && !draft) ? (
        <LoadingBlock height={420} />
      ) : q.isError ? (
        <ErrorBlock error={q.error} onRetry={() => void q.refetch()} />
      ) : s && draft ? (
        <div role="tabpanel" id={`tabpanel-${activeTab}`} aria-labelledby={`tab-${activeTab}`}>
          {activeTab === 'general' && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
              <SystemInfoPanel
                s={s}
                draft={draft}
                canEdit={canEdit}
                onApplicationChange={(id) => setAppId(id)}
              />
              <SystemConfigPanel s={s} draft={draft} set={set} canEdit={canEdit} />
              <UploadLimitsPanel s={s} draft={draft} set={set} canEdit={canEdit} />
              <ScanningPolicyPanel s={s} draft={draft} set={set} canEdit={canEdit} />
              <IntegrationPanel s={s} />
              <RetentionPanel s={s} draft={draft} set={set} canEdit={canEdit} />
            </div>
          )}
          {activeTab === 'security' && <SecurityPanel />}
          {activeTab === 'scanning' && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
              <ScanningPolicyPanel s={s} draft={draft} set={set} canEdit={canEdit} />
              <SystemConfigPanel s={s} draft={draft} set={set} canEdit={canEdit} />
            </div>
          )}
          {activeTab === 'integration' && <IntegrationPanel s={s} />}
          {activeTab === 'notifications' && <NotificationsPanel s={s} />}
          {activeTab === 'storage' && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
              <StoragePanel s={s} draft={draft} set={set} canEdit={canEdit} />
              <UploadLimitsPanel s={s} draft={draft} set={set} canEdit={canEdit} />
            </div>
          )}
          {activeTab === 'retention' && (
            <RetentionPanel s={s} draft={draft} set={set} canEdit={canEdit} />
          )}
          {activeTab !== 'security' &&
            activeTab !== 'integration' &&
            activeTab !== 'notifications' &&
            actions}
        </div>
      ) : null}
    </div>
  );
}
