import { api, downloadFile } from './api';

export type BackupFormat = 'json' | 'sqlite';
export type BackupFrequency = 'once' | 'daily' | 'weekly' | 'monthly';
export interface BackupItem {
  id: string;
  fileName: string;
  version: number;
  format: BackupFormat;
  source: 'manual' | 'scheduled' | 'upload' | 'beforeRestore';
  createdAt: string;
  sizeBytes: number;
  sha256: string;
}
export interface BackupPreview {
  sha256: string;
  targetRevision: string;
  missingClientFiles: string[];
  userCount: number;
  groupCount: number;
  title: string;
  vpnPort: number;
  format: BackupFormat;
}
export interface BackupSchedule {
  revision: number;
  enabled: boolean;
  frequency: BackupFrequency;
  time: string;
  dayOfWeek: number;
  dayOfMonth: number;
  onceDate: string | null;
  format: BackupFormat;
  retentionDays: number;
  lastRunAt?: string | null;
  lastError?: string | null;
  nextRunAt?: string | null;
}

const path = '/settings/backups';
const itemPath = (id: string) => `${path}/${encodeURIComponent(id)}`;
export const maxBackupBytes = 64 * 1024 * 1024;
export function backupFileFormat(name: string): BackupFormat | undefined {
  if (/\.json$/i.test(name)) return 'json';
  if (/\.(?:sqlite3|sqlite|db)$/i.test(name)) return 'sqlite';
  return undefined;
}
export const listBackups = (signal?: AbortSignal) =>
  api<BackupItem[]>(path, 'GET', undefined, signal);
export const createBackup = (format: BackupFormat) =>
  api<BackupItem>(path, 'POST', { format });
export const uploadBackup = (file: File, format: BackupFormat) =>
  api<BackupItem>(`${path}/import?format=${format}`, 'POST', file);
export const previewBackup = (id: string) =>
  api<BackupPreview>(`${itemPath(id)}/preview`);
export const restoreBackup = (
  id: string,
  { sha256, targetRevision }: BackupPreview,
) =>
  api<{ listenerState: 'unchanged' | 'active' | 'pending' }>(
    `${itemPath(id)}/restore`,
    'POST',
    { sha256, targetRevision, confirmed: true },
  );
export const removeBackup = ({ id, sha256 }: BackupItem) =>
  api(`${itemPath(id)}?sha256=${encodeURIComponent(sha256)}`, 'DELETE');
export const downloadBackup = (id: string) =>
  downloadFile(`${itemPath(id)}/download`);
export const getBackupSchedule = (signal?: AbortSignal) =>
  api<BackupSchedule>(`${path}/schedule`, 'GET', undefined, signal);
export function saveBackupSchedule(schedule: BackupSchedule) {
  const {
    revision,
    enabled,
    frequency,
    time,
    dayOfWeek,
    dayOfMonth,
    onceDate,
    format,
    retentionDays,
  } = schedule;
  return api<BackupSchedule>(`${path}/schedule`, 'PUT', {
    revision,
    enabled,
    frequency,
    time,
    dayOfWeek,
    dayOfMonth,
    onceDate,
    format,
    retentionDays,
  });
}
