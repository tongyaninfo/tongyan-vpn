import { useIntl } from '@umijs/max';
import { App, Button, Checkbox, InputNumber, Select, Space } from 'antd';
import { useEffect, useState } from 'react';
import { ErrorBox, Pending, useText } from '@/components/common';
import { ApiError, timestamp } from '@/services/vpn/api';
import {
  type BackupFrequency,
  type BackupSchedule,
  getBackupSchedule,
  saveBackupSchedule,
} from '@/services/vpn/backups';

export default function BackupSchedulePanel({
  reload,
  refresh,
  busy,
  setBusy,
}: {
  reload: number;
  refresh: () => void;
  busy: boolean;
  setBusy: (busy: boolean) => void;
}) {
  const t = useText();
  const { locale } = useIntl();
  const { message } = App.useApp();
  const [draft, setDraft] = useState<BackupSchedule | null>(null);
  const [error, setError] = useState<unknown>(null);
  const conflict = error instanceof ApiError && error.status === 409;

  useEffect(() => {
    void reload;
    const controller = new AbortController();
    setError(null);
    setDraft(null);
    getBackupSchedule(controller.signal)
      .then((value) => {
        if (!controller.signal.aborted) setDraft(value);
      })
      .catch((reason) => {
        if (!controller.signal.aborted) setError(reason);
      });
    return () => controller.abort();
  }, [reload]);

  async function save() {
    if (!draft || busy || conflict) return;
    setBusy(true);
    setError(null);
    try {
      setDraft(await saveBackupSchedule(draft));
      void message.success(t('settingsSaved'));
    } catch (reason) {
      setError(reason);
    } finally {
      setBusy(false);
    }
  }

  const weekdays = new Intl.DateTimeFormat(locale, {
    weekday: 'long',
    timeZone: 'UTC',
  });
  const frequencies = {
    once: 'backupOnce',
    daily: 'backupDaily',
    weekly: 'backupWeekly',
    monthly: 'backupMonthly',
  } as const;
  return (
    <section className="panel backup-panel">
      <h2>{t('backupSchedule')}</h2>
      {error != null && (
        <ErrorBox error={error} retry={busy ? undefined : refresh} />
      )}
      {!draft && !error && <Pending />}
      {draft && (
        <form
          onSubmit={(event) => {
            event.preventDefault();
            void save();
          }}
        >
          <fieldset disabled={busy || conflict} className="backup-fieldset">
            <Checkbox
              checked={draft.enabled}
              onChange={(event) =>
                setDraft({ ...draft, enabled: event.target.checked })
              }
            >
              {t('backupEnabled')}
            </Checkbox>
            <div className="backup-fields">
              <label htmlFor="backup-frequency">
                <span>{t('backupFrequency')}</span>
                <Select
                  id="backup-frequency"
                  aria-label={t('backupFrequency')}
                  value={draft.frequency}
                  disabled={busy || conflict}
                  options={Object.entries(frequencies).map(
                    ([value, label]) => ({ value, label: t(label) }),
                  )}
                  onChange={(frequency: BackupFrequency) =>
                    setDraft({ ...draft, frequency })
                  }
                />
              </label>
              {draft.frequency === 'once' && (
                <label>
                  <span>{t('backupDate')}</span>
                  <input
                    type="date"
                    required={draft.enabled}
                    value={draft.onceDate ?? ''}
                    onChange={(e) =>
                      setDraft({ ...draft, onceDate: e.target.value || null })
                    }
                  />
                </label>
              )}
              {draft.frequency === 'weekly' && (
                <label htmlFor="backup-weekday">
                  <span>{t('backupWeekday')}</span>
                  <Select
                    id="backup-weekday"
                    aria-label={t('backupWeekday')}
                    value={draft.dayOfWeek}
                    disabled={busy || conflict}
                    options={Array.from({ length: 7 }, (_, value) => ({
                      value,
                      label: weekdays.format(Date.UTC(2023, 0, 1 + value)),
                    }))}
                    onChange={(dayOfWeek) => setDraft({ ...draft, dayOfWeek })}
                  />
                </label>
              )}
              {draft.frequency === 'monthly' && (
                <label>
                  <span>{t('backupMonthday')}</span>
                  <input
                    type="number"
                    min={1}
                    max={31}
                    step={1}
                    required
                    value={draft.dayOfMonth || ''}
                    onChange={(e) =>
                      setDraft({ ...draft, dayOfMonth: Number(e.target.value) })
                    }
                  />
                </label>
              )}
              <label>
                <span>{t('backupTime')}</span>
                <input
                  type="time"
                  required
                  value={draft.time}
                  onChange={(e) => setDraft({ ...draft, time: e.target.value })}
                />
              </label>
              <label htmlFor="backup-schedule-format">
                <span>{t('backupFormat')}</span>
                <Select
                  id="backup-schedule-format"
                  aria-label={t('backupFormat')}
                  value={draft.format}
                  disabled={busy || conflict}
                  options={[
                    { value: 'json', label: 'JSON' },
                    { value: 'sqlite', label: 'SQLite' },
                  ]}
                  onChange={(format) => setDraft({ ...draft, format })}
                />
              </label>
              <label htmlFor="backup-retention">
                <span>{t('backupRetention')}</span>
                <InputNumber
                  id="backup-retention"
                  min={0}
                  max={3650}
                  precision={0}
                  value={draft.retentionDays}
                  disabled={busy || conflict}
                  onChange={(n) =>
                    setDraft({ ...draft, retentionDays: n ?? 0 })
                  }
                />
              </label>
            </div>
            <p className="hint">{t('backupRetentionHint')}</p>
            <Space wrap>
              <Button
                type="primary"
                htmlType="submit"
                disabled={busy || conflict}
                loading={busy}
              >
                {t('save')}
              </Button>
              {draft.nextRunAt && (
                <span>
                  {t('backupNext', { at: timestamp(draft.nextRunAt, locale) })}
                </span>
              )}
              {draft.lastRunAt && (
                <span>
                  {t('backupLast', { at: timestamp(draft.lastRunAt, locale) })}
                </span>
              )}
            </Space>
            {draft.lastError && (
              <p role="status">{t('backupScheduleFailed')}</p>
            )}
          </fieldset>
        </form>
      )}
    </section>
  );
}
