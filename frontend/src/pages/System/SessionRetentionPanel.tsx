import { useIntl } from '@umijs/max';
import { App, Button, Form, InputNumber, Modal } from 'antd';
import { useEffect, useState } from 'react';
import { ErrorBox, Pending, useText } from '@/components/common';
import { api, ApiError, timestamp } from '@/services/vpn/api';
import type { SessionRetention } from '@/services/vpn/sessionAudit';

export default function SessionRetentionPanel({
  reload,
  refresh,
  busy,
  setBusy,
}: {
  reload: number;
  refresh: () => void;
  busy: boolean;
  setBusy: (value: boolean) => void;
}) {
  const t = useText();
  const { locale } = useIntl();
  const { message } = App.useApp();
  const [settings, setSettings] = useState<SessionRetention | null>(null);
  const [days, setDays] = useState<number | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [confirmation, setConfirmation] = useState(false);
  const [conflict, setConflict] = useState(false);
  useEffect(() => {
    void reload;
    const controller = new AbortController();
    setSettings(null);
    setError(null);
    setConflict(false);
    api<SessionRetention>(
      '/settings/session-retention',
      'GET',
      undefined,
      controller.signal,
    )
      .then((next) => {
        if (controller.signal.aborted) return;
        setDays(next.days);
        setSettings(next);
      })
      .catch((failure) => {
        if (!controller.signal.aborted) setError(failure);
      });
    return () => controller.abort();
  }, [reload]);

  const valid =
    settings &&
    days != null &&
    Number.isInteger(days) &&
    days >= 1 &&
    days <= 3650 &&
    days !== settings.days;
  async function save(confirmed: boolean) {
    if (!valid || !settings || conflict || busy) return;
    setBusy(true);
    setError(null);
    try {
      const updated = await api<SessionRetention>(
        '/settings/session-retention',
        'PUT',
        {
          days,
          revision: settings.revision,
          confirmed,
        },
      );
      setSettings(updated);
      setDays(updated.days);
      void message.success(t('settingsSaved'));
    } catch (failure) {
      setError(failure);
      setConflict(failure instanceof ApiError && failure.status === 409);
    } finally {
      setBusy(false);
      setConfirmation(false);
    }
  }
  return (
    <>
      {error != null && (
        <ErrorBox error={error} retry={busy ? undefined : refresh} />
      )}
      {!settings && !error ? (
        <Pending />
      ) : (
        settings && (
          <Form
            layout="vertical"
            className="settings-form"
            onFinish={() => {
              if (!valid) return;
              if (days < settings.days) setConfirmation(true);
              else void save(false);
            }}
          >
            <Form.Item
              label={t('auditRetentionDays')}
              htmlFor="session-retention-days"
              extra={t('auditRetentionHint')}
            >
              <InputNumber
                id="session-retention-days"
                min={1}
                max={3650}
                precision={0}
                value={days}
                disabled={busy || conflict}
                onChange={setDays}
              />
            </Form.Item>
            <Button
              type="primary"
              htmlType="submit"
              loading={busy}
              disabled={!valid || conflict}
            >
              {t('save')}
            </Button>
          </Form>
        )
      )}
      <Modal
        open={confirmation}
        title={t('auditReduce')}
        okText={t('confirm')}
        cancelText={t('cancel')}
        okButtonProps={{ danger: true }}
        confirmLoading={busy}
        onOk={() => void save(true)}
        onCancel={() => {
          if (!busy) setConfirmation(false);
        }}
      >
        <p>
          {t('auditReduceHint', {
            days: days ?? 0,
            cutoff: timestamp(
              new Date(Date.now() - (days ?? 0) * 86400000).toISOString(),
              locale,
            ),
          })}
        </p>
      </Modal>
    </>
  );
}
