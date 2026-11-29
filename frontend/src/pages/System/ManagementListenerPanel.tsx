import { Alert, App, Button, Divider, Form, InputNumber } from 'antd';
import { useEffect, useState } from 'react';
import { ErrorBox, Pending, useText } from '@/components/common';
import {
  api,
  ApiError,
  type ManagementListenerStatus,
  validManagementPort,
} from '@/services/vpn/api';

const path = '/settings/management-listener';

export default function ManagementListenerPanel({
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
  const { message, modal } = App.useApp();
  const [status, setStatus] = useState<ManagementListenerStatus | null>(null);
  const [port, setPort] = useState<number | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [conflict, setConflict] = useState(false);

  useEffect(() => {
    void reload;
    const controller = new AbortController();
    setError(null);
    setConflict(false);
    setStatus(null);
    api<ManagementListenerStatus>(path, 'GET', undefined, controller.signal)
      .then((next) => {
        if (controller.signal.aborted) return;
        setStatus(next);
        setPort(next.configuredPort);
      })
      .catch((failure) => {
        if (!controller.signal.aborted) setError(failure);
      });
    return () => controller.abort();
  }, [reload]);

  const valid = validManagementPort(port);
  const canSave = status != null && valid && port !== status.configuredPort && !conflict;
  const invalidPort = port != null && !valid;
  const pending = status?.configuredPort !== status?.listeningPort;

  async function save() {
    if (!status || !canSave || port == null || busy) return;
    setBusy(true);
    try {
      const confirmed = await modal.confirm({
        title: t('managementPortConfirm', { port }),
        content: t('managementPortRestartHint'),
        okText: t('confirm'),
        cancelText: t('cancel'),
      });
      if (!confirmed) return;
      setError(null);
      const next = await api<ManagementListenerStatus>(path, 'PUT', {
        port,
        revision: status.revision,
        confirmed: true,
      });
      setStatus(next);
      setPort(next.configuredPort);
      void message.success(t('settingsSaved'));
    } catch (failure) {
      setError(failure);
      setConflict(
        failure instanceof ApiError && failure.code === 'STATE_CONFLICT',
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <Divider />
      <section aria-labelledby="settings-management-heading">
        <h3 id="settings-management-heading">{t('managementAccess')}</h3>
        {error != null && (
          <ErrorBox error={error} retry={busy ? undefined : refresh} />
        )}
        {status ? (
          <>
            <p>{t('managementListeningPort', { port: status.listeningPort })}</p>
            {pending && (
              <Alert
                type="info"
                showIcon
                title={t('managementPortPending', {
                  port: status.configuredPort,
                })}
              />
            )}
            <Form
              layout="vertical"
              className="settings-form"
              disabled={busy || conflict}
              onFinish={save}
            >
              <Form.Item
                label={t('managementPort')}
                htmlFor="settings-management-port"
                extra={pending ? undefined : t('managementPortRestartHint')}
                validateStatus={invalidPort ? 'error' : undefined}
                help={invalidPort ? t('managementPortRange') : undefined}
              >
                <InputNumber
                  id="settings-management-port"
                  value={port}
                  onChange={setPort}
                />
              </Form.Item>
              <Button
                type="primary"
                htmlType="submit"
                loading={busy}
                disabled={!canSave}
              >
                {t('saveManagementPort')}
              </Button>
            </Form>
          </>
        ) : error == null && <Pending />}
      </section>
    </>
  );
}
