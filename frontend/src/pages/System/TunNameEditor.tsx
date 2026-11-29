import { App, Button, Form, Input, Modal, Space } from 'antd';
import { useState } from 'react';
import { ErrorBox, useText } from '@/components/common';
import { api, ApiError, type TunNameStatus } from '@/services/vpn/api';
import { useRefreshQuery } from '@/services/vpn/useRefreshQuery';

interface Draft {
  name: string;
  expectedName: string;
  interfaceIndex: number;
  revision: string;
}

export default function TunNameEditor({
  reload,
  reportedName,
  refreshNetwork,
}: {
  reload: number;
  reportedName: string | null;
  refreshNetwork: () => Promise<void>;
}) {
  const t = useText();
  const { message } = App.useApp();
  const {
    data,
    error: readError,
    refresh,
  } = useRefreshQuery(`tun-name:${reload}`, (signal) =>
    api<TunNameStatus>('/settings/tun-name', 'GET', undefined, signal),
  );
  const [draft, setDraft] = useState<Draft | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const status = readError ? null : data;
  const validName =
    draft &&
    draft.name !== 'vpn0' &&
    /^[A-Za-z0-9][A-Za-z0-9_-]{0,14}$/.test(draft.name);
  const canSave = validName && draft.name !== draft.expectedName;

  async function save() {
    if (!draft || !canSave || saving) return;
    setSaving(true);
    setError(null);
    try {
      const applied = await api<TunNameStatus>('/settings/tun-name', 'PUT', {
        ...draft,
        confirmed: true,
      });
      // 确认返回的是提交时的接口，避免将同名的其他设备误当作改名成功。
      if (
        applied?.name !== draft.name ||
        applied.interfaceIndex !== draft.interfaceIndex
      ) {
        throw new ApiError(503, 'TUN_RENAME_UNCONFIRMED', '');
      }
      void message.success(t('netTunRenamed'));
    } catch (failure) {
      setError(failure);
    } finally {
      setDraft(null);
      // 回执丢失时仍读取主机当前状态，下一次编辑始终以最新接口为基准。
      await Promise.all([refresh(), refreshNetwork()]);
      setSaving(false);
    }
  }

  return (
    <div>
      <dt>{t('netTun')}</dt>
      <dd>
        <Space wrap>
          {status?.name || reportedName || '—'}
          {status?.editable && (
            <Button
              size="small"
              disabled={saving}
              onClick={() => {
                setError(null);
                setDraft({
                  name: status.name,
                  expectedName: status.name,
                  interfaceIndex: status.interfaceIndex,
                  revision: status.revision,
                });
              }}
            >
              {t('edit')}
            </Button>
          )}
        </Space>
      </dd>
      {status?.editable === false && (
        <dd className="hint">{t('netTunReadOnly')}</dd>
      )}
      {Boolean(readError) && (
        <dd className="hint">{t('netTunSettingsUnavailable')}</dd>
      )}
      {error != null && (
        <dd>
          <ErrorBox error={error} />
        </dd>
      )}
      <Modal
        open={draft !== null}
        title={t('netTunRename')}
        okText={t('save')}
        cancelText={t('cancel')}
        confirmLoading={saving}
        okButtonProps={{ disabled: !canSave }}
        cancelButtonProps={{ disabled: saving }}
        onOk={() => void save()}
        onCancel={() => {
          if (!saving) setDraft(null);
        }}
      >
        <p>{t('netTunImpact')}</p>
        <Form layout="vertical" onFinish={() => void save()}>
          <Form.Item
            label={t('netTunName')}
            htmlFor="vpn-tun-name"
            extra={t('netTunNameRule')}
            validateStatus={draft && !validName ? 'error' : undefined}
          >
            <Input
              id="vpn-tun-name"
              value={draft?.name ?? ''}
              disabled={saving}
              maxLength={15}
              autoCapitalize="none"
              spellCheck={false}
              onChange={(event) =>
                setDraft((current) =>
                  current ? { ...current, name: event.target.value } : current,
                )
              }
            />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
}
