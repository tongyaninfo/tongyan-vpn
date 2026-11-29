import {
  Alert,
  App,
  Button,
  Card,
  Form,
  Input,
  InputNumber,
  Select,
  Space,
  Switch,
  Typography,
} from 'antd';
import { useEffect, useRef, useState } from 'react';
import { ErrorBox, useText } from '@/components/common';
import {
  type IpLocationSettings,
  fetchIpSettings,
  ipDatabases,
  saveIpSettings,
} from '../../services/vpn/ipLocation';
import { useRefreshQuery } from '../../services/vpn/useRefreshQuery';

function SettingsForm({
  saved,
  refresh,
  busy,
  setBusy,
}: {
  saved: IpLocationSettings;
  refresh: () => Promise<void>;
  busy: boolean;
  setBusy: (busy: boolean) => void;
}) {
  const t = useText();
  const { message } = App.useApp();
  const [form] = Form.useForm<IpLocationSettings>();
  const [failure, setFailure] = useState<unknown>(null);
  const [editRevision, setEditRevision] = useState<number>();
  const stale = editRevision != null && editRevision !== saved.revision;
  useEffect(() => {
    if (editRevision == null) form.setFieldsValue(saved);
  }, [editRevision, saved, form]);

  async function save(values: IpLocationSettings) {
    if (busy || stale || editRevision == null) return;
    setBusy(true);
    setFailure(null);
    try {
      await saveIpSettings({ ...values, revision: editRevision });
      setEditRevision(undefined);
      void message.success(t('settingsSaved'));
    } catch (err) {
      setFailure(err);
    } finally {
      await refresh();
      setBusy(false);
    }
  }
  return (
    <>
      {failure != null && <ErrorBox error={failure} />}
      {stale && (
        <Alert
          type="warning"
          title={t('ipLocation.draftStale')}
          showIcon
          action={
            <Button
              onClick={() => {
                form.setFieldsValue(saved);
                setEditRevision(undefined);
              }}
            >
              {t('refresh')}
            </Button>
          }
        />
      )}
      <Form
        form={form}
        initialValues={saved}
        layout="vertical"
        disabled={busy}
        onValuesChange={() => setEditRevision(editRevision ?? saved.revision)}
        onFinish={save}
        style={{ maxWidth: 560 }}
      >
        <Form.Item
          name="enabled"
          label={t('ipLocation.enableIp')}
          valuePropName="checked"
        >
          <Switch
            checkedChildren={t('enabled')}
            unCheckedChildren={t('disabled')}
          />
        </Form.Item>
        <Form.Item
          name="protocol"
          label={t('ipLocation.protocol')}
          rules={[{ required: true }]}
        >
          <Select
            options={['https', 'http'].map((value) => ({
              value,
              label: value.toUpperCase(),
            }))}
            onChange={(protocol) =>
              form.setFieldValue('port', protocol === 'https' ? 443 : 80)
            }
          />
        </Form.Item>
        <Form.Item
          name="host"
          label={t('ipLocation.host')}
          extra={t('ipLocation.hostHint')}
          rules={[
            { required: true, whitespace: true, message: t('required') },
            {
              pattern: /^[a-zA-Z0-9.:[\]-]+$/,
              message: t('ipLocation.hostHint'),
            },
          ]}
        >
          <Input maxLength={253} />
        </Form.Item>
        <Space align="start" wrap>
          <Form.Item
            name="port"
            label={t('ipLocation.port')}
            rules={[
              { required: true },
              { type: 'integer', min: 1, max: 65535 },
            ]}
          >
            <InputNumber
              min={1}
              max={65535}
              precision={0}
              style={{ width: 140 }}
            />
          </Form.Item>
          <Form.Item
            name="timeoutSeconds"
            label={t('ipLocation.timeout')}
            rules={[{ required: true }, { type: 'number', min: 0.1, max: 30 }]}
          >
            <InputNumber min={0.1} max={30} step={0.1} style={{ width: 160 }} />
          </Form.Item>
        </Space>
        <Form.Item
          name="database"
          label={t('ipLocation.database')}
          rules={[{ required: true }]}
        >
          <Select
            options={ipDatabases.map((value) => ({ label: value, value }))}
          />
        </Form.Item>
        <Button
          type="primary"
          htmlType="submit"
          loading={busy}
          disabled={editRevision == null || stale}
        >
          {t('save')}
        </Button>
      </Form>
    </>
  );
}

export default function IpLocationSettingsCard({
  reload,
  busy,
  setBusy,
}: {
  reload: number;
  busy: boolean;
  setBusy: (busy: boolean) => void;
}) {
  const t = useText();
  const { data, error, refresh } = useRefreshQuery(
    'ip-location',
    fetchIpSettings,
  );
  const lastReload = useRef(reload);
  useEffect(() => {
    if (lastReload.current === reload) return;
    lastReload.current = reload;
    void refresh();
  }, [reload, refresh]);
  const host = data?.host ?? '';
  const address =
    host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;

  return (
    <Card
      title={t('ipLocation.adapter')}
      loading={!data && !error}
      style={{ maxWidth: 840 }}
    >
      {data && (
        <Typography.Paragraph style={{ overflowWrap: 'anywhere' }}>
          {t('ipLocation.provider')} ·{' '}
          <Typography.Text code>
            {`${data.protocol}://${address}:${data.port}`}
          </Typography.Text>
        </Typography.Paragraph>
      )}
      <Alert
        type="info"
        showIcon
        title={t('ipLocation.disabledDefault')}
        description={t('ipLocation.adapterHint')}
        style={{ marginBottom: 24 }}
      />
      {error != null && <ErrorBox error={error} retry={refresh} />}
      {data && (
        <SettingsForm
          saved={data}
          refresh={refresh}
          busy={busy}
          setBusy={setBusy}
        />
      )}
    </Card>
  );
}
