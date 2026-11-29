import {
  App,
  Button,
  Form,
  Input,
  InputNumber,
  Space,
  Tabs,
  Typography,
} from 'antd';
import { useCallback, useEffect, useRef, useState } from 'react';
import { ErrorBox, Heading, Pending, useText } from '@/components/common';
import { useBoot } from '@/components/Shell';
import {
  api,
  maxVpnClientHostLength,
  parseVpnClientHost,
  type Settings as Values,
  type VpnListenerStatus,
  validVpnClientHost,
  vpnClientAddress,
} from '@/services/vpn/api';
import CertificateDetails from './CertificateDetails';
import CertificateEditor from './CertificateEditor';
import IpLocationSettingsCard from './IpLocationSettingsCard';
import ManagedNetworkPanel from './ManagedNetworkPanel';
import ManagementListenerPanel from './ManagementListenerPanel';
import PasswordPolicyPanel from './PasswordPolicyPanel';
import SessionRetentionPanel from './SessionRetentionPanel';
import SyslogSettingsPanel from './SyslogSettingsPanel';

export default function Settings() {
  const t = useText();
  const { refresh } = useBoot();
  const { message } = App.useApp();
  const [tab, setTab] = useState('access');
  const [form] = Form.useForm<Values>();
  const base = useRef<Values | null>(null);
  const [data, setData] = useState<Values | null>(null);
  const [editingCertificate, setEditingCertificate] = useState<Values | null>(
    null,
  );
  const [listener, setListener] = useState<VpnListenerStatus | null>(null);
  const [read, setRead] = useState({ resetDraft: true });
  const [listenerReload, setListenerReload] = useState(0);
  const [networkReload, setNetworkReload] = useState(0);
  const [retentionReload, setRetentionReload] = useState(0);
  const [retentionBusy, setRetentionBusy] = useState(false);
  const [syslogReload, setSyslogReload] = useState(0);
  const [ipLocationReload, setIpLocationReload] = useState(0);
  const [passwordPolicyReload, setPasswordPolicyReload] = useState(0);
  const [loading, setLoading] = useState(true);
  const [listenerLoading, setListenerLoading] = useState(true);
  const [readError, setReadError] = useState<unknown>(null);
  const [listenerError, setListenerError] = useState<unknown>(null);
  const [saveError, setSaveError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [managementBusy, setManagementBusy] = useState(false);
  const [syslogBusy, setSyslogBusy] = useState(false);
  const [ipLocationBusy, setIpLocationBusy] = useState(false);
  const [passwordPolicyBusy, setPasswordPolicyBusy] = useState(false);

  const receive = useCallback(
    (next: Values, resetDraft: boolean) => {
      const previous = base.current;
      const hasDraft =
        previous &&
        (form.getFieldValue('title') !== previous.title ||
          (form.getFieldValue('clientHost') ?? '') !== (previous.clientHost ?? '') ||
          form.getFieldValue('vpnPort') !== previous.vpnPort);
      if (resetDraft || !hasDraft) {
        form.setFieldsValue({ title: next.title, vpnPort: next.vpnPort, clientHost: next.clientHost ?? '' });
        base.current = next;
      } else if (
        next.title === previous.title &&
        next.clientHost === previous.clientHost &&
        next.vpnPort === previous.vpnPort
      ) {
        // 证书和接入设置共用修订号。仅证书变更时，接入草稿可以沿用新修订号。
        base.current = next;
      }
      setData(next);
    },
    [form],
  );

  useEffect(() => {
    let current = true;
    setLoading(true);
    setReadError(null);
    api<Values>('/settings')
      .then((value) => {
        if (current) receive(value, read.resetDraft);
      })
      .catch((error) => {
        if (current) setReadError(error);
      })
      .finally(() => {
        if (current) setLoading(false);
      });
    return () => {
      current = false;
    };
  }, [read, receive]);

  useEffect(() => {
    void listenerReload;
    let current = true;
    setListenerLoading(true);
    setListenerError(null);
    api<VpnListenerStatus>('/settings/vpn-listener')
      .then((value) => {
        if (current) setListener(value);
      })
      .catch((error) => {
        if (current) {
          setListener(null);
          setListenerError(error);
        }
      })
      .finally(() => {
        if (current) setListenerLoading(false);
      });
    return () => {
      current = false;
    };
  }, [listenerReload]);

  function reload() {
    if (tab === 'network') {
      setNetworkReload(n => n + 1);
      return;
    }
    if (tab === 'retention') {
      setRetentionReload(n => n + 1);
      return;
    }
    if (tab === 'syslog') {
      setSyslogReload((n) => n + 1);
      return;
    }
    if (tab === 'ipLocation') {
      setIpLocationReload((n) => n + 1);
      return;
    }
    if (tab === 'passwordPolicy') {
      setPasswordPolicyReload((n) => n + 1);
      return;
    }
    setRead({ resetDraft: tab === 'access' });
    if (tab === 'access') {
      setSaveError(null);
      setListenerReload((n) => n + 1);
    }
  }

  const enteredPort = Form.useWatch('vpnPort', form);
  const portEdited =
    base.current != null &&
    enteredPort !== undefined &&
    enteredPort !== base.current.vpnPort;
  const address =
    data
      ? vpnClientAddress(
          data.clientHost || data.hostname,
          data.vpnPort,
          window.location.hostname,
        )
      : null;

  async function applyPort(revision: number) {
    setListenerError(null);
    try {
      const status = await api<VpnListenerStatus>(
        '/settings/vpn-listener/apply',
        'POST',
        { revision },
      );
      setListener(status);
      void message.success(t('portApplied'));
    } catch (e) {
      setSaveError(e);
      // 应用应答可能丢失，重新获取实际监听，避免把期望端口显示为已生效。
      setListener(
        await api<VpnListenerStatus>('/settings/vpn-listener').catch(
          () => null,
        ),
      );
    }
  }

  const dataNotice =
    readError != null ? (
      <ErrorBox error={readError} retry={reload} />
    ) : (
      !data && <Pending />
    );
  const access = (
    <>
      {dataNotice}
      {listenerError != null && (
        <ErrorBox error={listenerError} retry={reload} />
      )}
      {saveError != null && <ErrorBox error={saveError} retry={reload} />}
      {data && (
        <>
          <dl className="settings-facts">
            <div>
              <dt>
                {t(
                  listener?.listeningPort === data.vpnPort
                    ? 'clientEndpoint'
                    : 'plannedEndpoint',
                )}
              </dt>
              <dd>
                {address ? (
                  <Typography.Text className="monospace" copyable>
                    {address}
                  </Typography.Text>
                ) : data.hostname.startsWith('*.') ? (
                  t('clientWildcard')
                ) : (
                  '—'
                )}
              </dd>
            </div>
            <div>
              <dt>{t('listeningPort')}</dt>
              <dd>
                {listener?.listeningPort ??
                  (listenerLoading ? '—' : t('listenerUnknown'))}
              </dd>
              {listener?.state === 'pending' && (
                <dd className="hint">{t('listenerPending')}</dd>
              )}
              {listener?.state === 'unavailable' && (
                <dd className="hint">{t('listenerUnavailable')}</dd>
              )}
            </div>
            <div>
              <dt>{t('vpnClientPublicPort')}</dt>
              <dd>{parseVpnClientHost(data.clientHost)?.publicPort ?? data.vpnPort}</dd>
            </div>
          </dl>
          <Form
            form={form}
            layout="vertical"
            className="settings-form"
            disabled={busy || loading || listenerLoading || readError != null}
            onFinish={async (values) => {
              setBusy(true);
              setSaveError(null);
              try {
                const updated = await api<Values>('/settings', 'PUT', {
                  title: values.title,
                  vpnPort: values.vpnPort,
                  clientHost: values.clientHost?.trim() ?? '',
                  revision: base.current?.revision ?? data.revision,
                });
                receive(updated, true);
                if (portEdited) {
                  setListener(
                    (old) =>
                      old && {
                        ...old,
                        configuredPort: updated.vpnPort,
                        revision: updated.revision,
                      },
                  );
                  void message.info(t('settingsSaved'));
                  await applyPort(updated.revision);
                } else void message.success(t('settingsSaved'));
                void refresh();
              } catch (e) {
                setSaveError(e);
              } finally {
                setBusy(false);
              }
            }}
          >
            <div className="form-grid">
              <Form.Item
                label={t('title')}
                name="title"
                rules={[{ required: true, message: t('required') }]}
              >
                <Input maxLength={100} />
              </Form.Item>
              <Form.Item
                label={t('vpnLocalPort')}
                name="vpnPort"
                rules={[{ required: true, message: t('required') }]}
                extra={t('reloadHint')}
              >
                <InputNumber min={1} max={65535} precision={0} />
              </Form.Item>
            </div>
            <Form.Item name="clientHost" label={t('vpnClientHost')} extra={t('vpnClientHostHint')}
              rules={[{ validator: async (_, value?: string) => { if (!validVpnClientHost(value)) throw new Error(t('vpnClientHostInvalid')); } }]}>
              <Input maxLength={maxVpnClientHostLength} autoComplete="off" />
            </Form.Item>
            <Space wrap>
              <Button type="primary" htmlType="submit" loading={busy}>
                {t(portEdited ? 'saveApply' : 'save')}
              </Button>
              {!portEdited && listener?.state !== 'active' && (
                <Button
                  onClick={async () => {
                    setBusy(true);
                    setSaveError(null);
                    try {
                      await applyPort(data.revision);
                    } finally {
                      setBusy(false);
                    }
                  }}
                >
                  {t('applySaved')}
                </Button>
              )}
            </Space>
          </Form>
        </>
      )}
      <ManagementListenerPanel
        reload={listenerReload}
        refresh={() => setListenerReload((n) => n + 1)}
        busy={managementBusy}
        setBusy={setManagementBusy}
      />
    </>
  );

  const certificate = (
    <>
      {dataNotice}
      {data && (
        <CertificateDetails
          settings={data}
          action={
            <Button
              type="primary"
              disabled={busy || loading || readError != null}
              onClick={() => setEditingCertificate(data)}
            >
              {t('replaceCert')}
            </Button>
          }
        />
      )}
    </>
  );

  return (
    <>
      <Heading
        title={t('settings')}
        action={
          <Button
            disabled={
              tab === 'passwordPolicy'
                ? passwordPolicyBusy
                : tab === 'ipLocation'
                ? ipLocationBusy
                : tab === 'syslog'
                ? syslogBusy
                : tab === 'retention' ? retentionBusy : tab !== 'network' && (loading || busy || (tab === 'access' && (listenerLoading || managementBusy)))
            }
            onClick={reload}
          >
            {t('refresh')}
          </Button>
        }
      />
      <section className="panel settings-panel">
        <Tabs
          activeKey={tab}
          onChange={setTab}
          tabBarGutter={22}
          items={[
            { key: 'access', label: t('connection'), children: access },
            { key: 'network', label: t('netTab'), children: tab === 'network' && <ManagedNetworkPanel reload={networkReload} /> },
            {
              key: 'certificate',
              label: t('certificate'),
              children: certificate,
            },
            {
              key: 'passwordPolicy',
              label: t('passwordPolicy.title'),
              children: (
                <PasswordPolicyPanel
                  reload={passwordPolicyReload}
                  refresh={reload}
                  busy={passwordPolicyBusy}
                  setBusy={setPasswordPolicyBusy}
                />
              ),
            },
            { key: 'retention', label: t('auditRetention'), children: <SessionRetentionPanel reload={retentionReload} refresh={reload} busy={retentionBusy} setBusy={setRetentionBusy} /> },
            {
              key: 'syslog',
              label: t('syslogTitle'),
              children: (
                <SyslogSettingsPanel
                  reload={syslogReload}
                  busy={syslogBusy}
                  setBusy={setSyslogBusy}
                />
              ),
            },
            {
              key: 'ipLocation',
              label: t('ipLocation.adapter'),
              children: (
                <IpLocationSettingsCard
                  reload={ipLocationReload}
                  busy={ipLocationBusy}
                  setBusy={setIpLocationBusy}
                />
              ),
            },
          ]}
        />
      </section>
      {editingCertificate && (
        <CertificateEditor
          data={editingCertificate}
          close={() => setEditingCertificate(null)}
          applied={(updated) => {
            receive(updated, false);
            setEditingCertificate(null);
            void message.success(t('certApplied'));
          }}
        />
      )}
    </>
  );
}
