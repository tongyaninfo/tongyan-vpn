import {
  ApiOutlined,
  CaretRightOutlined,
  PauseOutlined,
  ReloadOutlined,
} from '@ant-design/icons';
import { useIntl } from '@umijs/max';
import {
  Alert,
  App,
  Badge,
  Button,
  InputNumber,
  Modal,
  Tabs,
  Typography,
} from 'antd';
import { useEffect, useRef, useState } from 'react';
import { ErrorBox, Heading, Pending, useText } from '@/components/common';
import { timestamp } from '@/services/vpn/api';
import {
  getMcpSettings,
  type McpSettings,
  mcpEndpoint,
  mcpHttpEndpoint,
  saveMcpSettings,
} from '@/services/vpn/mcp';
import Calls from './Calls';
import Keys from './Keys';
import './mcp.less';

export default function Mcp() {
  const t = useText();
  const { locale } = useIntl();
  const { message } = App.useApp();
  const [settings, setSettings] = useState<McpSettings | null>(null);
  const [days, setDays] = useState<number | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(true);
  const [refresh, setRefresh] = useState(0);
  const [tab, setTab] = useState('service');
  const [confirm, setConfirm] = useState<'retention' | 'stop' | null>(null);
  const [busy, setBusy] = useState(false);
  const locked = useRef(false);
  useEffect(() => {
    void refresh;
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    getMcpSettings(controller.signal)
      .then((value) => {
        if (!controller.signal.aborted) {
          setSettings(value);
          setDays(value.retentionDays);
        }
      })
      .catch((reason) => {
        if (!controller.signal.aborted) setError(reason);
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [refresh]);
  async function save(
    enabled: boolean,
    retentionDays: number,
    confirmed: boolean,
  ) {
    if (!settings || locked.current) return;
    locked.current = true;
    setBusy(true);
    setError(null);
    try {
      const result = await saveMcpSettings(
        { revision: settings.revision, enabled, retentionDays },
        confirmed,
      );
      setSettings(result);
      setDays(result.retentionDays);
      void message.success(t('settingsSaved'));
    } catch (failure) {
      setError(failure);
    } finally {
      locked.current = false;
      setBusy(false);
      setConfirm(null);
    }
  }
  const validDays =
    days != null && Number.isInteger(days) && days >= 1 && days <= 3650;
  const endpoint = mcpEndpoint(window.location.origin);
  const refreshButton = (
    <Button
      icon={<ReloadOutlined />}
      disabled={busy || loading}
      onClick={() => setRefresh((n) => n + 1)}
    >
      {t('refresh')}
    </Button>
  );
  return (
    <div className="mcp-console">
      <Heading title={t('mcpService')} action={refreshButton} />
      {error != null && (
        <ErrorBox
          error={error}
          businessDetail
          retry={() => setRefresh((n) => n + 1)}
        />
      )}
      {settings?.auditError && (
        <Alert type="error" showIcon title={settings.auditError} />
      )}
      {settings ? (
        <section className="panel">
          <Tabs
            activeKey={tab}
            onChange={setTab}
            destroyOnHidden
            items={[
              {
                key: 'service',
                label: t('mcpService'),
                children: (
                  <>
                    <section className="mcp-instance">
                      <div className="mcp-instance-icon">
                        <ApiOutlined />
                      </div>
                      <div className="mcp-identity">
                        <div className="mcp-label">{t('mcpInstance')}</div>
                        <div className="mcp-title">
                          <h2>{settings.instanceName}</h2>
                          <Badge
                            status={settings.enabled ? 'success' : 'default'}
                            text={t(
                              settings.enabled ? 'mcpRunning' : 'mcpStopped',
                            )}
                          />
                        </div>
                        <div className="mcp-instance-id">
                          <span>ID</span> <code>{settings.instanceId}</code>
                        </div>
                      </div>
                      <Button
                        className="mcp-switch"
                        type={settings.enabled ? 'default' : 'primary'}
                        danger={settings.enabled}
                        disabled={busy || loading}
                        icon={
                          settings.enabled ? (
                            <PauseOutlined />
                          ) : (
                            <CaretRightOutlined />
                          )
                        }
                        onClick={() => {
                          if (settings.enabled) setConfirm('stop');
                          else void save(true, settings.retentionDays, false);
                        }}
                      >
                        {t(settings.enabled ? 'mcpStop' : 'mcpStart')}
                      </Button>
                      <div className="mcp-endpoint">
                        <span className="mcp-label">{t('mcpEndpoint')}</span>
                        <Typography.Text code copyable>
                          {endpoint}
                        </Typography.Text>
                      </div>
                    </section>
                    {settings.httpPort != null && (
                      <Alert
                        type="warning"
                        showIcon
                        title={t('mcpHttpHint', { port: settings.httpPort })}
                        description={
                          <div className="mcp-http-address">
                            <Typography.Text code copyable>
                              {mcpHttpEndpoint(
                                window.location.origin,
                                settings.httpPort,
                              )}
                            </Typography.Text>
                            <span className="hint">
                              {t('mcpHttpAddressHint')}
                            </span>
                          </div>
                        }
                      />
                    )}
                    <Keys key={refresh} settings={settings} />
                  </>
                ),
              },
              {
                key: 'calls',
                label: t('mcpCalls'),
                children: (
                  <>
                    <div className="mcp-retention">
                      <div>
                        <label htmlFor="mcp-retention">
                          {t('mcpRetention')}
                        </label>
                        <div className="mcp-retention-fields">
                          <InputNumber
                            id="mcp-retention"
                            min={1}
                            max={3650}
                            precision={0}
                            value={days}
                            onChange={setDays}
                            disabled={busy || loading}
                          />
                          <Button
                            disabled={
                              busy ||
                              loading ||
                              !validDays ||
                              days === settings.retentionDays
                            }
                            onClick={() => {
                              if (days != null && days < settings.retentionDays)
                                setConfirm('retention');
                              else if (validDays && days != null)
                                void save(settings.enabled, days, false);
                            }}
                          >
                            {t('save')}
                          </Button>
                        </div>
                      </div>
                      <div>
                        <span className="mcp-label">{t('mcpLastCleanup')}</span>
                        <div>
                          {timestamp(
                            settings.lastCleanupUtc ?? undefined,
                            locale,
                          )}
                        </div>
                      </div>
                    </div>
                    {settings.cleanupError && (
                      <Alert
                        type="error"
                        showIcon
                        title={settings.cleanupError}
                      />
                    )}
                    <Calls key={refresh} />
                  </>
                ),
              },
            ]}
          />
        </section>
      ) : (
        loading && <Pending />
      )}
      {confirm && settings && (
        <Modal
          open
          title={t(confirm === 'stop' ? 'mcpStop' : 'auditReduce')}
          onCancel={() => {
            if (!busy) setConfirm(null);
          }}
          confirmLoading={busy}
          okText={t('confirm')}
          okButtonProps={{ danger: true }}
          onOk={() => {
            if (confirm === 'stop')
              void save(false, settings.retentionDays, true);
            else if (validDays && days != null)
              void save(settings.enabled, days, true);
          }}
        >
          {confirm === 'stop'
            ? t('mcpStopHint')
            : t('mcpHold', {
                cutoff: timestamp(
                  new Date(Date.now() - (days ?? 0) * 86_400_000).toISOString(),
                  locale,
                ),
              })}
        </Modal>
      )}
    </div>
  );
}
