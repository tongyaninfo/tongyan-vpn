import { useIntl } from '@umijs/max';
import {
  Alert,
  App,
  Button,
  Checkbox,
  Descriptions,
  Form,
  Input,
  InputNumber,
  Select,
  Space,
  Switch,
} from 'antd';
import { useEffect, useState } from 'react';
import { ErrorBox, Pending, useText } from '@/components/common';
import { ApiError, timestamp } from '@/services/vpn/api';
import {
  getSyslog,
  getSyslogStatus,
  saveSyslog,
  syslogPort,
  testSyslog,
  type SyslogProtocol,
  type SyslogSettings,
  type SyslogStatus,
  type SyslogTestResult,
} from '@/services/vpn/syslog';

const stageKeys = {
  unconfirmed: 'syslogStageUnconfirmed',
  'local-datagram': 'syslogDatagram',
  'local-write': 'syslogWrite',
  'relp-ack': 'syslogAck',
} as const;
const stateKeys = {
  disabled: 'disabled',
  idle: 'syslogIdle',
  active: 'syslogActive',
  backoff: 'syslogBackoff',
} as const;
const errorKeys = {
  SYSLOG_TEST_RECORD_FAILED: 'syslogTestRecordFailed',
  SYSLOG_DISABLED: 'syslogTestHint',
  SYSLOG_TARGET_INVALID: 'syslogInvalid',
  SYSLOG_REVISION_CONFLICT: 'error.STATE_CONFLICT',
  SYSLOG_BUSY: 'syslogBusy',
  SYSLOG_TIMEOUT: 'syslogTimeout',
  SYSLOG_CONNECT_FAILED: 'syslogConnectFailed',
  SYSLOG_TLS_FAILED: 'syslogTlsFailed',
  SYSLOG_WRITE_FAILED: 'syslogWriteFailed',
  SYSLOG_RELP_REJECTED: 'syslogRelpRejected',
  SYSLOG_RELP_INVALID: 'syslogRelpInvalid',
} as const;
function errorKey(code: string) {
  if (Object.hasOwn(errorKeys, code))
    return errorKeys[code as keyof typeof errorKeys];
  return null;
}

function SettingsForm({
  saved,
  onSaved,
  busy,
  setBusy,
  setError,
  onTest,
}: {
  saved: SyslogSettings;
  onSaved: (saved: SyslogSettings) => void;
  busy: boolean;
  setBusy: (busy: boolean) => void;
  setError: (error: unknown) => void;
  onTest: () => Promise<void>;
}) {
  const t = useText();
  const { message } = App.useApp();
  const [form] = Form.useForm<SyslogSettings>();
  const [edited, setEdited] = useState(false);
  const protocol = Form.useWatch('protocol', form) ?? saved.protocol;
  const enabled = Form.useWatch('enabled', form) ?? saved.enabled;
  const ignore =
    Form.useWatch('ignoreSslErrors', form) ?? saved.ignoreSslErrors;
  const savedHost = saved.host.includes(':') ? `[${saved.host}]` : saved.host;
  return (
    <Form
      name="syslog"
      form={form}
      initialValues={saved}
      layout="vertical"
      className="settings-form"
      disabled={busy}
      onValuesChange={(fields, values: SyslogSettings) => {
        if (fields.protocol) {
          // 保留用户明确指定的端口；只随协议替换旧的建议端口。
          if (values.port === syslogPort[protocol])
            form.setFieldValue('port', syslogPort[values.protocol]);
          if (values.protocol !== 'tls')
            form.setFieldValue('ignoreSslErrors', false);
        }
        const current = form.getFieldsValue(true) as SyslogSettings;
        setEdited(
          current.enabled !== saved.enabled ||
            current.protocol !== saved.protocol ||
            current.host !== saved.host ||
            current.port !== saved.port ||
            (current.protocol === 'tls' && current.ignoreSslErrors) !==
              saved.ignoreSslErrors,
        );
      }}
      onFinish={async (values) => {
        setBusy(true);
        setError(null);
        try {
          const next = await saveSyslog({ ...saved, ...values });
          onSaved(next);
          setEdited(false);
          void message.success(t('settingsSaved'));
        } catch (error) {
          setError(error);
        } finally {
          setBusy(false);
        }
      }}
    >
      <Form.Item
        name="enabled"
        valuePropName="checked"
        label={t('syslogEnable')}
      >
        <Switch />
      </Form.Item>
      <Form.Item
        name="host"
        label={t('syslogHost')}
        rules={[
          { required: enabled, whitespace: true, message: t('required') },
        ]}
      >
        <Input autoComplete="off" maxLength={253} />
      </Form.Item>
      <div className="form-grid">
        <Form.Item name="protocol" label={t('syslogProtocol')}>
          <Select
            options={(Object.keys(syslogPort) as SyslogProtocol[]).map((p) => ({
              value: p,
              label: p === 'relp' ? 'RELP (TCP)' : p.toUpperCase(),
            }))}
          />
        </Form.Item>
        <Form.Item
          name="port"
          label={t('syslogPort')}
          rules={[
            {
              type: 'integer',
              required: true,
              min: 1,
              max: 65535,
              message: t('invalidPort'),
            },
          ]}
        >
          <InputNumber min={1} max={65535} precision={0} />
        </Form.Item>
      </div>
      {protocol === 'tls' && (
        <Form.Item name="ignoreSslErrors" valuePropName="checked">
          <Checkbox>{t('syslogIgnore')}</Checkbox>
        </Form.Item>
      )}
      {((protocol === 'tls' && ignore) ||
        (saved.enabled &&
          saved.protocol === 'tls' &&
          saved.ignoreSslErrors)) && (
        <Alert type="warning" showIcon title={t('syslogUnverified')} />
      )}
      <p className="hint">
        {t('syslogHostname')}　<code>{saved.hostname}</code>
      </p>
      <p className="hint">
        {t('syslogSavedTarget')}　
        <code>
          {saved.host
            ? `${saved.protocol.toUpperCase()} ${savedHost}:${saved.port}`
            : '—'}
        </code>
      </p>
      <Space wrap>
        <Button type="primary" htmlType="submit" disabled={!edited || busy}>
          {t('syslogSave')}
        </Button>
        <Button
          disabled={!saved.enabled || edited || busy}
          onClick={() => void onTest()}
        >
          {t('syslogTest')}
        </Button>
      </Space>
      {(!saved.enabled || edited) && (
        <p className="hint">{t('syslogTestHint')}</p>
      )}
    </Form>
  );
}

function stageKey(stage: SyslogTestResult['stage'], protocol?: SyslogProtocol) {
  return stage === 'local-write' && protocol === 'tls'
    ? 'syslogTlsWrite'
    : stageKeys[stage];
}

function StatusDetails({
  status,
  protocol,
}: {
  status: SyslogStatus;
  protocol?: SyslogProtocol;
}) {
  const t = useText();
  const { locale } = useIntl();
  const code = status.lastErrorCode;
  const detail = code && errorKey(code);
  const rows = [
    [t('status'), stateKeys[status.state] ? t(stateKeys[status.state]) : '—'],
    [
      t('syslogLastStage'),
      status.lastStage && stageKeys[status.lastStage]
        ? t(stageKey(status.lastStage, protocol))
        : '—',
    ],
    [
      t('syslogLastSuccess'),
      timestamp(status.lastSuccessAt ?? undefined, locale),
    ],
    [t('syslogError'), detail ? `${t(detail)} (${code})` : code || '—'],
    [t('syslogPending'), status.pending],
    [t('syslogPaused'), status.paused],
    [t('syslogOldest'), timestamp(status.oldestAt ?? undefined, locale)],
    [t('syslogFailed'), status.failed],
    [t('syslogRetries'), status.retries],
    [t('syslogDropped'), status.dropped],
    [t('syslogTruncated'), status.truncated],
  ];
  if (status.dropped > 0 && status.droppedBySeverity?.length === 8) {
    const severities = status.droppedBySeverity.flatMap((count, level) =>
      count > 0 ? [`${level}: ${count}`] : [],
    );
    rows.push([t('syslogDropLevels'), severities.join(' · ')]);
  }
  return (
    <Descriptions
      size="small"
      column={1}
      items={rows.map(([label, children]) => ({ key: label, label, children }))}
    />
  );
}

export default function SyslogSettingsPanel({
  reload,
  busy,
  setBusy,
}: {
  reload: number;
  busy: boolean;
  setBusy: (busy: boolean) => void;
}) {
  const t = useText();
  const { locale } = useIntl();
  const [saved, setSaved] = useState<SyslogSettings | null>(null);
  const [status, setStatus] = useState<SyslogStatus | null>(null);
  const [result, setResult] = useState<SyslogTestResult | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [statusError, setStatusError] = useState<unknown>(null);
  const [loading, setLoading] = useState(true);
  const [statusReload, setStatusReload] = useState(0);
  useEffect(() => {
    let current = true;
    void reload;
    setLoading(true);
    setError(null);
    setResult(null);
    getSyslog()
      .then((value) => {
        if (current) setSaved(value);
      })
      .catch((failure) => {
        if (current) {
          setSaved(null);
          setError(failure);
        }
      })
      .finally(() => {
        if (current) setLoading(false);
      });
    return () => {
      current = false;
    };
  }, [reload]);
  useEffect(() => {
    let current = true;
    void reload;
    void statusReload;
    setStatusError(null);
    getSyslogStatus()
      .then((value) => {
        if (current) setStatus(value);
      })
      .catch((failure) => {
        if (current) {
          setStatus(null);
          setStatusError(failure);
        }
      });
    return () => {
      current = false;
    };
  }, [statusReload, reload]);
  const key = error instanceof ApiError ? errorKey(error.code) : null;
  return (
    <div className="syslog-panel">
      <div className="syslog-controls">
        {error != null &&
          (key ? (
            <Alert type="error" showIcon title={t(key)} />
          ) : (
            <ErrorBox error={error} />
          ))}
        {loading && <Pending />}
        {!loading && saved && (
          <SettingsForm
            key={saved.revision}
            saved={saved}
            busy={busy}
            setBusy={setBusy}
            setError={setError}
            onSaved={(next) => {
              setSaved(next);
              setResult(null);
              setStatusReload((n) => n + 1);
            }}
            onTest={async () => {
              setBusy(true);
              setError(null);
              setResult(null);
              try {
                setResult(await testSyslog(saved.revision));
              } catch (failure) {
                setError(failure);
                if (failure instanceof ApiError)
                  setResult(failure.detail?.syslogTest ?? null);
              } finally {
                setBusy(false);
                setStatusReload((n) => n + 1);
              }
            }}
          />
        )}
        {result && (
          <div role="status" className="syslog-test-result">
            <p>
              {t('syslogTestStage')}　
              {t(stageKey(result.stage, saved?.protocol))}
            </p>
            <p>
              {t('syslogEventId')}　<code>{result.eventId}</code>
            </p>
            <p>
              {t('syslogTestTime')}　{timestamp(result.occurredAt, locale)}
            </p>
          </div>
        )}
      </div>
      <section
        className="syslog-status"
        aria-labelledby="syslog-status-heading"
      >
        <h2 id="syslog-status-heading">{t('syslogStatus')}</h2>
        {statusError != null ? (
          <ErrorBox
            error={statusError}
            retry={() => setStatusReload((n) => n + 1)}
          />
        ) : status ? (
          <StatusDetails status={status} protocol={saved?.protocol} />
        ) : (
          <Pending />
        )}
      </section>
    </div>
  );
}
