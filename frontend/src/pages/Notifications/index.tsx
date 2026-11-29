import {
  Alert,
  App,
  Button,
  Checkbox,
  Form,
  Input,
  InputNumber,
  Select,
  Space,
  Switch,
  Tabs,
} from 'antd';
import { useEffect, useState } from 'react';
import { ErrorBox, Heading, Pending, useText } from '@/components/common';
import { ApiError, validHost } from '@/services/vpn/api';
import {
  getMailSettings,
  mailReasonLabel,
  mailStatusLabel,
  saveMailSettings,
  smtpConfigured,
  testMail,
  type EmailDraft,
  type EmailSettings,
  type MailRow,
} from '@/services/vpn/notifications';
import MailHistory, { MailDrawer } from './MailHistory';

const ruleFields = new Set([
  'vpnLogins',
  'adminLogins',
  'loginSuccess',
  'loginFailure',
  'lock',
  'unlock',
  'successMinutes',
  'failureMinutes',
  'hourlyLimit',
  'enabled',
]);
const ruleSwitches = {
  loginSuccess: 'mailLoginSuccess',
  loginFailure: 'mailLoginFailure',
  lock: 'mailLock',
  unlock: 'mailUnlock',
} as const;
const suggestedPort = (ssl: boolean, mode: EmailDraft['tlsMode']) =>
  !ssl ? 25 : mode === 'starttls' ? 587 : 465;

export default function Notifications() {
  const t = useText();
  const { message } = App.useApp();
  const [form] = Form.useForm<EmailDraft>();
  const [tab, setTab] = useState('server');
  const [saved, setSaved] = useState<EmailSettings | null>(null);
  const [read, setRead] = useState(0);
  const [readError, setReadError] = useState<unknown>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [dirty, setDirty] = useState(false);
  const [recipient, setRecipient] = useState<string>();
  const [receipt, setReceipt] = useState<Pick<
    MailRow,
    'id' | 'status' | 'errorCode'
  > | null>(null);
  const [detailId, setDetailId] = useState<string | null>(null);
  const ssl = Form.useWatch('useSsl', form) ?? saved?.useSsl;
  const clear = Form.useWatch('clearAuthorizationCode', form);
  const enabled = Form.useWatch('enabled', form) ?? saved?.enabled;
  useEffect(() => {
    void read;
    const controller = new AbortController();
    setReadError(null);
    setError(null);
    setSaved(null);
    setReceipt(null);
    getMailSettings(controller.signal)
      .then((data) => {
        if (controller.signal.aborted) return;
        setSaved(data);
        form.setFieldsValue({
          ...data,
          authorizationCode: '',
          clearAuthorizationCode: false,
        });
        setRecipient(data.recipients[0]);
        setDirty(false);
      })
      .catch((e) => {
        if (!controller.signal.aborted) setReadError(e);
      });
    return () => controller.abort();
  }, [read, form]);

  async function save(values: EmailDraft) {
    if (!saved) return;
    setBusy(true);
    setError(null);
    try {
      const next = await saveMailSettings(values, saved.revision);
      setSaved(next);
      form.setFieldsValue({
        ...next,
        authorizationCode: '',
        clearAuthorizationCode: false,
      });
      setRecipient((value) =>
        value && next.recipients.includes(value) ? value : next.recipients[0],
      );
      setReceipt(null);
      setDirty(false);
      void message.success(t('settingsSaved'));
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }
  async function sendTest() {
    if (!saved || !recipient || dirty) return;
    setBusy(true);
    setError(null);
    setReceipt(null);
    try {
      const data = await testMail(recipient, saved.revision);
      setReceipt(data.record);
    } catch (failure) {
      if (failure instanceof ApiError && failure.detail?.emailTest)
        setReceipt({ ...failure.detail.emailTest, errorCode: failure.code });
      else setError(failure);
    } finally {
      setBusy(false);
    }
  }
  const changedTarget = () =>
    saved?.hasAuthorizationCode &&
    !form.getFieldValue('clearAuthorizationCode') &&
    (form.getFieldValue('host')?.trim().toLowerCase() !==
      saved.host.toLowerCase() ||
      form.getFieldValue('port') !== saved.port ||
      form.getFieldValue('username')?.trim() !== saved.username ||
      (!saved.username &&
        form.getFieldValue('senderEmail')?.trim() !== saved.senderEmail));
  const needsCode = () =>
    !!changedTarget() && !form.getFieldValue('authorizationCode');
  const integer = (min: number, max: number) => [
    { type: 'integer' as const, required: true, min, max },
  ];
  const saveAction = (
    <Button
      type="primary"
      disabled={!dirty || !saved}
      loading={busy}
      onClick={() => form.submit()}
    >
      {t('save')}
    </Button>
  );
  const receiptReason = mailReasonLabel(receipt?.errorCode, receipt?.status);
  const operationError =
    error instanceof ApiError ? mailReasonLabel(error.code) : null;
  const server = (
    <>
      <div className="settings-form">
        <div className="form-grid">
          <Form.Item
            name="host"
            label={t('mailHost')}
            rules={[
              { required: enabled, whitespace: true, message: t('required') },
              {
                validator: async (_, value?: string) => {
                  if (!validHost(value))
                    throw new Error(t('mailHostInvalid'));
                },
              },
            ]}
          >
            <Input maxLength={253} autoComplete="off" />
          </Form.Item>
          <Form.Item
            name="port"
            label={t('mailPort')}
            rules={integer(1, 65535)}
          >
            <InputNumber min={1} max={65535} precision={0} />
          </Form.Item>
        </div>
        <Form.Item name="useSsl" valuePropName="checked">
          <Checkbox>{t('mailSsl')}</Checkbox>
        </Form.Item>
        <Form.Item name="tlsMode" label={t('mailTlsMode')} hidden={!ssl}>
          <Select
            options={[
              { value: 'implicit', label: t('mailImplicit') },
              { value: 'starttls', label: t('mailStartTls') },
            ]}
          />
        </Form.Item>
        {!ssl && <Alert type="warning" title={t('mailRelayHint')} showIcon />}
        <div className="form-grid">
          <Form.Item
            name="senderEmail"
            label={t('mailSender')}
            rules={[
              { required: enabled, message: t('required') },
              { type: 'email', message: t('mailAddressInvalid') },
            ]}
          >
            <Input type="email" maxLength={254} autoComplete="off" />
          </Form.Item>
          <Form.Item name="senderName" label={t('mailSenderName')}>
            <Input maxLength={80} />
          </Form.Item>
        </div>
        <div className="form-grid">
          <Form.Item
            name="username"
            label={t('mailUsername')}
            extra={ssl ? t('mailPasswordIdentity') : undefined}
          >
            <Input autoComplete="off" maxLength={254} disabled={!ssl || busy} />
          </Form.Item>
          <Form.Item
            name="authorizationCode"
            label={t('mailCode')}
            extra={saved?.hasAuthorizationCode ? t('mailCodeSaved') : undefined}
            rules={[
              {
                validator: async () => {
                  if (needsCode()) throw new Error(t('mailReenter'));
                },
              },
            ]}
          >
            <Input.Password
              autoComplete="new-password"
              disabled={!ssl || clear || busy}
              maxLength={512}
            />
          </Form.Item>
        </div>
        <Form.Item
          name="clearAuthorizationCode"
          valuePropName="checked"
          hidden={!saved?.hasAuthorizationCode}
          rules={[
            {
              validator: async () => {
                if (
                  !ssl &&
                  saved?.hasAuthorizationCode &&
                  !form.getFieldValue('clearAuthorizationCode')
                )
                  throw new Error(t('mailPlainHint'));
              },
            },
          ]}
        >
          <Checkbox>{t('mailCodeClear')}</Checkbox>
        </Form.Item>
        <Form.Item name="subjectPrefix" label={t('mailPrefix')}>
          <Input maxLength={80} />
        </Form.Item>
        <Form.Item
          name="recipients"
          label={t('mailRecipients')}
          rules={[
            {
              type: 'array',
              required: enabled,
              max: 32,
              defaultField: {
                type: 'email',
                max: 254,
                message: t('mailAddressInvalid'),
              },
            },
          ]}
        >
          <Select
            mode="tags"
            tokenSeparators={[',', ';', '，', '；', ' ']}
            maxCount={32}
          />
        </Form.Item>
        {saveAction}
        <div className="mail-test">
          <h3>{t('mailTest')}</h3>
          <p>{t(dirty ? 'mailSavedFirst' : 'mailTestHint')}</p>
          <Space wrap>
            <Select
              aria-label={t('mailRecipient')}
              placeholder={t('mailRecipient')}
              disabled={dirty || busy || !saved?.recipients.length}
              value={recipient}
              options={saved?.recipients.map((value) => ({ value }))}
              onChange={setRecipient}
            />
            <Button
              onClick={sendTest}
              disabled={dirty || !saved || !smtpConfigured(saved) || !recipient}
              loading={busy}
            >
              {t('mailTest')}
            </Button>
          </Space>
          {receipt && (
            <Alert
              showIcon
              type={receipt.status === 'accepted' ? 'success' : 'warning'}
              title={t(mailStatusLabel(receipt))}
              description={
                <>
                  {receiptReason && <span>{t(receiptReason)}</span>}
                  <Button type="link" onClick={() => setDetailId(receipt.id)}>
                    {t('mailDetails')} · {receipt.id}
                  </Button>
                </>
              }
            />
          )}
        </div>
      </div>
    </>
  );
  const rules = (
    <div className="settings-form mail-rules">
      <Form.Item
        name="enabled"
        label={t('mailEnabled')}
        valuePropName="checked"
      >
        <Switch />
      </Form.Item>
      <h3>{t('mailEntry')}</h3>
      <Space wrap>
        <Form.Item name="vpnLogins" valuePropName="checked">
          <Checkbox>{t('mailVpn')}</Checkbox>
        </Form.Item>
        <Form.Item name="adminLogins" valuePropName="checked">
          <Checkbox>{t('mailAdmin')}</Checkbox>
        </Form.Item>
      </Space>
      <h3>{t('mailEvent')}</h3>
      <Space wrap>
        {Object.entries(ruleSwitches).map(([name, key]) => (
          <Form.Item key={name} name={name} valuePropName="checked">
            <Checkbox>{t(key)}</Checkbox>
          </Form.Item>
        ))}
      </Space>
      <div className="form-grid">
        <Form.Item
          name="successMinutes"
          label={t('mailSuccessWindow')}
          rules={integer(1, 1440)}
        >
          <InputNumber min={1} max={1440} precision={0} />
        </Form.Item>
        <Form.Item
          name="failureMinutes"
          label={t('mailFailureWindow')}
          rules={integer(1, 1440)}
        >
          <InputNumber min={1} max={1440} precision={0} />
        </Form.Item>
      </div>
      <Form.Item
        name="hourlyLimit"
        label={t('mailLimit')}
        rules={integer(5, 10000)}
      >
        <InputNumber min={5} max={10000} precision={0} />
      </Form.Item>
      {saveAction}
    </div>
  );
  const loadNotice =
    readError != null ? (
      <ErrorBox error={readError} retry={() => setRead((n) => n + 1)} />
    ) : (
      <Pending />
    );
  return (
    <>
      <Heading
        title={t('mailSettings')}
        action={
          tab !== 'history' && (
            <Button disabled={busy} onClick={() => setRead((n) => n + 1)}>
              {t('refresh')}
            </Button>
          )
        }
      />
      <section className="panel settings-panel">
        {error != null &&
          tab !== 'history' &&
          (operationError && error instanceof ApiError ? (
            <Alert
              type={error.status === 429 ? 'warning' : 'error'}
              showIcon
              title={t(operationError)}
            />
          ) : (
            <ErrorBox error={error} />
          ))}
        <Form
          layout="vertical"
          form={form}
          component={false}
          disabled={busy}
          onFinish={save}
          onFinishFailed={({ errorFields }) =>
            setTab(
              ruleFields.has(String(errorFields[0]?.name[0]))
                ? 'rules'
                : 'server',
            )
          }
          onValuesChange={(changes, values: EmailDraft) => {
            setDirty(true);
            setReceipt(null);
            if (changes.useSsl !== undefined || changes.tlsMode !== undefined) {
              const oldSsl =
                changes.useSsl !== undefined ? !values.useSsl : values.useSsl;
              const oldMode =
                changes.tlsMode !== undefined
                  ? values.tlsMode === 'implicit'
                    ? 'starttls'
                    : 'implicit'
                  : values.tlsMode;
              // 改变安全模式时只替换原建议端口，自定义端口继续沿用。
              if (values.port === suggestedPort(oldSsl, oldMode))
                form.setFieldValue(
                  'port',
                  suggestedPort(values.useSsl, values.tlsMode),
                );
              if (!values.useSsl)
                form.setFieldsValue({ username: '', authorizationCode: '' });
            }
            if (changes.clearAuthorizationCode)
              form.setFieldValue('authorizationCode', '');
          }}
        >
          <Tabs
            activeKey={tab}
            onChange={setTab}
            items={[
              {
                key: 'server',
                label: t('mailServer'),
                forceRender: true,
                children: saved ? server : loadNotice,
              },
              {
                key: 'rules',
                label: t('mailRules'),
                forceRender: true,
                children: saved ? rules : loadNotice,
              },
              {
                key: 'history',
                label: t('mailRecords'),
                children: <MailHistory />,
              },
            ]}
          />
        </Form>
      </section>
      {detailId && <MailDrawer id={detailId} close={() => setDetailId(null)} />}
    </>
  );
}
