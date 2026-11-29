import { ProProvider, RouteContext } from '@ant-design/pro-components';
import {
  Alert,
  App,
  Button,
  Checkbox,
  Form,
  Input,
  Modal,
  Select,
  Space,
  Switch,
  Tag,
} from 'antd';
import { Link, useIntl, useNavigate } from '@umijs/max';
import { useCallback, useContext, useEffect, useState } from 'react';
import { ErrorBox, Heading, usePage, useText } from '@/components/common';
import Records from '@/components/Records';
import { auditPath } from '@/services/vpn/sessionAudit';
import { getMailSettings, smtpConfigured } from '@/services/vpn/notifications';
import { saveUser, userFields, type UserFields } from '@/services/vpn/users';
import {
  allGroups,
  api,
  ApiError,
  type Group,
  type User,
  timestamp,
} from '@/services/vpn/api';
import {
  getPasswordPolicy,
  missingPasswordTypes,
  type passwordCharacterTypes,
  passwordLengthFailure,
  passwordLengthLimit,
  requiredPasswordTypes,
} from '@/services/vpn/passwordPolicy';
import { useRefreshQuery } from '@/services/vpn/useRefreshQuery';
import BandwidthChart from '../Traffic/BandwidthChart';
import { useLiveTraffic } from '../Traffic/useLiveTraffic';

export default function Users() {
  const t = useText(),
    [form] = Form.useForm<UserFields>();
  const [search, setSearch] = useState('');
  const [pageSize, setPageSize] = useState(10);
  const list = usePage<User>(search ? `/users?${new URLSearchParams({ search })}` : '/users', pageSize);
  const { fixedHeader, layout, isMobile } = useContext(RouteContext);
  const { token } = useContext(ProProvider);
  const headerPinned = layout === 'mix' || (fixedHeader && (layout !== 'side' || isMobile));
  const { locale } = useIntl();
  const navigate = useNavigate();
  const { message } = App.useApp();
  const sendEmail = Form.useWatch('sendEmail', form);
  const email = Form.useWatch('email', form);
  const enteredPassword = Form.useWatch('password', form);
  const traffic = useLiveTraffic(list.data?.items.map((user) => user.id) ?? []);
  const end = traffic.end ?? Date.now();
  const [groups, setGroups] = useState<Group[]>([]),
    [groupError, setGroupError] = useState<unknown>(null);
  const [editing, setEditing] = useState<User | 'create' | null>(null),
    [deleting, setDeleting] = useState<User | null>(null);
  const [editorVersion, setEditorVersion] = useState(0);
  const passwordQuery = useRefreshQuery(editing ? `password-policy:${editorVersion}` : null, getPasswordPolicy);
  const policy = passwordQuery.error ? null : passwordQuery.data;
  const passwordViolation = (failure: unknown) => failure instanceof ApiError && failure.code === 'PASSWORD_POLICY_VIOLATION';
  function characterTypesText(types: readonly (typeof passwordCharacterTypes)[number][]) {
    return new Intl.ListFormat(locale, { type: 'conjunction' }).format(
      types.map((type) => t(`passwordPolicy.${type}`)),
    );
  }
  const requiredTypes = policy ? requiredPasswordTypes(policy) : [];
  const [confirmPass, setConfirmPass] = useState(false),
    [reason, setReason] = useState('');
  const [error, setError] = useState<unknown>(null),
    [busy, setBusy] = useState(false);
  const loadGroups = useCallback(() => {
    setGroupError(null);
    allGroups().then(setGroups).catch(setGroupError);
  }, []);
  useEffect(loadGroups, [loadGroups]);
  const [mailReady, setMailReady] = useState<boolean | null>(null);
  useEffect(() => {
    if (!editing) return;
    const controller = new AbortController();
    getMailSettings(controller.signal).then(settings => {
      if (!controller.signal.aborted) setMailReady(smtpConfigured(settings));
    }).catch(() => { /* 保存结果始终由服务器判断；读取失败不会中断用户编辑。 */ });
    return () => controller.abort();
  }, [editing]);
  function editor(user: User | 'create') {
    setError(null);
    setMailReady(null);
    setEditorVersion((value) => value + 1);
    setEditing(user);
    form.resetFields();
    form.setFieldsValue(userFields(user === 'create' ? undefined : user));
  }
  async function save(values: UserFields) {
    setError(null);
    setBusy(true);
    try {
      if (!editing) return;
      const result = await saveUser(values, editing === 'create' ? undefined : editing, reason, confirmPass);
      // 后台已单独提交用户变更；即使无法投递邮件，也保留成功的保存结果。
      switch (result.emailNotificationStatus) {
        case 'password-unavailable':
          void message.warning(t('mailPasswordUnavailable'), 8);
          break;
        case 'unconfigured':
          void message.warning(<>{t('mailUserUnconfigured')} <Link to="/notifications">{t('mailSettings')}</Link></>, 8);
          break;
        case 'queued':
          void message.success(t('mailUserQueued'));
          break;
        case 'no-email':
          void message.info(t('mailUserNoEmail'));
          break;
        case 'unchanged':
          void message.info(t('mailUnchanged'));
          break;
        default:
          void message.success(t('saved'));
      }
      setEditing(null);
      form.resetFields();
      list.refresh();
    } catch (e) {
      setError(e);
      if (passwordViolation(e)) void passwordQuery.refresh();
    } finally {
      setBusy(false);
      setConfirmPass(false);
      setReason('');
    }
  }
  return (
    <>
      <Heading
        title={t('users')}
        action={
          <>
            <Button onClick={list.refresh}>{t('refresh')}</Button>
            <Button type="primary" onClick={() => editor('create')}>
              {t('createUser')}
            </Button>
          </>
        }
      />
      <section className="panel">
        <Input.Search
          allowClear
          aria-label={t('userSearch')}
          placeholder={t('userSearch')}
          enterButton={t('trafficSearch')}
          maxLength={254}
          style={{ maxWidth: 420, marginBottom: 16 }}
          onSearch={(value) => {
            const keyword = value.trim();
            if (keyword === search && list.page === 1) void list.refresh();
            else {
              list.setPage(1);
              setSearch(keyword);
            }
          }}
        />
        {traffic.failed && (
          <Alert showIcon type="warning" title={t('trafficUnavailable')} />
        )}
        {groupError != null && (
          <ErrorBox error={groupError} retry={loadGroups} />
        )}
        <Records
          result={list}
          width={1330}
          sticky={headerPinned ? { offsetHeader: token.layout?.header?.heightLayoutHeader ?? 56 } : true}
          onPageSizeChange={setPageSize}
          columns={[
            { title: t('username'), dataIndex: 'username' },
            { title: t('mailEmail'), render: (_, u) => u.email || '—' },
            {
              title: t('trafficLastLogin'),
              render: (_, u) =>
                u.lastVpnLoginUtc ? (
                  <>
                    <time dateTime={u.lastVpnLoginUtc}>
                      {timestamp(u.lastVpnLoginUtc, locale)}
                    </time>
                    <br />
                    {u.lastVpnLoginIp ?? '—'}
                  </>
                ) : (
                  '—'
                ),
            },
            {
              title: t('trafficUserBandwidth'),
              render: (_, u) => (
                <Link
                  to={`/traffic?userId=${encodeURIComponent(u.id)}`}
                  state={{ userId: u.id, username: u.username }}
                  title={t('trafficHistory')}
                >
                  <BandwidthChart
                    points={traffic.series[u.id] ?? []}
                    start={end - 60000}
                    end={end}
                    stepMs={1000}
                    mini
                    failed={traffic.failed}
                  />
                </Link>
              ),
            },
            {
              title: t('role'),
              render: (_, u) => t(u.role === 'Admin' ? 'adminRole' : 'vpnRole'),
            },
            {
              title: t('groups'),
              render: (_, u) =>
                u.groupIds.length
                  ? u.groupIds.map((id) => (
                      <Tag key={id}>
                        {groups.find((g) => g.id === id)?.name ||
                          t('unknownGroup')}
                      </Tag>
                    ))
                  : '—',
            },
            {
              title: t('allowMultiLogin'),
              render: (_, u) =>
                t(u.allowMultiLogin === false ? 'disabled' : 'enabled'),
            },
            {
              title: t('status'),
              render: (_, u) => (
                <Tag color={u.enabled ? 'green' : 'default'}>
                  {t(u.enabled ? 'enabled' : 'disabled')}
                </Tag>
              ),
            },
            {
              title: t('action'),
              render: (_, u) => (
                <Space>
                  <Button
                    size="small"
                    onClick={() => navigate(auditPath('/session-history', {}, u.id), {
                      state: { userId: u.id, username: u.username },
                    })}
                  >
                    {t('auditUserSessions')}
                  </Button>
                  <Button size="small" onClick={() => editor(u)}>
                    {t('edit')}
                  </Button>
                  <Button
                    size="small"
                    danger
                    onClick={() => {
                      setError(null);
                      setDeleting(u);
                    }}
                  >
                    {t('remove')}
                  </Button>
                </Space>
              ),
            },
          ]}
        />
      </section>
      <Modal
        title={t(editing === 'create' ? 'createUser' : 'editUser')}
        open={!!editing}
        onCancel={() => {
          if (!busy) {
            setEditing(null);
            form.resetFields();
          }
        }}
        onOk={() => form.submit()}
        okButtonProps={{ disabled: !!groupError }}
        confirmLoading={busy}
        okText={t('save')}
        cancelText={t('cancel')}
        forceRender
      >
        {passwordViolation(error) ? (
          <Alert type="error" showIcon title={t('passwordPolicy.violation')} />
        ) : error != null && <ErrorBox error={error} />}
        {!!passwordQuery.error && (
          <Alert type="error" showIcon title={t('passwordPolicy.unavailable')}
            action={<Button size="small" onClick={() => void passwordQuery.refresh()}>{t('retry')}</Button>} />
        )}
        <Form
          form={form}
          layout="vertical"
          onFinish={(values) => {
            if (editing !== 'create' && values.password) {
              setReason('');
              setConfirmPass(true);
            } else void save(values);
          }}
        >
          <Form.Item
            name="username"
            label={t('username')}
            rules={[{ required: true, message: t('required') }]}
          >
            <Input maxLength={64} autoComplete="off" />
          </Form.Item>
          <Form.Item name="email" label={t('mailEmail')} extra={t('mailOptionalHint')}
            rules={[{ type: 'email', transform: (value?: string) => value?.trim(), message: t('mailAddressInvalid') }]}
          >
            <Input type="email" maxLength={254} autoComplete="off" />
          </Form.Item>
          <Form.Item name="sendEmail" valuePropName="checked"
            extra={sendEmail && <>
              {!email?.trim() && <p>{t('mailEmpty')}</p>}
              {mailReady === false && <p>{t('mailUnavailableHint')} <Link to="/notifications">{t('mailSettings')}</Link></p>}
              {(editing === 'create' || !!enteredPassword) && <p>{t('mailUserPasswordHint')}</p>}
            </>}>
            <Checkbox disabled={!email?.trim() || mailReady === false}>{t('mailAfterSave')}</Checkbox>
          </Form.Item>
          <Form.Item name="role" label={t('role')} rules={[{ required: true }]}>
            <Select
              options={[
                { value: 'Admin', label: t('adminRole') },
                { value: 'User', label: t('vpnRole') },
              ]}
            />
          </Form.Item>
          <Form.Item name="groupIds" label={t('groups')} extra={t('userMultiGroupsHint')}>
            <Select
              mode="multiple"
              optionFilterProp="label"
              options={groups.map((g) => ({ value: g.id, label: g.name }))}
            />
          </Form.Item>
          <Form.Item
            name="allowIntraGroupAccess"
            valuePropName="checked"
            extra={t('intraGroupAccessHint')}
          >
            <Checkbox>{t('allowIntraGroupAccess')}</Checkbox>
          </Form.Item>
          <Form.Item
            name="allowCrossGroupAccess"
            valuePropName="checked"
            extra={t('crossGroupAccessHint')}
          >
            <Checkbox>{t('allowCrossGroupAccess')}</Checkbox>
          </Form.Item>
          {editing && editing !== 'create' && (
            <p className="hint">{t('peerAccessImpact')}</p>
          )}
          <Form.Item
            name="password"
            label={t(editing === 'create' ? 'password' : 'newPassword')}
            extra={editing && <>
              {editing !== 'create' && <div>{t('leavePassword')}</div>}
              {policy ? <>
                <div>{t('passwordPolicy.lengthHint', { min: policy.minimumLength, max: passwordLengthLimit })}</div>
                {requiredTypes.length > 0 && <div>{t('passwordPolicy.typesHint', { types: characterTypesText(requiredTypes) })}</div>}
              </> : !passwordQuery.error && <div role="status">{t('passwordPolicy.loading')}</div>}
            </>}
            rules={[
              { required: editing === 'create', message: t('required') },
              { validator: async (_, value?: string) => {
                if (!value) return;
                if (!policy) throw new Error(t(passwordQuery.error ? 'passwordPolicy.unavailable' : 'passwordPolicy.loading'));
                if (passwordLengthFailure(value, policy.minimumLength)) {
                  throw new Error(t('passwordPolicy.lengthHint', { min: policy.minimumLength, max: passwordLengthLimit }));
                }
                const missing = missingPasswordTypes(value, policy);
                if (missing.length) throw new Error(t('passwordPolicy.typesHint', { types: characterTypesText(missing) }));
              } },
            ]}
          >
            <Input.Password autoComplete="new-password" maxLength={passwordLengthLimit} />
          </Form.Item>
          <Form.Item
            name="allowMultiLogin"
            label={t('allowMultiLogin')}
            extra={t('allowMultiLoginHint')}
            valuePropName="checked"
          >
            <Switch />
          </Form.Item>
          <Form.Item
            name="enabled"
            label={t('enable')}
            valuePropName="checked"
            extra={
              editing && editing !== 'create' ? t('accountImpact') : undefined
            }
          >
            <Switch />
          </Form.Item>
        </Form>
      </Modal>
      <Modal
        open={confirmPass}
        title={t('confirmReset')}
        okButtonProps={{ disabled: !reason.trim() }}
        onOk={() => save(form.getFieldsValue())}
        onCancel={() => setConfirmPass(false)}
        confirmLoading={busy}
        okText={t('confirm')}
        cancelText={t('cancel')}
      >
        <p>{t('confirmResetHint')}</p>
        <Input.TextArea
          aria-label={t('reason')}
          placeholder={t('reason')}
          maxLength={200}
          value={reason}
          onChange={(e) => setReason(e.target.value)}
        />
      </Modal>
      <Modal
        open={!!deleting}
        title={t('confirmRemove')}
        onCancel={() => setDeleting(null)}
        onOk={async () => {
          if (!deleting) return;
          setBusy(true);
          try {
            await api(
              `/users/${deleting.id}?revision=${deleting.revision}`,
              'DELETE',
            );
            setDeleting(null);
            list.refresh();
          } catch (e) {
            setError(e);
          } finally {
            setBusy(false);
          }
        }}
        okButtonProps={{ danger: true }}
        confirmLoading={busy}
        okText={t('remove')}
        cancelText={t('cancel')}
      >
        {error != null && <ErrorBox error={error} />}
        <p>{deleting?.username}</p>
      </Modal>
    </>
  );
}
