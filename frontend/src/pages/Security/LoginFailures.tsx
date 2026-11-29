import { useIntl } from '@umijs/max';
import {
  Alert,
  Button,
  Form,
  Input,
  Select,
  Space,
  type TableColumnsType,
} from 'antd';
import { useState } from 'react';
import {
  ErrorBox,
  Heading,
  Pending,
  usePage,
  useText,
} from '@/components/common';
import Records from '@/components/Records';
import { timestamp } from '@/services/vpn/api';
import {
  getLoginSecurityRule,
  type LoginEntry,
  type LoginFailure,
  type LoginFailureFilters,
  loginFailuresEndpoint,
  loginFailuresPath,
  type LoginSecurityRule,
} from '@/services/vpn/security';
import { useIpLocations } from '@/services/vpn/useIpLocations';
import { useRefreshQuery } from '@/services/vpn/useRefreshQuery';
import { LoginRuleForm } from './RuleForm';
import SourceIpLocation from './SourceIpLocation';
import './security.less';

const loginEntries = { admin: 'mailAdmin', vpn: 'mailVpn' } as const;
const loginReasons = new Map<string, Parameters<ReturnType<typeof useText>>[0]>(
  [
    ['invalid_credentials', 'security.loginInvalidCredentials'],
    ['access_denied', 'security.loginAccessDenied'],
  ],
);

export default function LoginFailures() {
  const t = useText();
  const { locale } = useIntl();
  const [form] = Form.useForm<LoginFailureFilters>();
  const [path, setPath] = useState(loginFailuresEndpoint);
  const [invalidRange, setInvalidRange] = useState(false);
  const [locationRefresh, setLocationRefresh] = useState(0);
  const list = usePage<LoginFailure>(path);
  const locations = useIpLocations(
    list.data?.items.map((row) => row.sourceIp ?? '') ?? [],
    locationRefresh,
  );
  const rules = useRefreshQuery('/security/login-rule', getLoginSecurityRule);
  const [savedRule, setSavedRule] = useState<LoginSecurityRule | null>(null);
  const rule =
    savedRule && savedRule.revision > (rules.data?.revision ?? 0)
      ? savedRule
      : rules.data;

  function search(draft: LoginFailureFilters) {
    const next = loginFailuresPath(draft);
    setInvalidRange(next === null);
    if (!next) return;
    if (path === next && list.page === 1) void list.refresh();
    else {
      list.setPage(1);
      setPath(next);
    }
  }

  const columns: TableColumnsType<LoginFailure> = [
    {
      title: t('occurred'),
      width: 170,
      render: (_, row) => timestamp(row.occurredAt, locale),
    },
    {
      title: t('security.loginEntry'),
      width: 120,
      render: (_, row) => t(loginEntries[row.entry]),
    },
    {
      title: t('security.loginSubmittedAccount'),
      width: 150,
      // 原样展示提交的账号文本，并隔离其中的双向文字。
      render: (_, row) => (
        <bdi className="security-raw">{row.username || '—'}</bdi>
      ),
    },
    {
      title: t('security.sourceIp'),
      width: 155,
      render: (_, row) => (
        <SourceIpLocation
          sourceIp={row.sourceIp}
          location={locations?.get(row.sourceIp?.trim() ?? '')}
        />
      ),
    },
    {
      title: t('security.loginReason'),
      width: 162,
      render: (_, row) =>
        t(loginReasons.get(row.reasonCode) ?? 'security.loginDenied'),
    },
    {
      title: t('security.loginTriggeredLock'),
      render: (_, row) =>
        row.accountLockedUntil || row.sourceLockedUntil ? (
          <>
            {row.accountLockedUntil && (
              <div>
                {t('security.loginAccountLockedUntil', {
                  time: timestamp(row.accountLockedUntil, locale),
                })}
              </div>
            )}
            {row.sourceLockedUntil && (
              <div>
                {t('security.loginSourceLockedUntil', {
                  time: timestamp(row.sourceLockedUntil, locale),
                })}
              </div>
            )}
          </>
        ) : (
          '—'
        ),
    },
  ];

  return (
    <div className="security-page">
      <Heading
        title={t('security.loginFailures')}
        action={
          <Button
            onClick={() => {
              void list.refresh();
              void rules.refresh();
              setLocationRefresh((version) => version + 1);
            }}
          >
            {t('refresh')}
          </Button>
        }
      />
      <section
        className="panel security-rule"
        aria-labelledby="security-login-rule"
      >
        <h2 id="security-login-rule">{t('security.loginRule')}</h2>
        <p className="hint">{t('security.loginRuleHint')}</p>
        {!!rules.error && (
          <ErrorBox error={rules.error} retry={() => void rules.refresh()} />
        )}
        {rule ? (
          <LoginRuleForm
            key={rule.revision}
            rule={rule}
            reload={() => void rules.refresh()}
            onSaved={setSavedRule}
          />
        ) : (
          !rules.error && <Pending />
        )}
      </section>
      <section className="panel" aria-labelledby="security-login-records">
        <h2 id="security-login-records">{t('security.loginRecords')}</h2>
        <Form
          form={form}
          name="loginFailureFilters"
          layout="vertical"
          onFinish={search}
        >
          <div className="audit-filters security-login-filters">
            <Form.Item
              name="username"
              label={t('security.loginSubmittedAccount')}
            >
              <Input
                allowClear
                maxLength={64}
                autoComplete="off"
                spellCheck={false}
              />
            </Form.Item>
            <Form.Item name="ip" label={t('security.sourceIp')}>
              <Input
                allowClear
                placeholder={t('security.ipHint')}
                autoComplete="off"
                spellCheck={false}
              />
            </Form.Item>
            <Form.Item name="entry" label={t('security.loginEntry')}>
              <Select<LoginEntry>
                allowClear
                options={[
                  { value: 'admin', label: t(loginEntries.admin) },
                  { value: 'vpn', label: t(loginEntries.vpn) },
                ]}
              />
            </Form.Item>
            <Form.Item name="from" label={t('trafficFrom')}>
              <Input type="datetime-local" step={60} />
            </Form.Item>
            <Form.Item name="to" label={t('auditTo')}>
              <Input type="datetime-local" step={60} />
            </Form.Item>
          </div>
          {invalidRange && (
            <Alert type="error" showIcon title={t('auditRangeInvalid')} />
          )}
          <Space className="security-login-filter-actions" wrap>
            <Button htmlType="submit" type="primary">
              {t('security.filter')}
            </Button>
            <Button
              onClick={() => {
                form.resetFields();
                search({});
              }}
            >
              {t('security.clearFilter')}
            </Button>
          </Space>
        </Form>
        <Records result={list} width={990} columns={columns} />
        <p className="hint">{t('timeZone')}</p>
      </section>
    </div>
  );
}
