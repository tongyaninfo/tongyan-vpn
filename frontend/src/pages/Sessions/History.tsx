import { useIntl, useLocation, useNavigate } from '@umijs/max';
import { Alert, Button, Form, Input, Space } from 'antd';
import { useState } from 'react';
import { Heading, usePage, useText } from '@/components/common';
import Records from '@/components/Records';
import { timestamp } from '@/services/vpn/api';
import { useVpnRealtimeRefresh } from '@/services/vpn/realtime';
import {
  type AuditAccount,
  type AuditFilters,
  type AuditSession,
  auditFilters,
  auditPath,
} from '@/services/vpn/sessionAudit';
import CollectionStatus from './CollectionStatus';
import ResourceDrawer, { auditStateLabel } from './ResourceDrawer';

function AccountSessions({
  account,
  filters,
  onBack,
}: {
  account: { userId: string; username?: string };
  filters: AuditFilters;
  onBack: () => void;
}) {
  const t = useText();
  const { locale } = useIntl();
  const list = usePage<AuditSession>(
    auditPath('/session-history', filters, account.userId),
  );
  useVpnRealtimeRefresh('sessionAudit', list.refresh);
  const [selected, setSelected] = useState<AuditSession | null>(null);
  return (
    <section className="panel">
      <div className="audit-list-heading">
        <h2>{account.username ?? list.data?.items[0]?.username ?? t('auditUserSessions')}</h2>
        <Space wrap>
          <Button onClick={onBack}>{t('auditAccounts')}</Button>
          <Button onClick={list.refresh}>{t('refresh')}</Button>
        </Space>
      </div>
      <Records
        result={list}
        width={1000}
        columns={[
          { title: t('username'), dataIndex: 'username' },
          { title: t('groupName'), dataIndex: 'groupName' },
          { title: t('auditSourceIp'), dataIndex: 'remoteAddress' },
          { title: t('assigned'), dataIndex: 'address' },
          {
            title: t('started'),
            render: (_, row) => timestamp(row.startedAt, locale),
          },
          {
            title: t('ended'),
            render: (_, row) => timestamp(row.endedAt, locale),
          },
          {
            title: t('auditTargets'),
            render: (_, row) => row.targetCount ?? '—',
          },
          {
            title: t('auditCapture'),
            render: (_, row) => t(auditStateLabel(row)),
          },
          {
            title: t('action'),
            fixed: 'end',
            render: (_, row) => (
              <Button size="small" onClick={() => setSelected(row)}>
                {t('auditDetails')}
              </Button>
            ),
          },
        ]}
      />
      {selected && (
        <ResourceDrawer
          key={selected.id}
          session={selected}
          filters={filters}
          close={() => setSelected(null)}
        />
      )}
    </section>
  );
}

function AuditAccounts({ filters }: { filters: AuditFilters }) {
  const t = useText();
  const { locale } = useIntl();
  const [account, setAccount] = useState<AuditAccount | null>(null);
  const accounts = usePage<AuditAccount>(auditPath('/session-history/accounts', filters));
  // 钻取期间保留账号列表的页码，仅刷新当前展示的会话列表。
  useVpnRealtimeRefresh(account ? null : 'sessionAudit', accounts.refresh);
  if (account) {
    return (
      <AccountSessions account={account} filters={filters} onBack={() => setAccount(null)} />
    );
  }
  return (
    <section className="panel">
      <div className="audit-list-heading">
        <h2>{t('auditAccounts')}</h2>
        <Button onClick={accounts.refresh}>{t('refresh')}</Button>
      </div>
      <Records
        result={accounts}
        width={480}
        rowKey="userId"
        columns={[
          {
            title: t('username'),
            dataIndex: 'username',
            render: (name: string, row) => (
              <Button type="link" size="small" onClick={() => setAccount(row)}>
                {name}
              </Button>
            ),
          },
          { title: t('auditSessions'), dataIndex: 'sessionCount' },
          {
            title: t('auditLastStarted'),
            render: (_, row) => timestamp(row.lastStartedAt, locale),
          },
        ]}
      />
    </section>
  );
}

export default function History() {
  const t = useText();
  const location = useLocation();
  const navigate = useNavigate();
  // 账号名仅用于显示，查询只使用 URL 中的稳定 ID，刷新或复制地址后仍能准确定位。
  const focusedId = new URLSearchParams(location.search).get('userId');
  const origin = location.state as { userId?: string; username?: string } | null;
  const [form] = Form.useForm<AuditFilters>();
  const ipv4Rules = [
    {
      pattern:
        /^(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)$/,
      message: t('auditInvalidIp'),
    },
  ];
  const [filters, setFilters] = useState<AuditFilters>({});
  const [searchRevision, setSearchRevision] = useState(0);
  const [invalid, setInvalid] = useState(false);
  function submit(draft: AuditFilters) {
    const next = auditFilters(draft);
    setInvalid(!next);
    if (!next) return;
    setFilters(next);
    setSearchRevision((n) => n + 1);
  }
  return (
    <div className="session-audit">
      <Heading title={t('clientAudit')} />
      <section className="panel">
        <Form form={form} layout="vertical" onFinish={submit}>
          <div className="audit-filters">
            <Form.Item label={t('username')} name="username">
              <Input allowClear maxLength={64} />
            </Form.Item>
            <Form.Item label={t('groupName')} name="groupName">
              <Input allowClear maxLength={64} />
            </Form.Item>
            <Form.Item
              label={t('auditSourceIp')}
              name="sourceIp"
              rules={ipv4Rules}
            >
              <Input allowClear maxLength={15} />
            </Form.Item>
            <Form.Item
              label={t('auditTargetIp')}
              name="targetIp"
              rules={ipv4Rules}
            >
              <Input allowClear maxLength={15} />
            </Form.Item>
            <Form.Item label={t('trafficFrom')} name="from">
              <Input type="datetime-local" step={60} />
            </Form.Item>
            <Form.Item label={t('auditTo')} name="to">
              <Input type="datetime-local" step={60} />
            </Form.Item>
          </div>
          {invalid && (
            <Alert showIcon type="error" title={t('auditRangeInvalid')} />
          )}
          <Space wrap>
            <Button htmlType="submit" type="primary">
              {t('trafficSearch')}
            </Button>
            <Button
              onClick={() => {
                form.resetFields();
                submit({});
              }}
            >
              {t('auditReset')}
            </Button>
          </Space>
        </Form>
      </section>
      {focusedId ? (
        <AccountSessions
          key={`${focusedId}:${searchRevision}`}
          account={{ userId: focusedId, username: origin?.userId === focusedId ? origin.username : undefined }}
          filters={filters}
          onBack={() => navigate('/session-history', { replace: true })}
        />
      ) : (
        <AuditAccounts key={searchRevision} filters={filters} />
      )}
      <CollectionStatus />
    </div>
  );
}
