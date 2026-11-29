import { useIntl } from '@umijs/max';
import { Alert, Button, Descriptions, Drawer, Table } from 'antd';
import { useEffect, useState } from 'react';
import { ErrorBox, Pager, Pending, useText } from '@/components/common';
import { api, timestamp } from '@/services/vpn/api';
import {
  type AuditFilters,
  type AuditSession,
  type ResourceDetails,
  auditResourcePath,
} from '@/services/vpn/sessionAudit';
import { formatTraffic } from '@/services/vpn/traffic';
import { useVpnRealtimeRefresh } from '@/services/vpn/realtime';
import { useRefreshQuery } from '@/services/vpn/useRefreshQuery';

export function auditStateLabel(session: AuditSession) {
  switch (session.auditState) {
    case 'complete':
      return 'auditComplete';
    case 'partial':
      return 'auditPartial';
    case 'collecting':
      return session.endedAt ? 'auditFlushing' : 'auditCollecting';
    default:
      return 'auditUncollected';
  }
}
export default function ResourceDrawer({
  session,
  filters,
  close,
}: {
  session: AuditSession;
  filters: AuditFilters;
  close: () => void;
}) {
  const t = useText();
  const intl = useIntl();
  const [page, setPage] = useState(1);
  const path = auditResourcePath(session.id, filters, page);
  const { data, error, refresh } = useRefreshQuery(path, (signal) =>
    api<ResourceDetails>(path, 'GET', undefined, signal),
  );
  useVpnRealtimeRefresh('sessionAudit', refresh);
  useEffect(() => {
    if (data && page > 1 && !data.resources.items.length) {
      setPage(Math.max(1, Math.ceil(data.resources.total / data.resources.pageSize)));
    }
  }, [data, page]);
  const entry = data?.session ?? session;
  const unknown = entry.auditState === 'uncollected';
  function reason(value?: string) {
    if (!value) return '—';
    if (value.startsWith('admin: '))
      return t('reason.admin', { reason: value.slice(7) });
    const id = `reason.${value}`;
    return Object.hasOwn(intl.messages, id)
      ? intl.formatMessage({ id })
      : value;
  }
  return (
    <Drawer
      open
      onClose={close}
      size="large"
      title={t('auditDetails')}
      extra={<Button onClick={refresh}>{t('refresh')}</Button>}
    >
      <Descriptions
        bordered
        size="small"
        column={{ xs: 1, sm: 2, md: 2 }}
        items={[
          { label: t('username'), children: entry.username },
          { label: t('groupName'), children: entry.groupName },
          { label: t('auditSourceIp'), children: entry.remoteAddress },
          { label: t('assigned'), children: entry.address },
          { label: t('auditCapture'), children: t(auditStateLabel(entry)) },
          {
            label: t('started'),
            children: timestamp(entry.startedAt, intl.locale),
          },
          {
            label: t('ended'),
            children: timestamp(entry.endedAt, intl.locale),
          },
          {
            label: t('received'),
            children: entry.endedAt
              ? formatTraffic(entry.bytesReceived, intl.locale)
              : t('auditSettledOnEnd'),
          },
          {
            label: t('sent'),
            children: entry.endedAt
              ? formatTraffic(entry.bytesSent, intl.locale)
              : t('auditSettledOnEnd'),
          },
          { label: t('reason'), children: reason(entry.reason) },
        ]}
      />
      <h3>{t('auditResources')}</h3>
      <p>{t('auditScope')}</p>
      {error != null ? (
        <ErrorBox error={error} retry={refresh} />
      ) : !data ? (
        <Pending />
      ) : (
        <>
          {unknown && (
            <Alert showIcon type="info" title={t('auditLegacyHint')} />
          )}
          {entry.auditState === 'partial' && (
            <Alert
              showIcon
              type="warning"
              title={t('auditGapHint', {
                from: timestamp(
                  entry.gapFromUtc ?? entry.startedAt,
                  intl.locale,
                ),
                to:
                  entry.gapToUtc || entry.endedAt
                    ? timestamp(entry.gapToUtc ?? entry.endedAt, intl.locale)
                    : t('auditNow'),
              })}
            />
          )}
          {!unknown && (
            <Table
              rowKey="targetIp"
              size="small"
              pagination={false}
              scroll={{ x: 660 }}
              dataSource={data.resources.items}
              locale={{ emptyText: t('auditNoTargets') }}
              columns={[
                { title: t('auditTargetIp'), dataIndex: 'targetIp' },
                {
                  title: t('auditFirstSeen'),
                  render: (_, row) => timestamp(row.firstSeenUtc, intl.locale),
                },
                {
                  title: t('auditLastSeen'),
                  render: (_, row) => timestamp(row.lastSeenUtc, intl.locale),
                },
                {
                  title: t('auditPackets'),
                  render: (_, row) => intl.formatNumber(row.packets),
                },
                {
                  title: t('auditUpload'),
                  render: (_, row) => formatTraffic(row.bytes, intl.locale),
                },
              ]}
            />
          )}
          <Pager
            page={page}
            pageSize={data.resources.pageSize}
            total={data.resources.total}
            onChange={setPage}
          />
        </>
      )}
    </Drawer>
  );
}
