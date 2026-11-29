import { useIntl } from '@umijs/max';
import { Button, type TableColumnsType } from 'antd';
import { useState } from 'react';
import { ErrorBox, Heading, Pending, useText } from '@/components/common';
import Records from '@/components/Records';
import { timestamp } from '@/services/vpn/api';
import { getSecurityStatus, type SecurityEvent } from '@/services/vpn/security';
import { useIpLocations } from '@/services/vpn/useIpLocations';
import { useRefreshQuery } from '@/services/vpn/useRefreshQuery';
import IpFilter, { useSecurityList } from './IpFilter';
import SourceIpLocation from './SourceIpLocation';
import './security.less';

export default function Events() {
  const t = useText();
  const intl = useIntl();
  const { list, search } = useSecurityList<SecurityEvent>('events');
  const [locationRefresh, setLocationRefresh] = useState(0);
  const locations = useIpLocations(
    list.data?.items.map((row) => row.sourceIp ?? '') ?? [],
    locationRefresh,
  );
  const metrics = useRefreshQuery('/security/status', getSecurityStatus);
  const columns: TableColumnsType<SecurityEvent> = [
    {
      title: t('occurred'),
      width: 175,
      render: (_, row) => timestamp(row.occurredAt, intl.locale),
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
      title: t('security.entry'),
      width: 110,
      render: (_, row) => {
        const id = `security.entry.${row.entry}`;
        return Object.hasOwn(intl.messages, id)
          ? intl.formatMessage({ id })
          : row.entry;
      },
    },
    {
      title: t('reason'),
      width: 200,
      render: (_, row) => {
        const id = `security.reason.${row.reasonCode}`;
        return (
          <>
            {Object.hasOwn(intl.messages, id)
              ? intl.formatMessage({ id })
              : t('security.otherReason')}
            <br />
            <code className="security-raw">{row.reasonCode}</code>
          </>
        );
      },
    },
    {
      title: t('security.requestTarget'),
      // 请求目标保留原始文本，避免路径或 URL 触发浏览器导航、渲染或解析。
      render: (_, row) =>
        row.requestTarget == null ? (
          '—'
        ) : (
          <bdi className="security-raw">{row.requestTarget}</bdi>
        ),
    },
    {
      title: t('security.countsForBan'),
      width: 105,
      render: (_, row) =>
        t(row.countsForBan ? 'security.counted' : 'security.observed'),
    },
  ];
  const status = metrics.data;
  const number = (value: number | null) =>
    value == null ? '—' : intl.formatNumber(value);

  return (
    <div className="security-page">
      <Heading
        title={t('security.events')}
        action={
          <Button
            onClick={() => {
              void list.refresh();
              void metrics.refresh();
              setLocationRefresh((version) => version + 1);
            }}
          >
            {t('refresh')}
          </Button>
        }
      />
      <section className="panel" aria-labelledby="security-metrics">
        <h2 id="security-metrics">{t('security.collection')}</h2>
        {metrics.error ? (
          <ErrorBox
            error={metrics.error}
            retry={() => void metrics.refresh()}
          />
        ) : !status ? (
          <Pending />
        ) : (
          <>
            {!status.available && (
              <p className="hint">{t('security.statusUnavailable')}</p>
            )}
            <dl className="security-metrics">
              <div>
                <dt>{t('security.queueDepth')}</dt>
                <dd>{number(status.queueDepth)}</dd>
              </div>
              <div>
                <dt>{t('security.writeFailures')}</dt>
                <dd>{number(status.writeFailures)}</dd>
              </div>
              <div>
                <dt>{t('security.droppedEvents')}</dt>
                <dd>{number(status.droppedEvents)}</dd>
              </div>
              <div>
                <dt>{t('security.lastSuccessAt')}</dt>
                <dd>
                  {timestamp(status.lastSuccessAt ?? undefined, intl.locale)}
                </dd>
              </div>
            </dl>
          </>
        )}
      </section>
      <section className="panel">
        <IpFilter id="security-event-ip" onSearch={search} />
        <Records result={list} width={990} columns={columns} />
        <p className="hint">{t('timeZone')}</p>
      </section>
    </div>
  );
}
