import { useIntl } from '@umijs/max';
import { Alert, Button } from 'antd';
import { ErrorBox, Pending, useText } from '@/components/common';
import { api, timestamp } from '@/services/vpn/api';
import { useVpnRealtimeRefresh } from '@/services/vpn/realtime';
import { useRefreshQuery } from '@/services/vpn/useRefreshQuery';

interface CollectionHealth {
  pendingBatches: number;
  writeFailures: number;
  droppedPackets: number;
  finalFlushFailures: number;
  lastSuccessUtc: string | null;
}
export default function CollectionStatus() {
  const t = useText();
  const { locale } = useIntl();
  const path = '/session-history/collection-status';
  const { data, error, refresh } = useRefreshQuery(path, (signal) =>
    api<CollectionHealth>(path, 'GET', undefined, signal),
  );
  useVpnRealtimeRefresh('sessionAudit', refresh);
  const description =
    data &&
    t('auditHealthCounts', {
      pending: data.pendingBatches,
      failures: data.writeFailures,
      dropped: data.droppedPackets,
      final: data.finalFlushFailures,
      last: timestamp(data.lastSuccessUtc ?? undefined, locale),
    });
  const issues =
    !!data &&
    (data.writeFailures > 0 ||
      data.droppedPackets > 0 ||
      data.finalFlushFailures > 0);
  return (
    <details className="panel">
      <summary>
        {t('auditHealth')}
        {issues ? ` · ${t('auditHealthIssues')}` : ''}
      </summary>
      {error ? (
        <ErrorBox error={error} retry={refresh} />
      ) : data ? (
        <Alert
          showIcon
          type={issues ? 'warning' : 'info'}
          title={description}
          action={
            <Button size="small" onClick={refresh}>
              {t('refresh')}
            </Button>
          }
        />
      ) : (
        <Pending />
      )}
    </details>
  );
}
