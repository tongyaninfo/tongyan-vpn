import { useIntl } from '@umijs/max';
import { Alert } from 'antd';
import { Pending, useText } from '@/components/common';
import { api, type ManagedNetworkStatus, timestamp } from '@/services/vpn/api';
import { useRefreshQuery } from '@/services/vpn/useRefreshQuery';
import TunNameEditor from './TunNameEditor';

const stateLabels = {
  manual: 'netManualState',
  pending: 'netPending',
  applied: 'netApplied',
  failed: 'netFailed',
} as const;

const reasons = {
  'invalid-mode': 'netInvalidConfig',
  'invalid-interface': 'netInvalidInterface',
  'network-interface-invalid': 'netInvalidInterface',
  'plan-limit': 'netInvalidPlan',
  'network-plan-invalid': 'netInvalidPlan',
  'policy-read-failed': 'netPolicyRead',
  'audit-unavailable': 'netAudit',
  'network-forwarding-disabled': 'netForwarding',
  'network-route-conflict': 'netRouteConflict',
  'network-table-conflict': 'netTableConflict',
  'apply-failed': 'netApplyError',
  'network-command-failed': 'netApplyError',
  'network-command-timeout': 'netTimeout',
  'network-rollback-failed': 'netRollback',
  'network-ownership-invalid': 'netOwnership',
} as const;

export default function ManagedNetworkPanel({ reload }: { reload: number }) {
  const t = useText();
  const { locale } = useIntl();
  const { data, error, refresh } = useRefreshQuery(String(reload), signal =>
    api<ManagedNetworkStatus>('/settings/managed-network', 'GET', undefined, signal));
  // 刷新失败时必须遮住旧的已生效状态；首次部署遇到旧版 Daemon 或 API 时也使用未知态。
  if (error || (data && (!Object.hasOwn(stateLabels, data.state) ||
    (data.mode !== 'manual' && data.mode !== 'managed')))) {
    return <Alert type="warning" showIcon title={t('netUnknown')} description={t('netUnavailable')} />;
  }
  if (!data) return <Pending />;
  // 托管模式明确返回 null 表示由内核按目的地选路；滚动升级时仍按旧 Daemon 报告的接口名展示。
  const egress = data.mode === 'managed' && data.egress === null
    ? t('netSystemEgress') : data.egress || '—';
  const reasonLabel = data.reason && Object.hasOwn(reasons, data.reason)
    ? reasons[data.reason as keyof typeof reasons] : null;
  return (
    <>
      <dl className="settings-facts">
        <div><dt>{t('netMode')}</dt><dd>{t(data.mode === 'managed' ? 'netManaged' : 'netManual')}</dd></div>
        <div>
          <dt>{t('status')}</dt>
          <dd>{t(stateLabels[data.state])}</dd>
          {data.state === 'applied' && <dd className="hint">{t('netVerified')}</dd>}
        </div>
        <div><dt>{t('netLastApplied')}</dt><dd>{timestamp(data.lastAppliedAt ?? undefined, locale)}</dd></div>
        <TunNameEditor
          reload={reload}
          reportedName={data.tun}
          refreshNetwork={refresh}
        />
        <div><dt>{t('netEgress')}</dt><dd>{egress}</dd></div>
        <div><dt>{t('netPoolRoutes')}</dt><dd>{data.lastAppliedAt ? data.pools : '—'}</dd></div>
        <div><dt>{t('netNatRules')}</dt><dd>{data.lastAppliedAt ? data.natRules : '—'}</dd></div>
      </dl>
      {data.reason && (
        <Alert type={data.state === 'failed' ? 'error' : 'info'} showIcon
          title={reasonLabel ? t(reasonLabel) : t('reason')} description={<code>{data.reason}</code>} />
      )}
    </>
  );
}
