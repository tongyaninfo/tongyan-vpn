import { useIntl } from '@umijs/max';
import { Alert, App, Button, Modal, Tag, type TableColumnsType } from 'antd';
import { useEffect, useRef, useState } from 'react';
import { ErrorBox, Heading, Pending, useText } from '@/components/common';
import Records from '@/components/Records';
import { ApiError, timestamp } from '@/services/vpn/api';
import {
  confirmedByListener,
  getSecurityRule,
  getSecurityStatus,
  releaseSecurityBan,
  type SecurityBan,
  type SecurityRule,
} from '@/services/vpn/security';
import { useRefreshQuery } from '@/services/vpn/useRefreshQuery';
import IpFilter, { useSecurityList } from './IpFilter';
import RuleForm from './RuleForm';
import './security.less';

function ApplicationStatus({ applied }: { applied: boolean }) {
  const t = useText();
  return (
    <Tag color={applied ? 'success' : 'warning'} role="status">
      {t(applied ? 'security.applied' : 'security.pending')}
    </Tag>
  );
}

export default function Blacklist() {
  const t = useText();
  const intl = useIntl();
  const { message } = App.useApp();
  const { list, search } = useSecurityList<SecurityBan>('blacklist');
  const rules = useRefreshQuery('/security/rule', getSecurityRule);
  const {
    data: statusData,
    error: statusError,
    refresh: refreshStatus,
  } = useRefreshQuery('/security/status', getSecurityStatus);
  const status = statusError ? null : statusData;
  const [savedRule, setSavedRule] = useState<SecurityRule | null>(null);
  const [releasedGeneration, setReleasedGeneration] = useState<number>();
  const [selected, setSelected] = useState<SecurityBan | null>(null);
  const [releaseError, setReleaseError] = useState<unknown>(null);
  const [releasing, setReleasing] = useState(false);
  const releaseLock = useRef(false);

  const rule =
    savedRule && savedRule.revision > (rules.data?.revision ?? 0)
      ? savedRule
      : rules.data;
  const ruleApplied = confirmedByListener(status, 'rule', rule?.revision);
  const blacklistApplied = confirmedByListener(
    status,
    'blacklist',
    releasedGeneration,
  );
  const releaseConflict =
    releaseError instanceof ApiError && releaseError.status === 409;
  const waitingForListener = !!status && (!ruleApplied || !blacklistApplied);

  useEffect(() => {
    if (!waitingForListener) return;
    const timer = window.setInterval(() => {
      if (!document.hidden) void refreshStatus();
    }, 4000);
    return () => window.clearInterval(timer);
  }, [waitingForListener, refreshStatus]);

  function refreshPage() {
    void list.refresh();
    void rules.refresh();
    void refreshStatus();
  }

  async function release() {
    if (!selected || releaseLock.current || releaseConflict) return;
    releaseLock.current = true;
    setReleasing(true);
    setReleaseError(null);
    try {
      // 弹窗打开时固定本次封禁的 ID。相同来源随后产生的封禁需要另一次确认。
      const { banGeneration } = await releaseSecurityBan(selected.id);
      setReleasedGeneration(banGeneration);
      setSelected(null);
      void message.success(t('security.releaseSaved'));
      void list.refresh();
      void refreshStatus();
    } catch (error) {
      setReleaseError(error);
      if (error instanceof ApiError && error.status === 409) {
        void list.refresh();
        void refreshStatus();
      }
    } finally {
      releaseLock.current = false;
      setReleasing(false);
    }
  }

  const columns: TableColumnsType<SecurityBan> = [
    {
      title: t('security.sourceIp'),
      width: 205,
      render: (_, row) => <span className="security-raw">{row.sourceIp}</span>,
    },
    {
      title: t('security.bannedAt'),
      render: (_, row) => timestamp(row.bannedAt, intl.locale),
    },
    {
      title: t('security.triggerCount'),
      render: (_, row) => intl.formatNumber(row.triggerCount),
    },
    {
      title: t('action'),
      fixed: 'end',
      width: 110,
      render: (_, row) => (
        <Button
          danger
          size="small"
          onClick={() => {
            setReleaseError(null);
            setSelected(row);
          }}
        >
          {t('security.release')}
        </Button>
      ),
    },
  ];

  return (
    <div className="security-page">
      <Heading
        title={t('security.blacklist')}
        action={<Button onClick={refreshPage}>{t('refresh')}</Button>}
      />
      <section className="panel security-rule" aria-labelledby="security-rule">
        <h2 id="security-rule">{t('security.rule')}</h2>
        {!!rules.error && (
          <ErrorBox error={rules.error} retry={() => void rules.refresh()} />
        )}
        {!!statusError && (
          <ErrorBox error={statusError} retry={() => void refreshStatus()} />
        )}
        {rule ? (
          <>
            <div className="security-status">
              <ApplicationStatus applied={ruleApplied} />
              {status?.available === false && (
                <span className="hint">{t('security.statusUnavailable')}</span>
              )}
            </div>
            <p className="hint">{t('security.ruleHint')}</p>
            <RuleForm
              key={rule.revision}
              rule={rule}
              reload={() => void rules.refresh()}
              onSaved={(next) => {
                setSavedRule(next);
                void refreshStatus();
              }}
            />
          </>
        ) : (
          !rules.error && <Pending />
        )}
      </section>
      <section className="panel" aria-labelledby="security-active-bans">
        <h2 id="security-active-bans">{t('security.activeBans')}</h2>
        <div className="security-status">
          <ApplicationStatus applied={blacklistApplied} />
          <span className="hint">{t('security.activeBansHint')}</span>
        </div>
        <IpFilter id="security-ban-ip" onSearch={search} />
        <Records result={list} width={690} columns={columns} />
        <p className="hint">{t('timeZone')}</p>
      </section>
      <Modal
        open={selected !== null}
        title={t('security.release')}
        okText={t('confirm')}
        cancelText={t('cancel')}
        okButtonProps={{ danger: true, disabled: releaseConflict }}
        confirmLoading={releasing}
        onOk={() => void release()}
        onCancel={() => {
          if (!releaseLock.current) setSelected(null);
        }}
      >
        {releaseConflict ? (
          <Alert type="error" showIcon title={t('security.releaseConflict')} />
        ) : (
          !!releaseError && <ErrorBox error={releaseError} />
        )}
        <p>{t('security.confirmRelease', { ip: selected?.sourceIp ?? '' })}</p>
      </Modal>
    </div>
  );
}
