import { Link, useIntl } from '@umijs/max';
import { Alert, App, Button, Input, Modal, type TableColumnsType } from 'antd';
import { useState } from 'react';
import { ErrorBox, Heading, usePage, useText } from '@/components/common';
import Records from '@/components/Records';
import { useVpnRealtimeRefresh } from '../../services/vpn/realtime';
import { ApiError, api, type Session, timestamp } from '@/services/vpn/api';
import { formatDecimalTraffic } from '@/services/vpn/traffic';

export function SessionTable({ history = false }: { history?: boolean }) {
  const intl = useIntl();
  const { message } = App.useApp();
  const t = useText(),
    list = usePage<Session>(history ? '/session-history' : '/sessions');
  useVpnRealtimeRefresh(history ? 'sessionAudit' : 'sessions', list.refresh);
  const [selected, setSelected] = useState<Session | null>(null),
    [reason, setReason] = useState('');
  const [error, setError] = useState<unknown>(null),
    [busy, setBusy] = useState(false);
  const columns: TableColumnsType<Session> = [
    { title: t('username'), dataIndex: 'username' },
    { title: t('groupName'), dataIndex: 'groupName' },
    { title: t('assigned'), dataIndex: 'address' },
    { title: t('remote'), dataIndex: 'remoteAddress' },
    { title: t('channel'), render: (_, s) => s.channel || t('unreported') },
    {
      title: t('authMethod'),
      render: (_, s) =>
        s.authMethod === 'Password'
          ? t('authSource')
          : s.authMethod || t('unreported'),
    },
    {
      title: t('started'),
      render: (_, s) => timestamp(s.startedAt, intl.locale),
    },
    // 数据面按服务端收发计数，服务端接收对应客户端上传。
    {
      title: t(history ? 'received' : 'sessionUpload'),
      render: (_, s) =>
        history
          ? intl.formatNumber(s.bytesReceived)
          : formatDecimalTraffic(s.bytesReceived, intl.locale),
    },
    {
      title: t(history ? 'sent' : 'sessionDownload'),
      render: (_, s) =>
        history
          ? intl.formatNumber(s.bytesSent)
          : formatDecimalTraffic(s.bytesSent, intl.locale),
    },
  ];
  if (history)
    columns.push(
      {
        title: t('ended'),
        render: (_, s) => timestamp(s.endedAt, intl.locale),
      },
      {
        title: t('reason'),
        dataIndex: 'reason',
        render: (reason?: string) => {
          if (!reason) return '—';
          // 操作员录入的说明保留原文，仅翻译服务端定义的终止原因。
          if (reason.startsWith('admin: '))
            return t('reason.admin', { reason: reason.slice(7) });
          const id = `reason.${reason}`;
          return Object.hasOwn(intl.messages, id)
            ? intl.formatMessage({ id })
            : reason;
        },
      },
    );
  else
    columns.push({
      title: t('action'),
      fixed: 'end',
      render: (_, s) => (
        <Button
          size="small"
          danger
          onClick={() => {
            setError(null);
            setSelected(s);
            setReason('');
          }}
        >
          {t('disconnect')}
        </Button>
      ),
    });
  return (
    <>
      <Heading
        title={t(history ? 'history' : 'sessions')}
        action={<Button onClick={list.refresh}>{t('refresh')}</Button>}
      />
      <section className="panel">
        {!history &&
        list.error instanceof ApiError &&
        list.error.code === 'TUNNEL_UNAVAILABLE' ? (
          <Alert
            type="warning"
            showIcon
            title={t(
              list.error.detail?.reason === 'IPC_NOT_FOUND'
                ? 'sessionIpcMissing'
                : 'ovTunnelUnavailable',
            )}
            description={t('sessionIpcGuide')}
            action={<Link to="/session-history">{t('clientAudit')}</Link>}
          />
        ) : (
          <>
            <Records result={list} width={1250} columns={columns} />
            <p className="hint">{t('timeZone')}</p>
          </>
        )}
      </section>
      <Modal
        open={!!selected}
        title={t('disconnect')}
        onCancel={() => {
          if (!busy) setSelected(null);
        }}
        okButtonProps={{ danger: true, disabled: !reason.trim() }}
        confirmLoading={busy}
        onOk={async () => {
          if (!selected || !reason.trim()) return;
          setBusy(true);
          setError(null);
          try {
            const result = await api<{ disconnected: boolean }>(
              `/sessions/${selected.id}/disconnect`,
              'POST',
              {
                reason: reason.trim(),
                confirmed: true,
              },
            );
            if (result?.disconnected !== true)
              throw new ApiError(
                502,
                'DISCONNECT_UNCONFIRMED',
                t('disconnectUnconfirmed'),
              );
            message.success(t('disconnectConfirmed'));
            setSelected(null);
            list.refresh();
          } catch (e) {
            setError(e);
          } finally {
            setBusy(false);
          }
        }}
        okText={t('confirm')}
        cancelText={t('cancel')}
      >
        {error != null && <ErrorBox error={error} />}
        <p>
          <strong>{selected?.username}</strong> · {selected?.address}
        </p>
        <p>{t('disconnectHint')}</p>
        <Input.TextArea
          aria-label={t('reason')}
          value={reason}
          maxLength={200}
          placeholder={t('reason')}
          onChange={(e) => setReason(e.target.value)}
        />
      </Modal>
    </>
  );
}
export default function Sessions() {
  return <SessionTable />;
}
