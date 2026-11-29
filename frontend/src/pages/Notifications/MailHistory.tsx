import { useIntl } from '@umijs/max';
import {
  Alert,
  Button,
  Descriptions,
  Drawer,
  Form,
  Input,
  Select,
  Space,
  Tag,
} from 'antd';
import { useEffect, useState } from 'react';
import { ErrorBox, Pending, usePage, useText } from '@/components/common';
import Records from '@/components/Records';
import { timestamp } from '@/services/vpn/api';
import {
  getMailDetail,
  kindLabels,
  mailListPath,
  mailReasonLabel,
  mailStatusLabel,
  notificationPath,
  statusLabels,
  type MailDetail,
  type MailFilters,
  type MailRow,
} from '@/services/vpn/notifications';

function Status({ row }: { row: MailRow }) {
  const t = useText();
  const colors = {
    accepted: 'green',
    failed: 'red',
    unknown: 'orange',
    retry: 'gold',
    pending: 'blue',
    sending: 'processing',
    suppressed: 'default',
  };
  return <Tag color={colors[row.status]}>{t(mailStatusLabel(row))}</Tag>;
}

export function MailDrawer({ id, close }: { id: string; close: () => void }) {
  const t = useText();
  const { locale } = useIntl();
  const [detail, setDetail] = useState<MailDetail | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [sequence, setSequence] = useState(0);
  useEffect(() => {
    void sequence;
    const controller = new AbortController();
    setDetail(null);
    setError(null);
    getMailDetail(id, controller.signal)
      .then((value) => {
        if (!controller.signal.aborted) setDetail(value);
      })
      .catch((e) => {
        if (!controller.signal.aborted) setError(e);
      });
    return () => controller.abort();
  }, [id, sequence]);
  const row = detail?.record;
  const reason = mailReasonLabel(row?.errorCode, row?.status);
  const entryLabels = {
    vpn: 'mailVpn',
    admin: 'mailAdmin',
    system: 'mailSystem',
  } as const;
  return (
    <Drawer
      open
      onClose={close}
      title={t('mailDetails')}
      size="min(720px, 100vw)"
    >
      {error != null && (
        <ErrorBox error={error} retry={() => setSequence((n) => n + 1)} />
      )}
      {!detail && error == null && <Pending />}
      {row && detail && (
        <>
          <Descriptions
            column={1}
            size="small"
            bordered
            items={[
              { key: 'id', label: t('mailRecordId'), children: row.id },
              {
                key: 'kind',
                label: t('mailEvent'),
                children: t(kindLabels[row.kind]),
              },
              {
                key: 'status',
                label: t('status'),
                children: <Status row={row} />,
              },
              {
                key: 'recipient',
                label: t('mailRecipient'),
                children: row.recipient,
              },
              {
                key: 'subject',
                label: t('mailSubject'),
                children: row.subject,
              },
              {
                key: 'occurred',
                label: t('occurred'),
                children: timestamp(row.occurredUtc, locale),
              },
              {
                key: 'sent',
                label: t('mailSentAt'),
                children: timestamp(row.sentUtc ?? undefined, locale),
              },
              {
                key: 'attempts',
                label: t('mailAttempts'),
                children: row.attempts,
              },
              { key: 'count', label: t('mailCount'), children: row.count },
              {
                key: 'entry',
                label: t('mailEntry'),
                children: t(entryLabels[detail.context.entry]),
              },
              ...(detail.context.username
                ? [
                    {
                      key: 'username',
                      label: t('username'),
                      children: detail.context.username,
                    },
                  ]
                : []),
              ...(detail.context.sourceIp
                ? [
                    {
                      key: 'source',
                      label: t('auditSourceIp'),
                      children: detail.context.sourceIp,
                    },
                  ]
                : []),
              ...(row.errorCode
                ? [
                    {
                      key: 'error',
                      label: t('mailError'),
                      children: (
                        <>
                          {reason && t(reason)} <code>{row.errorCode}</code>
                        </>
                      ),
                    },
                  ]
                : []),
            ]}
          />
          {detail.html ? (
            <>
              <h3>{t('mailPreview')}</h3>
              <iframe
                title={t('mailPreview')}
                sandbox=""
                referrerPolicy="no-referrer"
                className="mail-preview"
                srcDoc={`<!doctype html><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; form-action 'none'; base-uri 'none'">${detail.html}`}
              />
            </>
          ) : (
            detail.plainText && (
              <pre className="mail-text">{detail.plainText}</pre>
            )
          )}
        </>
      )}
    </Drawer>
  );
}

export default function MailHistory() {
  const t = useText();
  const { locale } = useIntl();
  const [form] = Form.useForm<MailFilters>();
  const [path, setPath] = useState(`${notificationPath}/messages`);
  const [invalid, setInvalid] = useState(false);
  const [id, setId] = useState<string | null>(null);
  const list = usePage<MailRow>(path);
  function search(values: MailFilters) {
    const next = mailListPath(values);
    setInvalid(next == null);
    if (!next) return;
    list.setPage(1);
    setPath(next);
    list.refresh();
  }
  return (
    <>
      <Form
        layout="vertical"
        form={form}
        onFinish={search}
        className="mail-filters"
      >
        <div className="audit-filters">
          <Form.Item name="kind" label={t('mailEvent')}>
            <Select
              allowClear
              options={Object.entries(kindLabels).map(([value, key]) => ({
                value,
                label: t(key),
              }))}
            />
          </Form.Item>
          <Form.Item name="status" label={t('status')}>
            <Select
              allowClear
              options={Object.entries(statusLabels).map(([value, key]) => ({
                value,
                label: t(key),
              }))}
            />
          </Form.Item>
          <Form.Item name="recipient" label={t('mailRecipient')}>
            <Input maxLength={254} allowClear />
          </Form.Item>
          <Form.Item name="from" label={t('mailTimeFrom')}>
            <Input type="datetime-local" step={60} />
          </Form.Item>
          <Form.Item name="to" label={t('auditTo')}>
            <Input type="datetime-local" step={60} />
          </Form.Item>
        </div>
        {invalid && (
          <Alert type="error" title={t('auditRangeInvalid')} showIcon />
        )}
        <Space wrap>
          <Button type="primary" htmlType="submit">
            {t('trafficSearch')}
          </Button>
          <Button
            onClick={() => {
              form.resetFields();
              search({});
            }}
          >
            {t('auditReset')}
          </Button>
          <Button onClick={list.refresh}>{t('refresh')}</Button>
        </Space>
      </Form>
      <Records
        result={list}
        width={890}
        columns={[
          {
            title: t('occurred'),
            render: (_, row) => timestamp(row.occurredUtc, locale),
          },
          {
            title: t('mailEvent'),
            render: (_, row) => t(kindLabels[row.kind]),
          },
          { title: t('mailRecipient'), dataIndex: 'recipient' },
          { title: t('mailSubject'), dataIndex: 'subject' },
          {
            title: t('status'),
            render: (_, row) => <Status row={row} />,
          },
          {
            title: t('action'),
            render: (_, row) => (
              <Button size="small" onClick={() => setId(row.id)}>
                {t('mailDetails')}
              </Button>
            ),
          },
        ]}
      />
      <p className="hint">{t('timeZone')}</p>
      {id && <MailDrawer key={id} id={id} close={() => setId(null)} />}
    </>
  );
}
