import {
  HistoryOutlined,
  ReloadOutlined,
  SearchOutlined,
} from '@ant-design/icons';
import { useIntl } from '@umijs/max';
import {
  Button,
  DatePicker,
  Descriptions,
  Drawer,
  Form,
  Input,
  Select,
  Space,
  Table,
  Tag,
} from 'antd';
import type { Dayjs } from 'dayjs';
import { useEffect, useState } from 'react';
import {
  ErrorBox,
  Pager,
  Pending,
  usePage,
  useText,
} from '@/components/common';
import { timestamp } from '@/services/vpn/api';
import {
  getMcpCall,
  type McpCall,
  type McpCallDetail,
  type McpFilters,
  mcpCallsPath,
} from '@/services/vpn/mcp';

function Outcome({ value }: { value: boolean | null }) {
  const t = useText();
  return (
    <Tag color={value == null ? 'default' : value ? 'green' : 'red'}>
      {t(value == null ? 'mcpPending' : value ? 'mcpOk' : 'mcpFail')}
    </Tag>
  );
}

function CallDetails({ id, close }: { id: string; close: () => void }) {
  const t = useText();
  const [detail, setDetail] = useState<McpCallDetail | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [reload, setReload] = useState(0);
  useEffect(() => {
    void reload;
    const controller = new AbortController();
    setError(null);
    setDetail(null);
    getMcpCall(id, controller.signal)
      .then((value) => {
        if (!controller.signal.aborted) setDetail(value);
      })
      .catch((reason) => {
        if (!controller.signal.aborted) setError(reason);
      });
    return () => controller.abort();
  }, [id, reload]);
  return (
    <Drawer
      open
      title={t('mcpCallDetails')}
      size="min(800px, 100vw)"
      onClose={close}
    >
      {error != null ? (
        <ErrorBox error={error} retry={() => setReload((r) => r + 1)} />
      ) : !detail ? (
        <Pending />
      ) : (
        <McpCallReport detail={detail} />
      )}
    </Drawer>
  );
}

export function McpCallReport({ detail }: { detail: McpCallDetail }) {
  const t = useText();
  const { locale } = useIntl();
  const call = detail.call;
  const packets = [
    ['mcpRequestHeaders', detail.requestHeaders],
    ['mcpRequestBody', detail.requestBody],
    ['mcpResponseHeaders', detail.responseHeaders],
    ['mcpResponseBody', detail.responseBody],
  ] as const;
  return (
    <>
      <Descriptions
        size="small"
        column={{ xs: 1, sm: 2, md: 2 }}
        items={[
          { key: 'id', label: t('mcpCallId'), children: call.id },
          {
            key: 'businessAudit',
            label: t('mcpBusinessAuditIds'),
            children: detail.businessAuditIds?.join(', ') || '—',
          },
          {
            key: 'instance',
            label: t('mcpInstance'),
            children: (
              <>
                {call.instanceName} <code>{call.instanceId}</code>
              </>
            ),
          },
          {
            key: 'key',
            label: 'API Key',
            children:
              [call.keyName, call.keyId].filter(Boolean).join(' · ') || '—',
          },
          {
            key: 'result',
            label: t('mcpResult'),
            children: <Outcome value={call.success} />,
          },
          { key: 'ip', label: t('auditSourceIp'), children: call.sourceIp },
          {
            key: 'peer',
            label: t('mcpPeer'),
            children: detail.peerIp || '—',
          },
          {
            key: 'start',
            label: t('mcpFrom'),
            children: timestamp(call.startedUtc, locale),
          },
          {
            key: 'end',
            label: t('mcpTo'),
            children: timestamp(call.finishedUtc ?? undefined, locale),
          },
          {
            key: 'duration',
            label: t('mcpDuration'),
            children: call.durationMs == null ? '—' : `${call.durationMs} ms`,
          },
          {
            key: 'http',
            label: 'HTTP',
            children: [call.httpMethod, call.status]
              .filter(Boolean)
              .join(' · '),
          },
          {
            key: 'method',
            label: t('mcpTool'),
            children:
              [call.method, call.tool].filter(Boolean).join(' · ') || '—',
          },
          {
            key: 'url',
            label: 'URL',
            children: <code className="mcp-long">{detail.url}</code>,
          },
        ]}
      />
      {packets.map(([label, value]) => (
        <section className="mcp-packet" key={label}>
          <h3>{t(label)}</h3>
          {/* 报文始终作为文本渲染，包括返回 HTML 的错误或不可信请求。 */}
          <pre>
            {value == null
              ? t('mcpUnavailable')
              : value || t('mcpRawBodyEmpty')}
          </pre>
        </section>
      ))}
    </>
  );
}

interface FilterForm {
  keyId?: string;
  tool?: string;
  sourceIp?: string;
  success?: 'true' | 'false';
  range?: [Dayjs | null, Dayjs | null] | null;
}
export default function Calls() {
  const t = useText();
  const { locale } = useIntl();
  const [form] = Form.useForm<FilterForm>();
  const [filters, setFilters] = useState<McpFilters>({});
  const [id, setId] = useState<string | null>(null);
  const rows = usePage<McpCall>(mcpCallsPath(filters));
  return (
    <>
      <div className="mcp-row mcp-section-heading">
        <h2>
          <HistoryOutlined />
          {t('mcpCalls')} <small>{rows.data?.total ?? '—'}</small>
        </h2>
        <Button size="small" icon={<ReloadOutlined />} onClick={rows.refresh}>
          {t('refresh')}
        </Button>
      </div>
      <Form
        form={form}
        layout="vertical"
        className="mcp-filters"
        onFinish={({ range, ...draft }: FilterForm) => {
          setFilters({
            ...draft,
            from: range?.[0]?.toISOString(),
            to: range?.[1]?.toISOString(),
          });
          rows.setPage(1);
          rows.refresh();
        }}
      >
        <Form.Item
          name="range"
          label={t('occurred')}
          className="mcp-date-range"
        >
          <DatePicker.RangePicker
            showTime
            allowEmpty={[true, true]}
            placeholder={[t('mcpFrom'), t('mcpTo')]}
            title={t('mcpLocalTime')}
          />
        </Form.Item>
        <Form.Item name="keyId" label={t('mcpKeyId')}>
          <Input allowClear autoComplete="off" />
        </Form.Item>
        <Form.Item name="tool" label={t('mcpTool')}>
          <Input allowClear autoComplete="off" />
        </Form.Item>
        <Form.Item name="sourceIp" label={t('auditSourceIp')}>
          <Input allowClear autoComplete="off" />
        </Form.Item>
        <Form.Item name="success" label={t('mcpResult')}>
          <Select
            allowClear
            options={[
              { value: 'true', label: t('mcpOk') },
              { value: 'false', label: t('mcpFail') },
            ]}
          />
        </Form.Item>
        <Form.Item className="mcp-filter-actions">
          <Space wrap size="small">
            <Button htmlType="submit" icon={<SearchOutlined />}>
              {t('mcpSearch')}
            </Button>
            <Button
              type="text"
              onClick={() => {
                form.resetFields();
                setFilters({});
                rows.setPage(1);
                rows.refresh();
              }}
            >
              {t('auditReset')}
            </Button>
          </Space>
        </Form.Item>
      </Form>
      {rows.error ? (
        <ErrorBox error={rows.error} retry={rows.refresh} businessDetail />
      ) : (
        <>
          <Table<McpCall>
            rowKey="id"
            size="small"
            dataSource={rows.data?.items ?? []}
            loading={!rows.data}
            pagination={false}
            scroll={{ x: 900 }}
            locale={{ emptyText: t('empty') }}
            onRow={(row) => ({
              className: 'mcp-call-row',
              onClick: () => setId(row.id),
            })}
            columns={[
              {
                title: t('occurred'),
                dataIndex: 'startedUtc',
                render: (v: string) => timestamp(v, locale),
              },
              {
                title: 'API Key',
                key: 'key',
                render: (_, row) => (
                  <div className="mcp-key-name">
                    <strong>{row.keyName || '—'}</strong>
                    <code>{row.keyId}</code>
                  </div>
                ),
              },
              {
                title: t('mcpTool'),
                key: 'tool',
                render: (_, row) => (
                  <code>{row.tool || row.method || '—'}</code>
                ),
              },
              { title: t('auditSourceIp'), dataIndex: 'sourceIp' },
              {
                title: 'HTTP',
                dataIndex: 'status',
                render: (v: number | null) => v ?? '—',
              },
              {
                title: t('mcpResult'),
                dataIndex: 'success',
                render: (v: boolean | null) => <Outcome value={v} />,
              },
              {
                title: t('mcpDuration'),
                dataIndex: 'durationMs',
                render: (v: number | null) => (v == null ? '—' : `${v} ms`),
              },
              {
                title: t('action'),
                key: 'action',
                render: (_, row) => (
                  <Button
                    type="link"
                    size="small"
                    onClick={(event) => {
                      event.stopPropagation();
                      setId(row.id);
                    }}
                  >
                    {t('mcpCallDetails')}
                  </Button>
                ),
              },
            ]}
          />
          {rows.data && (
            <Pager
              page={rows.page}
              pageSize={rows.data.pageSize}
              total={rows.data.total}
              onChange={rows.setPage}
            />
          )}
        </>
      )}
      {id && <CallDetails key={id} id={id} close={() => setId(null)} />}
    </>
  );
}
