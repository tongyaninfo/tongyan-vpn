import { CopyOutlined, KeyOutlined, PlusOutlined } from '@ant-design/icons';
import { useIntl } from '@umijs/max';
import { App, Button, Modal, Space, Table, Tag } from 'antd';
import { useRef, useState } from 'react';
import { ErrorBox, Pager, usePage, useText } from '@/components/common';
import { timestamp } from '@/services/vpn/api';
import {
  deleteMcpKey,
  getMcpConnectionIdentity,
  type McpKey,
  type McpSettings,
  mcpKeyState,
  mcpRegistration,
  revokeMcpKey,
} from '@/services/vpn/mcp';
import KeyEditor, { useMcpCatalog } from './KeyEditor';

type KeyDialog = { kind: 'scopes' | 'revoke' | 'delete'; key: McpKey };

function Permissions({ row, close }: { row: McpKey; close: () => void }) {
  const t = useText();
  const catalog = useMcpCatalog();
  return (
    <Modal
      open
      title={`${t('mcpViewScopes')} · ${row.name}`}
      onCancel={close}
      footer={<Button onClick={close}>{t('confirm')}</Button>}
    >
      <Tag>{t(row.mode === 'read' ? 'mcpRead' : 'mcpWrite')}</Tag>
      <span className="hint">
        {t('mcpSelected', { count: row.scopes.length })}
      </span>
      {catalog.error != null && (
        <ErrorBox error={catalog.error} retry={catalog.refresh} />
      )}
      <ul className="mcp-scopes">
        {row.scopes.map((name) => {
          const tool = catalog.tools?.find((item) => item.name === name);
          return (
            <li key={name}>
              {tool && (
                <div>
                  {tool.group} · {tool.title}
                </div>
              )}
              <code>{name}</code>
            </li>
          );
        })}
      </ul>
    </Modal>
  );
}

export default function Keys({ settings }: { settings: McpSettings }) {
  const t = useText();
  const { locale } = useIntl();
  const { message } = App.useApp();
  const rows = usePage<McpKey>('/mcp/keys');
  const [createOpen, setCreateOpen] = useState(false);
  const [dialog, setDialog] = useState<KeyDialog | null>(null);
  const [manual, setManual] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const lock = useRef(false);
  async function run(action: () => Promise<void>) {
    if (lock.current) return;
    lock.current = true;
    setBusy(true);
    setError(null);
    try {
      await action();
    } catch (reason) {
      setError(reason);
    } finally {
      lock.current = false;
      setBusy(false);
    }
  }
  async function copy(row: McpKey) {
    await run(async () => {
      const identity = await getMcpConnectionIdentity(row);
      const setup = `${t('mcpInstruction')}\n\n${JSON.stringify(mcpRegistration(identity, row.id, window.location.origin), null, 2)}`;
      // 非安全上下文或浏览器撤销剪贴板授权时，仍能手动复制同一份指令。
      try {
        await navigator.clipboard.writeText(setup);
        void message.success(t('mcpCopied'));
      } catch {
        setManual(setup);
      }
    });
  }
  const ask = (value: KeyDialog) => {
    setError(null);
    setDialog(value);
  };
  return (
    <>
      <div className="mcp-row mcp-section-heading">
        <h2>
          <KeyOutlined />
          {t('mcpKeys')} <small>{rows.data?.total ?? '—'}</small>
        </h2>
        <Button
          type="primary"
          icon={<PlusOutlined />}
          onClick={() => setCreateOpen(true)}
        >
          {t('mcpNew')}
        </Button>
      </div>
      {error != null && !dialog && <ErrorBox error={error} businessDetail />}
      {rows.error ? (
        <ErrorBox error={rows.error} retry={rows.refresh} />
      ) : (
        <>
          <Table<McpKey>
            rowKey="id"
            size="small"
            loading={!rows.data}
            dataSource={rows.data?.items ?? []}
            pagination={false}
            locale={{ emptyText: t('empty') }}
            scroll={{ x: 940 }}
            columns={[
              {
                title: t('mcpName'),
                key: 'name',
                render: (_, row) => (
                  <div className="mcp-key-name">
                    <strong>{row.name}</strong>
                    <code>{row.prefix}</code>
                  </div>
                ),
              },
              {
                title: t('mcpMode'),
                dataIndex: 'mode',
                render: (v: McpKey['mode']) => (
                  <Tag color={v === 'read' ? 'blue' : 'purple'}>
                    {t(v === 'read' ? 'mcpRead' : 'mcpWrite')}
                  </Tag>
                ),
              },
              {
                title: t('mcpScopes'),
                key: 'scopes',
                render: (_, row) => (
                  <Button
                    type="link"
                    size="small"
                    onClick={() => ask({ kind: 'scopes', key: row })}
                  >
                    {t('mcpViewScopes')} ({row.scopes.length})
                  </Button>
                ),
              },
              {
                title: t('mcpExpires'),
                dataIndex: 'expiresUtc',
                render: (v: string | null) =>
                  v ? timestamp(v, locale) : t('mcpPermanent'),
              },
              {
                title: t('status'),
                key: 'state',
                render: (_, row) => {
                  const state = mcpKeyState(row);
                  return (
                    <Tag color={state === 'active' ? 'green' : 'default'}>
                      {t(
                        state === 'active'
                          ? 'mcpAvailable'
                          : state === 'expired'
                            ? 'mcpExpired'
                            : 'mcpRevoked',
                      )}
                    </Tag>
                  );
                },
              },
              {
                title: t('mcpLastUsed'),
                dataIndex: 'lastUsedUtc',
                render: (v: string | null) => timestamp(v ?? undefined, locale),
              },
              {
                title: t('action'),
                key: 'actions',
                render: (_, row) => (
                  <Space size={4}>
                    {mcpKeyState(row) === 'active' && (
                      <Button
                        size="small"
                        icon={<CopyOutlined />}
                        disabled={busy}
                        onClick={() => void copy(row)}
                      >
                        {t('mcpCopy')}
                      </Button>
                    )}
                    <Button
                      size="small"
                      danger
                      type="link"
                      disabled={busy}
                      onClick={() =>
                        ask({
                          kind: row.revokedUtc ? 'delete' : 'revoke',
                          key: row,
                        })
                      }
                    >
                      {t(row.revokedUtc ? 'remove' : 'mcpRevoke')}
                    </Button>
                  </Space>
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
      {createOpen && (
        <KeyEditor
          settings={settings}
          close={() => setCreateOpen(false)}
          onCreated={() => {
            rows.setPage(1);
            rows.refresh();
          }}
        />
      )}
      {dialog?.kind === 'scopes' && (
        <Permissions row={dialog.key} close={() => setDialog(null)} />
      )}
      {dialog && dialog.kind !== 'scopes' && (
        <Modal
          open
          title={t(dialog.kind === 'delete' ? 'remove' : 'mcpRevoke')}
          onCancel={() => {
            if (!busy) {
              setError(null);
              setDialog(null);
            }
          }}
          okText={t('confirm')}
          okButtonProps={{ danger: true }}
          confirmLoading={busy}
          onOk={() =>
            void run(async () => {
              if (dialog.kind === 'delete') await deleteMcpKey(dialog.key);
              else await revokeMcpKey(dialog.key);
              rows.refresh();
              setDialog(null);
              void message.success(t('saved'));
            })
          }
        >
          {error != null && <ErrorBox error={error} businessDetail />}
          <p>
            {t(dialog.kind === 'delete' ? 'mcpDeleteHint' : 'mcpRevokeHint', {
              name: dialog.key.name,
            })}
          </p>
        </Modal>
      )}
      {manual && (
        <Modal
          open
          title={t('mcpManualCopy')}
          onCancel={() => setManual(null)}
          footer={
            <Button onClick={() => setManual(null)}>{t('confirm')}</Button>
          }
        >
          <textarea
            className="mcp-manual"
            aria-label={t('mcpCopy')}
            readOnly
            value={manual}
            onFocus={(event) => event.target.select()}
          />
        </Modal>
      )}
    </>
  );
}
