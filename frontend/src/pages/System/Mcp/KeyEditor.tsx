import {
  Alert,
  Button,
  DatePicker,
  Form,
  Input,
  Modal,
  Select,
  Tree,
  Typography,
} from 'antd';
import type { Dayjs } from 'dayjs';
import { useEffect, useRef, useState } from 'react';
import { ErrorBox, Pending, useText } from '@/components/common';
import {
  createMcpKey,
  getMcpTools,
  type McpKey,
  type McpMode,
  type McpSettings,
  type McpTool,
  mcpRegistration,
  permittedScopes,
} from '@/services/vpn/mcp';

export function useMcpCatalog() {
  const [tools, setTools] = useState<McpTool[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [sequence, setSequence] = useState(0);
  useEffect(() => {
    void sequence;
    const abort = new AbortController();
    setError(null);
    getMcpTools(abort.signal)
      .then((value) => {
        if (!abort.signal.aborted) setTools(value);
      })
      .catch((reason) => {
        if (!abort.signal.aborted) setError(reason);
      });
    return () => abort.abort();
  }, [sequence]);
  return { tools, error, refresh: () => setSequence((s) => s + 1) };
}

export default function KeyEditor({
  settings,
  close,
  onCreated,
}: {
  settings: McpSettings;
  close: () => void;
  onCreated: () => void;
}) {
  const t = useText();
  const catalog = useMcpCatalog();
  const [mode, setMode] = useState<McpMode>('read');
  const [name, setName] = useState('');
  const [expires, setExpires] = useState<Dayjs | null>(null);
  const [scopes, setScopes] = useState<string[]>([]);
  const [search, setSearch] = useState('');
  const [busy, setBusy] = useState(false);
  const lock = useRef(false);
  const [error, setError] = useState<unknown>(null);
  const [issued, setIssued] = useState<{ key: McpKey; secret: string } | null>(
    null,
  );
  const catalogTools = catalog.tools ?? [];
  const needle = search.trim().toLocaleLowerCase();
  const visible = catalogTools.filter((tool) =>
    [tool.group, tool.title, tool.name, tool.description].some((value) =>
      value.toLocaleLowerCase().includes(needle),
    ),
  );
  const groups = new Map<string, McpTool[]>();
  for (const tool of visible) {
    const items = groups.get(tool.group);
    if (items) items.push(tool);
    else groups.set(tool.group, [tool]);
  }
  const tree = Array.from(groups, ([group, tools]) => ({
    title: group,
    key: `group:${group}`,
    disableCheckbox: tools.every((tool) => mode === 'read' && tool.write),
    children: tools.map((tool) => ({
      key: tool.name,
      title: (
        <span title={tool.description}>
          {tool.title} <code>{tool.name}</code>
          {tool.requiresScope && (
            <small className="mcp-dependency">
              {t('mcpRequiresScope', {
                scope:
                  catalogTools.find((item) => item.name === tool.requiresScope)
                    ?.title ?? tool.requiresScope,
              })}
            </small>
          )}
        </span>
      ),
      disabled: mode === 'read' && tool.write,
    })),
  }));
  const expired = expires != null && expires.valueOf() <= Date.now();
  const valid = Boolean(
    name.trim() && scopes.length && !expired && catalog.tools,
  );
  async function submit() {
    if (!valid || lock.current || (expires && expires.valueOf() <= Date.now()))
      return;
    lock.current = true;
    setBusy(true);
    setError(null);
    try {
      const result = await createMcpKey({
        name: name.trim(),
        mode,
        scopes,
        expiresUtc: expires?.toISOString() ?? null,
      });
      setIssued(result);
      onCreated();
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
      lock.current = false;
    }
  }
  if (issued) {
    const env = mcpRegistration(settings, issued.key.id, window.location.origin)
      .authorization.environmentVariable;
    return (
      <Modal
        open
        title={t('mcpSecret')}
        onCancel={close}
        mask={{ closable: false }}
        footer={
          <Button type="primary" onClick={close}>
            {t('confirm')}
          </Button>
        }
      >
        <Alert type="info" showIcon title={t('mcpSecretHint')} />
        <div className="mcp-secret">
          <Typography.Paragraph copyable={{ text: issued.secret }}>
            <code>{issued.secret}</code>
          </Typography.Paragraph>
        </div>
        <div className="mcp-label">{t('mcpEnv')}</div>
        <Typography.Text copyable={{ text: env }} code>
          {env}
        </Typography.Text>
      </Modal>
    );
  }
  return (
    <Modal
      open
      width={700}
      title={t('mcpNew')}
      onCancel={() => {
        if (!busy) close();
      }}
      onOk={() => void submit()}
      okText={t('mcpNew')}
      confirmLoading={busy}
      okButtonProps={{ disabled: !valid }}
      mask={{ closable: false }}
    >
      {error != null && <ErrorBox error={error} businessDetail />}
      <Form layout="vertical" disabled={busy}>
        <Form.Item label={t('mcpName')} required htmlFor="mcp-key-name">
          <Input
            id="mcp-key-name"
            value={name}
            maxLength={100}
            onChange={(event) => setName(event.target.value)}
            autoComplete="off"
          />
        </Form.Item>
        <div className="form-grid">
          <Form.Item label={t('mcpMode')} htmlFor="mcp-key-mode">
            <Select<McpMode>
              id="mcp-key-mode"
              value={mode}
              onChange={(next) => {
                setMode(next);
                setScopes(permittedScopes(catalogTools, scopes, next));
              }}
              options={[
                { value: 'read', label: t('mcpRead') },
                { value: 'readwrite', label: t('mcpWrite') },
              ]}
            />
          </Form.Item>
          <Form.Item
            label={t('mcpExpires')}
            htmlFor="mcp-expires"
            validateStatus={expired ? 'error' : undefined}
            help={expired ? t('mcpExpiryError') : t('mcpLocalTime')}
          >
            <DatePicker
              id="mcp-expires"
              showTime
              allowClear
              value={expires}
              onChange={setExpires}
              placeholder={t('mcpPermanent')}
            />
          </Form.Item>
        </div>
        <div className="mcp-row">
          <h3>{t('mcpScopes')}</h3>
          <span className="hint">
            {t('mcpSelected', { count: scopes.length })}
          </span>
        </div>
        <p className="hint">{t('mcpSelectHint')}</p>
        <Input
          type="search"
          placeholder={t('mcpSearchTools')}
          aria-label={t('mcpSearchTools')}
          allowClear
          value={search}
          onChange={(event) => setSearch(event.target.value)}
        />
        <div className="mcp-tree">
          {catalog.error != null ? (
            <ErrorBox error={catalog.error} retry={catalog.refresh} />
          ) : !catalog.tools ? (
            <Pending />
          ) : tree.length ? (
            <Tree
              key={needle ? `search:${needle}` : 'all'}
              checkable
              selectable={false}
              defaultExpandAll={Boolean(needle)}
              treeData={tree}
              checkedKeys={scopes}
              disabled={busy}
              onCheck={(keys) => {
                // 勾选过滤后的父组时，仅更新可见叶子，保留其他已选工具。
                const covered = new Set(visible.map((tool) => tool.name));
                const keep = scopes.filter((scope) => !covered.has(scope));
                const shown = Array.isArray(keys) ? keys : keys.checked;
                setScopes(
                  permittedScopes(
                    catalogTools,
                    [...keep, ...shown.map(String)],
                    mode,
                    scopes,
                  ),
                );
              }}
            />
          ) : (
            <p className="hint">{t('mcpNone')}</p>
          )}
        </div>
      </Form>
    </Modal>
  );
}
