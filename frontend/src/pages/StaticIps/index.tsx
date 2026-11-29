import { App, Button, Form, Input, Modal, Space } from 'antd';
import { useRef, useState } from 'react';
import { ErrorBox, Heading, usePage, useText } from '@/components/common';
import Records from '@/components/Records';
import {
  csvMaxBytes,
  csvTemplate,
  exportStaticIps,
  removeStaticIp,
  type StaticIpOption,
  staticIpPath,
  type StaticIpRow,
  uploadStaticIps,
} from '@/services/vpn/staticIps';
import Editor from './Editor';
import MemberSelect from './MemberSelect';

type Dialog =
  | { mode: 'edit'; row?: StaticIpRow }
  | { mode: 'import' }
  | { mode: 'delete'; row: StaticIpRow };
interface Filters {
  group?: StaticIpOption;
  search?: string;
}

function saveFile(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export default function StaticIps() {
  const t = useText();
  const { message } = App.useApp();
  const [filters, setFilters] = useState<Filters>({});
  const [form] = Form.useForm<Filters>();
  const list = usePage<StaticIpRow>(
    staticIpPath(filters.group?.id, filters.search),
  );
  const [dialog, setDialog] = useState<Dialog | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const locked = useRef(false);
  const invalidFile = file && (!file.size || file.size > csvMaxBytes);

  function show(next: Dialog | null) {
    setError(null);
    setFile(null);
    setDialog(next);
  }
  async function run(action: () => Promise<void>) {
    if (locked.current) return;
    locked.current = true;
    setBusy(true);
    setError(null);
    try {
      await action();
    } catch (reason) {
      setError(reason);
    } finally {
      locked.current = false;
      setBusy(false);
    }
  }
  function search(next: Filters) {
    list.setPage(1);
    setFilters(next);
    list.refresh();
  }
  async function submit() {
    if (dialog?.mode === 'import' && file && !invalidFile) {
      const result = await uploadStaticIps(file);
      void message.success(t('staticIpImported', { count: result.count }));
    } else if (dialog?.mode === 'delete') {
      await removeStaticIp(dialog.row);
    } else return;
    show(null);
    list.refresh();
  }

  return (
    <>
      <Heading
        title={t('staticIps')}
        action={
          <Space wrap>
            <Button disabled={busy} onClick={() => show({ mode: 'import' })}>
              {t('staticIpImport')}
            </Button>
            <Button
              loading={!dialog && busy}
              onClick={() =>
                void run(async () => {
                  saveFile(
                    await exportStaticIps(filters.group?.id, filters.search),
                    'static-ips.csv',
                  );
                })
              }
            >
              {t('staticIpExport')}
            </Button>
            <Button
              type="primary"
              disabled={busy}
              onClick={() => show({ mode: 'edit' })}
            >
              {t('staticIpAdd')}
            </Button>
          </Space>
        }
      />
      <section className="panel">
        <Form
          name="staticIpFilters"
          form={form}
          layout="vertical"
          onFinish={search}
          className="mail-filters"
        >
          <div className="form-grid">
            <Form.Item name="group" label={t('groups')}>
              <MemberSelect kind="groups" />
            </Form.Item>
            <Form.Item name="search" label={t('staticIpSearch')}>
              <Input allowClear maxLength={64} />
            </Form.Item>
          </div>
          <Space>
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
          </Space>
        </Form>
        {!dialog && error != null && <ErrorBox error={error} businessDetail />}
        <Records
          result={list}
          width={710}
          rowKey={(row) => `${row.userId}/${row.groupId}`}
          columns={[
            { title: t('username'), dataIndex: 'username' },
            { title: t('groups'), dataIndex: 'groupName' },
            { title: t('pool'), dataIndex: 'addressPool' },
            { title: t('staticIpAddress'), dataIndex: 'address' },
            {
              title: t('action'),
              render: (_, row) => (
                <Space>
                  <Button
                    size="small"
                    disabled={busy}
                    onClick={() => show({ mode: 'edit', row })}
                  >
                    {t('edit')}
                  </Button>
                  <Button
                    size="small"
                    danger
                    disabled={busy}
                    onClick={() => show({ mode: 'delete', row })}
                  >
                    {t('remove')}
                  </Button>
                </Space>
              ),
            },
          ]}
        />
      </section>
      {dialog?.mode === 'edit' && (
        <Editor
          row={dialog.row}
          close={() => show(null)}
          saved={() => {
            show(null);
            list.refresh();
            void message.success(t('saved'));
          }}
        />
      )}
      {(dialog?.mode === 'import' || dialog?.mode === 'delete') && (
        <Modal
          open
          title={t(
            dialog.mode === 'import' ? 'staticIpImport' : 'confirmRemove',
          )}
          okText={t(dialog.mode === 'import' ? 'staticIpImport' : 'remove')}
          cancelText={t('cancel')}
          confirmLoading={busy}
          okButtonProps={{
            danger: dialog.mode === 'delete',
            disabled: dialog.mode === 'import' && (!file || !!invalidFile),
          }}
          onOk={() => void run(submit)}
          onCancel={() => {
            if (!locked.current) show(null);
          }}
        >
          {error != null && <ErrorBox error={error} businessDetail />}
          {dialog.mode === 'import' ? (
            <>
              <p>{t('staticIpCsvHint')}</p>
              <p>
                <Button
                  onClick={() =>
                    saveFile(
                      new Blob([csvTemplate], {
                        type: 'text/csv;charset=utf-8',
                      }),
                      'static-ips-template.csv',
                    )
                  }
                >
                  {t('staticIpTemplate')}
                </Button>
              </p>
              <Form.Item
                label={t('staticIpCsvFile')}
                htmlFor="static-ip-file"
                validateStatus={invalidFile ? 'error' : undefined}
                help={invalidFile ? t('staticIpInvalidFile') : undefined}
              >
                <input
                  id="static-ip-file"
                  type="file"
                  accept=".csv,text/csv"
                  disabled={busy}
                  onChange={(event) => {
                    setFile(event.target.files?.[0] ?? null);
                    setError(null);
                  }}
                />
              </Form.Item>
            </>
          ) : (
            <p>
              {dialog.row.username} · {dialog.row.groupName} ·{' '}
              {dialog.row.address}
            </p>
          )}
        </Modal>
      )}
    </>
  );
}
