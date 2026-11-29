import {
  App,
  Button,
  Form,
  Input,
  Modal,
  Popconfirm,
  Radio,
  Select,
  Space,
  Switch,
  Table,
  Tag,
} from 'antd';
import { type ChangeEvent, useEffect, useState } from 'react';
import { ErrorBox, Heading, Pending, useText } from '@/components/common';
import { ApiError } from '@/services/vpn/api';
import {
  architectures,
  type ClientDownload,
  type DownloadSettings,
  getClientDownloads,
  hasEnabledClient,
  maxClientDownloadItems,
  maxClientFileSize,
  saveClientDownloads,
  systems,
  validDownloadUrl,
} from '@/services/vpn/clientDownloads';

type DownloadFields = ClientDownload & { file?: File };

export default function ClientDownloads() {
  const t = useText();
  const { message } = App.useApp();
  const [form] = Form.useForm<DownloadFields>();
  const local = Form.useWatch('local', form);
  const [settings, setSettings] = useState<DownloadSettings | null>(null);
  const [load, setLoad] = useState(0);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [editing, setEditing] = useState<number | 'new' | null>(null);
  const [editError, setEditError] = useState<unknown>(null);
  const current =
    typeof editing === 'number' ? settings?.items[editing] : undefined;
  const conflict = [error, editError].some(
    (value) => value instanceof ApiError && value.status === 409,
  );
  useEffect(() => {
    void load;
    const controller = new AbortController();
    setSettings(null);
    setError(null);
    getClientDownloads(controller.signal)
      .then((value) => {
        if (!controller.signal.aborted) setSettings(value);
      })
      .catch((reason) => {
        if (!controller.signal.aborted) setError(reason);
      });
    return () => controller.abort();
  }, [load]);

  function refresh() {
    setEditing(null);
    setEditError(null);
    setLoad((value) => value + 1);
  }
  function open(index: number | 'new') {
    if (!settings) return;
    const initialGroup = Object.keys(systems)
      .flatMap((os) =>
        architectures.map((architecture) => ({
          os: os as ClientDownload['os'],
          architecture,
        })),
      )
      .find(
        (group) => !hasEnabledClient(settings.items, group.os, group.architecture),
      );
    form.resetFields();
    const item = index === 'new' ? undefined : settings.items[index];
    form.setFieldsValue(
      item
        ? {
            ...item,
            local: item.local === true,
            url: item.local ? '' : item.url,
          }
        : {
            ...initialGroup,
            enabled: true,
            local: false,
            fileName: '',
            url: '',
          },
    );
    setEditError(null);
    setEditing(index);
  }
  async function persist(
    items: ClientDownload[],
    inEditor: boolean,
    file?: File,
  ) {
    if (!settings || busy || conflict) return;
    setBusy(true);
    setError(null);
    setEditError(null);
    try {
      // 提交完整清单和读入时的修订号，避免管理员并发保存时覆盖其他条目。
      setSettings(await saveClientDownloads(items, settings.revision, file));
      setEditing(null);
      void message.success(t('settingsSaved'));
    } catch (reason) {
      if (inEditor) setEditError(reason);
      else setError(reason);
    } finally {
      setBusy(false);
    }
  }
  function save(values: DownloadFields) {
    if (!settings || editing === null) return;
    const { os, architecture, enabled, local, file } = values;
    const item: ClientDownload = {
      os,
      architecture,
      enabled,
      local,
      fileName: local
        ? (file?.name ?? current?.fileName ?? '')
        : values.fileName.trim(),
      url: local ? (file ? '' : (current?.url ?? '')) : values.url.trim(),
    };
    const next = [...settings.items];
    if (editing === 'new') next.push(item);
    else next[editing] = item;
    void persist(next, true, local ? file : undefined);
  }
  const arch = (value: ClientDownload['architecture']) =>
    value === 'any' ? t('clientAnyArch') : value === 'arm64' ? 'ARM64' : 'x86';
  return (
    <>
      <Heading
        title={t('clientConfig')}
        action={
          <>
            <Button onClick={refresh} disabled={busy}>
              {t('refresh')}
            </Button>
            <Button
              type="primary"
              disabled={
                !settings ||
                busy ||
                conflict ||
                settings.items.length >= maxClientDownloadItems
              }
              onClick={() => open('new')}
            >
              {t('clientAdd')}
            </Button>
          </>
        }
      />
      {error != null && <ErrorBox error={error} retry={refresh} />}
      {!settings && error == null && <Pending />}
      {settings && (
        <section className="panel client-download-settings">
          <Table<ClientDownload>
            dataSource={settings.items.map((item, index) => ({
              ...item,
              // 清单整体按修订保存，同一修订内的位置能区分完全相同的停用条目。
              key: `${settings.revision}:${index}`,
            }))}
            pagination={false}
            tableLayout="fixed"
            locale={{ emptyText: t('empty') }}
            columns={[
              {
                title: t('clientOs'),
                dataIndex: 'os',
                className: 'download-os',
                width: '14%',
                render: (value: ClientDownload['os']) => systems[value],
              },
              {
                title: t('clientArch'),
                dataIndex: 'architecture',
                className: 'download-arch',
                width: '14%',
                render: arch,
              },
              {
                title: t('clientSource'),
                dataIndex: 'local',
                className: 'download-source',
                width: '14%',
                render: (value: ClientDownload['local']) =>
                  t(value ? 'clientLocal' : 'clientRemote'),
              },
              {
                title: t('clientFile'),
                dataIndex: 'fileName',
                className: 'download-file',
                render: (_, row) =>
                  row.url && (!row.local || row.enabled) ? (
                    <a
                      href={row.url}
                      target="_blank"
                      rel="noreferrer"
                      title={row.url}
                    >
                      {row.fileName}
                    </a>
                  ) : (
                    row.fileName
                  ),
              },
              {
                title: t('status'),
                dataIndex: 'enabled',
                className: 'download-status',
                width: '12%',
                render: (value) => (
                  <Tag color={value ? 'green' : undefined}>
                    {t(value ? 'enabled' : 'disabled')}
                  </Tag>
                ),
              },
              {
                title: t('action'),
                className: 'download-actions',
                width: 148,
                render: (_, __, index) => (
                  <Space>
                    <Button
                      size="small"
                      disabled={busy || conflict}
                      onClick={() => open(index)}
                    >
                      {t('edit')}
                    </Button>
                    <Popconfirm
                      title={t('clientRemoveConfirm')}
                      okText={t('confirm')}
                      cancelText={t('cancel')}
                      onConfirm={() =>
                        persist(
                          settings.items.filter(
                            (_, position) => index !== position,
                          ),
                          false,
                        )
                      }
                    >
                      <Button size="small" danger disabled={busy || conflict}>
                        {t('remove')}
                      </Button>
                    </Popconfirm>
                  </Space>
                ),
              },
            ]}
          />
          <p className="hint">{t('clientIosGuide')}</p>
        </section>
      )}
      <Modal
        title={t(editing === 'new' ? 'clientAdd' : 'clientEdit')}
        open={editing !== null}
        forceRender
        onCancel={() => {
          if (busy) return;
          if (conflict) setError(editError);
          setEditError(null);
          setEditing(null);
        }}
        confirmLoading={busy}
        okButtonProps={{ disabled: conflict }}
        okText={t('save')}
        cancelText={t('cancel')}
        onOk={() => form.submit()}
      >
        {editError != null && (
          <ErrorBox error={editError} retry={conflict ? refresh : undefined} />
        )}
        <Form
          form={form}
          layout="vertical"
          onFinish={save}
          disabled={busy || conflict}
        >
          <div className="form-grid">
            <Form.Item
              name="os"
              label={t('clientOs')}
              rules={[{ required: true }]}
            >
              <Select
                options={Object.entries(systems).map(([value, label]) => ({
                  value,
                  label,
                }))}
              />
            </Form.Item>
            <Form.Item
              name="architecture"
              label={t('clientArch')}
              rules={[{ required: true }]}
            >
              <Select
                options={architectures.map((value) => ({
                  value,
                  label: arch(value),
                }))}
              />
            </Form.Item>
          </div>
          <Form.Item name="local" label={t('clientSource')}>
            <Radio.Group
              options={[
                { value: false, label: t('clientRemote') },
                { value: true, label: t('clientLocal') },
              ]}
            />
          </Form.Item>
          {local ? (
            <Form.Item
              name="file"
              label={t('clientInstaller')}
              required={!current?.local}
              preserve={false}
              getValueProps={() => ({})}
              getValueFromEvent={(event: ChangeEvent<HTMLInputElement>) =>
                event.target.files?.[0]
              }
              extra={
                current?.local
                  ? t('clientKeepFile', { name: current.fileName })
                  : t('clientUploadHint')
              }
              rules={[
                {
                  validator: async (_, file?: File) => {
                    if (!file && !current?.local)
                      throw new Error(t('clientChooseFile'));
                    if (file && (!file.size || file.size > maxClientFileSize))
                      throw new Error(t('clientUploadSize'));
                    if (
                      file &&
                      (!file.name.trim() ||
                        /^\.{1,2}$/.test(file.name) ||
                        /[\\/\p{Cc}]/u.test(file.name) ||
                        new TextEncoder().encode(file.name).length > 255)
                    )
                      throw new Error(t('clientInvalidLocalName'));
                    if (
                      file &&
                      settings?.items.some(
                        (item, i) =>
                          i !== editing &&
                          item.local &&
                          item.fileName === file.name,
                      )
                    )
                      throw new Error(t('clientDuplicateFile'));
                  },
                },
              ]}
            >
              <input
                type="file"
                disabled={busy || conflict}
                style={{ maxWidth: '100%' }}
              />
            </Form.Item>
          ) : (
            <>
              <Form.Item
                name="fileName"
                label={t('clientFile')}
                rules={[
                  { required: true, whitespace: true },
                  {
                    validator: async (_, value: string) => {
                      if (
                        value &&
                        (/[\\/\p{Cc}]/u.test(value) ||
                          /^\.{1,2}$/.test(value.trim()))
                      )
                        throw new Error(t('clientInvalidFile'));
                    },
                  },
                ]}
              >
                <Input maxLength={255} autoComplete="off" />
              </Form.Item>
              <Form.Item
                name="url"
                label={t('clientUrl')}
                rules={[
                  { required: true },
                  {
                    validator: async (_, value: string) => {
                      if (value && !validDownloadUrl(value.trim()))
                        throw new Error(t('clientInvalidUrl'));
                    },
                  },
                ]}
              >
                <Input
                  maxLength={2048}
                  autoComplete="off"
                  placeholder="https://…"
                />
              </Form.Item>
            </>
          )}
          <Form.Item
            name="enabled"
            label={t('enable')}
            valuePropName="checked"
            dependencies={['os', 'architecture']}
            rules={[
              ({ getFieldValue }) => ({
                validator: async (_, enabled: boolean) => {
                  if (
                    enabled &&
                    settings &&
                    hasEnabledClient(
                      settings.items,
                      getFieldValue('os'),
                      getFieldValue('architecture'),
                      current,
                    )
                  )
                    throw new Error(t('clientDuplicate'));
                },
              }),
            ]}
          >
            <Switch />
          </Form.Item>
        </Form>
      </Modal>
    </>
  );
}
