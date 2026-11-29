import {
  Button,
  Checkbox,
  Form,
  Input,
  InputNumber,
  Modal,
  Radio,
  Space,
  Switch,
  Tag,
} from 'antd';
import { useEffect, useState } from 'react';
import {
  ErrorBox,
  Heading,
  NetworkList,
  usePage,
  useText,
} from '@/components/common';
import Records from '@/components/Records';
import { suggestAddressPool } from '@/services/vpn/addressPool';
import {
  allGroups,
  api,
  expandsLegacyFullTunnel,
  groupNetworkInput,
  type Group,
  splitNetworkDraft,
  welcomeBannerLength,
  welcomeBannerLimit,
} from '@/services/vpn/api';

const networks = ['dns', 'excludedRoutes', 'allowedNetworks'] as const;
type Fields = Omit<Group, (typeof networks)[number] | 'id' | 'revision'> &
  Record<(typeof networks)[number], string>;

export default function Groups() {
  const t = useText(),
    list = usePage<Group>('/groups'),
    [form] = Form.useForm<Fields>();
  const [editing, setEditing] = useState<Group | 'create' | null>(null),
    [deleting, setDeleting] = useState<Group | null>(null);
  const [busy, setBusy] = useState(false),
    [error, setError] = useState<unknown>(null);
  const [poolStatus, setPoolStatus] = useState<
    'loading' | 'ready' | 'unavailable'
  >('ready');
  const fullTunnel = Form.useWatch('fullTunnel', form) === true;
  useEffect(() => {
    if (editing !== 'create') return;
    let active = true;
    // 表格只含当前页。每次新建都读取全部组，包含已停用的地址池。
    allGroups()
      .then(suggestAddressPool)
      .catch(() => undefined)
      .then((pool) => {
        if (!active) return;
        if (pool && !form.isFieldTouched('addressPool')) {
          form.setFieldValue('addressPool', pool);
        }
        setPoolStatus(pool ? 'ready' : 'unavailable');
      });
    return () => {
      active = false;
    };
  }, [editing, form]);
  function open(group: Group | 'create') {
    setEditing(group);
    setError(null);
    form.resetFields();
    if (group === 'create') {
      setPoolStatus('loading');
      form.setFieldsValue({
        mtu: 1400,
        sessionTimeoutMinutes: 480,
        enabled: true,
        allowIntraGroupAccess: true,
        fullTunnel: false,
      });
    } else {
      form.setFieldsValue({
        // 只回填现有表单字段，旧接口返回的额外策略字段不参与本次编辑。
        name: group.name,
        addressPool: group.addressPool,
        welcomeBanner: group.welcomeBanner,
        fullTunnel: group.fullTunnel,
        mtu: group.mtu,
        sessionTimeoutMinutes: group.sessionTimeoutMinutes,
        enabled: group.enabled,
        allowIntraGroupAccess: group.allowIntraGroupAccess ?? true,
        dns: group.dns.join('\n'),
        excludedRoutes: group.excludedRoutes.join('\n'),
        allowedNetworks: splitNetworkDraft(group),
      });
    }
  }
  const required = [{ required: true, message: t('required') }];
  return (
    <>
      <Heading
        title={t('groups')}
        action={
          <>
            <Button onClick={list.refresh}>{t('refresh')}</Button>
            <Button type="primary" onClick={() => open('create')}>
              {t('createGroup')}
            </Button>
          </>
        }
      />
      <section className="panel">
        <Records
          result={list}
          width={850}
          columns={[
            { title: t('groupName'), dataIndex: 'name' },
            { title: t('pool'), dataIndex: 'addressPool' },
            {
              title: t('tunnel'),
              render: (_, g) => t(g.fullTunnel ? 'full' : 'split'),
            },
            {
              title: t('allowed'),
              render: (_, g) => g.allowedNetworks.join(', ') || '—',
            },
            {
              title: t('status'),
              render: (_, g) => (
                <Tag color={g.enabled ? 'green' : 'default'}>
                  {t(g.enabled ? 'enabled' : 'disabled')}
                </Tag>
              ),
            },
            {
              title: t('action'),
              render: (_, g) => (
                <Space>
                  <Button size="small" onClick={() => open(g)}>
                    {t('edit')}
                  </Button>
                  <Button
                    size="small"
                    danger
                    onClick={() => {
                      setError(null);
                      setDeleting(g);
                    }}
                  >
                    {t('remove')}
                  </Button>
                </Space>
              ),
            },
          ]}
        />
      </section>
      <Modal
        title={t(editing === 'create' ? 'createGroup' : 'editGroup')}
        open={!!editing}
        width={700}
        onCancel={() => {
          if (!busy) setEditing(null);
        }}
        confirmLoading={busy}
        onOk={() => form.submit()}
        okText={t('save')}
        cancelText={t('cancel')}
        forceRender
      >
        {error != null && <ErrorBox error={error} businessDetail />}
        <Form
          form={form}
          layout="vertical"
          onFinish={async (values) => {
            setBusy(true);
            setError(null);
            try {
              const fresh = editing === 'create',
                input = {
                  ...values,
                  welcomeBanner: values.welcomeBanner ?? '',
                  dns: NetworkList(values.dns),
                  ...groupNetworkInput(values.fullTunnel, values.allowedNetworks, values.excludedRoutes),
                  revision:
                    typeof editing === 'object' && editing
                      ? editing.revision
                      : undefined,
                };
              await api(
                fresh ? '/groups' : `/groups/${(editing as Group).id}`,
                fresh ? 'POST' : 'PUT',
                input,
              );
              setEditing(null);
              list.refresh();
            } catch (e) {
              setError(e);
            } finally {
              setBusy(false);
            }
          }}
        >
          <div className="form-grid">
            <Form.Item name="name" label={t('groupName')} rules={required}>
              <Input maxLength={64} />
            </Form.Item>
            <Form.Item
              name="addressPool"
              label={t('pool')}
              rules={required}
              tooltip={t('poolHint')}
              extra={
                editing === 'create'
                  ? poolStatus === 'unavailable' && t('poolSuggestionUnavailable')
                  : editing && t('staticIpPoolChange')
              }
            >
              <Input
                placeholder={
                  editing === 'create' && poolStatus === 'loading'
                    ? t('load')
                    : undefined
                }
              />
            </Form.Item>
          </div>
          <Form.Item
            name="welcomeBanner"
            label={t('welcomeBanner')}
            extra={t('welcomeBannerHint')}
            rules={[
              {
                type: 'number',
                transform: welcomeBannerLength,
                max: welcomeBannerLimit,
                message: t('welcomeBannerLimit', { max: welcomeBannerLimit }),
              },
            ]}
          >
            <Input.TextArea
              rows={3}
              count={{ show: true, max: welcomeBannerLimit, strategy: welcomeBannerLength }}
            />
          </Form.Item>
          <Form.Item
            name="fullTunnel"
            label={t('tunnel')}
            extra={t(fullTunnel ? 'fullTunnelHint' : 'splitTunnelHint')}
          >
            <Radio.Group
              options={[
                { value: false, label: t('split') },
                { value: true, label: t('full') },
              ]}
            />
          </Form.Item>
          <p className="hint">{t('networkInputHint')}</p>
          <div className="form-grid">
            <Form.Item
              name="allowedNetworks"
              label={t('allowed')}
              extra={
                fullTunnel
                  ? t(editing && editing !== 'create' && expandsLegacyFullTunnel(editing)
                      ? 'legacyFullTunnelImpact'
                      : 'fullAllowedHint')
                  : t('allowedHint')
              }
              getValueProps={fullTunnel ? () => ({ value: '0.0.0.0' }) : undefined}
            >
              <Input.TextArea
                disabled={fullTunnel}
                rows={2}
                maxLength={8192}
                placeholder="192.0.2.0, 198.51.100.10"
              />
            </Form.Item>
            <Form.Item
              name="excludedRoutes"
              label={t('excluded')}
              extra={t('excludedHint')}
            >
              <Input.TextArea
                rows={2}
                maxLength={8192}
                placeholder="192.0.2.1-192.0.2.20"
              />
            </Form.Item>
            <Form.Item name="dns" label={t('dns')} extra={t('lines')}>
              <Input.TextArea rows={2} maxLength={8192} />
            </Form.Item>
            <Form.Item name="mtu" label={t('mtu')} rules={required}>
              <InputNumber min={576} max={1500} precision={0} />
            </Form.Item>
            <Form.Item
              name="sessionTimeoutMinutes"
              label={t('sessionTimeout')}
              rules={required}
            >
              <InputNumber min={1} max={1440} precision={0} />
            </Form.Item>
            <Form.Item
              name="enabled"
              extra={
                editing && editing !== 'create' ? t('groupImpact') : undefined
              }
              label={t('enable')}
              valuePropName="checked"
            >
              <Switch />
            </Form.Item>
          </div>
          <Form.Item
            name="allowIntraGroupAccess"
            valuePropName="checked"
            extra={t('intraGroupAccessHint')}
          >
            <Checkbox>{t('allowIntraGroupAccess')}</Checkbox>
          </Form.Item>
          {editing && editing !== 'create' && (
            <p className="hint">{t('peerAccessImpact')}</p>
          )}
        </Form>
      </Modal>
      <Modal
        open={!!deleting}
        title={t('confirmRemove')}
        onCancel={() => setDeleting(null)}
        onOk={async () => {
          if (!deleting) return;
          setBusy(true);
          try {
            await api(
              `/groups/${deleting.id}?revision=${deleting.revision}`,
              'DELETE',
            );
            setDeleting(null);
            list.refresh();
          } catch (e) {
            setError(e);
          } finally {
            setBusy(false);
          }
        }}
        okButtonProps={{ danger: true }}
        confirmLoading={busy}
        okText={t('remove')}
        cancelText={t('cancel')}
      >
        {error != null && <ErrorBox error={error} />}
        <p>{deleting?.name}</p>
      </Modal>
    </>
  );
}
