import {
  ApiOutlined,
  SafetyCertificateOutlined,
  UserOutlined,
} from '@ant-design/icons';
import { Button, Form, Input, InputNumber, Radio } from 'antd';
import { useState } from 'react';
import { ErrorBox, useText } from '@/components/common';
import { useBoot } from '@/components/Shell';
import {
  ApiError,
  api,
  readCertificateFiles,
  validManagementPort,
} from '@/services/vpn/api';
import AuthLayout from './AuthLayout';

interface SetupFields {
  title: string;
  hostname: string;
  vpnPort: number;
  managementPort: number;
  username: string;
  password: string;
  confirmPassword: string;
}

export default function Setup() {
  const t = useText(),
    { boot, refresh } = useBoot();
  const listeningPort = boot.status.managementPort ?? 8443;
  const [upload, setUpload] = useState(false),
    [cert, setCert] = useState<File | null>(null),
    [key, setKey] = useState<File | null>(null);
  const [error, setError] = useState<unknown>(null),
    [busy, setBusy] = useState(false);
  const required = [{ required: true, message: t('required') }];
  return (
    <AuthLayout setup>
      {error != null && <ErrorBox error={error} />}
      <Form<SetupFields>
        layout="vertical"
        initialValues={{
          vpnPort: 443,
          managementPort: listeningPort,
          hostname: window.location.hostname,
          title: t('brand'),
        }}
        onFinish={async (values) => {
          if (busy) return;
          setBusy(true);
          setError(null);
          try {
            const { confirmPassword: _, managementPort, ...fields } = values;
            const changesManagementPort = managementPort !== listeningPort;
            const result = await api<{ managementPort?: number }>(
              '/setup',
              'POST',
              {
                ...fields,
                managementPort: changesManagementPort
                  ? managementPort
                  : undefined,
                ...(upload ? await readCertificateFiles(cert, key) : {}),
              },
            );
            if (
              changesManagementPort && result?.managementPort === managementPort
            ) {
              // 以浏览器正在使用的主机名构造新入口，保持证书校验和 IPv6 地址格式。
              const login = new URL('/login', window.location.href);
              login.port = String(managementPort);
              window.location.replace(login.href);
              return;
            }
            void refresh();
          } catch (e) {
            if (
              e instanceof ApiError &&
              e.code === 'STATE_CONFLICT' &&
              e.message === '系统已完成初始化。'
            )
              void refresh();
            else setError(e);
          } finally {
            setBusy(false);
          }
        }}
      >
        <h3>
          <ApiOutlined />
          {t('connection')}
        </h3>
        <Form.Item name="title" label={t('title')} rules={required}>
          <Input maxLength={100} />
        </Form.Item>
        <Form.Item
          name="hostname"
          label={t('host')}
          tooltip={t('hostHint')}
          rules={required}
        >
          <Input maxLength={253} />
        </Form.Item>
        <div className="vpn-setup-fields">
          <Form.Item
            name="vpnPort"
            label={t('port')}
            rules={required}
            extra={t('setupVpnPortHint')}
          >
            <InputNumber
              min={1}
              max={65535}
              precision={0}
              style={{ width: '100%' }}
            />
          </Form.Item>
          <Form.Item
            name="managementPort"
            label={t('managementPort')}
            rules={[
              ...required,
              {
                validator: async (_, port?: number) => {
                  if (port != null && !validManagementPort(port))
                    throw new Error(t('managementPortRange'));
                },
              },
            ]}
            extra={t('managementPortSetupHint')}
          >
            <InputNumber style={{ width: '100%' }} />
          </Form.Item>
        </div>
        <h3>
          <UserOutlined />
          {t('setupAdmin')}
        </h3>
        <Form.Item name="username" label={t('username')} rules={required}>
          <Input autoComplete="username" maxLength={64} />
        </Form.Item>
        <div className="vpn-setup-fields">
          <Form.Item
            name="password"
            label={t('password')}
            rules={[
              ...required,
              { min: 9, max: 128, message: t('passwordHint') },
            ]}
          >
            <Input.Password
              autoComplete="new-password"
              maxLength={128}
              visibilityToggle={{ tabIndex: -1 }}
            />
          </Form.Item>
          <Form.Item
            name="confirmPassword"
            dependencies={['password']}
            label={t('confirmPassword')}
            rules={[
              ...required,
              ({ getFieldValue }) => ({
                validator: (_, value) =>
                  getFieldValue('password') === value
                    ? Promise.resolve()
                    : Promise.reject(new Error(t('mismatch'))),
              }),
            ]}
          >
            <Input.Password
              autoComplete="new-password"
              maxLength={128}
              visibilityToggle={{ tabIndex: -1 }}
            />
          </Form.Item>
        </div>
        <h3>
          <SafetyCertificateOutlined />
          {t('certificate')}
        </h3>
        <Form.Item
          label={t('certChoose')}
          extra={upload ? undefined : t('trustHint')}
        >
          <Radio.Group
            value={upload}
            onChange={(e) => {
              setUpload(e.target.value);
              setCert(null);
              setKey(null);
            }}
          >
            <Radio value={false} tabIndex={-1}>
              {t('generate')}
            </Radio>
            <Radio value={true} tabIndex={-1}>
              {t('upload')}
            </Radio>
          </Radio.Group>
        </Form.Item>
        {upload && (
          <div className="vpn-setup-fields">
            <Form.Item label={t('certFile')} htmlFor="setup-cert" required>
              <input
                id="setup-cert"
                type="file"
                accept=".crt,.cer,.pem"
                onChange={(e) => setCert(e.target.files?.[0] ?? null)}
              />
            </Form.Item>
            <Form.Item label={t('keyFile')} htmlFor="setup-key" required>
              <input
                id="setup-key"
                type="file"
                accept=".key"
                onChange={(e) => setKey(e.target.files?.[0] ?? null)}
              />
            </Form.Item>
          </div>
        )}
        {/* Tab 依次定位输入框，仍可在输入框按 Enter 提交。 */}
        <Button
          type="primary"
          htmlType="submit"
          loading={busy}
          tabIndex={-1}
          block
        >
          {t('finish')}
        </Button>
      </Form>
    </AuthLayout>
  );
}
