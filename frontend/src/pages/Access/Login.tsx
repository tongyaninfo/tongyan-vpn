import { LockOutlined, UserOutlined } from '@ant-design/icons';
import { Button, Form, Input } from 'antd';
import { useState } from 'react';
import { ErrorBox, useText } from '@/components/common';
import { useBoot } from '@/components/Shell';
import { api, type Identity, setIdentity } from '@/services/vpn/api';
import AuthLayout from './AuthLayout';

export default function Login() {
  const t = useText(),
    { refresh } = useBoot(),
    [error, setError] = useState<unknown>(null),
    [saving, setSaving] = useState(false);
  return (
    <AuthLayout>
      {error != null && <ErrorBox error={error} />}
      <Form
        layout="vertical"
        requiredMark={false}
        onFinish={async (values) => {
          if (saving) return;
          setError(null);
          setSaving(true);
          try {
            setIdentity(await api<Identity>('/auth/login', 'POST', values));
            refresh();
          } catch (e) {
            setError(e);
          } finally {
            setSaving(false);
          }
        }}
      >
        <Form.Item
          name="username"
          label={t('username')}
          rules={[{ required: true, message: t('required') }]}
        >
          <Input
            prefix={<UserOutlined />}
            size="large"
            autoComplete="username"
            placeholder={t('authUsernamePlaceholder')}
            maxLength={128}
          />
        </Form.Item>
        <Form.Item
          name="password"
          label={t('password')}
          rules={[{ required: true, message: t('required') }]}
        >
          <Input.Password
            prefix={<LockOutlined />}
            size="large"
            autoComplete="current-password"
            placeholder={t('authPasswordPlaceholder')}
            maxLength={128}
          />
        </Form.Item>
        <Button type="primary" htmlType="submit" block loading={saving}>
          {t('authLoginAction')}
        </Button>
      </Form>
    </AuthLayout>
  );
}
