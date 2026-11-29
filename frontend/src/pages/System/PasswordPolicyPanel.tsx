import { Alert, App, Button, Checkbox, Form, InputNumber, Space } from 'antd';
import { useEffect, useRef, useState } from 'react';
import { ErrorBox, Pending, useText } from '@/components/common';
import { ApiError } from '@/services/vpn/api';
import {
  getPasswordPolicy,
  passwordCharacterTypes,
  passwordLengthLimit,
  type PasswordPolicy,
  passwordPolicyMinimum,
  savePasswordPolicy,
} from '@/services/vpn/passwordPolicy';
import { useRefreshQuery } from '@/services/vpn/useRefreshQuery';

type Draft = Omit<PasswordPolicy, 'revision'>;

export default function PasswordPolicyPanel({
  reload,
  refresh,
  busy,
  setBusy,
}: {
  reload: number;
  refresh: () => void;
  busy: boolean;
  setBusy: (value: boolean) => void;
}) {
  const t = useText();
  const { message } = App.useApp();
  const [form] = Form.useForm<Draft>();
  const read = useRefreshQuery(`password-policy:${reload}`, getPasswordPolicy);
  const [saved, setSaved] = useState<PasswordPolicy | null>(null);
  const [error, setError] = useState<unknown>(null);
  const locked = useRef(false);
  const rule =
    read.data && saved && saved.revision > read.data.revision
      ? saved
      : read.data;
  const conflict = error instanceof ApiError && error.code === 'STATE_CONFLICT';

  useEffect(() => {
    if (!rule) return;
    form.setFieldsValue(rule);
    setError(null);
  }, [form, rule]);

  async function save(draft: Draft) {
    if (!rule || conflict || locked.current) return;
    locked.current = true;
    setBusy(true);
    setError(null);
    try {
      setSaved(await savePasswordPolicy({ ...draft, revision: rule.revision }));
      void message.success(t('settingsSaved'));
    } catch (failure) {
      setError(failure);
    } finally {
      locked.current = false;
      setBusy(false);
    }
  }

  return (
    <>
      {!read.error && !rule && <Pending />}
      {!!read.error && <ErrorBox error={read.error} retry={refresh} />}
      {conflict ? (
        <Alert
          type="error"
          showIcon
          title={t('passwordPolicy.conflict')}
          action={
            <Button size="small" onClick={refresh}>
              {t('refresh')}
            </Button>
          }
        />
      ) : (
        !!error && <ErrorBox error={error} />
      )}
      {/* 保持表单实例挂载，刷新时暂停旧规则提交。 */}
      <div hidden={!rule || !!read.error}>
        <p className="hint">{t('passwordPolicy.scope')}</p>
        <Form<Draft>
          form={form}
          name="passwordPolicy"
          className="settings-form"
          layout="vertical"
          disabled={busy || conflict || !rule || !!read.error}
          onFinish={(draft) => void save(draft)}
        >
          <Form.Item
            name="minimumLength"
            label={t('passwordPolicy.minimumLength')}
            rules={[
              {
                type: 'integer',
                required: true,
                min: passwordPolicyMinimum,
                max: passwordLengthLimit,
                message: t('passwordPolicy.range', {
                  min: passwordPolicyMinimum,
                  max: passwordLengthLimit,
                }),
              },
            ]}
          >
            {/* 保留输入值，由表单展示范围校验结果。 */}
            <InputNumber changeOnBlur={false} />
          </Form.Item>
          <Form.Item label={t('passwordPolicy.composition')}>
            <Space direction="vertical">
              {passwordCharacterTypes.map((type) => (
                <Form.Item
                  key={type}
                  name={type}
                  valuePropName="checked"
                  noStyle
                >
                  <Checkbox>{t(`passwordPolicy.${type}`)}</Checkbox>
                </Form.Item>
              ))}
            </Space>
          </Form.Item>
          <Button type="primary" htmlType="submit" loading={busy}>
            {t('save')}
          </Button>
        </Form>
      </div>
    </>
  );
}
