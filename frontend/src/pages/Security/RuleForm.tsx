import { Alert, App, Button, Form, InputNumber } from 'antd';
import { useRef, useState } from 'react';
import { ErrorBox, useText } from '@/components/common';
import { ApiError } from '@/services/vpn/api';
import {
  type LoginSecurityRule,
  saveLoginSecurityRule,
  saveSecurityRule,
  type SecurityRule,
  securityRuleLimits,
} from '@/services/vpn/security';

type RevisionedRule = { revision: number };
type RuleEditorProps<Rule extends RevisionedRule> = {
  rule: Rule;
  onSaved: (rule: Rule) => void;
  reload: () => void;
};
type RuleField<Rule extends RevisionedRule> = {
  name: Exclude<keyof Rule, 'revision'> & string;
  label: Parameters<ReturnType<typeof useText>>[0];
  max: number;
};

function RuleEditor<Rule extends RevisionedRule>({
  name,
  fields,
  rule,
  persist,
  clampInput,
  onSaved,
  reload,
}: RuleEditorProps<Rule> & {
  name: string;
  fields: readonly RuleField<Rule>[];
  persist: (rule: Rule) => Promise<Rule>;
  clampInput?: boolean;
}) {
  type Draft = Omit<Rule, 'revision'>;
  const t = useText();
  const { message } = App.useApp();
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const locked = useRef(false);
  const conflict = error instanceof ApiError && error.status === 409;

  async function save(draft: Draft) {
    if (locked.current || conflict) return;
    if (fields.every((field) => draft[field.name] === rule[field.name])) return;
    locked.current = true;
    setBusy(true);
    setError(null);
    try {
      const next = await persist({
        ...rule,
        ...draft,
        revision: rule.revision,
      });
      onSaved(next);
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
      {conflict ? (
        <Alert
          type="error"
          showIcon
          title={t('security.ruleConflict')}
          action={
            <Button size="small" onClick={reload}>
              {t('refresh')}
            </Button>
          }
        />
      ) : (
        !!error && <ErrorBox error={error} />
      )}
      <Form<Draft>
        name={name}
        layout="vertical"
        className="settings-form"
        initialValues={rule}
        disabled={busy || conflict}
        onFinish={(draft) => void save(draft)}
      >
        <div className="form-grid">
          {fields.map((field) => (
            <Form.Item<Record<string, number>>
              key={field.name}
              name={field.name}
              label={t(field.label)}
              rules={[
                {
                  required: true,
                  type: 'integer',
                  min: 1,
                  max: field.max,
                  message: t('security.ruleRange', { max: field.max }),
                },
              ]}
            >
              {/* 登录规则用表单明确报错，避免失焦时把越界值自动调整到阈值。 */}
              <InputNumber
                {...(clampInput
                  ? { min: 1, max: field.max, precision: 0 }
                  : {})}
              />
            </Form.Item>
          ))}
        </div>
        <Button type="primary" htmlType="submit" loading={busy}>
          {t('save')}
        </Button>
      </Form>
    </>
  );
}

export default function RuleForm(props: RuleEditorProps<SecurityRule>) {
  return (
    <RuleEditor
      {...props}
      name="securityRule"
      persist={saveSecurityRule}
      clampInput
      fields={[
        {
          name: 'windowSeconds',
          label: 'security.windowSeconds',
          max: securityRuleLimits.windowSeconds,
        },
        {
          name: 'threshold',
          label: 'security.threshold',
          max: securityRuleLimits.threshold,
        },
      ]}
    />
  );
}

export function LoginRuleForm(props: RuleEditorProps<LoginSecurityRule>) {
  return (
    <RuleEditor
      {...props}
      name="loginSecurityRule"
      persist={saveLoginSecurityRule}
      fields={[
        {
          name: 'accountThreshold',
          label: 'security.loginAccountThreshold',
          max: securityRuleLimits.threshold,
        },
        {
          name: 'sourceThreshold',
          label: 'security.loginSourceThreshold',
          max: securityRuleLimits.threshold,
        },
      ]}
    />
  );
}
