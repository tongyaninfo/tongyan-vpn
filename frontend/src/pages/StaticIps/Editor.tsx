import { Form, Input, Modal } from 'antd';
import { useRef, useState } from 'react';
import { ErrorBox, useText } from '@/components/common';
import {
  saveStaticIp,
  type StaticIpOption,
  staticIpRange,
  type StaticIpRow,
  validStaticIp,
} from '@/services/vpn/staticIps';
import MemberSelect from './MemberSelect';

interface Fields {
  user?: StaticIpOption;
  group?: StaticIpOption;
  address: string;
}

export default function Editor({
  row,
  close,
  saved,
}: {
  row?: StaticIpRow;
  close: () => void;
  saved: () => void;
}) {
  const t = useText();
  const [form] = Form.useForm<Fields>();
  const group: StaticIpOption | undefined = Form.useWatch('group', form);
  const user: StaticIpOption | undefined = Form.useWatch('user', form);
  const range = staticIpRange(group?.addressPool);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const locked = useRef(false);
  const initialValues = row
    ? {
        user: { id: row.userId, name: row.username },
        group: {
          id: row.groupId,
          name: row.groupName,
          addressPool: row.addressPool,
        },
        address: row.address,
      }
    : undefined;
  async function submit(values: Fields) {
    if (!values.user || !values.group || locked.current) return;
    locked.current = true;
    setBusy(true);
    setError(null);
    try {
      await saveStaticIp({
        userId: values.user.id,
        groupId: values.group.id,
        address: values.address,
        revision: row?.revision ?? 0,
      });
      saved();
    } catch (reason) {
      setError(reason);
    } finally {
      locked.current = false;
      setBusy(false);
    }
  }
  const required = [{ required: true, message: t('required') }];
  return (
    <Modal
      open
      title={t(row ? 'staticIpEdit' : 'staticIpAdd')}
      cancelText={t('cancel')}
      okText={t('save')}
      confirmLoading={busy}
      onCancel={() => {
        if (!locked.current) close();
      }}
      onOk={() => form.submit()}
    >
      {error != null && <ErrorBox error={error} businessDetail />}
      <Form
        name="staticIpEditor"
        form={form}
        layout="vertical"
        initialValues={initialValues}
        onFinish={submit}
        onValuesChange={(changes: Partial<Fields>) => {
          if ('group' in changes)
            form.setFieldValue(
              'address',
              staticIpRange(changes.group?.addressPool)?.prefix ?? '',
            );
        }}
      >
        <Form.Item name="user" label={t('username')} rules={required}>
          <MemberSelect
            key={group?.id ?? ''}
            kind="users"
            memberOf={group?.id}
            disabled={!!row || busy}
          />
        </Form.Item>
        <Form.Item name="group" label={t('groups')} rules={required}>
          <MemberSelect
            key={user?.id ?? ''}
            kind="groups"
            memberOf={user?.id}
            disabled={!!row || busy}
          />
        </Form.Item>
        <Form.Item
          name="address"
          label={t('staticIpAddress')}
          required
          validateTrigger="onBlur"
          extra={
            range
              ? t('staticIpRange', {
                  pool: group?.addressPool ?? '',
                  start: range.start,
                  end: range.end,
                })
              : undefined
          }
          rules={[
            {
              validator: (_, value: string) =>
                validStaticIp(value ?? '', group?.addressPool)
                  ? Promise.resolve()
                  : Promise.reject(new Error(t('staticIpInvalid'))),
            },
          ]}
        >
          <Input disabled={!group || busy} autoComplete="off" maxLength={15} />
        </Form.Item>
      </Form>
    </Modal>
  );
}
