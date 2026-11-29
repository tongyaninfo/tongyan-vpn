import { Alert, Checkbox, Form, Modal } from 'antd';
import { useState } from 'react';
import { ErrorBox, useText } from '@/components/common';
import { api, readCertificateFiles, type Settings } from '@/services/vpn/api';

interface CertificateFields {
  confirmed: boolean;
}

export default function CertificateEditor({
  data,
  close,
  applied,
}: {
  data: Settings;
  close: () => void;
  applied: (settings: Settings) => void;
}) {
  const t = useText();
  const [form] = Form.useForm<CertificateFields>();
  const [cert, setCert] = useState<File | null>(null);
  const [key, setKey] = useState<File | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  const save = async (values: CertificateFields) => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      // 文件仅在提交时读入内存，关闭对话框即释放文件引用。
      const files = await readCertificateFiles(cert, key);
      const updated = await api<Settings>('/settings/certificate', 'PUT', {
        confirmed: values.confirmed,
        revision: data.revision,
        ...files,
      });
      applied(updated);
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      open
      title={t('replaceCert')}
      okText={t('replaceCert')}
      cancelText={t('cancel')}
      confirmLoading={busy}
      closable={!busy}
      keyboard={!busy}
      mask={{ closable: false }}
      onCancel={() => {
        if (!busy) close();
      }}
      onOk={() => form.submit()}
    >
      <Alert type="info" showIcon title={t('certApplyHint')} />
      {error != null && <ErrorBox error={error} />}
      <Form form={form} layout="vertical" onFinish={save}>
        <Form.Item label={t('certFile')} htmlFor="replace-cert" required>
          <input
            id="replace-cert"
            type="file"
            accept=".crt,.cer,.pem"
            onChange={(e) => setCert(e.target.files?.[0] ?? null)}
          />
        </Form.Item>
        <Form.Item label={t('keyFile')} htmlFor="replace-key" required>
          <input
            id="replace-key"
            type="file"
            accept=".key"
            onChange={(e) => setKey(e.target.files?.[0] ?? null)}
          />
        </Form.Item>
        <Form.Item
          name="confirmed"
          valuePropName="checked"
          rules={[
            {
              validator: (_, value) =>
                value === true
                  ? Promise.resolve()
                  : Promise.reject(new Error(t('required'))),
            },
          ]}
        >
          <Checkbox>{t('certConfirm')}</Checkbox>
        </Form.Item>
      </Form>
    </Modal>
  );
}
