import { useIntl } from '@umijs/max';
import {
  Alert,
  App,
  Button,
  Checkbox,
  Modal,
  Select,
  Space,
  Table,
} from 'antd';
import { useEffect, useRef, useState } from 'react';
import { ErrorBox, Heading, Pending, useText } from '@/components/common';
import { ApiError, setIdentity, timestamp } from '@/services/vpn/api';
import {
  backupFileFormat,
  type BackupFormat,
  type BackupItem,
  type BackupPreview,
  createBackup,
  downloadBackup,
  listBackups,
  maxBackupBytes,
  previewBackup,
  removeBackup,
  restoreBackup,
  uploadBackup,
} from '@/services/vpn/backups';
import { formatTraffic } from '@/services/vpn/traffic';
import BackupSchedulePanel from './BackupSchedulePanel';
import './backups.less';

type Dialog =
  | { kind: 'upload' }
  | { kind: 'remove'; item: BackupItem }
  | { kind: 'restore'; item: BackupItem; preview?: BackupPreview };
const sourceLabel = {
  manual: 'backupManual',
  scheduled: 'backupScheduled',
  upload: 'backupImported',
  beforeRestore: 'backupBeforeRestore',
} as const;

export default function Backups() {
  const t = useText();
  const { locale } = useIntl();
  const { message } = App.useApp();
  const [items, setItems] = useState<BackupItem[] | null>(null);
  const [reload, setReload] = useState(0);
  const [format, setFormat] = useState<BackupFormat>('json');
  const [dialog, setDialog] = useState<Dialog | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [confirmed, setConfirmed] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [dialogError, setDialogError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const locked = useRef(false);

  useEffect(() => {
    void reload;
    const controller = new AbortController();
    setItems(null);
    setError(null);
    listBackups(controller.signal)
      .then((value) => {
        if (!controller.signal.aborted) setItems(value);
      })
      .catch((reason) => {
        if (!controller.signal.aborted) setError(reason);
      });
    return () => controller.abort();
  }, [reload]);

  function show(next: Dialog | null) {
    setDialog(next);
    setDialogError(null);
    setConfirmed(false);
    setFile(null);
  }
  // 下载、恢复及上传都走同一操作锁，避免连续点击重复发起写操作。
  async function run(action: () => Promise<void>, inDialog = false) {
    if (locked.current) return;
    locked.current = true;
    setBusy(true);
    (inDialog ? setDialogError : setError)(null);
    try {
      await action();
    } catch (reason) {
      (inDialog ? setDialogError : setError)(reason);
    } finally {
      locked.current = false;
      setBusy(false);
    }
  }
  function add(item: BackupItem) {
    setItems((rows) => [
      item,
      ...(rows ?? []).filter((row) => row.id !== item.id),
    ]);
  }
  async function loadPreview(item: BackupItem) {
    show({ kind: 'restore', item });
    const preview = await previewBackup(item.id);
    setDialog({ kind: 'restore', item, preview });
  }
  async function download(item: BackupItem) {
    const blob = await downloadBackup(item.id);
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = item.fileName;
    anchor.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  async function submit() {
    if (dialog?.kind === 'upload' && file) {
      const kind = backupFileFormat(file.name);
      if (!kind || file.size === 0 || file.size > maxBackupBytes) return;
      const item = await uploadBackup(file, kind);
      add(item);
      await loadPreview(item);
    } else if (dialog?.kind === 'remove') {
      await removeBackup(dialog.item);
      setItems(
        (rows) => rows?.filter((row) => row.id !== dialog.item.id) ?? [],
      );
      show(null);
    } else if (dialog?.kind === 'restore' && dialog.preview && confirmed) {
      const result = await restoreBackup(dialog.item.id, dialog.preview);
      show(null);
      if (result.listenerState === 'pending')
        void message.warning(t('backupPortPending'), 8);
      else void message.success(t('backupRestored'));
      setIdentity(null);
      window.dispatchEvent(new Event('vpn-session-expired'));
    }
  }

  const invalidFile =
    !!file &&
    (!backupFileFormat(file.name) || !file.size || file.size > maxBackupBytes);
  const conflict =
    dialogError instanceof ApiError && dialogError.status === 409;
  const canSubmit =
    dialog?.kind === 'remove' ||
    (dialog?.kind === 'upload' && file && !invalidFile) ||
    (dialog?.kind === 'restore' && dialog.preview && confirmed && !conflict);
  return (
    <>
      <Heading
        title={t('backupTitle')}
        action={
          <Button
            disabled={busy || (items === null && !error)}
            onClick={() => setReload((n) => n + 1)}
          >
            {t('refresh')}
          </Button>
        }
      />
      <section className="panel backup-panel">
        <h2>{t('backupList')}</h2>
        <Alert type="warning" showIcon title={t('backupSecrets')} />
        <div className="backup-actions">
          <Select
            aria-label={t('backupFormat')}
            disabled={busy}
            value={format}
            options={[
              { value: 'json', label: 'JSON' },
              { value: 'sqlite', label: 'SQLite' },
            ]}
            onChange={setFormat}
          />
          <Button
            type="primary"
            disabled={busy || !items}
            onClick={() =>
              void run(async () => {
                add(await createBackup(format));
                void message.success(t('backupCreated'));
              })
            }
          >
            {t('backupCreate')}
          </Button>
          <Button
            disabled={busy || !items}
            onClick={() => show({ kind: 'upload' })}
          >
            {t('backupUpload')}
          </Button>
        </div>
        {error != null && (
          <ErrorBox error={error} retry={() => setReload((n) => n + 1)} />
        )}
        {!items && !error && <Pending />}
        {items && (
          <Table<BackupItem>
            rowKey="id"
            dataSource={items}
            size="small"
            scroll={{ x: 970 }}
            locale={{ emptyText: t('empty') }}
            pagination={{
              pageSize: 10,
              hideOnSinglePage: true,
              showSizeChanger: false,
            }}
            columns={[
              {
                title: t('backupName'),
                dataIndex: 'fileName',
                width: 232,
                ellipsis: true,
              },
              { title: t('backupVersion'), dataIndex: 'version', width: 82 },
              {
                title: t('backupCreatedAt'),
                dataIndex: 'createdAt',
                render: (at: string) => timestamp(at, locale),
              },
              {
                title: t('backupFormat'),
                render: (_, row) => (row.format === 'json' ? 'JSON' : 'SQLite'),
              },
              {
                title: t('backupSource'),
                render: (_, row) => t(sourceLabel[row.source]),
              },
              {
                title: t('backupSize'),
                dataIndex: 'sizeBytes',
                render: (size: number) => formatTraffic(size, locale),
              },
              {
                title: t('action'),
                render: (_, item) => (
                  <Space wrap>
                    <Button
                      size="small"
                      disabled={busy}
                      onClick={() => void run(() => download(item))}
                    >
                      {t('backupDownload')}
                    </Button>
                    <Button
                      size="small"
                      disabled={busy}
                      onClick={() => void run(() => loadPreview(item), true)}
                    >
                      {t('backupRestore')}
                    </Button>
                    <Button
                      size="small"
                      danger
                      disabled={busy}
                      onClick={() => show({ kind: 'remove', item })}
                    >
                      {t('remove')}
                    </Button>
                  </Space>
                ),
              },
            ]}
          />
        )}
      </section>
      <BackupSchedulePanel
        reload={reload}
        refresh={() => setReload((n) => n + 1)}
        busy={busy}
        setBusy={setBusy}
      />
      {dialog && (
        <Modal
          open
          title={t(
            dialog.kind === 'upload'
              ? 'backupUpload'
              : dialog.kind === 'restore'
                ? 'backupPreview'
                : 'remove',
          )}
          okText={t(
            dialog.kind === 'restore'
              ? 'backupRestore'
              : dialog.kind === 'upload'
                ? 'backupImportPreview'
                : 'remove',
          )}
          okButtonProps={{
            disabled: !canSubmit,
            danger: dialog.kind !== 'upload',
          }}
          confirmLoading={busy}
          cancelText={t('cancel')}
          closable={!busy}
          keyboard={!busy}
          mask={{ closable: false }}
          onCancel={() => {
            if (!busy) show(null);
          }}
          onOk={() => void run(submit, true)}
        >
          {dialogError != null && (
            <ErrorBox
              error={dialogError}
              retry={
                dialog.kind === 'restore'
                  ? () => void run(() => loadPreview(dialog.item), true)
                  : undefined
              }
            />
          )}
          {dialog.kind === 'upload' && (
            <>
              <p>{t('backupImportHint')}</p>
              <label>
                {t('backupFile')}{' '}
                <input
                  type="file"
                  accept=".json,.sqlite3,.sqlite,.db"
                  disabled={busy}
                  onChange={(e) => {
                    setFile(e.target.files?.[0] ?? null);
                    setDialogError(null);
                  }}
                />
              </label>
              {invalidFile && (
                <Alert type="error" showIcon title={t('backupInvalidFile')} />
              )}
            </>
          )}
          {dialog.kind === 'remove' && (
            <p>
              {t('backupDeleteHint', {
                at: timestamp(dialog.item.createdAt, locale),
                id: dialog.item.id,
              })}
            </p>
          )}
          {dialog.kind === 'restore' &&
            (dialog.preview ? (
              <>
                <dl className="backup-preview">
                  <dt>{t('title')}</dt>
                  <dd>{dialog.preview.title}</dd>
                  <dt>{t('port')}</dt>
                  <dd>{dialog.preview.vpnPort}</dd>
                  <dt>{t('users')}</dt>
                  <dd>{dialog.preview.userCount}</dd>
                  <dt>{t('groups')}</dt>
                  <dd>{dialog.preview.groupCount}</dd>
                  <dt>SHA-256</dt>
                  <dd>{dialog.preview.sha256}</dd>
                </dl>
                {dialog.preview.missingClientFiles.length > 0 && (
                  <Alert
                    type="warning"
                    showIcon
                    title={t('backupMissingFiles')}
                    description={
                      <ul>
                        {dialog.preview.missingClientFiles.map((name) => (
                          <li key={name}>{name}</li>
                        ))}
                      </ul>
                    }
                  />
                )}
                <p>{t('backupImpact')}</p>
                <p>{t('backupRetentionImpact')}</p>
                <Checkbox
                  checked={confirmed}
                  disabled={busy || conflict}
                  onChange={(event) => setConfirmed(event.target.checked)}
                >
                  {t('backupConfirm')}
                </Checkbox>
              </>
            ) : (
              !dialogError && <Pending />
            ))}
        </Modal>
      )}
    </>
  );
}
