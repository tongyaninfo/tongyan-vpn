import { useIntl } from '@umijs/max';
import { Button } from 'antd';
import { Heading, usePage, useText } from '@/components/common';
import Records from '@/components/Records';
import { type Audit as Entry, timestamp } from '@/services/vpn/api';

export default function Audit() {
  const intl = useIntl();
  const list = usePage<Entry>('/audit'),
    t = useText();
  return (
    <>
      <Heading
        title={t('audit')}
        action={<Button onClick={list.refresh}>{t('refresh')}</Button>}
      />
      <section className="panel">
        <Records
          result={list}
          columns={[
            {
              title: t('occurred'),
              render: (_, row) => timestamp(row.occurredUtc, intl.locale),
            },
            { title: t('actor'), dataIndex: 'actor' },
            {
              title: t('event'),
              render: (_, row) => {
                const key = `auditAction.${row.action}`;
                return Object.hasOwn(intl.messages, key)
                  ? intl.formatMessage({ id: key })
                  : row.action;
              },
            },
            { title: t('target'), dataIndex: 'target' },
          ]}
        />
        <p className="hint">{t('timeZone')}</p>
      </section>
    </>
  );
}
