import { Button, Input } from 'antd';
import { useState } from 'react';
import { usePage, useText } from '@/components/common';
import { securityListPath } from '@/services/vpn/security';

export function useSecurityList<T>(kind: 'events' | 'blacklist') {
  const [ip, setIp] = useState('');
  const list = usePage<T>(securityListPath(kind, ip));
  function search(input: string) {
    const next = input.trim();
    if (ip === next && list.page === 1) void list.refresh();
    else {
      list.setPage(1);
      setIp(next);
    }
  }
  return { list, search };
}

export default function IpFilter({
  id,
  onSearch,
}: {
  id: string;
  onSearch: (ip: string) => void;
}) {
  const t = useText();
  const [draft, setDraft] = useState('');
  return (
    <form
      className="security-filter"
      onSubmit={(event) => {
        event.preventDefault();
        onSearch(draft);
      }}
    >
      <label htmlFor={id}>{t('security.sourceIp')}</label>
      <Input
        id={id}
        value={draft}
        onChange={(event) => setDraft(event.target.value)}
        placeholder={t('security.ipHint')}
        autoComplete="off"
        spellCheck={false}
      />
      <Button htmlType="submit" type="primary">
        {t('security.filter')}
      </Button>
      <Button
        onClick={() => {
          setDraft('');
          onSearch('');
        }}
      >
        {t('security.clearFilter')}
      </Button>
    </form>
  );
}
