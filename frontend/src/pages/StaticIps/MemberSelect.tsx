import { Select } from 'antd';
import { useEffect, useState } from 'react';
import { ErrorBox, useText } from '@/components/common';
import {
  type ChoiceType,
  findStaticIpOptions,
  type StaticIpOption,
} from '@/services/vpn/staticIps';

interface Props {
  id?: string;
  kind: ChoiceType;
  memberOf?: string;
  value?: StaticIpOption;
  onChange?: (option?: StaticIpOption) => void;
  disabled?: boolean;
}

export default function MemberSelect({
  id,
  kind,
  memberOf,
  value,
  onChange,
  disabled,
}: Props) {
  const t = useText();
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);
  const [rows, setRows] = useState<StaticIpOption[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [retry, setRetry] = useState(0);

  useEffect(() => {
    void retry;
    if (!open) return;
    const ctrl = new AbortController();
    setLoading(true);
    setError(null);
    const timer = setTimeout(
      () => {
        findStaticIpOptions(kind, memberOf, search, page, ctrl.signal)
          .then((batch) => {
            if (ctrl.signal.aborted) return;
            setRows((old) =>
              page === 1 ? batch.items : [...old, ...batch.items],
            );
            setTotal(batch.total);
          })
          .catch((reason) => {
            if (!ctrl.signal.aborted) setError(reason);
          })
          .finally(() => {
            if (!ctrl.signal.aborted) setLoading(false);
          });
      },
      search && page === 1 ? 200 : 0,
    );
    return () => {
      clearTimeout(timer);
      ctrl.abort();
    };
  }, [open, kind, memberOf, search, page, retry]);

  function reset(next: string) {
    setRows([]);
    setTotal(0);
    setPage(1);
    setSearch(next);
    setError(null);
  }

  return (
    <>
      <Select
        id={id}
        aria-label={t(kind === 'users' ? 'username' : 'groups')}
        style={{ width: '100%' }}
        placeholder={t(
          kind === 'users' ? 'staticIpFindUser' : 'staticIpFindGroup',
        )}
        disabled={disabled}
        allowClear
        labelInValue
        value={value ? { value: value.id, label: value.name } : undefined}
        options={rows.map((row) => ({ value: row.id, label: row.name }))}
        loading={loading && open}
        notFoundContent={t(loading ? 'load' : 'empty')}
        showSearch={{
          filterOption: false,
          searchValue: search,
          onSearch: reset,
        }}
        onOpenChange={(next) => {
          if (!next) reset('');
          setOpen(next);
        }}
        onPopupScroll={(event) => {
          const el = event.currentTarget;
          if (
            !loading &&
            !error &&
            rows.length < total &&
            el.scrollTop + el.clientHeight + 8 >= el.scrollHeight
          ) {
            setLoading(true);
            setPage((old) => old + 1);
          }
        }}
        onChange={(selected) =>
          onChange?.(rows.find((row) => row.id === selected?.value))
        }
      />
      {error != null && (
        <ErrorBox
          error={error}
          retry={() => {
            setOpen(true);
            setRetry((n) => n + 1);
          }}
        />
      )}
    </>
  );
}
