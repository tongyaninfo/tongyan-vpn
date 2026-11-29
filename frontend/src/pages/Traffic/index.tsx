import { useIntl, useLocation } from '@umijs/max';
import { Alert, Button, Select } from 'antd';
import { useEffect, useMemo, useState } from 'react';
import { ErrorBox, Heading, Pending, useText } from '@/components/common';
import { api, type Page, type User, timestamp } from '@/services/vpn/api';
import {
  formatTraffic,
  getTrafficHistory,
  historyRates,
  historyTotals,
  presetRange,
  readRange,
  shanghaiInput,
  type TrafficHistory,
} from '@/services/vpn/traffic';
import BandwidthChart from './BandwidthChart';

function initialQuery(search: string) {
  const id = new URLSearchParams(search).get('userId') ?? '';
  return { ...presetRange(1), user: /^[1-9]\d{0,18}$/.test(id) ? id : '' };
}

export default function Traffic() {
  const t = useText();
  const { locale } = useIntl();
  const location = useLocation();
  const [query, setQuery] = useState(() => initialQuery(location.search));
  const [user, setUser] = useState(query.user);
  const [from, setFrom] = useState(shanghaiInput(query.from));
  const [to, setTo] = useState(shanghaiInput(query.to));
  const [invalid, setInvalid] = useState(false);
  const [data, setData] = useState<TrafficHistory | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [users, setUsers] = useState<User[]>([]);
  const [userPage, setUserPage] = useState(0);
  const [userTotal, setUserTotal] = useState(0);
  const [userError, setUserError] = useState<unknown>(null);
  const [usersLoading, setUsersLoading] = useState(false);
  const [userRetry, setUserRetry] = useState(0);
  const [search, setSearch] = useState('');

  useEffect(() => {
    const controller = new AbortController();
    setData(null);
    setError(null);
    getTrafficHistory(query.from, query.to, query.user, controller.signal)
      .then((result) => {
        if (!controller.signal.aborted) setData(result);
      })
      .catch((err) => {
        if (!controller.signal.aborted) setError(err);
      });
    return () => controller.abort();
  }, [query]);

  useEffect(() => {
    void userRetry;
    if (!userPage) return;
    const controller = new AbortController();
    setUsersLoading(true);
    setUserError(null);
    api<Page<User>>(
      `/users?page=${userPage}&pageSize=100`,
      'GET',
      undefined,
      controller.signal,
    )
      .then((batch) => {
        if (controller.signal.aborted) return;
        setUsers((old) => [
          ...new Map(
            [...old, ...batch.items].map((item) => [item.id, item]),
          ).values(),
        ]);
        setUserTotal(batch.items.length ? batch.total : 0);
      })
      .catch((err) => {
        if (!controller.signal.aborted) setUserError(err);
      })
      .finally(() => {
        if (!controller.signal.aborted) setUsersLoading(false);
      });
    return () => controller.abort();
  }, [userPage, userRetry]);

  useEffect(() => {
    // 搜索时继续翻页直到找到匹配的账号；普通下拉只在到达列表底部后再读下一页。
    if (
      search &&
      !usersLoading &&
      !userError &&
      users.length < userTotal &&
      !users.some(
        (item) =>
          item.username.toLowerCase().includes(search.toLowerCase()) ||
          item.id === search,
      )
    )
      setUserPage((page) => page + 1);
  }, [search, usersLoading, userError, users, userTotal]);

  const points = useMemo(() => (data ? historyRates(data) : []), [data]);
  const bytes = (n: number) => formatTraffic(n, locale);
  const setRange = (hours: number) => {
    const range = presetRange(hours);
    setInvalid(false);
    setFrom(shanghaiInput(range.from));
    setTo(shanghaiInput(range.to));
    setQuery({ ...range, user });
  };
  const submit = () => {
    const range = readRange(from, to);
    setInvalid(!range);
    if (range) {
      setFrom(shanghaiInput(range.from));
      setTo(shanghaiInput(range.to));
      setQuery({ ...range, user });
    }
  };
  const covered =
    data?.points.reduce((total, point) => total + point.coveredSeconds, 0) ?? 0;
  const options = [
    { value: '', label: t('trafficAll') },
    ...users.map((item) => ({ value: item.id, label: item.username })),
  ];
  if (user && !users.some((item) => item.id === user)) {
    const source = location.state as {
      userId?: string;
      username?: string;
    } | null;
    const label =
      source?.userId === user && typeof source.username === 'string'
        ? source.username
        : user;
    options.push({ value: user, label });
  }

  return (
    <>
      <Heading title={t('trafficHistory')} />
      <div className="traffic-query">
        <form
          className="panel traffic-query"
          onSubmit={(event) => {
            event.preventDefault();
            submit();
          }}
        >
          <div className="traffic-fields">
            <label htmlFor="traffic-user">
              <span>{t('trafficUser')}</span>
              <Select
                id="traffic-user"
                value={user}
                options={options}
                onChange={setUser}
                loading={usersLoading}
                style={{ minWidth: 150 }}
                aria-label={t('trafficUser')}
                showSearch={{ optionFilterProp: 'label', onSearch: setSearch }}
                onOpenChange={(open) => {
                  if (open && userPage === 0) setUserPage(1);
                  if (!open) setSearch('');
                }}
                onPopupScroll={(event) => {
                  const el = event.currentTarget;
                  if (
                    !usersLoading &&
                    !userError &&
                    users.length < userTotal &&
                    el.scrollTop + el.clientHeight + 8 >= el.scrollHeight
                  )
                    setUserPage((page) => page + 1);
                }}
              />
            </label>
            <label>
              <span>{t('trafficFrom')}</span>
              <input
                className="traffic-input"
                type="datetime-local"
                step="1"
                required
                value={from}
                onChange={(event) => setFrom(event.target.value)}
              />
            </label>
            <label>
              <span>{t('trafficTo')}</span>
              <input
                className="traffic-input"
                type="datetime-local"
                step="1"
                required
                value={to}
                onChange={(event) => setTo(event.target.value)}
              />
            </label>
            <Button type="primary" htmlType="submit">
              {t('trafficSearch')}
            </Button>
          </div>
          <div className="traffic-presets">
            {(
              [
                [1, 'trafficHour'],
                [24, 'trafficDay'],
                [168, 'trafficWeek'],
              ] as const
            ).map(([n, label]) => (
              <Button key={n} size="small" onClick={() => setRange(n)}>
                {t(label)}
              </Button>
            ))}
          </div>
          {invalid && (
            <Alert type="warning" showIcon title={t('trafficInvalid')} />
          )}
          {userError != null && (
            <ErrorBox
              error={userError}
              retry={() => setUserRetry((n) => n + 1)}
            />
          )}
        </form>
        {error != null ? (
          <ErrorBox
            error={error}
            retry={() => setQuery((old) => ({ ...old }))}
          />
        ) : !data ? (
          <Pending />
        ) : (
          <>
            <dl className="traffic-totals">
              {historyTotals(data).map(([label, value, exact]) => (
                <div key={label} className="panel">
                  <dt>{t(label)}</dt>
                  <dd
                    title={
                      exact !== null
                        ? `${exact.toLocaleString(locale)} B`
                        : undefined
                    }
                  >
                    {bytes(exact === null ? value : Number(exact))}
                  </dd>
                </div>
              ))}
            </dl>
            <section className="panel traffic-panel">
              <div className="traffic-history-heading">
                <h2>{t('trafficMean')}</h2>
              </div>
              <BandwidthChart
                points={points}
                start={Date.parse(data.from)}
                end={Date.parse(data.to)}
                stepMs={data.stepSeconds * 1000}
              />
              <div className="traffic-readout">
                <span>
                  {t('trafficRange')} · {timestamp(data.from, locale)} –{' '}
                  {timestamp(data.to, locale)}
                </span>
                <span>
                  {t('trafficCoverage')} ·{' '}
                  {new Intl.NumberFormat(locale, {
                    style: 'percent',
                    maximumFractionDigits: 2,
                  }).format(
                    (covered * 1000) /
                      (Date.parse(data.to) - Date.parse(data.from)),
                  )}
                </span>
              </div>
            </section>
          </>
        )}
      </div>
    </>
  );
}
