import {
  ApartmentOutlined,
  ApiOutlined,
  ClockCircleOutlined,
  ReloadOutlined,
  TeamOutlined,
} from '@ant-design/icons';
import { PageContainer } from '@ant-design/pro-components';
import { Link, useIntl } from '@umijs/max';
import {
  Alert,
  Button,
  Card,
  Col,
  Collapse,
  Row,
  Space,
  Statistic,
  Table,
  type TableColumnsType,
  theme,
  Typography,
} from 'antd';
import { type ReactNode, useState } from 'react';
import BandwidthChart from '../Traffic/BandwidthChart';
import { useLiveTraffic } from '../Traffic/useLiveTraffic';
import { ErrorBox, usePage } from '@/components/common';
import { fetchClientMap } from '../../services/vpn/clientMap';
import { fetchIpSettings } from '../../services/vpn/ipLocation';
import { useVpnRealtimeDisconnected, useVpnRealtimeRefresh } from '../../services/vpn/realtime';
import { useRefreshQuery } from '../../services/vpn/useRefreshQuery';
import {
  ApiError,
  type Audit,
  type Group,
  type Page,
  type Session,
  timestamp,
  type User,
} from '@/services/vpn/api';
import ClientTrafficMap from './ClientTrafficMap';

interface PageState<T> {
  data: Page<T> | null;
  error: unknown;
  refresh: () => void;
}

function CountCard({
  label,
  to,
  icon,
  color,
  query,
}: {
  label: string;
  to: string;
  icon: ReactNode;
  color: string;
  query: Pick<PageState<unknown>, 'error' | 'refresh'> & {
    data: { total: number } | null;
  };
}) {
  const intl = useIntl();
  const { token } = theme.useToken();
  let statusMessage = 'ovUnavailable';
  if (
    query.error instanceof ApiError &&
    query.error.code === 'TUNNEL_UNAVAILABLE'
  )
    statusMessage =
      query.error.detail?.reason === 'IPC_NOT_FOUND'
        ? 'sessionIpcMissing'
        : 'ovTunnelUnavailable';
  const title = (
    <Space>
      <span style={{ color }}>{icon}</span>
      <Link style={{ color: token.colorTextSecondary }} to={to}>
        {label}
      </Link>
    </Space>
  );
  return (
    <Col xs={24} sm={12} xl={6}>
      <Card style={{ height: '100%' }}>
        <Statistic
          title={title}
          loading={!query.data && !query.error}
          // 只有服务端返回了 total 才展示计数。数据面离线时，显示 0 会误报没有连接。
          value={query.data?.total ?? '—'}
          formatter={() =>
            query.data ? intl.formatNumber(query.data.total) : '—'
          }
          styles={{
            content: { fontWeight: 600, fontVariantNumeric: 'tabular-nums' },
          }}
        />
        {Boolean(query.error) && (
          <Space wrap>
            <Typography.Text type="warning" role="status">
              {intl.formatMessage({ id: statusMessage })}
            </Typography.Text>
            <Button size="small" onClick={query.refresh}>
              {intl.formatMessage({ id: 'retry' })}
            </Button>
          </Space>
        )}
      </Card>
    </Col>
  );
}

function RecentTable<T extends { id: string }>({
  title,
  to,
  query,
  columns,
}: {
  title: string;
  to: string;
  query: PageState<T>;
  columns: TableColumnsType<T>;
}) {
  const intl = useIntl();
  const t = (id: string) => intl.formatMessage({ id });
  return (
    <Card
      style={{ height: '100%' }}
      title={title}
      extra={<Link to={to}>{t('ovViewAll')}</Link>}
      styles={{ body: { padding: 0 } }}
    >
      {query.error ? (
        <Alert
          type="warning"
          showIcon
          title={t('ovUnavailable')}
          action={
            <Button size="small" onClick={query.refresh}>
              {t('retry')}
            </Button>
          }
        />
      ) : (
        <Table<T>
          rowKey="id"
          size="small"
          loading={!query.data}
          pagination={false}
          columns={columns}
          dataSource={query.data?.items}
          scroll={{ x: 420 }}
          locale={{ emptyText: query.data ? t('empty') : t('load') }}
        />
      )}
    </Card>
  );
}

export default function Overview() {
  const intl = useIntl();
  const t = (id: string) => intl.formatMessage({ id });
  const { token } = theme.useToken();
  const users = usePage<User>('/users', 1);
  const groups = usePage<Group>('/groups', 1);
  const sessions = usePage<Session>('/sessions', 1);
  const history = usePage<Session>('/session-history', 6);
  const audit = usePage<Audit>('/audit', 6);
  const live = useLiveTraffic();
  const ipSettings = useRefreshQuery('ip-location', fetchIpSettings);
  const adapterEnabled = ipSettings.data?.enabled === true;
  const [mapExpandedByUser, setMapExpandedByUser] = useState<boolean>();
  // 配置返回前保持收起，读取结果只决定默认状态，保留用户已选择的状态。
  const mapExpanded = mapExpandedByUser ?? adapterEnabled;
  const clientMap = useRefreshQuery(
    adapterEnabled && mapExpanded ? 'client-map' : null,
    fetchClientMap,
  );
  const disconnected = useVpnRealtimeDisconnected();
  const clientMapUnavailable = Boolean(clientMap.error) || disconnected;
  const mapClients = clientMapUnavailable ? undefined : clientMap.data?.items;
  const end = live.end ?? Date.now();
  const refreshSummary = () =>
    Promise.all([
      users.refresh(),
      groups.refresh(),
      history.refresh(),
      audit.refresh(),
      ipSettings.refresh(),
    ]);
  useVpnRealtimeRefresh('overview', refreshSummary);
  const refreshSessions = () => Promise.all([sessions.refresh(), clientMap.refresh()]);
  useVpnRealtimeRefresh('sessions', refreshSessions);
  const refresh = () => Promise.all([refreshSummary(), refreshSessions()]);
  const formatDate = (iso: string) => timestamp(iso, intl.locale);
  return (
    <PageContainer
      title={t('ovTitle')}
      extra={
        <Button icon={<ReloadOutlined />} onClick={refresh}>
          {t('refresh')}
        </Button>
      }
    >
      <Row gutter={[16, 16]}>
        <CountCard
          label={t('sessions')}
          to="/sessions"
          icon={<ApiOutlined />}
          color={token.colorSuccess}
          query={sessions}
        />
        <CountCard
          label={t('ovAccounts')}
          to="/users"
          icon={<TeamOutlined />}
          color={token.colorPrimary}
          query={users}
        />
        <CountCard
          label={t('groups')}
          to="/groups"
          icon={<ApartmentOutlined />}
          color={token.colorInfo}
          query={groups}
        />
        <CountCard
          label={t('ovHistoryCount')}
          to="/session-history"
          icon={<ClockCircleOutlined />}
          color={token.colorWarning}
          query={history}
        />
        <Col span={24}>
          <section className="panel traffic-panel">
            <header>
              <h2>{t('trafficBandwidth')}</h2>
              <div className="traffic-tools">
                <span
                  className="traffic-status"
                  data-failed={live.failed}
                  role="status"
                >
                  {t(live.failed ? 'trafficUnavailable' : 'trafficLive')}
                </span>
                <Link to="/traffic">{t('trafficHistory')} →</Link>
              </div>
            </header>
            <BandwidthChart
              points={live.series.server ?? []}
              start={end - 300000}
              end={end}
              stepMs={1000}
              live
              failed={live.failed}
            />
          </section>
        </Col>
        <Col span={24}>
          <Collapse
            className="vpn-client-map"
            styles={{ title: { fontWeight: 600 } }}
            activeKey={mapExpanded ? ['client-map'] : []}
            onChange={(keys) => setMapExpandedByUser(keys.length > 0)}
            destroyOnHidden
            items={[
              {
                key: 'client-map',
                label: t('clientMap.title'),
                extra: mapClients && (
                  <span className="vpn-client-map-count">
                    {intl.formatMessage(
                      { id: 'clientMap.online' },
                      { count: mapClients.length },
                    )}
                  </span>
                ),
                children: adapterEnabled ? (
                  <ClientTrafficMap
                    clients={mapClients}
                    unavailable={clientMapUnavailable}
                  />
                ) : ipSettings.error != null ? (
                  <ErrorBox error={ipSettings.error} retry={ipSettings.refresh} />
                ) : (
                  <Typography.Text type="secondary" role="status">
                    {t(ipSettings.data ? 'clientMap.configureAdapter' : 'load')}
                  </Typography.Text>
                ),
              },
            ]}
          />
        </Col>
        <Col xs={24} xl={12}>
          <RecentTable<Session>
            title={t('ovRecentSessions')}
            to="/session-history"
            query={history}
            columns={[
              { title: t('username'), dataIndex: 'username', ellipsis: true },
              { title: t('assigned'), dataIndex: 'address', ellipsis: true },
              {
                title: t('started'),
                dataIndex: 'startedAt',
                render: formatDate,
              },
            ]}
          />
        </Col>
        <Col xs={24} xl={12}>
          <RecentTable<Audit>
            title={t('ovRecentAudit')}
            to="/audit"
            query={audit}
            columns={[
              {
                title: t('event'),
                dataIndex: 'action',
                render: (action: string) =>
                  intl.formatMessage({
                    id: `auditAction.${action}`,
                    defaultMessage: action,
                  }),
              },
              { title: t('actor'), dataIndex: 'actor', ellipsis: true },
              {
                title: t('occurred'),
                dataIndex: 'occurredUtc',
                render: formatDate,
              },
            ]}
          />
        </Col>
        <Col span={24}>
          <Typography.Text type="secondary">{t('timeZone')}</Typography.Text>
        </Col>
      </Row>
    </PageContainer>
  );
}
