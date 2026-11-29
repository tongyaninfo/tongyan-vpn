import { useIntl } from '@umijs/max';
import { Alert, Descriptions, Modal } from 'antd';
import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { timestamp } from '../../services/vpn/api';
import {
  type ClientMapSession,
  formatMapBitRate,
} from '../../services/vpn/clientMap';
import {
  chinaPosition,
  clientMapLayout,
  type MapClientPosition,
  type Point,
} from './clientMapGeometry';
import { type BasemapPaths, useClientMapCanvas } from './useClientMapCanvas';
import { useClientMapLocations } from './useClientMapLocations';
import { useClientMapZoom } from './useClientMapZoom';
import './ClientTrafficMap.less';

export default function ClientTrafficMap({
  clients,
  unavailable,
}: {
  clients?: ClientMapSession[];
  unavailable: boolean;
}) {
  const intl = useIntl();
  const t = (key: string) => intl.formatMessage({ id: key });
  const online = clients ?? [];
  const { locations, serverLocation } = useClientMapLocations(
    online.map((client) => client.sourceIp),
  );
  const viewport = useRef<HTMLElement>(null);
  const scene = useRef<HTMLDivElement>(null);
  const background = useRef<HTMLCanvasElement>(null);
  const foreground = useRef<HTMLCanvasElement>(null);
  const [width, setWidth] = useState(960);
  const [basemap, setBasemap] = useState<BasemapPaths>();
  const [assetUnavailable, setAssetUnavailable] = useState(false);
  const [hovered, setHovered] = useState<string | null>(null);
  const [focused, setFocused] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const onOpenClient = useCallback((id: string, button: HTMLElement) => {
    // 点击 Canvas 飞线也让对应按钮成为焦点，关闭详情时恢复原滚动位置。
    button.focus({ preventScroll: true });
    setSelectedId(id);
  }, []);

  useLayoutEffect(() => {
    const node = viewport.current;
    if (!node) return;
    const measure = () => {
      if (node.clientWidth) setWidth(node.clientWidth);
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(node);
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void (async () => {
      try {
        const response = await fetch('/assets/maps/client-china.json', {
          signal: controller.signal,
        });
        if (!response.ok) throw new Error('Map asset unavailable');
        const paths = await response.json();
        if (
          typeof paths.land !== 'string' ||
          !paths.land ||
          typeof paths.borders !== 'string'
        )
          throw new Error('Invalid map asset');
        if (!controller.signal.aborted)
          setBasemap({
            land: new Path2D(paths.land),
            borders: new Path2D(paths.borders),
          });
      } catch {
        if (!controller.signal.aborted) setAssetUnavailable(true);
      }
    })();
    return () => controller.abort();
  }, []);

  // 只有归属地查询结果变化时才重新检查地图范围，同一 IP 的会话共享计算结果。
  const locationPoints = useMemo(() => {
    const points = new Map<string, Point>();
    for (const [ip, location] of locations ?? []) {
      const point =
        location.status === 'resolved' ? chinaPosition(location) : null;
      if (point) points.set(ip, point);
    }
    return points;
  }, [locations]);
  // 心跳与采样变化只更新数字和光效。客户端与坐标相同时保留原来的曲线与标签排布。
  const positions = JSON.stringify(
    online.map((client) => ({
      id: client.id,
      location: locationPoints.get(client.sourceIp?.trim()) ?? null,
    })),
  );
  const serverPoint =
    serverLocation?.status === 'ready' ? chinaPosition(serverLocation) : null;
  const server = JSON.stringify(serverPoint);
  const layout = useMemo(
    () =>
      clientMapLayout(
        width,
        JSON.parse(positions) as MapClientPosition[],
        JSON.parse(server) as Point | null,
      ),
    [width, positions, server],
  );
  const samples = JSON.stringify(
    online.map((client) => [
      client.id,
      client.uploadBitsPerSecond,
      client.downloadBitsPerSecond,
    ]),
  );
  const rates = useMemo(
    () =>
      new Map(
        (JSON.parse(samples) as [string, number | null, number | null][]).map(
          ([id, upload, download]) => [
            id,
            { upload: upload ?? 0, download: download ?? 0 },
          ],
        ),
      ),
    [samples],
  );
  const zoom = useClientMapZoom(viewport, layout.mapHeight);
  useEffect(() => {
    const container = scene.current;
    const view = viewport.current;
    if (!container || !view) return;
    // 图线上节点和画布路径用同一条二次曲线命中。键盘通过相应标签打开，
    // 拖动平移会在捕获阶段拦截 click，不会误开详情。
    const context = document.createElement('canvas').getContext('2d');
    if (!context) return;
    const paths = layout.flights.map((flight) => {
      const path = new Path2D();
      path.moveTo(flight.from.x, flight.from.y);
      path.quadraticCurveTo(
        flight.control.x,
        flight.control.y,
        flight.to.x,
        flight.to.y,
      );
      return { flight, path };
    });
    const activate = (event: MouseEvent) => {
      if (
        event.defaultPrevented ||
        !(event.target instanceof Element) ||
        event.target.closest(
          'button, .vpn-client-map-hub, .vpn-client-map-dock',
        )
      )
        return;
      const bounds = container.getBoundingClientRect();
      const x = (event.clientX - bounds.left) / zoom;
      const y = (event.clientY - bounds.top) / zoom;
      if (Math.hypot(layout.hub.x - x, layout.hub.y - y) * zoom < 12) return;
      context.lineWidth = 12 / zoom;
      const hit =
        paths.find(
          ({ flight }) =>
            Math.hypot(flight.from.x - x, flight.from.y - y) * zoom <= 10,
        ) ?? paths.find(({ path }) => context.isPointInStroke(path, x, y));
      if (!hit) return;
      const button = container.querySelector<HTMLButtonElement>(
        `[data-client-id="${CSS.escape(hit.flight.id)}"]`,
      );
      if (button) onOpenClient(hit.flight.id, button);
    };
    view.addEventListener('click', activate);
    return () => view.removeEventListener('click', activate);
  }, [layout, zoom, onOpenClient]);
  useClientMapCanvas(
    viewport,
    background,
    foreground,
    layout,
    basemap,
    rates,
    focused ?? hovered,
    zoom,
  );

  const count = online.length;
  // 零会话时直接标明服务端位置。飞线显示时保留真实落点原有的点标和悬浮说明。
  const showServerLabel = !serverPoint || count === 0;
  const unresolved = layout.flights.filter((flight) => !flight.located).length;
  const nodes = new Map(online.map((client) => [client.id, client]));
  const selected = selectedId === null ? undefined : nodes.get(selectedId);
  const serverLabel = serverPoint
    ? serverLocation?.label || t('clientMap.server')
    : t('clientMap.serverSchematic');
  const hubLabel =
    serverPoint && serverLocation?.stale
      ? intl.formatMessage(
          { id: 'clientMap.serverCached' },
          { label: serverLabel },
        )
      : serverLabel;
  const hubDescription = [];
  if (serverPoint) {
    if (serverLocation?.source === 'egress')
      hubDescription.push(t('clientMap.serverEgress'));
    if (serverLocation?.updatedAtUtc) {
      hubDescription.push(
        intl.formatMessage(
          { id: 'clientMap.serverLookupTime' },
          {
            time: intl.formatDate(serverLocation.updatedAtUtc, {
              dateStyle: 'short',
              timeStyle: 'short',
              timeZone: 'Asia/Shanghai',
            }),
          },
        ),
      );
    }
  } else {
    hubDescription.push(
      t(
        serverLocation?.status === 'ready'
          ? 'clientMap.serverOutside'
          : serverLocation?.status === 'pending'
            ? 'clientMap.serverPending'
            : serverLocation?.status === 'disabled'
              ? 'clientMap.serverDisabled'
              : 'clientMap.logicalHub',
      ),
    );
  }
  const status = unavailable
    ? t('ovTunnelUnavailable')
    : clients === undefined
      ? t('clientMap.loading')
      : !count
        ? t('clientMap.empty')
        : null;

  return (
    <>
      <section
        className="vpn-client-map-viewport"
        ref={viewport}
        aria-label={t('clientMap.title')}
        // biome-ignore lint/a11y/noNoninteractiveTabindex: 地图放大后支持聚焦视区进行键盘滚动。
        tabIndex={0}
      >
        <div
          className="vpn-client-map-scene"
          ref={scene}
          style={{ width: width * zoom, height: layout.height * zoom }}
        >
          <div
            className="vpn-client-map-canvases"
            style={{ width }}
            aria-hidden="true"
          >
            <canvas className="vpn-client-map-static" ref={background} />
            <canvas className="vpn-client-map-motion" ref={foreground} />
          </div>
          <span
            className="vpn-client-map-hub"
            data-marker={!showServerLabel}
            data-align={layout.hub.x > width / 2 ? 'left' : 'right'}
            style={{ left: layout.hub.x * zoom, top: layout.hub.y * zoom }}
            title={[hubLabel, ...hubDescription].join(' · ')}
          >
            {showServerLabel ? hubLabel : null}
          </span>
          {unresolved > 0 && (
            <span
              className="vpn-client-map-dock"
              style={{
                left: (layout.dock.x + 43) * zoom,
                top: layout.dock.y * zoom,
              }}
            >
              {t('clientMap.unmapped')}
            </span>
          )}
          {layout.flights.map((flight) => {
            const client = nodes.get(flight.id);
            if (!client) return null;
            const upload = formatMapBitRate(
              client.uploadBitsPerSecond,
              intl.locale,
            );
            const download = formatMapBitRate(
              client.downloadBitsPerSecond,
              intl.locale,
            );
            const location = client.sourceIp?.trim()
              ? locations?.get(client.sourceIp.trim())
              : undefined;
            const locationLabel =
              location?.displayName || location?.city || location?.country;
            const hasCoordinates =
              location?.status === 'resolved' &&
              location.latitude != null &&
              location.longitude != null;
            const detail = flight.located
              ? locationLabel
              : hasCoordinates
                ? [locationLabel, t('clientMap.outside')]
                    .filter(Boolean)
                    .join(' · ')
                : t('clientMap.unlocated');
            return (
              <button
                type="button"
                aria-haspopup="dialog"
                key={client.id}
                className="vpn-client-map-label"
                data-client-id={client.id}
                data-located={flight.located}
                onClick={(event) =>
                  onOpenClient(client.id, event.currentTarget)
                }
                style={{
                  left: flight.label.x * zoom,
                  top: flight.label.y * zoom,
                }}
                title={[
                  client.name,
                  client.address,
                  detail,
                  `${t('clientMap.upload')} ${upload}`,
                  `${t('clientMap.download')} ${download}`,
                ]
                  .filter(Boolean)
                  .join(' · ')}
                aria-label={`${client.name}, ${client.address}, ${t('clientMap.upload')} ${upload}, ${t('clientMap.download')} ${download}`}
                onMouseEnter={() => setHovered(client.id)}
                onMouseLeave={() => setHovered(null)}
                onFocus={() => setFocused(client.id)}
                onBlur={() => setFocused(null)}
              >
                <strong>{client.name}</strong>
                <span className="vpn-client-map-rates">
                  <span className="vpn-client-map-upload">↑ {upload}</span>
                  <span className="vpn-client-map-download">↓ {download}</span>
                </span>
              </button>
            );
          })}
        </div>
      </section>
      <div className="vpn-client-map-footer">
        {status && (
          <span className="vpn-client-map-status" role="status">
            {status}
          </span>
        )}
        {count > 0 && (
          <div className="vpn-client-map-legend">
            <span className="vpn-client-map-upload">
              ↑ {t('clientMap.upload')}
            </span>
            <span className="vpn-client-map-download">
              ↓ {t('clientMap.download')}
            </span>
            <span>{t('clientMap.liveHint')}</span>
          </div>
        )}
        {assetUnavailable && (
          <span role="status">{t('clientMap.assetUnavailable')}</span>
        )}
        <a href="/assets/maps/china-attribution.txt" target="_blank" rel="noreferrer">
          {t('clientMap.attribution')}
        </a>
      </div>
      <Modal
        open={selectedId !== null}
        title={t('clientMap.details')}
        centered
        footer={null}
        width={480}
        onCancel={() => setSelectedId(null)}
      >
        {selected ? (
          <Descriptions
            column={1}
            items={[
              {
                key: 'username',
                label: t('username'),
                children: selected.name,
              },
              {
                key: 'group',
                label: t('groupName'),
                children: selected.groupName,
              },
              {
                key: 'source',
                label: t('remote'),
                children: selected.sourceIp,
              },
              {
                key: 'address',
                label: t('assigned'),
                children: selected.address,
              },
              {
                key: 'started',
                label: t('started'),
                children: timestamp(selected.startedAt, intl.locale),
              },
              {
                key: 'upload',
                label: t('clientMap.upload'),
                children: formatMapBitRate(
                  selected.uploadBitsPerSecond,
                  intl.locale,
                ),
              },
              {
                key: 'download',
                label: t('clientMap.download'),
                children: formatMapBitRate(
                  selected.downloadBitsPerSecond,
                  intl.locale,
                ),
              },
            ]}
          />
        ) : selectedId !== null ? (
          <Alert
            showIcon
            type={unavailable ? 'warning' : 'info'}
            title={t(
              unavailable ? 'ovTunnelUnavailable' : 'clientMap.sessionEnded',
            )}
          />
        ) : null}
      </Modal>
    </>
  );
}
