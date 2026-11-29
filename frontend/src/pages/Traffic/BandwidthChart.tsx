import { useIntl } from '@umijs/max';
import { useMemo, useState } from 'react';
import { timestamp } from '@/services/vpn/api';
import { formatTraffic, type RatePoint } from '../../services/vpn/traffic';
import './traffic.less';

type Direction = 'rx' | 'tx';
const width = 800;
const height = 160;
const ticks = [0, 0.25, 0.5, 0.75, 1];

export function seriesPath(
  points: RatePoint[],
  key: Direction,
  start: number,
  end: number,
  top: number,
  step: number,
) {
  let last: RatePoint | undefined;
  return points
    .map((point) => {
      const x = ((point.at - start) / (end - start)) * width;
      const y = height * (1 - point[key] / top);
      const connected = last && point.at - last.at <= step * 1.25;
      last = point;
      // 实时采样缺秒时断线，独立点保留可见的圆头。
      return `${connected ? 'L' : 'M'}${x.toFixed(2)},${y.toFixed(2)}${connected ? '' : 'h0.01'}`;
    })
    .join(' ');
}

interface Props {
  points: RatePoint[];
  start: number;
  end: number;
  stepMs: number;
  mini?: boolean;
  live?: boolean;
  failed?: boolean;
}

export default function BandwidthChart({
  points,
  start,
  end,
  stepMs,
  mini = false,
  live = false,
  failed = false,
}: Props) {
  const intl = useIntl();
  const t = (id: string) => intl.formatMessage({ id });
  const [pointer, setPointer] = useState<number | null>(null);
  const rate = (n: number) => formatTraffic(n, intl.locale, true);
  const top = useMemo(() => {
    const peak = points.reduce((max, p) => Math.max(max, p.rx, p.tx), 0);
    const scale = 10 ** Math.floor(Math.log10(Math.max(4, peak)));
    return (
      ([1, 2, 4, 8, 10].find((n) => n * scale >= Math.max(4, peak)) ?? 10) *
      scale
    );
  }, [points]);
  const paths = useMemo(
    () => ({
      rx: seriesPath(points, 'rx', start, end, top, stepMs),
      tx: seriesPath(points, 'tx', start, end, top, stepMs),
    }),
    [points, start, end, top, stepMs],
  );
  const label = (key: Direction) =>
    t(key === 'rx' ? 'trafficIn' : 'trafficOut');
  const last = points.at(-1);
  const latest = !failed && last && end - last.at < stepMs ? last : null;
  const plot = (
    <svg
      viewBox={`0 0 ${width} ${height}`}
      preserveAspectRatio="none"
      aria-hidden="true"
    >
      {!mini &&
        ticks.map((k) => (
          <path
            key={k}
            className="traffic-grid"
            d={`M0 ${height * k}h${width} M${width * k} 0v${height}`}
          />
        ))}
      {(['rx', 'tx'] as const).map((key) => (
        <path
          key={key}
          className={`traffic-line traffic-${key}`}
          d={paths[key]}
        />
      ))}
    </svg>
  );
  if (mini) {
    return (
      <figure className="traffic-mini" aria-label={t('trafficUserBandwidth')}>
        {points.length > 0 && plot}
        <span title={label('rx')}>
          <i className="traffic-dot-rx" /> {t('trafficRx')}
          {latest ? rate(latest.rx) : '—'}
        </span>
        <span title={label('tx')}>
          <i className="traffic-dot-tx" /> {t('trafficTx')}
          {latest ? rate(latest.tx) : '—'}
        </span>
      </figure>
    );
  }
  const target = start + (pointer ?? 0) * (end - start);
  const nearest =
    pointer === null
      ? undefined
      : points.reduce<RatePoint | undefined>(
          (best, point) =>
            Math.abs(point.at - target) <= stepMs * 0.65 &&
            (!best || Math.abs(point.at - target) < Math.abs(best.at - target))
              ? point
              : best,
          undefined,
        );
  const clock = new Intl.DateTimeFormat(intl.locale, {
    timeZone: 'Asia/Shanghai',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
    ...(end - start > 86400000
      ? ({ month: '2-digit', day: '2-digit' } as const)
      : {}),
  });
  return (
    <figure className="traffic-chart" aria-label={t('trafficBandwidth')}>
      <div className="traffic-legend">
        {(['rx', 'tx'] as const).map((key) => (
          <div key={key}>
            <span>
              <i className={`traffic-dot-${key}`} />
              {label(key)}
            </span>
            {live && <strong>{latest ? rate(latest[key]) : '—'}</strong>}
          </div>
        ))}
      </div>
      {points.length === 0 ? (
        <div className="traffic-empty">
          {failed ? '—' : t(live ? 'trafficWait' : 'trafficEmpty')}
        </div>
      ) : (
        <div className="traffic-figure">
          <div className="traffic-axis-y" aria-hidden="true">
            {[1, 0.75, 0.5, 0.25, 0].map((n) => (
              <span key={n}>{rate(n * top)}</span>
            ))}
          </div>
          <div
            className="traffic-plot"
            onPointerMove={(event) => {
              const rect = event.currentTarget.getBoundingClientRect();
              setPointer(
                Math.max(
                  0,
                  Math.min(1, (event.clientX - rect.left) / rect.width),
                ),
              );
            }}
            onPointerLeave={() => setPointer(null)}
            onPointerCancel={() => setPointer(null)}
          >
            {plot}
            {nearest && (
              <div
                className="traffic-cross"
                style={{
                  left: `${((nearest.at - start) / (end - start)) * 100}%`,
                }}
              >
                <div
                  className={
                    pointer !== null && pointer > 0.5
                      ? 'traffic-tip left'
                      : 'traffic-tip'
                  }
                >
                  <strong>
                    {timestamp(new Date(nearest.at).toISOString(), intl.locale)}
                  </strong>
                  <span>
                    {label('rx')} &nbsp; {rate(nearest.rx)}
                  </span>
                  <span>
                    {label('tx')} &nbsp; {rate(nearest.tx)}
                  </span>
                </div>
              </div>
            )}
          </div>
          <div className="traffic-axis-x" aria-hidden="true">
            {ticks.map((k) => (
              <span key={k}>{clock.format(start + k * (end - start))}</span>
            ))}
          </div>
        </div>
      )}
    </figure>
  );
}
