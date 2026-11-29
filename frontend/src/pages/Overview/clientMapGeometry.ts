import { chinaCoverage } from './clientChinaCoverage';

export interface Point {
  x: number;
  y: number;
}

export interface MapClientPosition {
  id: string;
  location: Point | null;
}

export const chinaMapWidth = 1000;
export const chinaMapHeight = 540;
const labelWidth = 164;
const labelHeight = 44;
const hubLabelWidth = 128;
const margin = 12;
const localLabelSlots = [
  [0, -1],
  [0, 1],
  [-0.5, -1],
  [0.5, -1],
  [-0.5, 1],
  [0.5, 1],
  [0, -2],
  [0, 2],
  [-0.5, -2],
  [0.5, -2],
  [-0.5, 2],
  [0.5, 2],
];

function decodeCoverage(path: string) {
  return path.split(';').map((ring) => {
    const values = ring.split(',').map(Number);
    const points: Point[] = [];
    let left = Infinity;
    let right = -Infinity;
    let top = Infinity;
    let bottom = -Infinity;
    for (let index = 0; index < values.length; index += 2) {
      const x = values[index];
      const y = values[index + 1];
      points.push({ x, y });
      left = Math.min(left, x);
      right = Math.max(right, x);
      top = Math.min(top, y);
      bottom = Math.max(bottom, y);
    }
    return { points, left, right, top, bottom };
  });
}

const mainCoverage = decodeCoverage(chinaCoverage.main);
const southCoverage = decodeCoverage(chinaCoverage.south);
// 底图简化和 IP 归属地近似坐标都可能使沿海标记略微偏出岸线。
const coverageTolerance = 0.35;

function nearEdge(point: Point, start: Point, end: Point) {
  const { x, y } = point;
  if (
    x < Math.min(start.x, end.x) - coverageTolerance ||
    x > Math.max(start.x, end.x) + coverageTolerance ||
    y < Math.min(start.y, end.y) - coverageTolerance ||
    y > Math.max(start.y, end.y) + coverageTolerance
  )
    return false;
  const dx = end.x - start.x;
  const dy = end.y - start.y;
  const length = dx * dx + dy * dy;
  const t = length
    ? Math.max(
        0,
        Math.min(1, ((x - start.x) * dx + (y - start.y) * dy) / length),
      )
    : 0;
  return (
    (x - start.x - t * dx) ** 2 + (y - start.y - t * dy) ** 2 <=
    coverageTolerance ** 2
  );
}

function insideCoverage(
  point: Point,
  coverage: ReturnType<typeof decodeCoverage>,
) {
  const { x, y } = point;
  return coverage.some(({ points, left, right, top, bottom }) => {
    if (
      x < left - coverageTolerance ||
      x > right + coverageTolerance ||
      y < top - coverageTolerance ||
      y > bottom + coverageTolerance
    )
      return false;
    let inside = false;
    let previous = points[points.length - 1];
    for (const current of points) {
      if (nearEdge(point, current, previous)) return true;
      if (
        current.y > y !== previous.y > y &&
        x <
          current.x +
            ((y - current.y) * (previous.x - current.x)) /
              (previous.y - current.y)
      )
        inside = !inside;
      previous = current;
    }
    return inside;
  });
}

export function chinaPosition(location?: {
  latitude?: number | null;
  longitude?: number | null;
}): Point | null {
  const { latitude, longitude } = location ?? {};
  if (
    latitude == null ||
    !Number.isFinite(latitude) ||
    latitude < 2 ||
    latitude > 54 ||
    longitude == null ||
    !Number.isFinite(longitude) ||
    longitude < 72 ||
    longitude > 136
  )
    return null;

  // 与同源底图使用相同的经纬度投影。南海诸岛的落点使用附图坐标。
  if (latitude < 17.5) {
    const point = {
      x: 782 + (longitude - 107) * 11,
      y: 340 + (22 - latitude) * 8.2,
    };
    return insideCoverage(point, southCoverage) ? point : null;
  }
  const point = {
    x: 70 + (longitude - 72) * 13.5,
    y: 20 + (54 - latitude) * 14,
  };
  return insideCoverage(point, mainCoverage) ? point : null;
}

export interface MapFlight {
  id: string;
  from: Point;
  control: Point;
  to: Point;
  label: Point;
  located: boolean;
}

export function flightPoint(
  flight: Pick<MapFlight, 'from' | 'to' | 'control'>,
  t: number,
): Point {
  const { from, control, to } = flight;
  const inverse = 1 - t;
  return {
    x: inverse * inverse * from.x + 2 * inverse * t * control.x + t * t * to.x,
    y: inverse * inverse * from.y + 2 * inverse * t * control.y + t * t * to.y,
  };
}

export function clientMapLayout(
  width: number,
  clients: MapClientPosition[],
  bridge: Point | null,
) {
  const mapHeight = Math.max(
    250,
    Math.min(520, (width * chinaMapHeight) / chinaMapWidth),
  );
  const scale = Math.min(width / chinaMapWidth, mapHeight / chinaMapHeight);
  const offsetX = (width - scale * chinaMapWidth) / 2;
  const offsetY = (mapHeight - scale * chinaMapHeight) / 2;
  const project = (point: Point): Point => ({
    x: point.x * scale + offsetX,
    y: point.y * scale + offsetY,
  });
  const hub = bridge ? project(bridge) : { x: width - 25, y: 27 };
  const hubLabel =
    hub.x + (hub.x > width / 2 ? -1 : 1) * (12 + hubLabelWidth / 2);
  const dock = { x: 25, y: mapHeight - 21 };
  const occupied: Point[] = [];
  const columns = Math.max(1, Math.floor((width - margin * 2) / labelWidth));
  let overflow = 0;
  const fits = (point: Point) =>
    point.x >= labelWidth / 2 &&
    point.x <= width - labelWidth / 2 &&
    point.y >= labelHeight / 2 &&
    point.y <= mapHeight - labelHeight - 7 &&
    (Math.abs(point.y - hub.y) > labelHeight / 2 + 13 ||
      (Math.abs(point.x - hub.x) > labelWidth / 2 + 13 &&
        Math.abs(point.x - hubLabel) > (labelWidth + hubLabelWidth) / 2)) &&
    !occupied.some(
      (other) =>
        Math.abs(point.x - other.x) < labelWidth &&
        Math.abs(point.y - other.y) < labelHeight,
    );
  const localLabel = (center: Point) => {
    // 短飞线的常规弧顶可能落入桥接标签。向端点附近的上、下方让位，保留地理位置。
    for (const [column, row] of localLabelSlots) {
      const candidate = {
        x: Math.max(
          labelWidth / 2,
          Math.min(width - labelWidth / 2, center.x + column * labelWidth),
        ),
        y: center.y + row * labelHeight,
      };
      if (fits(candidate)) return candidate;
    }
    return undefined;
  };

  const flights = clients.map(({ id, location }, index): MapFlight => {
    const from = location
      ? project(location)
      : { x: dock.x + (index % 9) * 4, y: dock.y };
    const midpoint = { x: (from.x + hub.x) / 2, y: (from.y + hub.y) / 2 };
    const lift = Math.min(
      104,
      Math.max(32, Math.hypot(from.x - hub.x, from.y - hub.y) * 0.24),
    );
    const path = { from, to: hub, control: midpoint };
    const labelControl = (point: Point): Point => ({
      x: point.x * 2 - midpoint.x,
      y: point.y * 2 - midpoint.y,
    });
    let label: Point | undefined;
    // 优先使用常规曲线，给同行的带宽标签预留间距。
    const controls = [0, -66, 66, -125, 125].map((shift) => ({
      x: midpoint.x + shift,
      y: Math.max(6, midpoint.y - lift - Math.abs(shift) * 0.22),
    }));
    controls.push({
      x: midpoint.x,
      y: Math.min(mapHeight - 24, midpoint.y + lift),
    });
    for (const control of controls) {
      path.control = control;
      label = [0.5, 0.37, 0.63, 0.25, 0.75]
        .map((t) => flightPoint(path, t))
        .find(fits);
      if (label) break;
    }
    if (!label && location) {
      label = localLabel(midpoint);
      if (label) path.control = labelControl(label);
    }
    if (!label) {
      label = {
        x:
          margin +
          ((width - margin * 2) * ((overflow % columns) + 0.5)) / columns,
        y: mapHeight + (Math.floor(overflow / columns) + 0.5) * labelHeight,
      };
      // 地理飞线保持在真实起终点之间。密集区标签可以滚动查看，不能牵引飞线到地图另一侧。
      path.control = location ? controls[0] : labelControl(label);
      overflow++;
    }
    occupied.push(label);
    return { id, ...path, label, located: location !== null };
  });

  return {
    flights,
    hub,
    dock,
    scale,
    offsetX,
    offsetY,
    mapHeight,
    height: mapHeight + Math.ceil(overflow / columns) * labelHeight,
  };
}
