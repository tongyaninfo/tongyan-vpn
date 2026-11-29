import { describe, expect, it } from 'vitest';
import {
  chinaMapHeight,
  chinaMapWidth,
  chinaPosition,
  clientMapLayout,
  flightPoint,
} from '../src/pages/Overview/clientMapGeometry';
import { formatMapBitRate } from '../src/services/vpn/clientMap';

const shanghai = chinaPosition({ latitude: 31.23, longitude: 121.47 });
const anqing = chinaPosition({ latitude: 30.53, longitude: 117.05 });
const sanFrancisco = chinaPosition({ latitude: 37.77, longitude: -122.42 });

describe('China map position', () => {
  it.each([
    ['Shanghai', 31.23, 121.47],
    ['Lhasa', 29.65, 91.11],
    ['Urumqi', 43.83, 87.62],
    ['Mohe', 52.97, 122.54],
    ['Haikou', 20.03, 110.33],
    ['Hong Kong', 22.279, 114.164],
    ['Hong Kong approximate center', 22.3193, 114.1694],
    ['Macao', 22.1987, 113.5439],
    ['Taipei', 25.03, 121.56],
  ])('places %s within the main map', (_, latitude, longitude) => {
    const point = chinaPosition({ latitude, longitude });
    expect(point).not.toBeNull();
    expect(point?.x).toBeGreaterThan(0);
    expect(point?.x).toBeLessThan(chinaMapWidth);
    expect(point?.y).toBeGreaterThan(0);
    expect(point?.y).toBeLessThan(chinaMapHeight);
  });

  it('places an island marker within the South China Sea inset', () => {
    const point = chinaPosition({ latitude: 16.833, longitude: 112.334 });
    expect(point?.x).toBeGreaterThan(774);
    expect(point?.x).toBeLessThan(976);
    expect(point?.y).toBeGreaterThan(329);
    expect(point?.y).toBeLessThan(510);
  });

  it.each([
    ['Hanoi', 21.03, 105.85],
    ['Seoul', 37.57, 126.98],
    ['Kathmandu', 27.71, 85.32],
    ['San Francisco', 37.77, -122.42],
    ['invalid coordinates', Number.NaN, 110],
  ])('keeps %s out of the map', (_, latitude, longitude) => {
    expect(chinaPosition({ latitude, longitude })).toBeNull();
  });

  it('fits the full map on a wide screen while centering it horizontally', () => {
    const layout = clientMapLayout(1400, [], null);
    expect(layout.mapHeight).toBe(520);
    expect(layout.scale * chinaMapHeight + layout.offsetY * 2).toBe(520);
    expect(layout.scale * chinaMapWidth + layout.offsetX * 2).toBe(1400);
  });
});

describe('client map flight labels', () => {
  it('keeps two sessions behind the same public IP as separate flights', () => {
    const layout = clientMapLayout(
      960,
      [
        { id: 'session-a', location: shanghai },
        { id: 'session-b', location: shanghai },
      ],
      anqing,
    );
    expect(layout.flights.map((flight) => flight.id)).toEqual([
      'session-a',
      'session-b',
    ]);
    expect(layout.flights[0].label).not.toEqual(layout.flights[1].label);
  });

  it.each([
    1144, 252,
  ])('keeps a short Shanghai flight label near both endpoints at width %d', (width) => {
    const layout = clientMapLayout(
      width,
      [
        { id: 'west-a', location: sanFrancisco },
        { id: 'west-b', location: sanFrancisco },
        { id: 'shanghai', location: shanghai },
      ],
      anqing,
    );
    const flight = layout.flights[2];
    expect(flight.located).toBe(true);
    expect(flight.from.x).toBeGreaterThan(layout.hub.x);
    expect(flight.label.y).toBeLessThan(layout.mapHeight);
    expect(
      Math.hypot(
        flight.label.x - flight.from.x,
        flight.label.y - flight.from.y,
      ),
    ).toBeLessThan(100);
    expect(flightPoint(flight, 0.5)).toEqual(flight.label);
  });

  it('keeps dense flights local while making every label available', () => {
    const clients = Array.from({ length: 256 }, (_, index) => ({
      id: String(index),
      location: shanghai,
    }));
    const layout = clientMapLayout(900, clients, shanghai);
    expect(layout.flights).toHaveLength(clients.length);
    const labels = new Set(
      layout.flights.map((flight) => `${flight.label.x},${flight.label.y}`),
    );
    expect(labels.size).toBe(clients.length);
    const overflow = layout.flights.filter(
      (flight) => flight.label.y >= layout.mapHeight,
    );
    expect(overflow.length).toBeGreaterThan(0);
    for (const flight of overflow) {
      expect(flight.from).toEqual(layout.hub);
      expect(flight.to).toEqual(layout.hub);
      const apex = flightPoint(flight, 0.5);
      expect(apex.x).toBe(layout.hub.x);
      expect(Math.abs(apex.y - layout.hub.y)).toBeLessThan(25);
    }
  });
});

it('keeps unknown and idle bandwidth distinct and uses the map display units', () => {
  expect(formatMapBitRate(null, 'en-US')).toBe('—');
  expect(formatMapBitRate(0, 'en-US')).toBe('0 b/s');
  expect(formatMapBitRate(1_250_000, 'en-US')).toBe('1.25 Mb/s');
});
