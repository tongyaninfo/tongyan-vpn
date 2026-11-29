import { describe, expect, it } from 'vitest';
import {
  formatDecimalTraffic,
  formatTraffic,
  historyRates,
  historyTotals,
  mergeSamples,
  readRange,
  shanghaiInput,
} from '../src/services/vpn/traffic';

const date = (second: number) =>
  new Date(1_800_000_000_000 + second * 1000).toISOString();
const at = (second: number) => Date.parse(date(second));
const p = (second: number, rxBytes: number, txBytes = 0) => ({
  at: date(second),
  rxBytes,
  txBytes,
});

describe('VPN bandwidth samples', () => {
  it('preserves exact byte totals above the safe integer range and accepts older numeric totals', () => {
    const common = { from: date(0), to: date(10), stepSeconds: 10, points: [] };
    const rxBytesExact = '9007199254740993';
    const txBytesExact = '10000000000000001';
    const exact = historyTotals({
      ...common,
      rxBytes: Number(rxBytesExact),
      txBytes: Number(txBytesExact),
      rxBytesExact,
      txBytesExact,
    });
    expect(exact[2][2]).toBe(BigInt('19007199254740994'));
    expect(historyTotals({ ...common, rxBytes: 32, txBytes: 19 })[2][2]).toBe(
      BigInt(51),
    );
    expect(
      historyTotals({
        ...common,
        rxBytes: Number(rxBytesExact),
        txBytes: 19,
      })[2][2],
    ).toBeNull();
  });
  it('merges overlapping pages by server UTC second and keeps only the requested window', () => {
    const first = mergeSamples(
      [],
      [p(0, 200), p(1, 300), p(50, 14)],
      at(50),
      60,
    );
    const next = mergeSamples(
      first,
      [p(60, 1, 3), p(50, 12, 4), p(61, 2)],
      at(60),
      60,
    );
    expect(next).toEqual([
      { at: at(1), rx: 2400, tx: 0 },
      { at: at(50), rx: 96, tx: 32 },
      { at: at(60), rx: 8, tx: 24 },
    ]);
  });
  it('includes missing periods as zero in each mean and clips the last bucket to the range', () => {
    const values = historyRates({
      from: date(0),
      to: date(25),
      stepSeconds: 10,
      rxBytes: 175,
      txBytes: 210,
      points: [
        { ...p(0, 50, 20), coveredSeconds: 5 },
        { ...p(10, 0, 0), coveredSeconds: 0 },
        { ...p(20, 125, 190), coveredSeconds: 5 },
      ],
    });
    expect(values).toEqual([
      { at: at(5), rx: 40, tx: 16 },
      { at: at(15), rx: 0, tx: 0 },
      { at: at(22.5), rx: 200, tx: 304 },
    ]);
  });
  it('uses inclusive start and exclusive end on 10-second boundaries in Shanghai time', () => {
    const inputs = ['2027-01-15T08:00:01', '2027-01-15T09:00:09'];
    const range = readRange(inputs[0], inputs[1]);
    expect(range).toEqual({
      from: Date.parse('2027-01-15T00:00:10Z'),
      to: Date.parse('2027-01-15T01:00:00Z'),
    });
    expect(range && shanghaiInput(range.to)).toBe('2027-01-15T09:00:00');
    expect(readRange(inputs[1], inputs[0])).toBeNull();
    expect(readRange(inputs[0], '')).toBeNull();
    expect(readRange(inputs[0], '2027-05-01T00:00:00')).toBeNull();
  });
  it('distinguishes decimal rate units from binary byte totals', () => {
    expect(formatTraffic(8_000_000, 'en-US', true)).toBe('8 Mbit/s');
    expect(formatTraffic(1_048_576, 'en-US')).toBe('1 MiB');
    expect(formatTraffic(0, 'zh-CN', true)).toBe('0 bit/s');
  });
  it.each([
    [0, '0 B'],
    [999, '999 B'],
    [1_000, '1 KB'],
    [1_234_567, '1.23 MB'],
    [1_000_000_000, '1 GB'],
    [1_000_000_000_000, '1 TB'],
    [1_000_000_000_000_000, '1 PB'],
  ])('formats %i bytes as %s for online sessions', (bytes, expected) => {
    expect(formatDecimalTraffic(bytes, 'zh-CN')).toBe(expected);
  });
});
