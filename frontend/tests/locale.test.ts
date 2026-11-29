import { expect, it } from 'vitest';
import en from '../src/locales/en-US';
import ja from '../src/locales/ja-JP';
import ko from '../src/locales/ko-KR';
import ru from '../src/locales/ru-RU';
import zh from '../src/locales/zh-CN';
import tw from '../src/locales/zh-TW';
import { timestamp } from '../src/services/vpn/api';

it.each([
  ['en-US', en],
  ['ja-JP', ja],
  ['ko-KR', ko],
  ['ru-RU', ru],
  ['zh-TW', tw],
] as const)('has a complete %s dictionary, including forms, navigation and feedback', (_, dictionary) => {
  expect(Object.keys(dictionary).sort()).toEqual(Object.keys(zh).sort());
  expect(
    Object.values(dictionary).every(
      (v) => typeof v === 'string' && v.trim().length > 0,
    ),
  ).toBe(true);
});

it('formats the same Shanghai instant in the selected language', () => {
  const sample = '2026-11-22T19:28:00Z';
  expect(timestamp(sample, 'ja-JP')).toContain('2026/11/23');
  expect(timestamp(sample, 'ru-RU')).toContain('23.11.2026');
  expect(timestamp(sample, 'ru-RU')).toContain('03:28:00');
  expect(timestamp('invalid', 'en-US')).toBe('—');
});
