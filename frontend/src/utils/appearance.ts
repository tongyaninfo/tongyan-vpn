import defaults from '../../config/defaultSettings';
import { isThemeMode, type ThemeMode } from './theme';

export interface Appearance {
  mode: ThemeMode;
  layout: 'side' | 'top' | 'mix';
  colorPrimary: string;
  contentWidth: 'Fixed' | 'Fluid';
  fixedHeader: boolean;
  fixSiderbar: boolean;
}
const preferenceKey = 'tongyan-vpn:appearance';
const fallback: Appearance = {
  mode: 'auto',
  layout: defaults.layout,
  colorPrimary: defaults.colorPrimary,
  contentWidth: defaults.contentWidth,
  fixedHeader: defaults.fixedHeader,
  fixSiderbar: defaults.fixSiderbar,
};

export function readAppearance(): Appearance {
  try {
    const value = JSON.parse(
      window.localStorage.getItem(preferenceKey) ?? 'null',
    );
    if (!value || typeof value !== 'object') return fallback;
    return {
      mode: isThemeMode(value.mode) ? value.mode : fallback.mode,
      layout: ['side', 'top', 'mix'].includes(value.layout)
        ? value.layout
        : fallback.layout,
      colorPrimary:
        typeof value.colorPrimary === 'string' &&
        /^#[0-9a-f]{6}$/i.test(value.colorPrimary)
          ? value.colorPrimary
          : fallback.colorPrimary,
      contentWidth: value.contentWidth === 'Fixed' ? 'Fixed' : 'Fluid',
      fixedHeader:
        typeof value.fixedHeader === 'boolean'
          ? value.fixedHeader
          : fallback.fixedHeader,
      fixSiderbar:
        typeof value.fixSiderbar === 'boolean'
          ? value.fixSiderbar
          : fallback.fixSiderbar,
    };
  } catch {
    return fallback;
  }
}

export function saveAppearance(value: Appearance) {
  try {
    window.localStorage.setItem(preferenceKey, JSON.stringify(value));
    return true;
  } catch {
    // 禁用浏览器存储时，设置在当前页面会话内继续生效。
    return false;
  }
}
