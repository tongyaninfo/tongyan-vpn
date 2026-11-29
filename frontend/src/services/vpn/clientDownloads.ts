import { api } from './api';

export const systems = {
  windows: 'Windows',
  macos: 'macOS',
  android: 'Android',
  linux: 'Linux',
} as const;
export const architectures = ['x86', 'arm64', 'any'] as const;
export interface ClientDownload {
  os: keyof typeof systems;
  architecture: (typeof architectures)[number];
  fileName: string;
  url: string;
  enabled: boolean;
  local?: boolean;
}
export interface DownloadSettings {
  revision: number;
  items: ClientDownload[];
}
const path = '/settings/client-downloads';
export const getClientDownloads = (signal?: AbortSignal) =>
  api<DownloadSettings>(path, 'GET', undefined, signal);
export const maxClientDownloadItems = 12;
export const maxClientFileSize = 256 * 1024 * 1024;

// 停用版本可以并存，编辑时只与清单中的其他启用版本比较。
export function hasEnabledClient(
  items: ClientDownload[],
  os: ClientDownload['os'],
  architecture: ClientDownload['architecture'],
  current?: ClientDownload,
) {
  return items.some(
    (item) =>
      item !== current &&
      item.enabled &&
      item.os === os &&
      item.architecture === architecture,
  );
}

export function saveClientDownloads(
  items: ClientDownload[],
  revision: number,
  file?: File,
) {
  const settings = { items, revision };
  if (!file) return api<DownloadSettings>(path, 'PUT', settings);
  const body = new FormData();
  // 先提交修订号和清单，服务端随后流式读取安装包。
  body.append('settings', JSON.stringify(settings));
  body.append('file', file);
  return api<DownloadSettings>(path, 'PUT', body);
}

export function validDownloadUrl(value: string) {
  if (
    value.length > 2048 ||
    !/^https:\/\/[^/?#]/i.test(value) ||
    /[\s\\\p{Cc}]/u.test(value) ||
    /%(?![a-f0-9]{2})/i.test(value)
  )
    return false;
  try {
    const url = new URL(value);
    return (
      !!url.hostname &&
      !url.username &&
      !url.password &&
      !value.slice(8).split(/[/?#]/)[0].includes('@')
    );
  } catch {
    return false;
  }
}
