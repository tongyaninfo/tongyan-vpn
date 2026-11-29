import { defineConfig } from '@umijs/max';
import routes from './routes';
import settings from './defaultSettings';

export default defineConfig({
  routes,
  hash: true,
  title: '通研VPN',
  npmClient: 'npm',
  model: {},
  initialState: {},
  access: {},
  layout: { locale: true, ...settings },
  antd: {
    appConfig: {},
    configProvider: {
      theme: {
        token: { colorPrimary: settings.colorPrimary, borderRadius: 8 },
      },
    },
  },
  // 与 Honeypot 及 VPN 接入首页使用同一浏览器标签图标。
  favicons: ['/assets/brand/tyinfo-logo-transparent.png'],
  copy: [{ from: 'public/assets/brand/tyinfo-favicon.ico', to: 'dist/favicon.ico' }],
  mock: false,
  locale: {
    default: 'zh-CN',
    antd: true,
    baseNavigator: false,
    baseSeparator: '-',
  },
  esbuildMinifyIIFE: true,
  mfsu: false,
});
