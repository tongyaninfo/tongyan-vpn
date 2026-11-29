import type { ProLayoutProps } from '@ant-design/pro-components';

// 与通研 IPBan 共用品牌色、混合导航、流式内容与固定侧栏。
const settings = {
  navTheme: 'light',
  colorPrimary: '#1849a9',
  layout: 'mix',
  contentWidth: 'Fluid',
  fixedHeader: false,
  fixSiderbar: true,
  title: '通研VPN',
  logo: '/assets/brand/tyinfo-logo-transparent.png',
} satisfies ProLayoutProps;
export default settings;
