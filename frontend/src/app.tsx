import { SafetyOutlined, SettingOutlined } from '@ant-design/icons';
import { getIntl, getLocale, history, Link, type RunTimeLayoutConfig } from '@umijs/max';
import defaults from '../config/defaultSettings';
import Shell, { HeaderActions } from './components/Shell';
import SiteFooter from './components/SiteFooter';
import {
  api,
  ApiError,
  type Identity,
  type SetupStatus,
  setIdentity,
} from './services/vpn/api';
import { type Appearance, readAppearance } from './utils/appearance';
import { type ResolvedTheme, resolveTheme } from './utils/theme';

export interface InitialState {
  status: SetupStatus | null;
  identity: Identity | null;
  bootError?: unknown;
  appearance: Appearance;
  resolvedTheme: ResolvedTheme;
}

export async function getInitialState(): Promise<InitialState> {
  const appearance = readAppearance();
  const state: InitialState = {
    status: null,
    identity: null,
    appearance,
    resolvedTheme: resolveTheme(appearance.mode),
  };
  try {
    state.status = await api<SetupStatus>('/setup/status');
    if (state.status.initialized) {
      try {
        state.identity = await api<Identity>('/auth/me');
      } catch (error) {
        if (!(error instanceof ApiError && error.status === 401)) throw error;
      }
    }
  } catch (error) {
    state.bootError = error;
  }
  setIdentity(state.identity);
  return state;
}

const settingsChildren = new Set(['/settings/clients', '/settings/backups', '/settings/mcp']);
const platformPaths = new Set(['/users', '/groups', '/static-ips', '/settings', ...settingsChildren, '/notifications', '/audit', '/traffic']);
const securityPaths = new Set(['/security/events', '/security/login-failures', '/security/blacklist']);
export const layout: RunTimeLayoutConfig = ({ initialState }) => {
  const intl = getIntl(getLocale());
  const label = (id: string) => intl.formatMessage({ id });
  const appearance = initialState?.appearance;
  const dark = initialState?.resolvedTheme === 'realDark';
  const currentPath = history.location.pathname.replace(/\/$/, '');
  return {
    ...defaults,
    layout: appearance?.layout ?? defaults.layout,
    contentWidth: appearance?.contentWidth ?? defaults.contentWidth,
    fixSiderbar: appearance?.fixSiderbar ?? defaults.fixSiderbar,
    fixedHeader: appearance?.fixedHeader ?? defaults.fixedHeader,
    colorPrimary: appearance?.colorPrimary ?? defaults.colorPrimary,
    title: initialState?.status?.title || label('brand'),
    navTheme: initialState?.resolvedTheme ?? 'light',
    pure: !initialState?.identity,
    // 同一套路由同时生成侧栏与移动导航，保留已经发布的业务深链接。
    menu: { locale: false, type: 'sub', defaultOpenAll: true },
    // 两个分组均保留父级高亮，叶子只标记当前页面。
    selectedKeys: settingsChildren.has(currentPath)
      ? ['/platform', '/platform/system', currentPath]
      : securityPaths.has(currentPath) ? ['/security', currentPath] : undefined,
    menuDataRender: (routes) => {
      const pages = routes
        .filter((item) => !!item.name && !item.hideInMenu)
        .map((item) => ({
          ...item,
          name: label(
            item.path === '/overview' ? 'ovTitle' : String(item.name),
          ),
        }));
      const systemPages = pages.filter((page) => settingsChildren.has(page.path ?? ''));
      const platformMenu = pages.filter((page) => platformPaths.has(page.path ?? '') && !settingsChildren.has(page.path ?? ''))
        .map((page) => page.path === '/settings' ? {
          key: '/platform/system', path: '/platform/system', name: label('systemManagement'), icon: page.icon,
          children: [{ ...page, name: label('generalSettings') }, ...systemPages],
        } : page);
      return [
        ...pages.filter((item) => !platformPaths.has(item.path ?? '') && !securityPaths.has(item.path ?? '')),
        {
          key: '/security',
          path: '/security',
          name: label('security.management'),
          icon: <SafetyOutlined />,
          children: pages.filter((page) => securityPaths.has(page.path ?? '')),
        },
        {
          key: '/platform',
          path: '/platform',
          name: label('platformManagement'),
          icon: <SettingOutlined />,
          children: platformMenu,
        },
      ];
    },
    token: {
      sider: {
        colorTextMenuSelected: dark ? '#fff' : appearance?.colorPrimary,
      },
    },
    menuItemRender: (item, dom) =>
      item.path && !item.children?.length ? (
        <Link to={item.path} onClick={item.isMobile ? item.onClick : undefined}>
          {dom}
        </Link>
      ) : (
        dom
      ),
    actionsRender: () => [<HeaderActions key="header" />],
    avatarProps: undefined,
    footerRender: () => <SiteFooter />,
    childrenRender: (children) => (
      <Shell>
        <main className="content-frame" data-width={appearance?.contentWidth}>
          {children}
        </main>
      </Shell>
    ),
  };
};
