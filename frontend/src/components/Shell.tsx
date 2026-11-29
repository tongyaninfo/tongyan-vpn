import {
  BookOutlined,
  LogoutOutlined,
  SkinOutlined,
  UserOutlined,
} from '@ant-design/icons';
import {
  history,
  Navigate,
  Outlet,
  useAntdConfig,
  useAntdConfigSetter,
  useIntl,
  useLocation,
  useModel,
} from '@umijs/max';
import { Alert, App, Avatar, Button, Dropdown, theme, Tooltip } from 'antd';
import { type ReactNode, useEffect, useLayoutEffect, useState } from 'react';
import { redirectFor } from '@/access';
import { api, setIdentity } from '@/services/vpn/api';
import { useVpnRealtimeDisconnected } from '../services/vpn/realtime';
import { subscribeSystemTheme } from '@/utils/theme';
import { ErrorBox, Pending } from './common';
import AppearanceDrawer from './AppearanceDrawer';
import LanguageMenu from './LanguageMenu';
import UiErrorBoundary from './UiErrorBoundary';

export function useBoot() {
  const { initialState, refresh } = useModel('@@initialState');
  if (!initialState?.status)
    throw new Error('VPN startup state is unavailable');
  return {
    boot: { status: initialState.status, identity: initialState.identity },
    refresh,
  };
}

export function HeaderActions() {
  const { boot, refresh } = useBoot();
  const { formatMessage } = useIntl();
  const t = (id: string) => formatMessage({ id });
  const { message } = App.useApp();
  const [appearanceOpen, setAppearanceOpen] = useState(false);
  const logout = async () => {
    try {
      await api('/auth/logout', 'POST');
      setIdentity(null);
      await refresh();
    } catch {
      void message.error(t('networkError'));
    }
  };
  return (
    <div className="vpn-header-actions">
      <Tooltip title={t('shellHelp')}>
        <Button
          type="text"
          icon={<BookOutlined />}
          aria-label={t('shellHelp')}
          onClick={() => history.push('/help')}
        />
      </Tooltip>
      <LanguageMenu />
      <Dropdown
        placement="bottomRight"
        trigger={['click']}
        arrow
        menu={{
          items: [
            {
              key: 'theme',
              icon: <SkinOutlined />,
              label: t('shellAppearance'),
              onClick: () => setAppearanceOpen(true),
            },
            { type: 'divider' },
            {
              key: 'logout',
              icon: <LogoutOutlined />,
              label: t('signout'),
              onClick: logout,
            },
          ],
        }}
      >
        <Button
          type="text"
          className="vpn-account"
          aria-label={t('shellAccount')}
          aria-haspopup="menu"
        >
          <Avatar size={24} icon={<UserOutlined />} />
          <span>{boot.identity?.username}</span>
        </Button>
      </Dropdown>
      <AppearanceDrawer
        open={appearanceOpen}
        onClose={() => setAppearanceOpen(false)}
      />
    </div>
  );
}

// 认证页和后台共用启动、身份与主题状态。路由切换后仍由实际管理 API 决定访问结果。
export default function Shell({ children }: { children?: ReactNode }) {
  const { initialState, refresh, setInitialState } = useModel('@@initialState');
  const { formatMessage } = useIntl();
  const { pathname } = useLocation();
  const realtimeDisconnected = useVpnRealtimeDisconnected();
  const setAntd = useAntdConfigSetter();
  const config = useAntdConfig();
  const mode = initialState?.appearance.mode;
  const dark = initialState?.resolvedTheme === 'realDark';
  const color = initialState?.appearance.colorPrimary;
  useLayoutEffect(() => {
    document.documentElement.dataset.theme = dark ? 'dark' : 'light';
    const algorithm = dark ? theme.darkAlgorithm : theme.defaultAlgorithm;
    const colorPrimary = color ?? '#1849a9';
    // Umi 每次更新配置都会创建新的 setter。只在实际主题变化时发布配置。
    if (
      config.theme?.algorithm === algorithm &&
      config.theme.token?.colorPrimary === colorPrimary
    )
      return;
    setAntd((current) => ({
      ...current,
      theme: {
        ...current.theme,
        algorithm,
        token: { ...current.theme?.token, colorPrimary },
      },
    }));
  }, [dark, color, config.theme, setAntd]);
  useEffect(() => {
    if (mode !== 'auto') return;
    return subscribeSystemTheme((resolvedTheme) => {
      void setInitialState((state) =>
        state?.appearance.mode === 'auto' &&
        state.resolvedTheme !== resolvedTheme
          ? { ...state, resolvedTheme }
          : state,
      );
    });
  }, [mode, setInitialState]);
  useEffect(() => {
    const expired = () => {
      void refresh();
    };
    window.addEventListener('vpn-session-expired', expired);
    return () => window.removeEventListener('vpn-session-expired', expired);
  }, [refresh]);
  if (initialState?.bootError)
    return (
      <div className="startup-error">
        <ErrorBox error={initialState.bootError} retry={refresh} />
      </div>
    );
  if (!initialState?.status) return <Pending />;
  const redirect = redirectFor(
    pathname,
    initialState.status.initialized,
    initialState.identity?.role ?? null,
  );
  if (redirect) return <Navigate replace to={redirect} />;
  const content = children ?? <Outlet />;
  if (!initialState.identity) return content;
  return (
    <UiErrorBoundary
      key={pathname}
      pathname={pathname}
      fallback={
        <section className="panel" role="alert">
          <p>{formatMessage({ id: 'syslogUiFailure' })}</p>
          <Button onClick={() => window.location.reload()}>
            {formatMessage({ id: 'refresh' })}
          </Button>
        </section>
      }
    >
      {realtimeDisconnected && (
        <Alert type="warning" showIcon role="status" title={formatMessage({ id: 'realtimeReconnecting' })} />
      )}
      {content}
    </UiErrorBoundary>
  );
}
