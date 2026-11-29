import {
  ApartmentOutlined,
  ApiOutlined,
  TeamOutlined,
} from '@ant-design/icons';
import { Card } from 'antd';
import type { ReactNode } from 'react';
import { useText } from '@/components/common';
import LanguageMenu from '@/components/LanguageMenu';
import { useBoot } from '@/components/Shell';
import SiteFooter from '@/components/SiteFooter';
import './auth.less';

const features = [
  { title: 'users', description: 'authAccountsBody', Icon: TeamOutlined },
  { title: 'groups', description: 'authRoutesBody', Icon: ApartmentOutlined },
  { title: 'sessions', description: 'authSessionsBody', Icon: ApiOutlined },
] as const;

export default function AuthLayout({
  setup = false,
  children,
}: {
  setup?: boolean;
  children: ReactNode;
}) {
  const t = useText();
  const { boot } = useBoot();
  return (
    <div className={setup ? 'vpn-auth vpn-auth-setup' : 'vpn-auth'}>
      <header className="vpn-auth-header">
        <div className="vpn-auth-brand">
          <img
            className="vpn-auth-wordmark"
            src="/assets/brand/tyinfo-logo-horizontal.png"
            alt={t('authCompany')}
          />
          <img
            className="vpn-auth-symbol"
            src="/assets/brand/tyinfo-logo-transparent.png"
            alt={t('authCompany')}
          />
          <span>VPN</span>
        </div>
        <LanguageMenu tabIndex={setup ? -1 : undefined} />
      </header>
      <main className="vpn-auth-content">
        <section className="vpn-auth-intro" aria-labelledby="vpn-auth-product">
          <h1 id="vpn-auth-product">
            {setup ? t('brand') : boot.status.title || t('brand')}
          </h1>
          <p className="vpn-auth-description">{t('authIntro')}</p>
          <ul className="vpn-auth-features">
            {features.map(({ title, description, Icon }) => (
              <li key={title}>
                <span className="vpn-auth-feature-icon">
                  <Icon />
                </span>
                <div>
                  <strong>{t(title)}</strong>
                  <p>{t(description)}</p>
                </div>
              </li>
            ))}
          </ul>
        </section>
        <Card className="vpn-auth-card">
          <h2>{t(setup ? 'setup' : 'login')}</h2>
          <p className="vpn-auth-help">
            {t(setup ? 'setupHint' : 'loginHint')}
          </p>
          {children}
        </Card>
      </main>
      <SiteFooter tabIndex={setup ? -1 : undefined} />
    </div>
  );
}
