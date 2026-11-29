import { theme } from 'antd';
import './SiteFooter.less';

export default function SiteFooter({ tabIndex }: { tabIndex?: number }) {
  const { token } = theme.useToken();
  return (
    <footer className="vpn-site-footer">
      <a
        href="https://www.tongyaninfo.com"
        tabIndex={tabIndex}
        target="_blank"
        rel="noopener noreferrer"
        style={{ color: token.colorTextSecondary }}
      >
        <img
          src="/assets/brand/tyinfo-logo-horizontal_mini.png"
          alt=""
          width={114}
          height={38}
        />
        <span>TongYanInfo Site</span>
      </a>
    </footer>
  );
}
