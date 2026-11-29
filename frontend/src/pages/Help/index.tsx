import {
  ApartmentOutlined,
  ApiOutlined,
  AuditOutlined,
  SafetyCertificateOutlined,
  TeamOutlined,
} from '@ant-design/icons';
import { PageContainer } from '@ant-design/pro-components';
import { Link, useIntl } from '@umijs/max';
import { Card, Col, Row, Space, Typography, theme } from 'antd';

const topics = [
  {
    title: 'helpSetupTitle',
    body: 'helpSetupBody',
    detail: 'setupVpnPortHint',
    to: '/settings',
    link: 'settings',
    icon: SafetyCertificateOutlined,
  },
  {
    title: 'helpGroupTitle',
    body: 'helpGroupBody',
    detail: 'networkInputHint',
    to: '/groups',
    link: 'groups',
    icon: ApartmentOutlined,
  },
  {
    title: 'helpUserTitle',
    body: 'helpUserBody',
    to: '/users',
    link: 'users',
    icon: TeamOutlined,
  },
  {
    title: 'helpSessionTitle',
    body: 'helpSessionBody',
    to: '/sessions',
    link: 'sessions',
    icon: ApiOutlined,
  },
  {
    title: 'clientAudit',
    body: 'auditHelpBody',
    to: '/session-history',
    link: 'auditAccounts',
    icon: AuditOutlined,
  },
  {
    title: 'helpAuditTitle',
    body: 'helpAuditBody',
    to: '/audit',
    link: 'audit',
    icon: AuditOutlined,
  },
];

export default function Help() {
  const intl = useIntl();
  const t = (id: string) => intl.formatMessage({ id });
  const { token } = theme.useToken();
  return (
    <PageContainer title={t('helpGuideTitle')}>
      <Row gutter={[16, 16]}>
        {topics.map(({ title, body, detail, to, link, icon: Icon }) => (
          <Col key={title} xs={24} lg={12}>
            <Card
              style={{ height: '100%' }}
              title={
                <Space>
                  <Icon style={{ color: token.colorPrimary }} />
                  {t(title)}
                </Space>
              }
            >
              <Typography.Paragraph>{t(body)}</Typography.Paragraph>
              {detail && (
                <Typography.Paragraph>{t(detail)}</Typography.Paragraph>
              )}
              <Link to={to}>{t(link)}</Link>
            </Card>
          </Col>
        ))}
      </Row>
    </PageContainer>
  );
}
