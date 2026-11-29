import { renderToStaticMarkup } from 'react-dom/server';
import { expect, it, vi } from 'vitest';
import zh from '../src/locales/zh-CN';
import CertificateDetails from '../src/pages/System/CertificateDetails';
import type { Settings } from '../src/services/vpn/api';

vi.mock('@umijs/max', () => ({ useIntl: () => ({ locale: 'zh-CN' }) }));
vi.mock('@/components/common', () => ({
  useText: () => (label: keyof typeof zh) => zh[label],
}));
vi.mock('@/services/vpn/api', async () => import('../src/services/vpn/api'));

const legacy: Settings = {
  title: 'Test',
  hostname: '*.example.test',
  vpnPort: 443,
  revision: 1,
  certificateFingerprint: 'AB'.repeat(32),
};

it('shows both names, Shanghai validity and the two distinct fingerprints', () => {
  const certificateSha256 = 'ab'.repeat(32);
  const publicKeySha256 = 'ef'.repeat(32);
  const html = renderToStaticMarkup(
    <CertificateDetails
      action={null}
      settings={{
        ...legacy,
        certificateInfo: {
          subject: {
            commonName: ['service.example.test'],
            organization: [],
            organizationalUnit: [],
          },
          issuer: {
            commonName: ['Example Issuer'],
            organization: ['Example, Inc.'],
            organizationalUnit: ['East', 'West'],
          },
          notBefore: '2026-11-22T11:00:00Z',
          notAfter: '2027-02-19T18:59:59Z',
          certificateSha256,
          publicKeySha256,
        },
      }}
    />,
  );
  expect(html).toContain('*.example.test');
  expect(html).toContain('service.example.test');
  expect(html).toContain('Example Issuer');
  expect(html).toContain('Example, Inc.');
  expect(html).toContain('East\nWest');
  expect(html.match(/&lt;未包含在证书中&gt;/g)).toHaveLength(2);
  expect(html).toContain('2026年11月22日星期日 19:00:00');
  expect(html).toContain('2027年2月20日星期六 02:59:59');
  expect(html.split(certificateSha256)).toHaveLength(2);
  expect(html.split(publicKeySha256)).toHaveLength(2);
});

it('distinguishes missing API details from attributes absent in the certificate', () => {
  const html = renderToStaticMarkup(
    <CertificateDetails settings={legacy} action={null} />,
  );
  expect(html).toContain(zh.certDetailsUnavailable);
  expect(html).toContain(legacy.certificateFingerprint.toLowerCase());
  expect(html).not.toContain('未包含在证书中');
});
