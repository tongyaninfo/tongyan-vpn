import { useIntl } from '@umijs/max';
import { Typography } from 'antd';
import type { ReactNode } from 'react';
import { useText } from '@/components/common';
import { type Settings, timestamp } from '@/services/vpn/api';

const nameFields = [
  ['commonName', 'certCommonName'],
  ['organization', 'certOrganization'],
  ['organizationalUnit', 'certOrganizationalUnit'],
] as const;

export default function CertificateDetails({
  settings,
  action,
}: {
  settings: Settings;
  action: ReactNode;
}) {
  const t = useText();
  const { locale } = useIntl();
  const info = settings.certificateInfo;
  const wildcard = settings.hostname.startsWith('*.');
  const hashes = [
    ['certHash', info?.certificateSha256 ?? settings.certificateFingerprint],
    ['certPublicKey', info?.publicKeySha256],
  ] as const;
  return (
    <div className="certificate-details">
      <div className="certificate-header">
        <dl>
          <dt>{t(wildcard ? 'certWildcard' : 'host')}</dt>
          <dd>{settings.hostname}</dd>
          {wildcard && <dd className="hint">{t('certWildcardHint')}</dd>}
        </dl>
        {action}
      </div>
      {info ? (
        <>
          <div className="certificate-columns">
            {(['subject', 'issuer'] as const).map((key) => (
              <section className="certificate-section" key={key}>
                <h2>{t(key === 'subject' ? 'certSubject' : 'certIssuer')}</h2>
                <dl>
                  {nameFields.map(([field, label]) => {
                    const values = info[key][field];
                    return (
                      <div key={field}>
                        <dt>{t(label)}</dt>
                        <dd className={values.length ? 'list-values' : 'hint'}>
                          {values.length ? values.join('\n') : t('certAbsent')}
                        </dd>
                      </div>
                    );
                  })}
                </dl>
              </section>
            ))}
          </div>
          <section className="certificate-section">
            <h2>{t('certValidity')}</h2>
            <dl className="certificate-columns">
              {([
                ['certNotBefore', info.notBefore],
                ['certNotAfter', info.notAfter],
              ] as const).map(([label, iso]) => (
                <div key={label}>
                  <dt>{t(label)}</dt>
                  <dd>
                    <time dateTime={iso}>{timestamp(iso, locale, 'full')}</time>
                  </dd>
                </div>
              ))}
            </dl>
          </section>
        </>
      ) : (
        <p className="hint">{t('certDetailsUnavailable')}</p>
      )}
      <section className="certificate-section">
        <h2>{t('certHashes')}</h2>
        <dl>
          {hashes.map(([label, hash]) => (
            <div key={label}>
              <dt>{t(label)}</dt>
              <dd>
                {hash ? (
                  <Typography.Text className="monospace" copyable>
                    {hash.toLowerCase()}
                  </Typography.Text>
                ) : (
                  '—'
                )}
              </dd>
            </div>
          ))}
        </dl>
      </section>
    </div>
  );
}
