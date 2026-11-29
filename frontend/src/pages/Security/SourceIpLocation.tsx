import { useText } from '@/components/common';
import type { IpLocation } from '@/services/vpn/ipLocation';

export default function SourceIpLocation({
  sourceIp,
  location,
}: {
  sourceIp: string | null;
  location?: IpLocation;
}) {
  const t = useText();
  let label: string | undefined;
  switch (location?.status) {
    case 'resolved':
      label = location.displayName || t('security.ipLocationUnknown');
      break;
    case 'failed':
      label = t('security.ipLocationUnknown');
      break;
    case 'private':
      label = t('security.ipLocationPrivate');
      break;
    case 'reserved':
      label = t('security.ipLocationReserved');
      break;
  }

  return (
    <>
      <span className="security-raw">{sourceIp ?? '—'}</span>
      {label && (
        <div className="hint security-raw" dir="auto">
          {label}
        </div>
      )}
    </>
  );
}
