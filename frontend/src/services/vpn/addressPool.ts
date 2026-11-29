import type { Group } from './api';

export function ipv4Number(text: string) {
  const octets = text.split('.');
  if (
    octets.length !== 4 ||
    !octets.every((s) => /^(0|[1-9]\d{0,2})$/.test(s) && Number(s) <= 255)
  )
    return undefined;
  return octets.reduce((n, octet) => n * 256 + Number(octet), 0);
}

export function formatAddress(number: number) {
  return [24, 16, 8, 0].map((shift) => (number >>> shift) & 255).join('.');
}

export function addressPoolRange(pool?: string | null) {
  const match = /^([\d.]+)\/(\d{1,2})$/.exec(pool ?? '');
  if (!match) return undefined;
  const network = ipv4Number(match[1]);
  const bits = Number(match[2]);
  const size = 2 ** (32 - bits);
  if (network === undefined || bits < 16 || bits > 30 || network % size !== 0)
    return undefined;
  return { network, broadcast: network + size - 1, bits };
}

function randomAvailablePool(
  firstBlock: number,
  count: number,
  occupied: Set<number>,
) {
  const available: number[] = [];
  for (let block = firstBlock; block < firstBlock + count; block++) {
    if (!occupied.has(block)) available.push(block);
  }
  if (!available.length) return undefined;
  const block = available[Math.floor(Math.random() * available.length)];
  return `${formatAddress(block * 256)}/24`;
}

export function suggestAddressPool(groups: Pick<Group, 'addressPool'>[]) {
  // 以 /24 为单位去重。已有地址池哪怕只占用其中一个 /30，也排除整个候选段。
  const occupied = new Set<number>();
  for (const { addressPool } of groups) {
    if (typeof addressPool !== 'string') return undefined;
    const pool = addressPool.endsWith('.0')
      ? `${addressPool}/24`
      : addressPool;
    const range = addressPoolRange(pool);
    if (!range) return undefined;
    for (
      let block = Math.floor(range.network / 256);
      block <= Math.floor(range.broadcast / 256);
      block++
    ) {
      occupied.add(block);
    }
  }

  // 优先 192.168.32–63，跳过其中常用的设备、热点及虚拟网段。
  const preferredBase = (192 * 256 + 168) * 256;
  for (const thirdOctet of [42, 43, 49, 50, 55, 56]) {
    occupied.add(preferredBase + thirdOctet);
  }
  return (
    randomAvailablePool(preferredBase + 32, 32, occupied) ??
    randomAvailablePool((10 * 256 + 64) * 256, 64 * 256, occupied)
  );
}
