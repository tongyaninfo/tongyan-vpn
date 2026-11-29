import type { User } from './services/vpn/api';

export default function access(state?: {
  identity?: Pick<User, 'role'> | null;
}) {
  return { manage: state?.identity?.role === 'Admin' };
}

// 页面导航与后台接口共用相同角色语义；实际权限始终由服务端校验。
export function redirectFor(
  path: string,
  initialized: boolean,
  role: User['role'] | null,
) {
  if (!initialized) return path === '/setup' ? null : '/setup';
  if (role !== 'Admin') return path === '/login' ? null : '/login';
  return path === '/setup' || path === '/login' ? '/overview' : null;
}
