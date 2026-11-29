import { api, type User } from './api';

export interface UserFields {
  username: string;
  email?: string;
  sendEmail: boolean;
  password?: string;
  role: User['role'];
  groupIds: string[];
  enabled: boolean;
  allowMultiLogin: boolean;
  allowIntraGroupAccess: boolean;
  allowCrossGroupAccess: boolean;
}

// 发邮件是本次提交的选项，每次打开编辑器均重新勾选。兼容旧账号缺少邮箱字段。
export function userFields(user?: User): UserFields {
  return {
    username: user?.username ?? '',
    email: user?.email ?? '',
    sendEmail: true,
    role: user?.role ?? 'User',
    groupIds: user?.groupIds ?? [],
    enabled: user?.enabled ?? true,
    allowMultiLogin: user?.allowMultiLogin ?? true,
    allowIntraGroupAccess: user?.allowIntraGroupAccess ?? true,
    allowCrossGroupAccess: user?.allowCrossGroupAccess ?? true,
    password: '',
  };
}

export function saveUser(
  values: UserFields,
  user: User | undefined,
  reason: string,
  confirmed: boolean,
) {
  return api<User>(
    user ? `/users/${encodeURIComponent(user.id)}` : '/users',
    user ? 'PUT' : 'POST',
    {
      ...values,
      email: values.email?.trim() || null,
      password: values.password || undefined,
      reason: reason.trim() || undefined,
      confirmed: confirmed || undefined,
      revision: user?.revision,
    },
  );
}
