import { api } from './api';

export interface PasswordPolicy {
  minimumLength: number;
  requireUppercase: boolean;
  requireLowercase: boolean;
  requireDigit: boolean;
  requireSymbol: boolean;
  revision: number;
}

// 配置允许的下限。账号校验使用服务端返回的当前策略值。
export const passwordPolicyMinimum = 1;
export const passwordLengthLimit = 128;

export const passwordCharacterTypes = [
  'requireUppercase',
  'requireLowercase',
  'requireDigit',
  'requireSymbol',
] as const;

const characterPatterns = {
  requireUppercase: /\p{Lu}/u,
  requireLowercase: /\p{Ll}/u,
  requireDigit: /\p{Nd}/u,
  requireSymbol: /[\p{P}\p{S}]/u,
};

export function passwordLengthFailure(value: string, minimumLength: number) {
  // 最小长度按 Unicode 码点计算，输入上限与登录的 UTF-16 长度边界一致。
  if (value.length > passwordLengthLimit) return 'maximum';
  if (Array.from(value).length < minimumLength) return 'minimum';
  return null;
}

export function requiredPasswordTypes(policy: PasswordPolicy) {
  return passwordCharacterTypes.filter((type) => policy[type]);
}

export function missingPasswordTypes(value: string, policy: PasswordPolicy) {
  return requiredPasswordTypes(policy).filter(
    (type) => !characterPatterns[type].test(value),
  );
}

const path = '/settings/password-policy';

export function getPasswordPolicy(signal: AbortSignal) {
  return api<PasswordPolicy>(path, 'GET', undefined, signal);
}

export function savePasswordPolicy(value: PasswordPolicy) {
  return api<PasswordPolicy>(path, 'PUT', value);
}
