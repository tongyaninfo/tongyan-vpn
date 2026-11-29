import type { ThemeMode } from '@/utils/theme';

/** 用矢量色块呈现浅色、深色和左右明暗的自动模式，不受当前页面主题影响。 */
export default function ThemePreview({ mode }: { mode: ThemeMode }) {
  if (mode === 'auto') {
    return (
      <svg
        width="44"
        height="36"
        viewBox="0 0 44 36"
        aria-hidden="true"
        focusable="false"
      >
        <path fill="#fff" d="M0 0h22v36H0z" />
        <path fill="#000" d="M22 0h22v36H22z" />
        <path fill="#f0f2f5" d="M6 9h16v27H6z" />
        <path fill="#141414" d="M22 9h22v27H22z" />
        <path fill="#001529" d="M22 9h6v27h-6z" />
        <path fill="none" stroke="#e3e5e8" d="M6 36V9h16" />
        <path fill="none" stroke="#303030" d="M28 36V9h16" />
        <rect x="10" y="14" width="7" height="17" rx="2" fill="#fff" />
        <rect x="32" y="14" width="7" height="17" rx="2" fill="#262626" />
      </svg>
    );
  }
  const dark = mode === 'realDark';
  return (
    <svg
      width="44"
      height="36"
      viewBox="0 0 44 36"
      aria-hidden="true"
      focusable="false"
    >
      <path fill={dark ? '#000' : '#fff'} d="M0 0h44v36H0z" />
      <path fill={dark ? '#001529' : '#fff'} d="M0 9h12v27H0z" />
      <path fill={dark ? '#141414' : '#f0f2f5'} d="M12 9h32v27H12z" />
      <path fill="none" stroke={dark ? '#303030' : '#e3e5e8'} d="M12 36V9h32" />
      <rect
        x="16"
        y="14"
        width="22"
        height="17"
        rx="2"
        fill={dark ? '#262626' : '#fff'}
      />
    </svg>
  );
}
