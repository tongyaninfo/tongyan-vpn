import { Component, type ReactNode } from 'react';
import { reportUiDiagnostic } from '@/services/vpn/syslog';

// 管理页渲染异常不包含可公开的错误原文。只报告固定的页面和错误分类。
export default class UiErrorBoundary extends Component<
  { pathname: string; fallback: ReactNode; children: ReactNode },
  { failed: boolean }
> {
  state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }
  componentDidCatch() {
    reportUiDiagnostic(this.props.pathname, 'render-failed');
  }
  render() {
    return this.state.failed ? this.props.fallback : this.props.children;
  }
}
