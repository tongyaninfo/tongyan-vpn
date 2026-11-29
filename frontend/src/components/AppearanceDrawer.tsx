import { CheckOutlined } from '@ant-design/icons';
import { useIntl, useLocation, useModel } from '@umijs/max';
import { Drawer, Radio, Switch, Tooltip } from 'antd';
import { type Appearance, saveAppearance } from '@/utils/appearance';
import { resolveTheme } from '@/utils/theme';
import { reportUiDiagnostic } from '@/services/vpn/syslog';
import ThemePreview from './ThemePreview';

const modes = [
  ['auto', 'shellAuto'],
  ['light', 'shellLight'],
  ['realDark', 'shellDark'],
] as const;
const colors = [
  ['#1849a9', 'shellBlue'],
  ['#08979c', 'shellCyan'],
  ['#722ed1', 'shellPurple'],
  ['#389e0d', 'shellGreen'],
] as const;

export default function AppearanceDrawer({
  open,
  onClose,
}: {
  open: boolean;
  onClose: () => void;
}) {
  const { initialState, setInitialState } = useModel('@@initialState');
  const { formatMessage } = useIntl();
  const { pathname } = useLocation();
  const t = (id: string) => formatMessage({ id });
  if (!initialState) return null;
  const appearance = initialState.appearance;
  const change = (settings: Partial<Appearance>) => {
    const next = { ...appearance, ...settings };
    if (!saveAppearance(next) && initialState.identity)
      reportUiDiagnostic(pathname, 'ui-recoverable');
    void setInitialState(
      (state) =>
        state && {
          ...state,
          appearance: next,
          resolvedTheme: resolveTheme(next.mode),
        },
    );
  };
  return (
    <Drawer
      title={t('shellAppearance')}
      open={open}
      onClose={onClose}
      size="min(360px, 100vw)"
      className="vpn-appearance"
    >
      <fieldset>
        <legend>{t('shellStyle')}</legend>
        <div className="vpn-theme-modes">
          {modes.map(([mode, key]) => (
            <button
              key={mode}
              type="button"
              aria-pressed={appearance.mode === mode}
              onClick={() => change({ mode })}
            >
              <span className="vpn-preview">
                <ThemePreview mode={mode} />
                {appearance.mode === mode && <CheckOutlined />}
              </span>
              {t(key)}
            </button>
          ))}
        </div>
      </fieldset>
      <fieldset>
        <legend>{t('shellColor')}</legend>
        <div className="vpn-theme-colors">
          {colors.map(([colorPrimary, key]) => (
            <Tooltip title={t(key)} key={key}>
              <button
                type="button"
                aria-label={t(key)}
                aria-pressed={colorPrimary === appearance.colorPrimary}
                style={{ background: colorPrimary }}
                onClick={() => change({ colorPrimary })}
              >
                {appearance.colorPrimary === colorPrimary && <CheckOutlined />}
              </button>
            </Tooltip>
          ))}
        </div>
      </fieldset>
      <fieldset>
        <legend>{t('shellLayout')}</legend>
        <Radio.Group
          value={appearance.layout}
          optionType="button"
          buttonStyle="solid"
          onChange={(e) => change({ layout: e.target.value })}
          options={[
            { value: 'side', label: t('shellSide') },
            { value: 'top', label: t('shellTop') },
            { value: 'mix', label: t('shellMix') },
          ]}
        />
      </fieldset>
      <fieldset>
        <legend>{t('shellWidth')}</legend>
        <Radio.Group
          value={appearance.contentWidth}
          optionType="button"
          onChange={(e) => change({ contentWidth: e.target.value })}
          options={[
            { value: 'Fluid', label: t('shellFluid') },
            { value: 'Fixed', label: t('shellFixed') },
          ]}
        />
      </fieldset>
      <label htmlFor="vpn-pin-header" className="vpn-setting-switch">
        {t('shellHeader')}{' '}
        <Switch
          id="vpn-pin-header"
          checked={appearance.fixedHeader}
          onChange={(fixedHeader) => change({ fixedHeader })}
        />
      </label>
      {appearance.layout !== 'top' && (
        <label htmlFor="vpn-pin-sidebar" className="vpn-setting-switch">
          {t('shellSider')}{' '}
          <Switch
            id="vpn-pin-sidebar"
            checked={appearance.fixSiderbar}
            onChange={(fixSiderbar) => change({ fixSiderbar })}
          />
        </label>
      )}
    </Drawer>
  );
}
