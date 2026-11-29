import { GlobalOutlined } from '@ant-design/icons';
import { setLocale, useIntl } from '@umijs/max';
import { Button, Dropdown, Tooltip } from 'antd';
import dayjs from 'dayjs';
import 'dayjs/locale/ja';
import 'dayjs/locale/ko';
import 'dayjs/locale/ru';
import 'dayjs/locale/zh-cn';
import 'dayjs/locale/zh-tw';
import { useEffect } from 'react';

const languages = [
  { key: 'zh-CN', label: '简体中文', calendar: 'zh-cn' },
  { key: 'zh-TW', label: '繁體中文', calendar: 'zh-tw' },
  { key: 'ja-JP', label: '日本語', calendar: 'ja' },
  { key: 'ko-KR', label: '한국어', calendar: 'ko' },
  { key: 'ru-RU', label: 'Русский', calendar: 'ru' },
  { key: 'en-US', label: 'English', calendar: 'en' },
];

export default function LanguageMenu({ tabIndex }: { tabIndex?: number }) {
  const { locale, formatMessage } = useIntl();
  const label = formatMessage({ id: 'lang' });
  useEffect(() => {
    document.documentElement.lang = locale;
    dayjs.locale(
      languages.find((item) => item.key === locale)?.calendar ?? 'en',
    );
  }, [locale]);
  return (
    <Tooltip title={label}>
      <Dropdown
        trigger={['click']}
        placement="bottomRight"
        menu={{
          items: languages.map(({ key, label: name }) => ({
            key,
            label: name,
          })),
          selectable: true,
          selectedKeys: [locale],
          // 不刷新页面，保留当前路由与尚未提交的表单。
          onClick: ({ key }) => setLocale(key, false),
        }}
      >
        <Button
          type="text"
          tabIndex={tabIndex}
          aria-label={label}
          aria-haspopup="menu"
          icon={<GlobalOutlined />}
        />
      </Dropdown>
    </Tooltip>
  );
}
