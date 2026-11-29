import { Table, type TableColumnsType, type TableProps } from 'antd';
import { ErrorBox, Pager, Pending, type usePage, useText } from './common';

export default function Records<T extends object>({
  result,
  columns,
  width = 850,
  rowKey = 'id',
  sticky,
  onPageSizeChange,
}: {
  result: ReturnType<typeof usePage<T>>;
  columns: TableColumnsType<T>;
  width?: number;
  rowKey?: string | ((row: T) => string);
  sticky?: TableProps<T>['sticky'];
  onPageSizeChange?: (pageSize: number) => void;
}) {
  const t = useText();
  if (result.error)
    return <ErrorBox error={result.error} retry={result.refresh} />;
  if (!result.data) return <Pending />;
  return (
    <>
      <Table<T>
        rowKey={rowKey}
        columns={columns}
        dataSource={result.data.items}
        pagination={false}
        scroll={{ x: width }}
        sticky={sticky}
        locale={{ emptyText: t('empty') }}
      />
      <Pager
        page={result.page}
        pageSize={result.data.pageSize}
        total={result.data.total}
        showSizeChanger={!!onPageSizeChange}
        onChange={(page, pageSize) => {
          if (onPageSizeChange && pageSize !== result.data?.pageSize) {
            result.setPage(1);
            onPageSizeChange(pageSize);
          } else result.setPage(page);
        }}
      />
    </>
  );
}
