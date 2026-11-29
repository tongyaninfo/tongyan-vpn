# 开发与验证脚本

本目录存放仓库级检查脚本，覆盖 Markdown 本地链接与可靠审计的 Syslog 分级。

脚本不执行 Git、安装、迁移、部署或删除操作，默认只读。

## 当前脚本

| 脚本 | 职责 |
| --- | --- |
| [check-docs.mjs](check-docs.mjs) | 检查仓库 Markdown 的本地相对链接，跳过依赖、构建产物、运行时数据与私有台账 |
| [check-syslog-audits.mjs](check-syslog-audits.mjs) | 检查后端生产代码中每个可靠审计动作是否明确定级或声明仅留本地 |

## Syslog 可靠审计覆盖检查

```bash
node scripts/check-syslog-audits.mjs
```

从仓库根运行。脚本读取 `backend/src` 中调用 `Audit`、`RecordAudit` 的 C# 源码，对照 [AuditClassification](../backend/src/Tongyan.Vpn.Storage/Service/impl/VpnStore.SyslogAudit.cs) 逐项校验。它展开字面量、三元分支和当前配置开关的 switch 表达式。邮件测试动作按投递 SQL 的状态赋值、结果参数白名单与重试改写展开。出站审计动作还须能用作 RFC 5424 的 1–32 字节可打印 ASCII 事件码。

通过时输出生产动作总数。未列入映射的动作会报告文件、行号、动作名，并以非零退出码结束。仅本地的动作需要独立列为 `=> null`；默认分支不计入覆盖。出现新的动态表达式时检查同样失败，需补充其可达值的解析规则。普通运行事件的分级与协议投递由对应模块测试验证。

## 本地链接检查

```bash
node scripts/check-docs.mjs
```

从仓库根运行。脚本扫描当前工作目录下全部 `.md` 文件，检查 Markdown 链接中的相对路径目标是否存在；跳过 `.git`、`.local`、`node_modules`、`bin`、`obj`、`artifacts`、`publish`、`TestResults`、`dist`、`.umi`、`.umi-production`、`.turbopack`、`.cache`、`coverage`、`test-results`、`playwright-report`、`App_Data`、`logs`、`run-data`、`imports`、`exports`，以及私有部署台账（按路径跳过，不读取内容）。

外部链接、页内锚点、绝对路径、含空格的目标与符号链接不检查。通过时输出检查条数；失败时逐条输出「文件: 相对链接」并以非零退出码结束。链接只校验目标文件存在，不校验锚点、标题或内容；目标尚未创建时按真实缺失处理，不得为了让检查通过而跳过或删除链接。

检查范围仅限本仓库文件，不联网、不访问外部地址；图片引用按同一规则处理。正文与代码块中不应写出形似链接的片段，避免误报。

## 约束

- 脚本使用 Node.js 内置模块，不依赖第三方包，无需安装依赖即可运行。
- 默认只读检查；涉及删除、格式化、联网、数据库或 Git 的动作必须显式传参并取得授权。
- 结果区分通过、失败、跳过与未运行；被环境阻断时不得把未执行报告为通过。
- 新增生成目录时先确认它属于依赖或产物，再加入跳过清单，不能按文件名猜测。
- 目录规划见[项目目录规划](../docs/项目目录规划.md)。
