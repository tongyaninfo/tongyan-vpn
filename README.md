# 通研VPN

> 通研官网：<https://www.tongyaninfo.com/>。通研VPN 是通研信息产品矩阵中的 SSL VPN 产品，当前源码处于 `0.1.0` 开发阶段，对外发布状态以官网产品矩阵为准。

通研VPN（Tongyan VPN）是运行在 Linux 上的 SSL VPN 服务端，面向企业远程接入。当前开发版实现了基于 TLS/CSTP 的 IPv4 隧道与本地账号口令认证。管理员可以在 HTTPS 管理台配置账号、用户组和网络策略，并查看在线连接、流量与审计记录。

[部署说明](deploy/README.md) · [管理台说明](frontend/README.md) · [兼容性验收矩阵](docs/spec/AnyConnect兼容性验收矩阵.md) · [开发文档](docs/README.md) · [变更日志](CHANGELOG.md)

**当前版本为 0.1.0 开发版。** 客户端接入与转发的实测范围见下文。[源码版本](VERSION)

## 管理台总览

运行总览展示在线 VPN 会话的来源分布、近期双向带宽、账号与用户组数量，以及最近会话和操作记录。本文截图由管理台页面渲染，账号、地址、流量和审计记录均为合成演示数据。

![通研VPN 运行总览，展示统计卡片、实时带宽和客户端分布地图](docs/screenshots/overview.webp)

## 主要功能

### 会话与流量

查看在线连接使用的组、传输通道、客户端来源、VPN 分配地址和双向流量。管理员可以填写原因并确认强制下线。历史查询可按账号和目标 IPv4 定位连接及其访问明细，也可按时间段查看全站或单个账号的流量趋势和合计。[页面使用说明](frontend/README.md#启动与页面)

![在线会话，展示用户组、来源地址、VPN 地址和连接流量](docs/screenshots/sessions.webp)

<details>
<summary>查看客户端会话审计和历史流量截图</summary>

![客户端会话审计，展示历史连接和访问目标](docs/screenshots/session-audit.webp)

![历史流量查询，展示时间筛选、双向带宽趋势和区间流量](docs/screenshots/traffic.webp)

</details>

### 账号、用户组与网络策略

为账号分配一个或多个用户组，控制多端登录与客户端互访。按组指定 IPv4 地址池、拆分或全量隧道、可访问网段、排除路由、DNS、MTU 和超时。可为用户预留组内静态 IPv4，并通过 CSV 批量导入或导出。[策略设置](frontend/README.md#启动与页面) · [静态 IP 配置](docs/api/README.md#静态-ip-配置)

![编辑用户组，配置地址池、隧道模式、可访问网段、DNS 和 MTU](docs/screenshots/groups.webp)

<details>
<summary>查看用户管理和静态 IP 配置截图</summary>

![用户管理，展示账号、角色、组成员关系及登录状态](docs/screenshots/users.webp)

![静态 IP 配置，展示用户、所属组和预留 VPN 地址](docs/screenshots/static-ips.webp)

</details>

### 安全与审计

查看 VPN 异常访问和管理后台、VPN 的登录失败记录。按来源 IP 管理封禁，配置账号和来源 IP 的临时锁定，查询管理员操作记录。[安全规则与接口](docs/api/README.md#安全管理)

![安全管理，展示异常访问记录、来源 IP 筛选和事件写入状态](docs/screenshots/security.webp)

### 系统运维与集成

在系统设置中查看 VPN 实际监听状态、管理接入地址和 HTTPS 证书，配置日志留存与 Syslog 转发。运维人员还可管理客户端安装包与下载说明、邮件通知，以及 SQLite 或 JSON 配置备份。[Syslog 转发](docs/spec/Syslog转发与活动事件分级方案.md) · [备份与恢复](docs/api/README.md#设置备份与恢复)

![系统设置，展示 VPN 接入与 HTTPS 管理配置](docs/screenshots/settings.webp)

<details>
<summary>查看 MCP 服务截图</summary>

管理员可以按工具授权 API Key、复制 Agent 接入指令并查询调用记录。MCP 默认关闭。[MCP 管理与接入](docs/api/README.md#mcp-与外部集成)

![MCP 调用记录，展示工具、来源地址、执行结果和耗时](docs/screenshots/mcp.webp)

</details>

## 部署与首次接入

1. 在已授权的 Linux 主机上按说明安装管理面和数据面。systemd 首装会准备项目专用 TUN，并默认启用 IPv4 出口托管。已有实例换版沿用当前网络模式。[systemd 首次安装](deploy/systemd/README.md#在已授权主机安装) · [IPv4 出口托管](deploy/systemd/README.md#可选的-ipv4-出口托管)
2. 打开管理 HTTPS 地址。首次访问进入 `/setup`，配置管理员、服务器标题、接入主机与端口，并选择导入服务证书或使用自签名证书。使用自签名证书时，通过可信渠道核对指纹，并在客户端建立信任。[初始化入口与证书说明](backend/README.md#进程入口与参数)
3. 创建用户组，设置地址池和网络策略，再创建 VPN 账号并分配用户组。拆分隧道须填写允许访问的 IPv4 地址或网段。全量隧道默认允许访问普通 IPv4 目标，排除路由和客户端互访仍按对应策略生效。[用户组与账号设置](frontend/README.md#启动与页面)
4. 在「平台管理 → 系统管理 → 常规设置」的「VPN 接入」页签确认实际监听端口，复制「VPN 客户端接入地址」。管理 HTTPS 默认端口为 `8443`，VPN 默认端口为 `443`。用浏览器打开 VPN 接入地址可查看客户端下载指引。用客户端连接同一地址，选择用户组并登录，再到「在线会话」核对所选组和 VPN 分配地址。[客户端验收步骤](docs/spec/AnyConnect兼容性验收矩阵.md#七验收记录模板)

## 客户端兼容性

| 已验证场景 | 结果 |
| --- | --- |
| macOS · Cisco Secure Client 5.0.00556 | 本地口令登录后，可在测试组 IPv4 拆分隧道和持久源地址转换下建立 TLS 隧道并双向访问组内 DNS（L2）。 |
| Alpine Linux · OpenConnect CLI 9.12 | 完成本地口令认证与 CSTP 建连（L1），客户端双向业务转发待验。 |
| macOS · Cisco Secure Client 5.0.00556（限源 DTLS 试验） | 单会话协商 DTLS 1.2 并完成双向业务（T-02，L2）。常规安装使用 TLS，多会话和切换连续性待验。 |

其余平台、认证方式和网络形态按矩阵逐项记录。IPv6、TOTP、RADIUS/LDAP、客户端证书认证与生命周期见一期规划。[兼容性验收矩阵](docs/spec/AnyConnect兼容性验收矩阵.md) · [一期实施方案](docs/spec/一期实施方案.md)

## 架构与代码目录

`Tongyan.Vpn.Daemon` 负责客户端认证、TLS/CSTP、会话与地址分配、Linux TUN 读写及转发。`Tongyan.Vpn.Api` 提供管理 HTTPS、认证、配置、审计和前端静态资源，经本机 Unix Domain Socket 获取数据面状态与发出管理请求。管理台使用 React 19、Umi Max 和 Ant Design Pro。[完整模块职责与依赖](docs/项目目录规划.md)

| 目录 | 内容 |
| --- | --- |
| [backend](backend/README.md) | .NET 10 后端解决方案、协议与会话核心、SQLite、两个服务进程及测试 |
| [frontend](frontend/README.md) | 管理台、页面路由、API 调用及前端测试 |
| [docs](docs/README.md) | 需求、接口合同、架构决策、变更记录和兼容性验收 |
| [deploy](deploy/README.md) | Linux 部署、运行参数和验证说明 |
| [scripts](scripts/README.md) | 文档检查与项目验证脚本 |

## 本地构建与验证

需要 Node.js 22 或更新版本、npm 和 [global.json](global.json) 指定的 .NET 10 SDK。从仓库根目录运行以下命令。先构建管理台，再构建后端，以便管理 API 提供前端静态资源。

```bash
npm --prefix frontend ci
npm --prefix frontend run lint
npm --prefix frontend test
npm --prefix frontend run build
dotnet build backend/Tongyan.Vpn.slnx
dotnet test backend/Tongyan.Vpn.slnx --no-build
node scripts/check-docs.mjs
```

[开发约定](AGENTS.md) · [后端进程入口](backend/README.md#进程入口与参数) · [功能需求清单](docs/spec/功能需求清单.md)

## 参考与许可

- AnyConnect 为 Cisco 的商标。Cisco Secure Client 和 OpenConnect 是项目的客户端互通目标。[OpenConnect](https://www.infradead.org/openconnect/)
- 协议与数据面独立实现，架构与运维形态参考 ocserv，用户组策略与运维流程参考 AnyLink 0.14.4。[ocserv](https://gitlab.com/openconnect/ocserv) · [AnyLink](https://github.com/bjdgyc/anylink)

本仓库以 Apache License 2.0 发布，全文见 [LICENSE](LICENSE)。
