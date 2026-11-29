# 后端源码项目

本目录按职责划分六个项目，依赖方向固定。各项目由 [Tongyan.Vpn.slnx](../Tongyan.Vpn.slnx) 统一构建。

| 项目 | 职责 | 依赖 |
| --- | --- | --- |
| `Tongyan.Vpn.Shared` | `ApiResult<T>`、DTO、枚举、IPC 与事件合同 | 无业务依赖 |
| `Tongyan.Vpn.Protocol` | CSTP 帧、认证报文、XML 配置、DPD；纯逻辑，无 I/O | Shared |
| `Tongyan.Vpn.Session` | 会话状态机、地址池、策略求值；确定性 | Shared |
| `Tongyan.Vpn.Storage` | SQLite 持久化、迁移、审计与事件仓储 | Shared |
| `Tongyan.Vpn.Daemon` | TLS/DTLS 监听、TUN、转发、通道切换、IPC 服务端 | Shared、Protocol、Session、Storage |
| `Tongyan.Vpn.Api` | HTTPS 管理 API、认证、配置、导出、wwwroot | Shared、Storage；经 IPC 使用 Daemon |

## 约束

- `Protocol` 不引用 ASP.NET Core、套接字、文件系统、数据库或进程调用。
- `Session` 不做网络 I/O，不直接读库；状态与结果可回放。
- `Api` 不引用 `Daemon`，`Daemon` 不引用 `Api`。
- 公共合同只放 `Shared`，不在项目间复制 DTO。

目录职责与扩展方向见[项目目录规划](../../docs/项目目录规划.md)，实现规则见 [backend/AGENTS.md](../AGENTS.md)。
