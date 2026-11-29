# Syslog 转发与活动事件分级方案

**2026-11-23 日志分级补全已完成本地验证。** 普通 VPN 登录失败使用 6 级，启用后默认转发全部级别。

采集范围沿用已确认的**本机通研VPN 全部模块的活动事件**，覆盖两个服务进程的运行日志、业务结果、安全审计和管理台受控诊断。启用后从该时刻起转发。Linux 内核、SSH 和其他服务归主机日志策略管理。

## 本轮方案

### 本地实现结果

- 普通 VPN 登录成功和凭据校验失败均记 `vpn-auth` 6 级。管理员登录失败、认证限流和账号锁定分别记 4 级，登录失败和触发锁定可通过各自的事件编号回查审计。
- `vpn-mail` 记录 SMTP 接受、重试、失败、回执不明及邮件队列恢复。`vpn-backup` 分别记录文件发布、下载授权、数据库恢复提交和计划同步。数据库恢复后计划尚待同步时记 4，追平后用同一请求编号记 5。测试邮件继续使用原模块。[邮件投递](../../backend/src/Tongyan.Vpn.Storage/Service/impl/VpnStore.EmailDelivery.cs) · [备份结果](../../backend/src/Tongyan.Vpn.Api/Service/impl/SettingsBackups.cs)
- 已补齐安装包清理延期、下载容量不足、源故障及恢复、畸形 TUN 入包、异常 IPC 请求、会话资源审计采样缺口，以及流量、客户端配置和备份页面的受控诊断。未匹配活动租约的迟到包只计入本机指标。出站库按事件码限制字段。[字段清单](../../backend/src/Tongyan.Vpn.Storage/Service/impl/VpnStore.SyslogFields.cs)
- 业务提交后只尝试写有界内存队列，队满时按级别累计丢弃。发送线程单独承担 DNS 查询、握手、网络写入、RELP 应答和旧连接关闭。目标变更或设置恢复可在旧网络发送未返回时完成提交。已经开始的发送可能到达原目标，迟到回执按原修订核对。管理员手动发送测试时，页面等待该次测试的真实结果。[发送协调](../../backend/src/Tongyan.Vpn.Api/Service/impl/SyslogDelivery.cs) · [发送挂起测试](../../backend/tests/Tongyan.Vpn.Api.Tests/SyslogDeliveryTests.cs) · [出站库锁定测试](../../backend/tests/Tongyan.Vpn.Api.Tests/SyslogDatabaseIsolationTests.cs)
- 从仓库根目录运行 `node scripts/check-syslog-audits.mjs` 可检查可靠审计调用的分级与明确保留在本地的动作。新增的管理页面在前端测试中对照实际路由检查。[审计检查](../../scripts/check-syslog-audits.mjs) · [页面诊断测试](../../frontend/tests/syslog.test.ts)

本轮本地回归通过后端 331 项、前端 72 项，前端静态检查、类型检查和生产构建通过。后端排除了一个需要建立真实回环 TCP 监听的端口切换用例。测试覆盖网络发送挂起、旧连接关闭挂起、出站库写锁与有界队列满载，均在解除阻塞前确认对应业务操作完成。受控测试主机已运行新版，已观察到本机成功提交 UDP 数据报，接收端入库尚未核验。

### 设置和接收端

沿用「平台管理 → 系统设置 → Syslog 转发」。现有配置可保存一个目标，选择 UDP（514）、TCP（514）、TLS（6514）或 RELP over TCP（2514），端口可改。新装默认关闭，已有配置在升级时保留。选择 TLS 才显示「忽略 SSL 错误」，默认不勾选，校验证书链、有效期和目标名称。勾选只放宽此目标的证书校验，仍须成功完成 TLS 握手。切离 TLS 即清除勾选，放宽校验记 4 级审计事件。参考图中的多目标并发转发可作为独立扩展，本轮按一个接收端设计。[设置页](../../frontend/src/pages/System/SyslogSettingsPanel.tsx) · [设置合同](../api/README.md) · [传输实现](../../backend/src/Tongyan.Vpn.Api/Service/impl/SyslogConnection.cs)

启用后全部 0–7 级均可外发。本轮已确认只做分级和补全。页面按级展示因过载等原因丢弃的副本数，手工测试向已保存且启用的目标发送一次 5 级事件。

接收端按 RFC 5424 标准报头取列。假设产生日志的计算机名为 `gateway01`，VPN 登录被拒的一行应显示 **主机名 `tongyan-vpn-gateway01`、应用名 `vpn-auth`、级别 6、事件码 `vpn.login.denied`**，用 `local0` 得到 PRI 134。在同一台机器上，会话建立显示为 `vpn-session`、6 级，PRI 134。两条事件即使经同一 Api 发出也保留各自的来源模块、进程 ID、发生时间和事件编号。产品标识固定为 ASCII 的 `tongyan-vpn`，机器名取事件产生端所见的 `Environment.MachineName`，容器部署时需核对其实际名称。[报头实现](../../backend/src/Tongyan.Vpn.Api/Common/SyslogMessage.cs) · [RFC 5424 §6](https://www.rfc-editor.org/rfc/rfc5424#section-6)

### 各模块的日志分级与缺口

以下按产生业务结果的模块归属。数字对应第二节的八级定义。0 级需要独立证据确认整体停服。当前两个进程内的发送器无法报告二者均已退出的状态。1 级已有可靠审计因只读或磁盘满而持续受阻的判定，单次失败记 3。[审计故障判定](../../backend/src/Tongyan.Vpn.Api/Service/impl/ApiActivityLog.cs)

| 来源模块 | 首次梳理时的分级或记录（认证按本轮确认值） | 本轮补全范围 |
| --- | --- | --- |
| 管理 API、宿主、IPC（`vpn-api`、`vpn-daemon`、`vpn-ipc`） | 进程就绪或正常停止 5、启动监听失败 2、保留旧监听的热切失败 4、IPC 查询失联 3 和恢复 5。框架桥仅接 Kestrel 和 Hosting 的 Warning 至 Critical。 | 为未覆盖的产品后台任务指定模块；对非预期 IPC 协议错误按原因聚合为 4。健康查询静默，框架与业务边界观察到同一故障时只发一条主事件。[API 日志桥](../../backend/src/Tongyan.Vpn.Api/Service/impl/ApiActivityLog.cs) · [Daemon 宿主](../../backend/src/Tongyan.Vpn.Daemon/Workers/DaemonHost.cs) · [IPC](../../backend/src/Tongyan.Vpn.Daemon/Service/impl/IpcEndpoint.cs) |
| 认证、账号、策略、配置、证书（`vpn-auth`、`vpn-admin`、`vpn-policy`、`vpn-config`、`vpn-cert`） | 管理员登录退出 5，管理员登录被拒 4；普通 VPN 登录成功和失败均为 6，账号或来源锁定 4，解锁 5。用户与组、互访授权、客户端清单和证书变更 5。证书导入被拒 4、替换 I/O 失败 3、启动加载失败 2。 | 保留既有审计 ID、对象 ID 和修订。逐项核对新增审计动作，使每项都能对应明确的模块和级别，或有意只保留本地的理由。[审计映射](../../backend/src/Tongyan.Vpn.Storage/Service/impl/VpnStore.SyslogAudit.cs) · [管理入口](../../backend/src/Tongyan.Vpn.Api/VpnApplication.cs) |
| 协议、会话、地址池、TUN（`vpn-protocol`、`vpn-session`、`vpn-pool`、`vpn-tun`） | TLS/CSTP 协商 7。非法帧、ACL/互访拒绝、DPD 超时和背压 4。连接建立、正常结束和租约分配释放 6，强退确认 5、结果未确认 4。地址池耗尽 3、恢复 5。TUN 写失败 3，附加或读取失败致停机 2。 | 在宿主边界给尚无计数的 TUN 入包丢弃区分畸形与无活动租约，同原因按窗口汇总；无租约的迟到包仅计数。保持协议和策略计算无 I/O，正常 DPD、KEEPALIVE 和逐包收发静默。[隧道注册](../../backend/src/Tongyan.Vpn.Daemon/Service/impl/TunnelRegistry.cs) · [会话结束原因](../../backend/src/Tongyan.Vpn.Storage/Service/impl/VpnStore.Tunnels.cs) |
| 数据库、流量和会话访问审计（`vpn-storage`） | 迁移失败 2、建库或迁移完成 5 目前写本机控制台。留存清理、流量和资源审计已有部分事件，采样异常多按 4 汇总。 | 在出站配置与存储可用后补报本次启动的迁移结果；启动失败仍保留本机证据。容量或短时抖动 4，确认一批审计数据无法落盘 3，写入恢复 5。正常流量统计和会话访问明细留在原查询与留存边界内。[存储迁移](../../backend/src/Tongyan.Vpn.Storage/Service/impl/VpnStore.cs) · [会话访问采集](../../backend/src/Tongyan.Vpn.Daemon/Service/impl/SessionResourceAudit.cs) |
| 邮件通知（本轮新增 `vpn-mail`） | 配置保存走 `vpn-config` 5；测试邮件的请求、SMTP 接受走 `vpn-admin` 5，重试、失败、结果不明为 4。普通通知有邮件发送记录，邮件队列异常只写本机 ILogger。 | 既有测试事件保留原模块。普通邮件 SMTP 接受 6、暂时失败或结果不明 4、最终失败或队列不可用 3、恢复 5。SMTP 凭据迁移待处理记 4。正文、收件地址及凭据均不进入事件，只关联邮件记录编号和受控结果码。[邮件结果](../../backend/src/Tongyan.Vpn.Storage/Service/impl/VpnStore.EmailDelivery.cs) · [邮件任务](../../backend/src/Tongyan.Vpn.Api/Workers/EmailWorker.cs) |
| 配置备份与恢复（本轮新增 `vpn-backup`） | 存在快照导出、恢复与计划变更等本地审计。当前 Syslog 审计映射未收录相应动作，部分文件操作的审计记录在执行前。 | 管理员导出、下载授权、计划变更、恢复提交各记 5；定时备份完成 6，延期清理 4，备份或恢复失败 3，故障恢复 5。只有目录发布或恢复事务实际完成才发完成事件。恢复配置若变更 Syslog 目标，恢复前积压沿用旧目标身份，完整过程以本地审计核对。[备份服务](../../backend/src/Tongyan.Vpn.Api/Service/impl/SettingsBackups.cs) · [恢复事务](../../backend/src/Tongyan.Vpn.Storage/Service/impl/VpnStore.SettingsBackupRestore.cs) |
| 安装包管理、公开下载（`vpn-config`、`vpn-storage`、`vpn-daemon`） | 配置变更已记 5。安装文件清理延期仅写 stderr；公开下载并发满与文件源出错都可能返回 503。 | 已发布文件实际传输完成可汇总为 6；容量拒绝 4、文件源不可用 3、恢复 5，清理延期 4。在结果产生处区分原因，普通页面刷新和 HEAD 探测静默。[文件管理](../../backend/src/Tongyan.Vpn.Storage/Service/impl/VpnStore.ClientDownloadFiles.cs) · [公开下载入口](../../backend/src/Tongyan.Vpn.Daemon/Workers/VpnEndpoint.cs) |
| 管理界面（`vpn-ui`） | 渲染失败 3、可恢复界面异常 4；上报只接受已知页面和错误码。当前诊断页面清单漏掉流量、客户端配置和配置备份。 | 前后端同时补齐三个页面码，用实际路由校验覆盖。后台已有的业务失败沿用原模块。浏览器只上报页面码和故障码。[前端诊断](../../frontend/src/services/vpn/syslog.ts) · [后端校验](../../backend/src/Tongyan.Vpn.Api/Service/impl/SyslogRoutes.cs) |
| 转发器（`vpn-syslog`） | 目标配置启停与测试 5、放宽证书验证或发生丢弃 4、恢复 5。接收端故障保留本地原因码与重试状态。 | 连接或证书验证失败按 3 记录本地诊断，恢复发送一次含起止时间的摘要。发送器自身重试单独计数，以免每次失败又制造一个待发事件。[后台发送](../../backend/src/Tongyan.Vpn.Api/Workers/SyslogWorker.cs) · [出站库](../../backend/src/Tongyan.Vpn.Storage/Service/impl/VpnStore.SyslogOutbox.cs) |

### 实施与验收

1. **先补事件目录和缺失来源。** 复用现有事件合同、审计映射和发送器。为每个业务事件登记事件码、模块、触发结果、级别和允许字段。给 `ILogger`、`Console` 和只返回错误码的路径分别核对，形成可测试的「转发、聚合、已有等价事件、本地诊断」清单。框架日志按类别和事件号投影，普通映射为 Trace/Debug → 7、Information → 6、Warning → 4、Error → 3、Critical → 2，None 静默；0、1、5 由明确的影响或业务动作指定。补充新模块的出站白名单；字段按事件收窄，只发必要编号、固定原因与计数。
2. **保持业务非阻塞。** 可靠审计随业务事务提交，成功后用有界内存队列移交外发副本。两进程各缓冲至多 2,048 条，共用独立出站库，Api 负责网络发送；磁盘副本按估算的 64 MiB 或 24 小时限额回收，其中 8 MiB 预留给 0–4 级。队满、进程在落盘前退出和网络结果不明分别可能产生缺失或重复，按级统计可观测的丢弃，重试沿用同一事件编号。本轮复用现有表结构。[有界队列](../../backend/src/Tongyan.Vpn.Shared/Service/impl/BufferedSyslogActivities.cs) · [出站限制与重试记账](../../backend/src/Tongyan.Vpn.Storage/Service/impl/VpnStore.SyslogOutbox.cs)
3. **以事件矩阵验收。** 每个模块至少验证一个成功与一个适用的失败分支，核对原始 APP-NAME、MSGID、PRI、时间、事件编号与字段白名单；0–7 编码用合成事件覆盖。专测邮件已接受与最终失败、备份授权后写盘失败、恢复改址、下载容量与存储故障、新页面渲染失败。核对回滚不产生成功事件、健康轮询无周期日志、审计查询和前端提示不会重复上报。新增审计动作未分类或新增页面缺少诊断决策时，覆盖检查应指出具体名称。[已有数据面测试](../../backend/tests/Tongyan.Vpn.Integration.Tests/SyslogDaemonTests.cs) · [已有存储隔离测试](../../backend/tests/Tongyan.Vpn.Api.Tests/SyslogDatabaseIsolationTests.cs)
4. **按协议核对收方。** 用合成事件逐个核验 UDP/TCP/TLS/RELP。测试证书可信、不可信、名称不符、显式忽略和切换协议后复位。模拟接收端离线与恢复，核对业务仍能完成、积压隔离、重试和丢弃计数。UDP 的回执只到本机提交数据报，TCP/TLS 到本机写完，RELP 到对端事务 ACK。最终以接收端按事件编号查到的列值和入库记录验收；既有现场 TCP 记录仅到本机写完。[报文测试](../../backend/tests/Tongyan.Vpn.Api.Tests/SyslogWireTests.cs)

## 一、系统设置和接收端显示

建议首版配置**一个目标服务器、四种可选协议**。现有 VPN-27 要求 UDP、TCP、TLS，第四种 RELP 用于对齐通研 Syslog 接收端。协议切换不改变事件字段或级别。[功能需求清单](功能需求清单.md) · [通研 Syslog 0.1.0](https://github.com/tongyaninfo/tongyan-syslog)

| 设置项 | 建议行为 |
| --- | --- |
| 启用 Syslog | 首次安装默认关闭，升级保留已有配置。开启后覆盖 0–7 全部级别，从启用时开始转发。启用前的审计及会话历史继续在原处查询。 |
| 目标 | 域名、IPv4 或 IPv6 与端口分别填写，端口范围 1–65535。新配置建议选 TLS。页面独立保存此分组，编辑它不触发 VPN 端口热切换或服务证书轮换。 |
| 忽略 SSL 错误 | 仅 TLS 显示，默认不勾选。勾选后该目标的连接仍加密，但服务器身份未经验证。页面持续显示此状态，由后端记录操作者、版本和 Warning(4) 事件。切离 TLS 时前后端均清除此值，切回后须主动重新勾选。 |
| 保存与查看 | 仅管理员可读写，保存带修订号。分别显示已保存配置、发送状态、最近一次传输阶段和错误码。计数和状态在页面打开或刷新时读取。 |
| 发送测试 | 管理员主动向**已保存且启用**的目标发一条固定格式的合成 Notice 事件，返回唯一编号、时间和实际传输阶段。后端限制并发与频率，测试请求不接受临时目的地址。 |

| 协议 | 建议端口 | 每条消息的边界 | 管理台能确认的最远阶段 |
| --- | ---: | --- | --- |
| UDP | 514 | 一条消息一个数据报，按字节控制长度 | 本地已提交数据报。[RFC 5426](https://www.rfc-editor.org/rfc/rfc5426#section-3) |
| TCP | 514，可改的常用值 | 持久连接，十进制字节数、一个空格、完整消息。通研接收端选择自动或字节计数分帧 | 本地 TCP 写入完成。[RFC 6587](https://www.rfc-editor.org/rfc/rfc6587#section-3.4.1) |
| TLS | 6514 | 与 TLS 接收端握手，在加密流中按消息字节数分帧 | TLS 握手状态和本地写入结果分别展示。[RFC 5425](https://www.rfc-editor.org/rfc/rfc5425#section-4) |
| RELP over TCP | 2514，可改的参考接收端默认值 | 协商 `open`，发送 `syslog`，核对同一事务号的 `rsp`，结束时 `close` | 收到该事务成功 ACK。持久化阶段取决于收方，对通研接收端正式验收时使用已登记且启用的合成来源。[RELP 协议 0.0.1](https://raw.githubusercontent.com/rsyslog/librelp/master/doc/relp.md) |

TLS 默认验证系统信任链、有效期及配置的目标名称，IP 目标按 IP SAN 校验。使用目标专属的 `SslStream`，允许 TLS 1.2/1.3。忽略证书错误只影响这一条出站连接。握手或协议协商失败即报告失败，保留原配置，禁止自动降级到明文。VPN 接入 TLS 和管理 HTTPS 各用原有验证策略。[RFC 5425](https://www.rfc-editor.org/rfc/rfc5425#section-5) · [RFC 9662](https://www.rfc-editor.org/rfc/rfc9662)

**主机名列**读取 RFC 5424 的 `HOSTNAME`，建议固定为 `tongyan-vpn-<计算机名>`。计算机名取事件产生进程的 `Environment.MachineName`。现有设置中的 `hostname` 来自服务证书，可以是通配域名，不适合作为机器标识。非法字符和超长名称做确定性 ASCII 转换，发生替换或截断时附短摘要，保证总长不超过 255。若使用容器，页面预览实际取得的计算机名。

**应用名列**读取标准报头的 `APP-NAME`，使用下表的稳定模块名。即使由同一个管理进程统一发送，数据面事件也保留其原始模块和进程 ID。`MSGID` 使用稳定事件码，正文只含该事件允许的结构化字段。建议 `facility=local0(16)`，`PRI=16×8+severity`。例如下面三条在接收台上的显示。报头时间用 UTC，小数秒最多六位。[RFC 5424 §6](https://www.rfc-editor.org/rfc/rfc5424#section-6)

| 主机名（合成示例） | 应用名 | 事件码 | 严重级别 | PRI |
| --- | --- | --- | --- | ---: |
| tongyan-vpn-gateway01 | vpn-auth | vpn.login.denied | 6 Informational | 134 |
| tongyan-vpn-gateway01 | vpn-session | session.connected | 6 Informational | 134 |
| tongyan-vpn-gateway01 | vpn-syslog | syslog.test | 5 Notice | 133 |

## 二、严重级别的判定

按事件已造成的影响分级。HTTP 503 可能表示单个地址池耗尽，也可能表示整个数据面无法工作，两者应发出不同级别。业务事件在事件目录中明确指定级别。对于保留的框架日志，建议缺省映射 `Trace/Debug → 7`、`Information → 6`、`Warning → 4`、`Error → 3`、`Critical → 2`，`None` 不产生日志。0、1、5 由有明确语义的事件指定。转发通道有独立的级别设置，保证已产生的 7 级业务诊断也能送出。[RFC 5424 §6.2.1](https://www.rfc-editor.org/rfc/rfc5424#section-6.2.1)

| 数值 | 严重级别 | 通研VPN 判定与示例 |
| ---: | --- | --- |
| 0 | Emergency 紧急 | 整个产品已不可用。只有具备独立证据能判定全局失效时使用。两进程均已退出时，进程内发送器也已退出，不能承诺最后一条紧急消息。 |
| 1 | Alert 警报 | 需要立即人工介入。例如可靠审计持续不可写，所有需审计的管理写操作都已被阻断。一次 SQLite 忙不足以触发。 |
| 2 | Critical 严重 | 核心子系统停止服务。例如启动时 TUN 附加失败导致 Daemon 退出，或会话释放持续无法落库触发数据面保护性停机。 |
| 3 | Error 错误 | 本次操作失败且需要运维处理。例如地址池首次耗尽、配置的 Syslog 服务器证书校验失败、一次可靠审计写入失败。 |
| 4 | Warning 警告 | 安全拒绝、异常中断或受控降级。例如管理员登录被拒、账号锁定、DPD 超时、端口热切失败但旧端口正常服务、主动忽略目标证书错误。 |
| 5 | Notice 通知 | 正常且值得追踪的变更。例如服务启停、管理员操作、证书轮换、强制下线确认、故障恢复。 |
| 6 | Informational 信息 | 普通业务结果。例如 VPN 口令认证通过或被拒、隧道建立、正常断开及实际清理的记录数。 |
| 7 | Debug 调试 | 有起因、有边界的诊断。例如一次协议协商选用了哪种认证表单和 MTU。只记录允许的枚举和数值。 |

## 三、按现有业务链路归类

现有事件分散在 SQLite 审计、会话历史、`Console` 和少量 `ILogger` 调用中，部分拒绝只返回协议错误。因此需要在已有的业务结果处补事件。前端显示错误、API 返回错误、数据库写审计可能对应同一件事，每项活动只由掌握最终结果的一方发布一次。

| APP-NAME | 当前业务逻辑与建议记录的事件 |
| --- | --- |
| `vpn-api` | 管理服务启动、正常停止 5。初始化来源、同源和 CSRF 校验拒绝 4。未处理请求异常 3。日常查询、静态资源读取和会话正常到期后的登录跳转静默。[管理边界](../../backend/src/Tongyan.Vpn.Api/Middleware/AdminBoundary.cs) |
| `vpn-auth` | 管理员登录、退出 5，普通 VPN 口令认证成功与失败均为 6。管理员登录拒绝、账号或来源锁定、被撤权的写请求 4，解除锁定 5。补齐无效选组、票据过期或被拒、签发容量不足等只返回客户端结果的分支。认证表单再次要求输入口令即是一次认证拒绝，即便 HTTP 返回 200。[认证仓储](../../backend/src/Tongyan.Vpn.Storage/Service/impl/VpnStore.Authentication.cs) · [VPN 认证入口](../../backend/src/Tongyan.Vpn.Daemon/Workers/VpnEndpoint.cs) |
| `vpn-admin` | 首次初始化，用户创建、修改、停用、删除、重置密码，角色和组成员变更均为 5。引用已经提交的审计 ID，提供动作、对象 ID 和变更字段名。普通表单填错或修订号冲突作为业务反馈，反复越权拒绝归安全事件。[管理入口](../../backend/src/Tongyan.Vpn.Api/VpnApplication.cs) · [用户管理](../../backend/src/Tongyan.Vpn.Storage/Service/impl/VpnStore.Management.cs) |
| `vpn-policy` | 组创建、启停、删除，地址池、路由、DNS、MTU 和超时策略修改 5。配置缺失、访问清单拒绝 4。记录组 ID 和策略版本以区分在线会话使用的旧策略。[组策略](../../backend/src/Tongyan.Vpn.Storage/Service/impl/VpnStore.Management.cs) · [准入裁决](../../backend/src/Tongyan.Vpn.Daemon/Service/impl/TunnelRegistry.cs) |
| `vpn-config`、`vpn-cert` | 服务标题或 VPN 端口配置提交 5。服务证书初始化、替换成功 5，导入校验失败 4，证书材料存取失败 3，导致服务无法启动时 2。管理面记录更换的证书指纹和有效期。Daemon 在启动和新握手重新加载证书时记录实际加载的指纹，握手加载失败时汇总失败事件。[设置与证书](../../backend/src/Tongyan.Vpn.Storage/Service/impl/VpnStore.Setup.cs) · [管理 TLS](../../backend/src/Tongyan.Vpn.Api/Service/impl/ServerTlsIdentity.cs) · [VPN TLS](../../backend/src/Tongyan.Vpn.Daemon/Service/impl/VpnTlsIdentity.cs) |
| `vpn-daemon`、`vpn-ipc` | 进程就绪、停止，监听切换请求和已生效 5。同一请求保留相同关联 ID。新端口被占用且保留旧端口 4，启动没有可用监听或进程异常退出 2。IPC 首次失联 3，恢复 5，回执超时记录结果未确认。查询在线人数、监听端口成功时静默。[宿主](../../backend/src/Tongyan.Vpn.Daemon/Workers/DaemonHost.cs) · [监听切换](../../backend/src/Tongyan.Vpn.Api/Service/impl/ListenerRoutes.cs) · [IPC](../../backend/src/Tongyan.Vpn.Daemon/Service/impl/IpcEndpoint.cs) |
| `vpn-protocol` | TLS、HTTP/XML 及 CSTP 的协商摘要 7。握手或协议输入超限、帧头或类型非法、未协商的压缩帧 4，重复按原因聚合。协议层维持纯逻辑，由 Daemon 按解析结果产生日志。[CSTP 编解码](../../backend/src/Tongyan.Vpn.Protocol/CstpCodec.cs) · [转发循环](../../backend/src/Tongyan.Vpn.Daemon/Workers/CstpTransfer.cs) |
| `vpn-session` | 服务端完成 CONNECT 写入并进入隧道阶段 6；正常退出、空闲或策略时限到期 6，结束时附时长及收发字节。DPD 超时、背压中断 4，撤权断开与强制下线 5。保留请求、已确认、未确认的独立事件码；只有会话终结与租约释放提交后才能确认。现有强退 IPC 抛错路径需补未确认结果。[会话指令](../../backend/src/Tongyan.Vpn.Api/Service/impl/SessionRoutes.cs) · [会话持久化](../../backend/src/Tongyan.Vpn.Storage/Service/impl/VpnStore.Tunnels.cs) |
| `vpn-pool`、`vpn-tun` | 租约分配、释放 6，租约冲突 4。地址池进入耗尽状态 3、恢复可分配 5。启动时实际回收遗留会话或租约 4，记录数量。TUN 附加失败致停机 2。ACL 拒绝、MTU 超限、队列满和设备写入失败要分别计数，按实际异常出摘要 4，设备持续不可读写按影响升为 3 或 2。[隧道注册表](../../backend/src/Tongyan.Vpn.Daemon/Service/impl/TunnelRegistry.cs) · [设备](../../backend/src/Tongyan.Vpn.Daemon/Service/impl/LinuxTunDevice.cs) |
| `vpn-storage` | 数据库首次创建、迁移完成 5，版本不匹配或迁移失败阻止进程启动 2。审计与业务写入失败 3，持续阻断按上表升 1。留存清理有实际变更时按轮汇总 6，失败 3、恢复 5；需让现有清理方法返回实际数量。[迁移与审计](../../backend/src/Tongyan.Vpn.Storage/Service/impl/VpnStore.cs) · [留存](../../backend/src/Tongyan.Vpn.Storage/Service/impl/VpnStore.Retention.cs) |
| `vpn-ui` | 总览、会话、用户、组、审计与设置页面产生的服务端业务结果沿用上述模块。仅浏览器能观察到的管理台渲染失败 3、可恢复的界面异常 4，通过已登录的限流入口提交固定页面码和错误码，由后端定级。令牌、URL、表单、异常原文及堆栈不进入报文。未登录页面的认证结果由 API 记录。[前端入口](../../frontend/src/app.tsx) · [系统设置](../../frontend/src/pages/System/Settings.tsx) |
| `vpn-syslog` | 启停、目标变更、测试及恢复 5，放宽证书验证、开始丢弃 4，连接或证书验证失败 3。故障先写本地独立诊断；恢复后至多发一次含起止时间和计数的摘要。该发送器自身的重试日志禁止重新入队。 |

邮件配置保存 `email.settings.update` 属于 `vpn-config` 级别 5。测试申请及 SMTP 接受属于 `vpn-admin` 级别 5，临时、永久失败和回执不明属于级别 4。转发副本仅关联审计，授权码、实际密码、邮箱地址及消息正文留在各自的数据边界内。

DTLS、TOTP、RADIUS/LDAP、客户端证书签发与吊销及导出仍属规划。实现相应功能时补同一事件目录，例如 DTLS 回落到仍可用的 TLS 为 4，证书吊销提交为 5，认证源不可用致认证失败为 3。目录为当前已实现的每个事件维护来源、事件码、级别、允许字段和触发条件；为新业务增加分支时一并评审。[项目当前状态](../../README.md)

## 四、去除周期噪声

- Daemon 每 2 秒等首次初始化、每 5 秒复核在线授权，CSTP 每 30 秒运行探测。轮询、正常 DPD 往返、KEEPALIVE、逐包转发、在线人数和流量快照均不发送。等待结束后记录一次就绪；授权撤销、超时、会话结束分别记录真实结果。[DaemonHost](../../backend/src/Tongyan.Vpn.Daemon/Workers/DaemonHost.cs) · [CstpTransfer](../../backend/src/Tongyan.Vpn.Daemon/Workers/CstpTransfer.cs)
- 同一故障首次立即记录，重复的连接拒绝、非法帧、ACL 丢弃按模块和有限原因集合计数。窗口结束且有新增事件时才发摘要，恢复仅发一次。成功登录、单次管理操作和可靠审计保留独立记录。系统空闲时，连着多轮检查发出 **0 条状态消息**。
- 框架按事件类别接入，保留进程生命周期、实际请求故障和受控诊断。排除常规请求起止、健康检查、页面刷新、空队列、发送器自身输出。浏览器对同一后端错误的提示沿用后端事件编号。

## 五、实现边界与投递可靠性

1. **设置和接口。** 复用当前管理员会话、同源与 CSRF 校验及 `ApiResult<T>`。建议新增 `GET/PUT /api/admin/v1/settings/syslog`、`GET /api/admin/v1/settings/syslog/status`、`POST /api/admin/v1/settings/syslog/test`。使用独立修订号，过期写入返回 409。配置修改与管理员审计在同一 SQLite 事务提交，审计失败返回失败。系统设置用独立表单，现有六种界面语言同步更新。[现行 API](../api/README.md) · [前端请求封装](../../frontend/src/services/vpn/api.ts)
2. **两进程采集，一个发送者。** Shared 定义事件和严重级别合同，Storage 负责本地持久化，Api 的后台任务统一外发。Daemon 把本进程产生的正常及异常活动交给有界写入队列。业务线程不等待网络，转发热路径只累加计数。两进程均无需增加监听端口。Api 暂停期间，Daemon 可继续在配额内暂存，Api 恢复后处理。
3. **非阻塞采集与标识。** 按补充确认，业务库只增加 `syslog_settings`，与原有配置修改的可靠审计同事务提交。独立文件 `vpn-syslog.sqlite3` 存放 `syslog_outbox` 和 `syslog_delivery_state`。业务提交成功后，用非等待的内存入队把活动交给后台；事务回滚不会发送成功事件。后台单独序列化、按目标校验、分批写出站库，再发往网络。内存满时计数并放弃转发副本；既有可靠审计继续按原规则提交。复用审计 ID 或现有 `IIdService`，重试沿用事件编号。进程在业务提交后、出站副本持久化前退出，远端可缺这条活动，本地已提交的审计仍可查。
4. **拥塞、重试和留存。** 内存与磁盘均设上限。初始建议每进程最多 2,048 条内存事件，磁盘转发副本最多 64 MiB 或 24 小时，以先到者为准；给 0–4 级预留容量。过期或超限按级计数。连接及写入设超时，后台指数退避，发送后即回收已完成副本。状态页给出待发数、最老待发时间、最近成功阶段、连续失败、重试和丢弃数。原有管理审计默认 180 天、会话历史默认 90 天，远端留存由接收端管理。进程崩溃可丢失尚在内存中的普通事件，网络结果不明时重试也可能产生重复。[原有留存策略](../../backend/README.md)
5. **停用、改址和故障。** 每条待发事件绑定产生时的目标身份（协议、主机、端口和证书策略）。停用时停止接纳并取消后续发送，已经交给套接字的数据无法撤回。旧目的地积压在页面显示为暂停，只能在相同目标与安全策略重新启用后继续发送，超期按原留存规则处理。目的地或信任策略变更立即关闭旧连接，为新事件建立新通道。启动前读不到配置或存储完全不可写时，保留本机 stderr/journal 的脱敏故障事件。
6. **字段与隐私。** 仅按事件允许 `eventId`、UTC 时间、模块、结果码、操作者或对象 ID、会话 ID、关联 ID、策略版本、必要的来源地址及计数。正文使用有界 JSON，标记 UTF-8 时按 RFC 5424 处理 BOM；先缩减可选字段再序列化，保持 JSON 及多字节字符完整。现有审计 `target` 可能含重置密码或强退时的自由输入原因，外发时重建允许字段。排除口令、TOTP、Cookie、票据及其散列、私钥、完整证书、原始请求头、隧道载荷和异常原文。转发状态只向管理员开放。
7. **升级与回退。** 2026-11-22 首版实施前，迁移程序只接受全新库或本应用 v1。当时的方案追加 v2，保留既有初始化脚本和审计历史。升级前做一致备份，两进程使用匹配版本。测试空库创建、v1 升级、并发启动、迁移失败回滚。旧二进制拒绝 v2，回退需恢复配套程序和备份，并评估恢复点后的新增数据。已确认主库配置表、独立出站库的待发表和状态表以及对应迁移。[现有表结构](../../backend/src/Tongyan.Vpn.Storage/Data/Schema.cs) · [版本检查](../../backend/src/Tongyan.Vpn.Storage/Service/impl/VpnStore.cs)

## 六、实施与验收

| 顺序 | 验收场景 | 通过条件 |
| --- | --- | --- |
| 1 | 建事件目录与报文合同 | 每条已归类业务路径有责任模块、事件码、级别及字段白名单。逐级验证 0–7 的 PRI；验证机器名归一、中文的字节长度、正文脱敏以及 APP-NAME 正确。 |
| 2 | 设置、审计和双进程 | 首次配置默认关闭，升级保留已保存的启用状态。未授权和 CSRF 请求受拒、旧版本返回 409，审计失败回滚。启用后 Api 与 Daemon 产生的事件均可见，同一审计只投一份。并发保存、关停、改目标、积压恢复和重启均有测试。 |
| 3 | 四种协议和 TLS | UDP 一报一条；TCP/TLS 验证连续帧、分段和中文长度；TLS 验证可信证书、未知 CA、过期、名称不符、明确忽略、协议握手失败和切换后复位。RELP 验证成功 ACK、错误应答、应答丢失及重试相同事件 ID。 |
| 4 | 业务分级和静默 | 用合成账号走登录失败、锁定、解锁、认证通过、CONNECT、租约释放、强退未确认、端口冲突和恢复。用可控时钟跨多个授权、DPD、留存及重试周期。空闲或健康会话零状态消息，单一故障及其恢复按定义出日志。 |
| 5 | 故障与界面 | 模拟接收端离线、队列满、转发写入失败和审计单独故障，核对业务结果与丢弃计数。浏览器验证 TLS 条件控件、状态语义、六种语言、桌面和移动视口。 |
| 6 | 真实接收端 | 在获准环境按事件编号核对接收台的主机名、应用名、MSGID、级别和时间。四种协议分别记录版本、来源登记状态和结果。部署后的登录、会话、配置修改端到端再验。 |

方案阶段已按用户指定目标做一次独立 TCP 格式试发。`2026-11-22T20:56:24.590+08:00`，本地连接成功并写完一帧，RFC 5424 消息 228 字节，含长度前缀共 232 字节。合成主机名为 `tongyan-vpn-plan-test`，应用名为 `vpn-syslog`，事件码为 `syslog.test`，级别为 Notice(5)。接收端可检索事件编号 `25b5374d-6652-4514-973b-2dd0953a344a`。该次发送来自独立测试程序。收方显示与入库、VPN 两进程实际转发及其余三种协议均待验证，现场地址不写入产品默认配置。
