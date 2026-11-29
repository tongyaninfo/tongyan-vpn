# 后端

通研VPN 后端由协议层、会话层、数据面、管理面和公共合同组成，目标框架 .NET 10（SDK 以根 [global.json](../global.json) 为准）。产品范围见[一期实施方案](../docs/spec/一期实施方案.md)，开发规则见 [AGENTS.md](AGENTS.md)。

## 当前状态

- 已建立六个源码项目和四个测试项目，SQLite 负责管理员、组策略、认证及会话记录。
- TLS/CSTP 与 IPv4 转发已在 Linux 受控测试主机上完成 macOS Cisco 客户端验证。单会话 DTLS 1.2 限时试验也已完成双向业务与回退测试。各平台与传输的验证范围见[兼容性矩阵](../docs/spec/AnyConnect兼容性验收矩阵.md)。
- 一期只支持 Linux 服务端；Windows 服务端列为后续候选。

## 工程结构（规划）

```text
backend/
├── AGENTS.md
├── README.md
├── src/
│   ├── Tongyan.Vpn.Shared/     # ApiResult、DTO、枚举、IPC 与事件合同
│   ├── Tongyan.Vpn.Protocol/   # CSTP、认证报文、XML 配置、DPD（纯逻辑）
│   ├── Tongyan.Vpn.Session/    # 会话状态机、地址池、策略求值
│   ├── Tongyan.Vpn.Storage/    # SQLite 持久化、迁移、审计与事件仓储
│   ├── Tongyan.Vpn.Daemon/     # TLS/DTLS 监听、TUN、转发、IPC 服务端
│   └── Tongyan.Vpn.Api/        # HTTPS 管理 API、认证、审计、wwwroot
└── tests/
    ├── Tongyan.Vpn.Protocol.Tests/
    ├── Tongyan.Vpn.Session.Tests/
    ├── Tongyan.Vpn.Api.Tests/
    └── Tongyan.Vpn.Integration.Tests/
```

依赖方向：`Protocol`、`Session`、`Storage` → `Shared`；`Daemon` → `Shared`、`Protocol`、`Session`、`Storage`；`Api` → `Shared`、`Storage`，通过本机 IPC 使用数据面能力。

## 运行形态（规划）

| 进程 | 权限 | 职责 |
| --- | --- | --- |
| `Tongyan.Vpn.Daemon` | 专用 TUN 访问权，低端口按需授权 | TLS/DTLS 监听、协议、会话、地址分配、转发 |
| `Tongyan.Vpn.Api` | 低权限 | HTTPS 管理 API、管理员认证、审计、前端静态文件 |

两个进程通过 Unix Domain Socket 通信，请求类型化、带请求 ID 与超时。管理面无法直接操作 TUN 或宿主网络。

## 本地构建与测试

先按[项目首页](../README.md)构建管理台，再从仓库根目录运行以下命令。

```bash
dotnet build backend/Tongyan.Vpn.slnx
dotnet test backend/Tongyan.Vpn.slnx --no-build
```

## 进程入口与参数

在已批准的环境中，先启动管理面完成初始化，再启动数据面。也可同时启动两进程，Daemon 会等待初始化完成。管理 HTTPS 默认监听所有 IPv4 接口（`0.0.0.0:8443`）。首次向导可选新管理端口。服务确认新 HTTPS 监听后保存设置，浏览器跳转到同一主机的新端口登录。绑定失败时旧入口继续可用。

```bash
dotnet run --project backend/src/Tongyan.Vpn.Api
```

首次初始化默认仅接受服务器回环连接。服务器本机可打开 `https://localhost:8443/`。使用 SSH 本地转发时，在工作站将以下账号和服务器地址换成实际值，建立转发后打开 `https://localhost:18443/`。

```bash
ssh -N -L 127.0.0.1:18443:127.0.0.1:8443 user@server.example.com
```

要从固定工作站直接初始化，请为管理 API 设置 `Vpn__SetupAllowedAddress`，值为服务器在 TCP 连接上看到的该工作站 IPv4 地址。重启管理 API 后，只有这台工作站可使用首次向导，服务器回环和 SSH 转发访问向导均返回 HTTP 403。从授权工作站打开 `https://<服务器实际管理IPv4>:8443/`。服务器同时校验来源地址和请求中的目标 IP。此配置只用于首次向导。创建首位管理员后，访问后台须使用管理员账号登录。

首次启动生成的自签名证书标识 `localhost`。用管理 IP 访问时浏览器会提示证书校验失败。输入管理员口令前，请在已验证身份的 SSH 会话或服务器控制台运行以下命令，将输出与浏览器证书详情中的 SHA-256 指纹逐字核对。向导提交后会启用向导中配置的新证书。

```bash
openssl s_client -connect 127.0.0.1:8443 -servername localhost </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
```

在 Linux 上用同一专用服务账号运行两个进程。生产或隔离环境为两进程指定同一绝对路径 `TONGYAN_VPN_DATA`，推荐权限为 `0700`。默认路径为当前服务账号的本地应用数据目录下的 `tongyan-vpn`。切换目录会选择不同的数据库与证书。证书、独立保护文件与数据库应一起做受控备份。上传正式证书后，管理面和 VPN 使用该服务证书。使用证书 SAN 覆盖的主机名访问管理台。通过 SSH 转发初始化时，可沿用当前管理端口，也可为新管理端口准备对应的本地转发。

`Vpn__ManagementAddress` 指定监听地址。`Vpn__ManagementPort` 指定默认端口，实例保存的管理端口优先。登录后经「常规设置 → VPN 接入」保存管理端口，再重启管理服务。可设置 `1–65535`，须与 VPN 和 MCP 明文端口分开，低端口能否使用取决于管理服务的绑定权限。管理端口保存在数据目录的 `management-listener.json`，配置备份恢复保留目标实例的管理端口。如果重启前新端口被其他进程占用，可停止管理服务，在该文件中将 `Port` 改回原值后启动。代理转发、端口映射和防火墙由部署方配置。

初始化后可以在「平台管理 → 系统设置 → HTTPS 证书」点击「更换 HTTPS 证书」，上传证书文件和配套的 `.key` 私钥文件后确认。管理台从叶证书的使用者可选名称（SAN）识别服务地址。新证书覆盖现用的非回环地址时优先沿用该地址，否则优先选择证书中的具体域名，再选 IP。如果证书只提供通配域名且无法沿用当前地址，设置页显示该通配域名，访问时使用与之匹配的具体域名。

保存成功后，管理台和 VPN 接入端口都会在下一次完整 TLS 握手时提供新证书。无需重启服务或客户端，已建立的 VPN 隧道继续传输。浏览器可能复用已有连接；验收时可用下面的命令对实际访问的域名和端口建立新连接，将结果与设置页的「证书」SHA-256 指纹核对。如果 HTTPS 由前置代理终止，浏览器看到的是该代理提供的证书。更换记录包含操作者、时间、识别出的地址和证书 SHA-256 指纹。

```bash
openssl s_client -connect vpn.example.com:443 -servername vpn.example.com </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
```

证书以受限加密 PFX 文件保存在数据目录，索引与审计在同一 SQLite 事务内提交。轮换交替使用两个文件槽，上一轮证书保留到其所在槽再次使用。首次初始化产生的证书文件保留在原位置，应用不自动清理。备份需同时覆盖数据库、证书文件与保护文件，保留期限沿用部署方的凭据备份策略。

数据面运行于隔离 Linux x64/arm64 主机，附加分配给服务账号的专用持久化 TUN 并监听 IPv4 TCP。新实例的项目专用设备默认为 `tongyanvpn0`，由 systemd 在启动时准备。管理员可在「系统设置 → 隧道网络」更改项目管理的网卡名称，实际生效后继续用于后续启动。接口地址、MTU 与 IPv4 转发按主机网络规划配置。默认 `manual` 模式使用部署方配置的回程路由及 NAT，显式启用 `managed` 后由 Daemon 按有效组策略维护地址池回程，并在 Linux 为目标选择的出口执行源地址转换。[首次安装](../deploy/systemd/README.md#在已授权主机安装) · [出口配置及停用方法](../deploy/systemd/README.md#可选的-ipv4-出口托管)

系统设置中可修改 VPN 端口并选择「保存并应用」。管理面通过本机 IPC 请求 Daemon 先绑定新端口，成功后立即关闭旧监听，已建立的连接继续使用原有套接字。新端口被占用时保留旧监听，页面显示真实状态，可修正端口或重试。Daemon 离线时仍可保存配置，下次启动会尝试绑定该端口。管理 HTTPS 端口独立配置，默认为 8443。

浏览器通过 HTTPS 打开 VPN 端口的根路径即可查看公开首页，刷新页面会读取当前系统标题。VPN 客户端在同一端口继续使用 XML 认证和 CSTP 隧道。客户端认证表单的标题在 Daemon 启动时加载。

```bash
dotnet run --project backend/src/Tongyan.Vpn.Daemon
```

组地址池使用 IPv4 `/16` 至 `/30`，保留网络地址、第一个主机地址（网关）与广播地址。MTU 可设 576–1500，管理台初始为 1400，客户端声明较小可用 MTU 时取较小值。当前不主动改写 TCP MSS。带 IPv4 选项的包及超过会话 MTU 的载荷不进入转发。实际 PMTU 与分片场景等待隔离主机验证。

Daemon 每 5 秒复核在线账号与组授权，账号改密、禁用、移组或组停用会触发断开并释放租约。互访开关在复核时更新，已在线的隧道继续使用原有路由。客户端重新连接后可取得新增的拆分路由。其他普通组策略调整在下次连接时生效。

SQLite v7 起，用户管理可按账号设置「允许多端登录」，默认开启。关闭后，Daemon 在登记地址租约的事务内检查该账号在所有组的活动租约，已有租约时拒绝新的隧道。只切换此设置会保留已建立的 VPN 隧道与后台登录。全站和用户组继续不设在线会话数量配额。

SQLite v5 开始按会话采集成功写入 TUN 的上行目标 IPv4。v10 起，经互访授权后直接进入目标客户端发送队列的包也计入发起方的目标审计。管理员可以按账号、会话和目标查询。会话审计初始保留天数继承 `Vpn__HistoryRetentionDays`，默认 90 天。在系统设置保存后采用数据库中的天数，调整范围为 1–3650 天。过期的资源分钟按转发时间分批清理，已结束会话按结束时间清理。在线会话保留身份快照。管理员操作审计仍由 `Vpn__AuditRetentionDays` 控制，默认 180 天。断电重启后，Daemon 将遗留的活动会话标记为中断，并标注未确认落盘的采集缺口。[查询和设置接口](../docs/api/README.md)

Daemon 每秒采样成功收发的内层 IP 字节，保留全站最近 5 分钟的实时缓存。历史流量按 10 秒汇总写入 SQLite。整段都没有在线客户端且没有待结算流量时跳过写入。有客户端在线时记录全站采样，只有产生流量的用户才占用明细行。最后一个客户端断开前已产生的流量照常结算。管理台查询历史时将缺少记录的时段显示为零。历史流量默认保留 90 天，通过 `Vpn__TrafficRetentionDays` 可调整为 1–3650 天。升级到 SQLite v4 后开始采集，存量用户在下次成功 VPN 登录时更新最近登录 IP 和时间。

Daemon 为每条会话复用上行接收缓冲，下行按需借用缓冲区，每个完整 CSTP 帧独立写入 TLS。默认允许 32 个排队 DATA 帧，另预留两个控制帧位置。测试环境可分别对照 TUN 有界连续读取和 TLS 1.2 密文合并提交。排查下载慢时，可将同一会话的 DATA 拒收率、排队 p99、TLS 写耗时与同时段的外层重传和固定文件吞吐对照。[发送诊断字段](../docs/api/README.md) · [数据面参数](../deploy/systemd/README.md#对照-tun-读取和-tls-12-写入)

Syslog 的目标和修订号存放在主库 `vpn.sqlite3`。同目录下的 `vpn-syslog.sqlite3` 独立保存待发事件、目标镜像和投递计数。两个进程在业务提交后使用有界内存队列移交副本，后台负责落盘和发送。需要保留重试能力的备份，应一致地备份两个库；从不同恢复点恢复时，先核对目标和修订号。管理台的测试回执可按事件编号与收方核对。[Syslog 方案](../docs/spec/Syslog转发与活动事件分级方案.md)

## 运行约定

1. 初始化顺序：`Shared` → `Protocol`、`Session`、`Storage` → `Daemon`、`Api`。
2. Daemon 需要打开指定 TUN 的权限，VPN 端口低于 1024 时按主机配置授予绑定权限。管理 API 以低权限运行。
3. SQLite 由 Storage 统一访问；两个进程读写同一数据库时遵循 WAL 与迁移锁约定。
4. 会话与地址池状态以 Daemon 为准；Api 的查询结果来自 IPC，不自行推断。
5. 危险动作（强制下线、证书吊销、策略回滚、租约回收）必须二次确认并写审计。
6. 真实客户端互通与宿主网络操作只在获准的隔离主机执行。
7. 代码改动后按真实工程文件运行构建与测试，并如实记录结果。

## 协议参考

- Cisco AnyConnect（openconnect）协议族：本项目兼容目标，AnyConnect 为 Cisco 的商标；
- [OpenConnect 客户端](https://www.infradead.org/openconnect/)：互通验证用开源客户端；
- [ocserv](https://gitlab.com/openconnect/ocserv)：只借鉴架构思路，不复制 GPLv2+ 源码，见 [ADR-0001](../docs/adr/ADR-0001-协议独立实现与ocserv边界.md)。
