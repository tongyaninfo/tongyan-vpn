# Linux systemd 服务

[管理面单元](tongyan-vpn-api.service)和[数据面单元](tongyan-vpn-daemon.service)分别启动同源 HTTPS 管理台与 Linux VPN 服务。发布目录同时包含[安装与换版脚本](install.sh)、[TUN 准备脚本](prepare-tun.sh)、[IPv4 转发准备脚本](prepare-network.sh)及[本机 TUN 改名套接字](tongyan-vpn-tun-rename.socket)。

## 发布

构建机需要仓库指定的 .NET SDK，以及 Node.js 和已按 `frontend/package-lock.json` 还原的 npm 依赖。默认生成框架依赖包，目标机需要支持对应 Linux 架构的 .NET 10 和 ASP.NET Core 10 运行时。对于没有运行时的目标机，指定第三个参数 `--self-contained`，将匹配的运行时随应用一起交付。X64 使用 `linux-x64`，ARM64 使用 `linux-arm64`。这两个 RID 面向 glibc。

从仓库根目录运行以下命令，输出路径应为全新目录。脚本从当前工作区重新构建管理台，然后依次发布两个进程。

```bash
bash deploy/publish-linux.sh linux-x64 artifacts/linux-x64-release
```

制品中，`api/` 提供静态管理台、管理 API 和原生 SQLite 库，`daemon/` 提供 VPN 服务及其依赖。可在发布目录内打包相应文件。

```bash
tar -C artifacts/linux-x64-release -czf artifacts/tongyan-vpn-linux-x64.tar.gz api daemon systemd VERSION
```

## 运行前提

- 目标 Linux 主机需要 systemd、`systemd-sysusers` 与 `/dev/net/tun`。默认的 TUN 准备模式需要 iproute2 的 `ip` 命令，以及 util-linux 的 `flock`。IPv4 出口托管还需要 nftables 的 `nft` 命令。两个应用单元使用同一个专用账号和组 `tongyan-vpn`，由首次安装脚本创建或复用。
- 将 `/opt/tongyan-vpn/current` 直接指向包含 `api/`、`daemon/` 和 `systemd/` 的已解包版本目录。链接和版本目录由 root 持有，版本目录及上级目录的组和其他用户无写权限。
- 两个单元都直接执行所选架构的 apphost。框架依赖包配合应用私有运行时时，为两个单元添加 systemd drop-in 设置 `Environment=DOTNET_ROOT=/opt/tongyan-vpn/runtime`，该目录须同时包含 ASP.NET Core 10 与 .NET 10。自包含包使用各自发布目录内的运行时。
- systemd 为共享数据创建 `/var/lib/tongyan-vpn`，权限为 0700。服务进程的文件创建掩码为 0077。对已有安装，换版前应备份整个受控数据目录，保留 SQLite 数据库、证书及其保护文件。
- 数据面单元在每次启动时准备专用持久化 TUN，新实例默认名称为 `tongyanvpn0`。设备缺失时创建，将其交给 `tongyan-vpn` 并启用链路。已有专用 TUN 按现有配置使用。Daemon 在向导前以服务账号检查能否附加 TUN。需要以隧道网关地址提供服务时，部署方按网络规划配置 TUN 地址。
- 管理 HTTPS 默认监听所有 IPv4 接口（`0.0.0.0:8443`）。首次向导默认使用服务器回环入口，支持 SSH 本地转发。管理面可独立管理账号，在线会话查询依赖 Daemon。

如需从一台固定工作站直接打开首次向导，在安装前将以下设置写入 `tongyan-vpn-api.service` 的 systemd drop-in，将示例地址换成服务器看到的工作站来源 IPv4 地址。

```ini
[Service]
Environment="Vpn__SetupAllowedAddress=192.0.2.20"
```

安装脚本会加载此配置。已安装的实例可运行 `systemctl daemon-reload` 并重启管理服务使设置生效。启用后，只有该工作站可以使用首次向导，服务器回环和 SSH 转发访问向导均返回 HTTP 403。使用该工作站打开 `https://<服务器实际管理IPv4>:8443/`，核对证书指纹后完成向导。后续使用管理员账号登录。[首次访问、监听参数与证书指纹核对](../../backend/README.md#进程入口与参数)

## 专用 TUN 名称

管理台可在「系统设置 → 隧道网络」改名由本项目创建和标记的持久化 TUN。确认保存时，数据面经本机受限套接字对同一 `ifindex` 执行改名，完成后将名称保存至 root 管理的 `/var/lib/tongyan-vpn-tun/name`。主机重启或服务再次启动时沿用该名称。此文件属于目标主机的网络部署状态，备份及恢复系统设置时应按目标主机的接口配置核对。

内核支持在链路启用时原地改名时，保持链路启用。旧内核需要短暂下线时，允许内核重建直连路由和自动 IPv6 链路本地地址。发现其他路由或 IPv6 地址时，保留原链路并报告失败。路由策略、NAT 和防火墙中按名称匹配的规则由原维护者同步。改名之前先确认新名称以及相关规则的切换时机。

由部署方预置的设备可在 `tongyan-vpn-daemon.service` 的 systemd drop-in 设置 `Environment=TONGYAN_VPN_TUN_PROVISION=external`。显式 `TONGYAN_VPN_TUN` 指定的名称优先于已保存名称。外部预置或显式名称由部署方管理，管理台显示实际名称。

旧实例升级时，若尚无保存的名称且检测到旧实例数据以及归专用账号所有的持久化 `vpn0`，启动流程会保留它。依赖外部管理的旧设备可在首次重启前用 drop-in 指定现有名称。确认旧 `vpn0` 的归属及按名规则已迁移后，部署方可显式配置 `Environment=TONGYAN_VPN_TUN_ADOPT_LEGACY=1`，并让数据面在下一次启动时为该设备登记项目归属，以启用后台改名。

## 可选的 IPv4 出口托管

首次安装脚本默认写入[托管配置](10-tongyan-vpn-managed.conf)。普通换版使用已有模式。部署管理员按网络规划配置到目标网络的路由和宿主 `FORWARD` 放行策略。

在获准环境中，已有手工实例可为 `tongyan-vpn-daemon.service` 添加以下 systemd drop-in 来切换到托管模式。重启数据面会断开现有隧道，请安排维护窗口。

```ini
[Service]
Environment=TONGYAN_VPN_NETWORK_MODE=managed
AmbientCapabilities=CAP_NET_ADMIN
```

托管实例每次启动先检查 `net.ipv4.ip_forward`。值为 `0` 时，启动脚本设置为 `1` 并回读验证，系统日志记录原值和结果。检查失败时数据面启动失败，可用 `journalctl -u tongyan-vpn-daemon` 查询原因。该值由宿主共享，切换时应核对宿主上依赖的 IPv4 网络参数。

重新加载 systemd 配置并启动数据面后，在管理台系统设置核对模式、TUN、处理状态及最近一次成功时间。Daemon 启动后以及每轮 5 秒对账时，为启用组的地址池同步指向本项目 TUN 的回程路由，并为组内授权 IPv4 目标配置 masquerade。地址池修改后，仍在线的旧租约使用原地址，托管保留其 `/32` 回程直到会话结束。Linux 根据现有路由为每条新连接选择出口和转换后的地址。全量组授权 `0.0.0.0/0`，拆分组按可访问网段转换。内核已有的 NAT 映射按连接跟踪生命周期释放，复测时应发起新的连接。

需由部署方管理转发或保留 VPN 客户端源地址时，可在排序晚于首装默认配置的 `90-tongyan-vpn-manual.conf` 中使用手工模式。新安装可在运行安装脚本前预置此配置。已有托管实例按下文先停止数据面并核对资源已释放，再启用手工配置。

```ini
[Service]
Environment=TONGYAN_VPN_NETWORK_MODE=manual
AmbientCapabilities=
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

一台服务器可以同时通过不同网卡访问公网和内网，系统路由变更后，新连接自动使用新的路径。升级前若设置了 `TONGYAN_VPN_EGRESS`，此版本会忽略旧值。已有的上游路由、firewalld 规则及第三方 NAT 仍由其原管理员维护。状态显示已应用后，仍需分别验证真实客户端的公网 HTTPS、组内 DNS 和有回程的内网目标。

Daemon 在专用 IPv4 nftables 表 `tongyan_vpn` 保存 NAT 规则，在项目数据目录保存仅对当前内核启动、网络命名空间和 TUN 有效的路由归属记录。可复用的现有 TUN 直连路由保持原归属。遇到同名外部 nft 表、冲突路由或归属文件损坏时，在管理台查看原因码及最近成功信息。保留现场记录并先核对归属，再处理冲突。

正常停用时先停止仍处于托管模式的数据面，确认本项目的回程路由和 NAT 已释放，再恢复 `manual` 或原来的单元配置。宿主共享的 IPv4 转发设置在服务停机后保留。如需回退宿主参数，先按启动日志中的原值核对其他服务的转发依赖。异常退出后需要离线回收时，停止数据面，保留原数据目录与 TUN 名，以具备同等网络能力和数据目录权限的服务身份执行 `Tongyan.Vpn.Daemon --release-managed-network`。命令与运行中的 Daemon 互斥，结果进入审计。原有直连路由与其他服务的规则继续由原维护者管理。

## CSTP 下行队列对照

Daemon 启动时读取 `TONGYAN_VPN_SEND_QUEUE_FRAMES`。默认每会话允许 32 个 DATA 帧排队，可选 32、64、128、256。单个会话保留独立的 TLS 写者。要在受控测试主机启用 128 帧，可在该服务的 systemd drop-in 写入以下设置，然后重载单元并重启 Daemon。重启将中断现有隧道，客户端重连后可在会话诊断的 `dataQueueCapacity` 核对生效值。

```ini
[Service]
Environment=TONGYAN_VPN_SEND_QUEUE_FRAMES=128
```

同条件复测时同时采集 DATA 入队尝试、拒收、排队驻留 p99、下载和上传。恢复对照时将同一设置改回 32 并重启 Daemon。[诊断接口](../../docs/api/README.md)

单会话下行实验另用启动参数 `TONGYAN_VPN_SINGLE_QUEUE_WAIT_US`。默认 `0` 表示队列满时立即拒收。设为 `1000` 后，TUN 读者向唯一在线会话投递 DATA 遇满时可短暂等待可用位置。每个 20 毫秒窗口分配 1 毫秒等待预算，每包最多使用剩余预算，实际唤回可能受操作系统调度延迟影响。多个会话在线时跳过等待，继续为其他会话转发。启动日志中的 `single queue wait` 显示微秒数。复测记录首次遇满、救回、最终拒收及累计等待时间。[诊断字段](../../docs/api/README.md)

同一会话交替对照时，可显式启用 `TONGYAN_VPN_SINGLE_QUEUE_WAIT_LIVE=1`。服务在启动及每五秒维护时从 `/run/tongyan-vpn-perf/single-queue-wait-us` 读取 `0` 或 `1000`，覆盖启动时的等待值。部署管理员维护目录及文件，服务账号只需读取权限。更新文件后以日志 `Single queue wait trial: Off.` 或 `On.` 确认生效再开始测量。文件缺失、不可读或无效时关闭等待并记录 `Unavailable`。普通安装不启用动态读取。

当启动容量为 128，且已启用上述动态对照时，维护循环也读取同目录的 `send-queue-frames`。目录及普通文件均须由 root 所有，组和其他用户只有只读权限或无权限。写入 `256` 后，唯一在线会话可以接收最多 256 个待发 DATA 帧；写入 `128` 或文件缺失、无效时恢复 128。第二条会话上线时两条均使用 128，重新只剩一条时按当前档位执行。切换后核对 IPC 的 `dataQueueCapacity`。缩容后积压按原顺序排空，期间保留两个控制帧位置。两档共用同一进程发送缓冲预算。

### 限时 DTLS 1.2 对照

此选项仅用于受控测试机。管理员指定唯一允许的 IPv4 来源（Daemon 环境变量 `TONGYAN_VPN_DTLS_TRIAL_SOURCE`），并在管理员拥有、服务账号只读的 `/run/tongyan-vpn-perf/dtls-trial-until` 写入未来不超过一小时的 Unix 秒截止时间。普通安装不设置这两项。只有匹配的已认证会话提供支持的 DTLS 1.2 套件时，Daemon 才临时绑定与 VPN TCP 相同端口的 UDP 套接字。截止或将文件写为 `0` 会关闭试验通道；服务不会自行调整防火墙。系统需有 OpenSSL 3.2 或以上的 3.x ABI。通过会话的 `dtlsTrial` 双向数据字节和客户端统计核对实际传输。[试验决策](../../docs/adr/ADR-0004-限时DTLS12传输对照.md)

在已启用的试验窗口内，可通过同目录的 `dtls-receive-mode` 对照接收实现。目录与文件由 root 所有且禁止组和其他用户写入，档位文件使用普通文件。写入单个数字，可带末尾换行。

| 档位 | UDP 接收缓冲 | 数据报处理 |
| --- | --- | --- |
| 0（默认） | 沿用系统默认值 | 逐报读取、顺序解密转发 |
| 1 | 申请 229,376 字节，核对内核读回值 | 同档 0 |
| 2 | 同档 1 | 认证后启用独立读者，最多 32 个待处理或正在处理的密文槽 |

启动试验先写 0，待 Cisco 实际走 DTLS 后依次升至 1、2。已有会话约每两秒检查升档，档 2 在数据报处理边界接手，达到 `dtlsTrial.receive.mode=2`、`queuedReaderActive=true` 且 UDP DATA 增长后再取样。活动会话只向上切档。要从头重比，先把档位写回 0，再建立新会话。停止整个试验仍通过 `dtls-trial-until` 置零；下次试验前检查两个文件。[字段含义](../../docs/api/README.md)

同目录的 `dtls-hotpath-mode` 独立控制下行套接字发送及入站转发。文件须为 root 所有、禁止组或其他用户写的普通文件，缺失或非法时取 0。写 0 使用原路径，写 1 启用锁外逐报发送及有界入站转发，写 2 在档 1 的基础上将最多四个已就绪的独立 DTLS 报一并提交到 Linux 套接字。三个档位可在同一会话内往返切换。保持接收档位固定，等待 IPC 的 `dtlsTrial.hotPathMode` 匹配，并核实双向 DTLS DATA 及 UDP 套接字后开始测量。档 2 另以 `dtlsTrial.batchSend.nativeSubmittedPackets` 的增量核实实际组发。结束时将热路径、接收档位和截止时间均恢复到 0，核验已解除临时监听及限源规则。

### 对照 TUN 读取和 TLS 1.2 写入

Daemon 支持以下两个独立的进程启动参数。修改既有服务的 drop-in 后执行 `systemctl daemon-reload` 并重启 `tongyan-vpn-daemon`。启动日志中的 `TUN read batch` 与 `TLS batch` 可用于核对实际设置。

| 环境变量 | 默认 | 测试设置与适用条件 |
| --- | ---: | --- |
| `TONGYAN_VPN_TUN_READ_BATCH` | 1 | 可选 1、16、32。设为 32 时收到可读通知后最多连续读取 32 个 IP 包，读空即重新等待；孤立包会降低下一次探测的频率。 |
| `TONGYAN_VPN_TLS_BATCH_FRAMES` | 1 | 可选 1、8。设为 8 时，TLS 1.2 隧道有积压便将最多 8 个已加密的完整记录一起提交。每帧独立加密，遇控制帧或队列见底立即提交，预算不足回退逐帧提交。TLS 1.3 使用逐帧发送。 |

单项回退可将对应值设为 `1`，另一个参数以及 DATA 队列容量都可独立保留。

### 同一条 TLS 隧道上的写者诊断与 TCP_NODELAY 对照

在受控测试机上，Daemon 以 `TONGYAN_VPN_SINGLE_QUEUE_WAIT_LIVE=1`、`TONGYAN_VPN_SEND_QUEUE_FRAMES=128`、`TONGYAN_VPN_TLS_BATCH_FRAMES=8` 启动后，每五秒读取 `/run/tongyan-vpn-perf/tls-writer-mode`。目录和档位文件均须 root 所有，组和其他用户不可写，档位文件须为服务可读的普通文件。写入单个数字，可带末尾换行。缺失、不可读、内容无效或权限不合要求时，按档 0 处理。仅在唯一在线的已认证会话使用可观测的 TLS 1.2 密文批写套接字且未启用 DTLS 试验通道时生效。

| 档位 | 当前会话的外层 TCP 套接字 | 诊断 |
| --- | --- | --- |
| 0（默认） | 恢复开始试验时读到的 `TCP_NODELAY` | 停止采样 |
| 1 | 使用开始试验时读到的 `TCP_NODELAY` | 启用写者与队列采样 |
| 2 | 设置 `TCP_NODELAY=1` | 与档 1 相同 |

切档后从 `journalctl -u tongyan-vpn-daemon -o cat` 核对 `TLS writer sample ` 后的 JSON。读回的 `mode` 是已应用档位，`originalNoDelay` 是原值，`noDelay` 是本次采样时的实际值。仅当档 1 和档 2 的实际值不同时，这两档才构成套接字选项对照。第二条会话上线会中止采样并恢复原值。结束时写回 0，在日志确认 `TLS writer trial inactive.`，并检查试验前后的套接字选项。

样本用 `atUnixMs` 与负载窗口对齐。连续 1↔2 换档沿用同一组累计计数，停用后重新启用从零开始。只选同一次启用、同档且两端都落在负载窗口内的样本取差。JSON 的 `timings` 内字段区分大小写。

- `FullWakePending`、`FullSslWrite`、`FullSocketSubmit`、`FullOther` 按每段拥塞首次拒收时的写者阶段计数。队列重新有 DATA 空位后才能开始下一段。`FullByTunPacket` 按首次拒收时的 TUN 批内包序号计数（0 表示未知），`TunBatchSizes` 按涉及该会话的实际 TUN 批长计数。
- `WakeToDequeue` 测发出唤醒通知到写者首次出队，`FullToDequeue` 测首次拒收到下一次出队。`SslWrite` 是每帧 `SslStream.WriteAsync` 的总经过时间，可能包含底层 `WireDirect` 或 `WireDuringBatch` 提交。`WireBatchEnd` 是批次结束时单独向底层流提交的经过时间。底层写完成只代表本机调用返回，确认客户端收到数据还需结合外层 TCP 遥测。
- 对各项耗时，用 `TotalUs` 的增量除以 `Count` 的增量计算窗口均值，用 `Buckets` 的增量与 `LatencyBoundsUs` 估计分位数上界。末桶表示超过最大边界，`MaxUs` 是本次启用以来的最大值。应同时报告有效载荷吞吐、拒收、重传和带载延迟。

诊断的 `FullAttemptsByStage` 顺序为其他、已唤醒待出队、SSL 写入、底层套接字提交。每个来自 TUN 的包首次尝试入队遇满时均计一次；启用了短等待时，后续重试可能成功。`FillToFull` 统计 DATA 深度从向上经过容量的 75% 到首次因 DATA 到顶被拒之间的时间，仅计完整窗口。取相同窗口的累计差分，分别用 `CompletedFillEnqueued` 和 `CompletedFillDequeued` 除以累计秒数，即得本轮这些时段的平均入队和出队帧率。开始跨过水位的一帧不计入分子。`BatchSendCall` 是批末底层写调用返回操作句柄所用时间（同步抛错的调用没有句柄）；`BatchSendPending` 只统计当时尚未完成的写从返回到恢复的时间，包含调度。

### 单会话 TUN 读取背压对照

测试机沿用上述现场开关、128 帧启动容量和 8 条 TLS 密文记录批写。在受控目录 `/run/tongyan-vpn-perf` 内用 root 所有、组及其他用户不可写的普通文件 `tun-read-backpressure` 选档。显式写 `0` 采样基线，写 `1` 请求暂停读取。文件缺失、内容无效或权限检查失败会关闭试验。维护循环每 5 秒检查一次。日志中 `TUN read pressure sample ` 后的 `mode` 为请求值，`state.Applied` 为实际生效值。

开启档只对唯一在线、符合条件的 TLS 1.2 会话生效。DATA 队列到 112 帧时，读者短暂停止从 TUN 取下一包；队列排到 96 帧或更低时可恢复。一次名义等待上限为 1 ms，操作系统调度可令实际恢复更晚。两种队满等待、256 帧扩容和 TLS 写者诊断不能同时作用。第二条会话上线或关闭档位会唤醒等待读者。比较两档时观察实际等待、排空、超时、取消以及预算跳过的累计计数差，并同步检查 TUN 和 qdisc 的丢包、TCP 重传和带载延迟。

### 同一条 TLS 隧道对照 8 与 16 条密文记录

沿用写者诊断的测试机启动条件。在同一个受控目录使用普通文件 `tls-batch-frames`，写入 `8` 或 `16`。维护循环每 5 秒读取一次。文件缺失、内容非法或权限不合格时使用 8；明确选档时可在日志 `TLS batch trial sample ` 中核对 `requestedFrames` 和 `appliedFrames`。仅一条符合条件的 TLS 1.2 会话在线且写者探针关闭时，下一批可以采用 16。当前批次会按开始时的上限完成。第二条会话上线时随即恢复后续批次的 8 条上限。

16 档在现有进程预算内为单批申请 32 KiB 密文缓冲。额度不足时，先尝试 16 KiB 的 8 条批次，再退回直接发送。两档都只取已经就绪的帧。队列排空或遇到控制帧时立即结束本批。日志的 `transportWrites` 和 `committedBytes` 是当前连接上成功完成的底层流写次数与密文字节累计值。用同一会话内相邻读数的差值计算每次写入的平均字节数。

### 单会话相邻 TLS 批次复用密文缓冲

在上述受控试验目录中设置 `tls-batch-reuse` 为 `0` 或 `1`。文件缺失、无效或第二条会话上线时，使用逐批归还。开启后，仅当上一满批已提交、同档位、预算有余量、且队首已有可接续的 DATA 时，允许下一批继续使用这块缓冲。一份租约最多跨两批。每批仍按原时机提交，每帧独立加密。在 `TLS batch trial sample` 核对 `appliedReuse` 及实际续用的累计次数 `reusedBatchLeases`。配对比较时同时记录上传、客户实收字节和带载延迟。

### 单会话 TLS 加密与有序发送流水线

**此项已废弃，运行时启用入口已撤回。** 隔离压力档吞吐配对中位仅提高 4.95%，CPU 成本增加 27.3%，用户已明确放弃本方案。本次源码中的 Daemon 不再读取受控目录下的 `tls-pipeline` 文件；创建或修改该文件不会启用流水线。候选未部署到受控测试机，本次撤回未操作测试主机。

历史实验采用唯一 TLS 加密者与有序后台发送者，最多一批发送、一批准备；两档共用 136 个唯一 DATA 总额度和相同内存预算，控制帧及 TLS 告警保持顺序。实验类和隔离用例暂保留，用于追溯验证，不能据此将该路径视为可启用的部署功能。

完整正确性检查、40 窗性能数据和放弃依据由维护者在内部记录中维护。

## 在已授权主机安装

将独立版本目录解包并配置 `current` 后，在目标 Linux 主机执行首次安装。脚本检查制品和 systemd 单元，创建或复用专用账号，启动两个应用服务和本机改名套接字。同一版本可重复运行。

```bash
sudo bash /opt/tongyan-vpn/current/systemd/install.sh
```

打开管理 HTTPS 入口完成首次向导。Daemon 读到初始配置后启动 VPN 监听与本机 IPC。登录管理台，在系统设置核对实际监听端口，再打开「在线会话」确认实时查询可用。向导完成前 `systemctl` 显示的 `active` 表示进程已启动，此时 Daemon 可处于等待配置状态。客户端互通需按[兼容性验收矩阵](../../docs/spec/AnyConnect兼容性验收矩阵.md)验证。

### 已有实例换版

备份受控数据目录与服务配置，保留上一版目录。确认旧版实际 TUN 名称以及外部网络依赖。将 `current` 指向完整解包的新版本后，由安装脚本同步两个应用单元、TUN 改名套接字和其服务模板。脚本先启动套接字，再重启应用服务。重启数据面会断开现有 VPN 会话。

```bash
sudo bash /opt/tongyan-vpn/current/systemd/install.sh --upgrade
```

若旧 `20-require-project-tun.conf` 的唯一设置是要求 `/sys/class/net/vpn0/tun_flags` 已存在，脚本会停用这项启动条件。新版数据面在启动阶段自行准备并检查 TUN。其他自定义附加配置继续由部署方维护。换版后在系统设置核对实际监听端口，并打开「在线会话」验证实际 IPC。

回滚前核实数据库版本兼容性及实际 TUN 名称。目标版本仅从环境变量选择接口时，先在其数据面 drop-in 指定当前名称，再切换 `current`、恢复相应单元并重启服务。

[部署说明](../README.md)
