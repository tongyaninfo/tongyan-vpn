# 后端测试

本目录按被测层划分四个测试项目，合成报文、内存传输和测试数据库可在本地验证。

| 项目 | 覆盖范围 |
| --- | --- |
| `Tongyan.Vpn.Protocol.Tests` | CSTP 帧编解码、未知类型、长度上限、认证报文、XML 配置、DPD、畸形输入 |
| `Tongyan.Vpn.Session.Tests` | 会话状态机、非法转换、地址池分配与回收、策略求值 |
| `Tongyan.Vpn.Api.Tests` | 管理 API 合同、`ApiResult<T>`、状态码、版本冲突、审计写入、IPC 不可用 |
| `Tongyan.Vpn.Integration.Tests` | 内存传输和测试设备上的数据面行为；真实 TLS 客户端与 TUN 转发留待隔离主机验收 |

## 样本管理

- 协议样本与抓包摘要放受控目录，保留来源、客户端版本、日期与脱敏说明。
- 原始抓包、测试私钥与真实账号不进入仓库。
- 测试账号、地址与证书使用合成数据；测试 CA 只在隔离环境使用。
- 集成测试通过环境变量或受控配置指向隔离主机，仓库内不保存真实地址与凭据。

## 本地测试

```bash
dotnet test backend/Tongyan.Vpn.slnx
```

各客户端的现场验收结果单独登记在[兼容性矩阵](../../docs/spec/AnyConnect兼容性验收矩阵.md)。

## 本机客户端登录验证

从仓库根目录运行下面的命令。它仅监听本机回环地址的临时高端口，每次使用独立的测试数据库、自签名证书和测试账号。

```bash
dotnet run --project backend/tests/Tongyan.Vpn.LocalClientCheck
```

1. 在终端为合成账号 `client-check` 设置一次临时密码。将终端显示的完整 `https://localhost:端口` 填入本机 Cisco Secure Client。
2. 客户端如展示证书详情，可与终端给出的 SHA-256 指纹核对。若工作站策略要求受信任证书，连接可能在显示用户组前停止。
3. 确认能列出 `local-1` 和 `local-2`，切换用户组，再用合成账号和刚设置的密码登录。终端输出「登录通过，已选择 …」即完成认证验证。随后测试组的空访问清单会拒绝 CONNECT，客户端可能显示无法建立 VPN 连接。
4. 按 Ctrl+C 结束，进程也会在 20 分钟后退出。完整隧道和流量转发需在获准的 Linux 主机上使用专用 TUN 单独验收。

## Linux 内核中的出口托管回归

从仓库根目录为隔离 Linux 主机的架构发布 `Tongyan.Vpn.LocalClientCheck`，在该主机运行 `bash scripts/check-managed-network.sh /绝对路径/Tongyan.Vpn.LocalClientCheck`。需要获准创建私有网络和挂载命名空间、访问 `/dev/net/tun`，并有 `ip`、`nft`、`sysctl`、`unshare` 和 `nsenter`。脚本在匿名网络命名空间内执行实际启动脚本，确认托管模式会开启 IPv4 转发、保留已设的 `net.ipv4.conf.all.rp_filter` 且可重复运行，手工模式和未配置模式保留原转发值。之后设置合成 TUN、两条独立出口链路和一个没有客户端回程路由的对端，所有数据包留在本机。

对端按收到报文的接口和转换后的 IPv4 源地址核对默认路由、策略路由和路由切换后的新连接。用例还核对同一全量组的两个地址、拆分组的允许与范围外目标、旧租约的窄授权、新进程重复应用、丢失整张 NAT 表后的恢复、路由冲突后的回滚，以及停用后保留原有路由和外部 nft 表。使用隔离 SQLite 保存新组和改池后，另核验后台自动应用、新池与旧在线租约的连通性，以及旧租约结束后收回其回程路由。测试使用真实 IPv4/ICMP 和内核 conntrack。Cisco、OpenConnect、DNS 以及实际公网 HTTPS 按兼容性矩阵分别验收。
