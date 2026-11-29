# 接口合同

本目录维护管理 API 与前端合同的约定。管理 API 通过 HTTPS 提供管理面能力；数据面动作（会话、强制下线、地址池、监听状态）只能通过本机 IPC 由 `Tongyan.Vpn.Daemon` 执行，`Tongyan.Vpn.Api` 不直接操作 TUN、路由或宿主网络。

首版合同见 [DTO](../../backend/src/Tongyan.Vpn.Shared/Models/AdminContracts.cs) 与[管理端路由](../../backend/src/Tongyan.Vpn.Api/VpnApplication.cs)。下表路径均相对于 `/api/admin/v1`。写操作通常使用 JSON，安装包上传使用多段表单。已登录的写请求使用 `X-CSRF-Token`，其值随登录或当前管理员信息返回。

| 已实现路径 | 操作 |
| --- | --- |
| `GET /setup/status`、`POST /setup` | 初始状态含实际 `managementPort`。首次配置可指定该字段，省略时沿用实际端口。服务绑定新端口后完成初始化，成功返回实际 `managementPort`。占用返回 `409 MANAGEMENT_PORT_IN_USE`，其他绑定失败返回 `503 MANAGEMENT_PORT_BIND_FAILED`。证书和私钥使用 PEM。默认仅允许回环入口，指定 `Vpn__SetupAllowedAddress` 后仅接受指定工作站直连实际管理 IPv4，回环访问返回 403。 |
| `POST /auth/login`、`GET /auth/me`、`POST /auth/logout` | 管理员登录、安全 Cookie 与注销。 |
| `GET/POST /users`、`PUT/DELETE /users/{id}` | 用户、角色、组成员关系、组内互访、跨组访问、VPN 多端登录与口令管理。列表支持 `page / pageSize / search`，可按用户名或邮箱的部分文本搜索。重置口令须确认并填写原因。 |
| `GET/POST /groups`、`PUT/DELETE /groups/{id}` | 组内互访、欢迎字幕、IPv4 地址池、DNS、隧道模式、可访问网段、排除路由和会话超时。 |
| `GET/POST /static-ips`、`DELETE /static-ips/{userId}/{groupId}?revision=…` | 分页查询、新增或修改、解除成员的静态 IP 绑定。 |
| `GET /static-ips/users`、`GET /static-ips/groups` | 搜索用户或用户组，可分别按 `groupId` 或 `userId` 限定候选成员关系。 |
| `POST /static-ips/import`、`GET /static-ips/export` | 以 UTF-8 CSV 原子导入或按当前筛选导出。 |
| `GET /sessions`、`POST /sessions/{id}/disconnect` | 通过 Daemon 查询或下线。实时查询失败返回 HTTP 503 和 `TUNNEL_UNAVAILABLE`，`data.reason` 为 `IPC_NOT_FOUND`（未检测到本机接口）或 `IPC_UNAVAILABLE`（接口未能应答）。正常查询且无人在线时返回 HTTP 200 和 `total: 0`。 |
| `GET /overview/client-map` | 读取在线会话地图的实时带宽快照。 |
| `GET/PUT /settings/ip-location` | 管理员读取或保存通研 IP 适配器设置，保存携带当前修订号。 |
| `POST /ip-location/resolve`、`GET /ip-location/server` | 批量查询 IP 归属地和读取地图上的服务端落点。 |
| `GET /session-history/accounts`、`GET /session-history` | 分页查询匹配的账号或会话。按稳定的 `userId` 汇集连接，按 `id` 区分同账号的每个会话。 |
| `GET /session-history/{id}/resources` | 以会话 ID 定位，支持 `targetIp / from / to / page / pageSize`。返回 `session` 和分页的 `resources`，每个目标含 `targetIp / firstSeenUtc / lastSeenUtc / packets / bytes`。 |
| `GET /session-history/collection-status` | 采集器待写批次、写失败次数、容量丢弃包数、断开时未确认完成写入的会话数及最后写入成功时间，字段为 `pendingBatches / writeFailures / droppedPackets / finalFlushFailures / lastSuccessUtc`。数据面不可用时返回 503，持久化历史接口可独立查询。 |
| `GET/PUT /settings/session-retention` | 读取或保存 `days / revision`。缩短期限须提交 `confirmed: true`。允许 1–3650 天，成功后唤醒清理任务，过期修订返回 409。 |
| `GET/POST /settings/backups`、`POST /settings/backups/import?format=sqlite` | 管理员列出、创建或上传配置备份。格式取 `json` 或 `sqlite`。创建请求示例为 `{"format":"sqlite"}`，上传请求正文为原始文件内容，最大 64 MiB。 |
| `GET /settings/backups/{id}/download`、`GET /settings/backups/{id}/preview` | 下载完整文件或预检将恢复的配置，预检结果含文件摘要、目标配置修订、用户与组数量、缺失的本地安装包。 |
| `POST /settings/backups/{id}/restore`、`DELETE /settings/backups/{id}?sha256=...` | 恢复须提交最近预检的 `sha256 / targetRevision` 和 `confirmed: true`，冲突返回 409。删除须提供文件摘要。 |
| `GET/PUT /settings/backups/schedule` | 读取或修改自动备份的格式、周期、时间和保留天数。写入携带计划修订。 |
| `GET /audit` | 分页查询管理员操作记录。 |
| `GET /security/events`、`GET /security/blacklist` | 分页查询异常访问与已保存的有效封禁，支持精确 IP 筛选。 |
| `GET/PUT /security/rule`、`GET /security/status` | 读取或更新自动封禁规则、查询数据面确认版本与采集状态。 |
| `POST /security/blacklist/{id}/release` | 按封禁 ID 解封，请求包含 `confirmed: true`。 |
| `GET /security/login-failures` | 分页查询后台和 VPN 登录失败，支持用户名、来源 IP、入口及时间筛选。 |
| `GET/PUT /security/login-rule` | 读取或保存账号及来源 IP 的失败次数阈值，写入携带当前修订号。 |
| `GET/PUT /notifications/settings` | 管理员读取和保存邮件服务器、收件人、主题前缀及通知规则。写入携带 `revision`，冲突返回 409。授权码只写，读取只返回 `hasAuthorizationCode`。 |
| `POST /notifications/test` | 提交已保存设置的 `revision` 及列表中的一个 `recipient`，用测试模板发送并生成独立记录。 |
| `GET /notifications/messages`、`GET /notifications/messages/{id}` | 分页返回逐收件人投递记录。详情提供事件上下文、保存的 HTML 与纯文本正文、尝试次数和脱敏错误。 |
| `GET /traffic/live` | 返回数据面最近 300 秒的全站采样。指定 `userIds` 则按逗号分隔的用户 ID（最多 100 个）批量返回每个用户最近 60 秒。可选 `after` 为排他时间游标。数据面离线返回 HTTP 503。 |
| `GET /traffic/history` | `from` 含起点、`to` 不含终点，均需显式时区并按 UTC 10 秒对齐，最长 90 天。省略 `userId` 查询全站，指定则查询单个用户。历史查询直接读取 SQLite。 |
| `GET/PUT /settings` | 查询服务地址、配置及管理 HTTPS 当前使用的叶证书信息，按修订号更新服务标题和 VPN 端口。 |
| `GET/PUT /settings/password-policy` | 查询或保存密码复杂度策略。保存携带当前 `revision`。 |
| `GET/PUT /settings/client-downloads` | 管理员查询或整表保存客户端下载配置。请求和响应数据含 `revision` 与有序列表 `items`。保存须提供当前修订号，过期返回 HTTP 409。 |
| `GET/PUT /settings/syslog` | 独立配置 `enabled / protocol / host / port / ignoreSslErrors / revision`。协议值为 `udp/tcp/tls/relp`，响应另含报头主机名 `hostname`。修订冲突返回 409。 |
| `GET /settings/syslog/status` | 读取状态、上次传输阶段、当前目标待发和暂停数量、最近错误、连续失败、重试与分级丢弃数。 |
| `POST /settings/syslog/test` | 请求体仅含已保存目标的 `revision`。完成时返回事件编号、UTC 时间和阶段 `local-datagram / local-write / relp-ack`。目标未启用返回 409，过于频繁返回 429。开始发送后发生故障返回 503，仍提供事件编号与已知阶段，未确认时为 `unconfirmed`。 |
| `POST /settings/syslog/ui` | 已登录管理台只提交固定的 `pageCode / errorCode`。后端定级，相同诊断限流。 |
| `GET /settings/vpn-listener` | 返回 `managementPort`、`configuredPort`、`listeningPort`、`revision` 及状态。端口一致为 `active`，端口不一致为 `pending`，无法确认时为 `unavailable` 且实际端口为 `null`。 |
| `GET/PUT /settings/management-listener` | 查询管理 HTTPS 的 `configuredPort`、`listeningPort`、`revision`。修改提交 `port / revision / confirmed`，可选 `1–65535`，须避开 VPN 和 MCP 明文端口。可用性校验通过后保存，重启管理服务后生效。 |
| `GET /settings/managed-network` | 管理员只读，经 IPC `network.status` 获取运行中 Daemon 的 IPv4 出口托管状态。返回 `mode / state / tun / egress / reason / pools / natRules / lastAppliedAt`。模式为 `manual` 或 `managed`。此版本由系统路由按目标选出网卡，兼容字段 `egress` 返回 `null`。状态为 `manual / pending / applied / failed`，失败时给出原因码。数量为最近成功核对的回程前缀数与源地址策略数，包含仍在线的旧租约例外。时间为 UTC；尚未成功时为 `null`。IPC 不可用或旧 Daemon 无此合同返回 HTTP 503。 |
| `GET/PUT /settings/tun-name` | 查询实际 TUN 接口，或确认后应用新名称。返回 `name / interfaceIndex / editable / revision`。详见下文。 |
| `POST /settings/vpn-listener/apply` | 提交已保存设置的 `revision`。管理员确认应用时 Daemon 按该修订重绑，成功时返回实听端口。修订过期或端口占用返回 409，IPC 不可用或绑定失败返回 503，调用方可再查询实际状态。 |
| `PUT /settings/certificate` | 已登录管理员提交 `certificatePem`（叶证书在前，可含中间证书）、`privateKeyPem`（对应的 `.key` 文件内容）、`revision` 和 `confirmed: true`。返回新证书信息、新修订号和从叶证书 SAN 确定的 `hostname`。旧客户端额外提交的 `hostname` 与 `reason` 会被忽略。 |

修改 TUN 名称时提交 `name / interfaceIndex / expectedName / confirmed / revision`。`interfaceIndex`、`expectedName` 和 `revision` 分别取查询结果的 `interfaceIndex`、`name` 和 `revision`，`confirmed` 为 `true`。名称为 1–15 位 ASCII 字符，以字母或数字开头，可包含下划线和连字符。现有接口可以使用保留名称 `vpn0`，修改时请另选新名称。成功响应由 Daemon 回读确认接口名称和索引后返回。输入无效返回 400。名称占用、状态变化、禁止编辑、当前路由无法安全切换或其他变更进行中返回 409。Daemon 不可用、应用失败或恢复失败返回 503，可重新查询实际名称。操作进入管理审计。

客户端下载条目使用 `os / architecture / fileName / url / enabled / local`。系统支持 `windows / macos / android / linux`，架构支持 `x86 / arm64 / any`。清单可保存 0 至 12 项，包含已停用的版本。同一系统与架构可保留多个停用版本，最多启用一个。提交的清单中若有两个同组合的启用项，接口返回 HTTP 400。`fileName` 仅接受单个文件名，最长 255 个字符。省略 `local` 或设为 `false` 时，`url` 必须是最长 2048 个字符的完整 HTTPS 地址，不能嵌入登录凭据。公开首页和新生成的账号通知仅展示已启用的条目。iOS 搜索指引由系统提供，清空列表后仍会展示。[客户端下载合同](../../backend/src/Tongyan.Vpn.Shared/Models/ClientDownloads.cs)

上传时向同一 PUT 接口提交 `multipart/form-data`，依次提供 `settings`（整份清单的 JSON 文本）和 `file`（一个非空文件，最大 256 MiB）。本次上传的条目使用 `local: true`、原始文件名和空字符串 `url`。本地文件名按 UTF-8 最长 255 字节，同一清单中须唯一。仅编辑启用状态或移除条目时，继续使用 JSON。成功后返回完整清单，本地项的 `url` 由系统生成。文件过大返回 413，已有两个上传占用名额时返回 429，修订冲突返回 409。

在 **VPN 接入端口** 匿名请求 `GET /sharefile/<编码后的文件名>` 可下载启用的本地文件。`HEAD` 只返回文件头。文件名区分大小写，停用或移除后再次请求返回 404。

成功的 GET 和 HEAD 响应均携带独立的 `Content-Disposition: attachment` 响应头。客户端优先读取 `filename*`，按 UTF-8 百分号编码还原上传时的完整文件名。仅识别 `filename` 的客户端可使用同一响应头中的 ASCII 备用名。例如下载 `通研.msi` 时，响应头为 `Content-Disposition: attachment; filename="download.msi"; filename*=UTF-8''%E9%80%9A%E7%A0%94.msi`。[RFC 6266 §4.3](https://www.rfc-editor.org/rfc/rfc6266.html#section-4.3) · [RFC 8187 §3.2.1](https://www.rfc-editor.org/rfc/rfc8187.html#section-3.2.1)

查询、保存设置和更换证书成功时，响应的 `data.certificateInfo` 包含以下字段。若无法解析当前证书的公开信息，则返回 `null`，页面仍可显示原有指纹并更换证书。顶层 `data.certificateFingerprint` 保留原有格式。

| 字段 | 含义 |
| --- | --- |
| `subject`、`issuer` | 持有者和颁发者各包含 `commonName`（CN）、`organization`（O）和 `organizationalUnit`（OU）三个字符串数组。同一属性可有多个值，证书未包含的属性返回空数组。 |
| `notBefore`、`notAfter` | 叶证书有效期的起止时间，以 ISO 8601 UTC 时间传输。 |
| `certificateSha256` | 对完整叶证书的 DER 编码计算 SHA-256，返回 64 位小写十六进制字符串。 |
| `publicKeySha256` | 对叶证书中公钥的 SubjectPublicKeyInfo DER 编码计算 SHA-256，格式同上。 |

更新用户、组及设置提交当前 `revision`。删除用户或组时使用查询参数 `revision`。组成员关系与后台角色独立，管理员身份本身不授予 VPN 网段权限。下方「规划接口分组」和「关键接口草案」保留一期目标。 

会话审计支持 `userId / username / groupName / sourceIp / targetIp / from / to / page / pageSize`。时间边界使用带时区的 ISO 8601，以分钟为查询单位，包含起点、排除终点。来源 IP 为服务端看到的连接对端。目标 IP 来自通过策略校验并成功写入 TUN 或进入目标客户端发送队列的上行 IPv4 数据包。组与账号使用建立隧道时的快照。资源数量与明细均针对当前保留和筛选范围。详情按会话 ID 归属，即使来源 IP 重复或租约地址之后被复用，也可独立查询。

会话的 `auditState` 可为 `uncollected`（旧数据无采集依据，`targetCount` 为空）、`collecting`（还在采集）、`complete`（已完成采集）或 `partial`（存在缺口）。`gapFromUtc / gapToUtc` 给出缺口的可能影响时段。数据库不可用时已成功转发但未完成持久化的包，可能不在结果中。

用户响应中的 `lastVpnLoginIp` 和 `lastVpnLoginUtc` 记录该账号最近一次成功 VPN 认证的来源 IP、UTC 时间。旧记录无依据时为 `null`，管理员登录和认证失败不会覆盖它们。

创建或编辑用户可提交单个 `email`。旧客户端编辑时省略该字段会保留原地址，显式传入 `null` 或空串会清空。可选的 `sendEmail` 是本次操作标志，管理台每次打开表单默认勾选，旧调用方省略时不发送。创建或有实际变更时向保存后的邮箱入队一封。组顺序或单纯修订号变化不触发。只有管理员确认重置密码才会在变更清单中标记密码重置。写入响应提供 `emailNotificationQueued` 和 `emailNotificationStatus`，后者分别为 `queued`、`skipped`、`no-email`、`unconfigured` 或 `unchanged`。投递结果见发送记录。

当 API 无法临时保管本次新密码时，用户仍可保存，状态为 `password-unavailable`。收件人正文中包含本次创建或重置的密码，记录详情只返回脱敏快照。用户编辑的 `groupIds` 是该账号的完整组 ID 数组，一个账号可以拥有多个组。只有启用且已绑定的组名会进入用户接入邮件。

系统设置响应提供 `clientHost`。更新 `/settings` 时省略可保留此值，传空字符串可清除。接受具体域名、IPv4 或 IPv6，公网映射端口可写作 `vpn.example.com:14443`、`192.0.2.1:14443` 或 `[2001:db8::1]:14443`。裸 IPv6 表示仅主机，端口范围为 1–65535。显式端口用于管理台的接入地址、本地安装包下载链接和新生成的账号通知邮件。省略端口沿用 `vpnPort`。`vpnPort` 始终表示本地 VPN 监听端口。证书服务主机保留在原有 `hostname` 字段中，证书轮换保留单独设置的接入主机和公网端口。

用户响应中的 `allowMultiLogin` 是账号级布尔值。创建账号时省略则为 `true`，更新时省略会保留已保存的值。设为 `false` 后，只要该账号在任一组还有活动 VPN 租约，就会拒绝下一条隧道。单独更改此字段保留已有 VPN 连接和管理后台登录。设回 `true` 后，后续连接可直接使用多端模式。

用户组已取消会话数量配置。新版响应省略 `maxGroupSessions` 和 `maxSessions`，创建和更新组时可直接省略这两个字段。服务端接受并忽略旧客户端发送的同名字段。组表中的历史值不参与接入判断。

实时在线列表 `GET /sessions` 使用 `page / pageSize`，响应中的 `total` 表示所有组的在线会话总数，每页最多 100 条。

管理员可在测速期间读取 `GET /api/admin/v1/sessions?page=1&pageSize=50`，按 `data.items[].id` 找到同一条在线连接。每行的 `sendDiagnostics` 随这次连接累计，关闭后可在最近断开的摘要中查询。旧数据面返回的该字段可为空。

| 字段 | 含义 |
| --- | --- |
| `queueDepth`、`queuePeak` | 当前等待发送的 CSTP 帧总数、连接期间的最高值。包括 DATA 和控制帧。正在写入 TLS 的帧已出队。 |
| `dataQueueCapacity`、`dataQueueDepth`、`dataQueuePeak` | 本连接接受新 DATA 时使用的容量、当前待发 DATA 帧数及其历史峰值，单位为帧。热切缩容后已有 DATA 按序排空，期间深度可以高于新容量。峰值按整条连接累计。 |
| `processBufferBytes`、`processBufferLimitBytes` | 取快照时整个 Daemon 已占用的发送缓冲预算及其上限，单位为字节，包含队列、在途、会话保留的空闲槽及正在使用的 TLS 密文批缓冲。多个会话行指向同一份进程预算，不能跨行求和。 |
| `queueFullCount` | DATA 和控制帧因本会话队列已满而被拒绝的累计次数。 |
| `dataEnqueueAttempts`、`controlEnqueueAttempts` | 分类型累计成功入队、会话队满拒收和进程缓冲预算拒收。DATA 还包括首次到达队满后开始等待、复核时因关闭或策略变化取消的帧。首次入队前拦下的超 MTU、关闭或未授权帧不参与统计。 |
| `dataQueueFullCount`、`controlQueueFullCount` | 按 DATA 和控制帧分别累计因会话容量不足最终拒收的次数，二者合计为 `queueFullCount`。等待后成功入队的 DATA 只计一次成功。 |
| `dataBudgetRejectedCount`、`controlBudgetRejectedCount` | 按帧类型分别累计因进程发送缓冲预算不足而拒收的次数。 |
| `tunQueueFirstFullCount` | TUN 下行 DATA 首次尝试入队即遇满的包数，包括未启用等待或不满足等待条件时遇满的包。每包至多计一次。 |
| `tunQueueWaitCount`、`tunQueueWaitTotalMs` | 实际完成的有界等待次数及其总墙钟时间（毫秒）。可用两次快照的时间差除以次数差，得到区间内每次等待的平均耗时。 |
| `tunQueueWaitRecoveredCount`、`tunQueueWaitTimeoutCount` | 等待后最终成功入队的包数，以及等待达到时限的包数。达到时限会结束睡眠并做一次无等待入队，如果此时已有空位，同一包会计入两项。最终队满拒收另见 `dataQueueFullCount`。 |
| `tunQueueWaitAbortedCount` | 已开始等待，随后因关闭、授权或路由等状态变化取消投递的包数。每包计一次 DATA 尝试，队满拒收和内存预算拒收分别保留原有口径。 |
| `tunQueueWaitBudgetSkippedCount` | 符合单会话等待条件但已用尽读者等待时间预算而直接跳过等待的包数。进程内存预算拒收另见 `dataBudgetRejectedCount`。 |
| `dataQueueResidenceP99Ms`、`dataQueueResidenceSamples` | 从 DATA 入队到交给 TLS 写者的排队毫秒数及累计有效样本数。每连续 64 个成功入队的 DATA 帧随机抽取一个，抽中且实际出队才进入统计。P99 返回覆盖至少 99% 样本的耗时上界，按固定直方图估算，最长分桶边界为 4096 ms，尾桶使用已观测最大值。无有效样本时 P99 为 `null`，样本数为 0。 |
| `tlsWriteCount` | 已结束的 CSTP 帧写入调用数，包含成功、异常及取消。 |
| `tlsWriteAverageMs`、`tlsWriteMaxMs` | CSTP 帧 TLS 写入的平均及最长耗时，单位毫秒，含异步等待。使用 TLS 密文合并时，每批最终提交耗时只计一次，归到该批最后一帧；分母仍为帧写入次数。尚无已结束的写入时两项为 `null`。客户端收到数据的时间需在客户端测量。 |

在数据面 IPC 的 `sessions` 记录中，限时 DTLS 试验会话另带可空的 `dtlsTrial`。其中 `state` 是 UDP 握手、活动或回退状态，`receivedPackets/receivedBytes` 按通过记录认证、交给策略转发的入站 DATA 计数，`sentPackets/sentBytes` 按成功提交至 UDP 的出站 DATA 计数。握手、DPD、KEEPALIVE 均不计为业务字节。 `sendPressureEvents/sendPressureDrops` 分别累计套接字初遇临时发送压力和有界重试后的 DATA 丢包；`lastSocketError/lastErrorDatagramBytes` 仅保留最近一次发送错误的 .NET SocketError 数值及密文长度。会话总量仍按原有口径汇总。

新数据面另提供 `dtlsTrial.receive`。以下计数累计到会话结束。在同一条会话上换档时用各测量窗的增量比较。

| 字段 | 口径 |
| --- | --- |
| `mode / requestedBufferBytes / effectiveBufferBytes` | 当前生效档位 0、1 或 2，套接字申请字节数、系统读回字节数。默认档申请为 0，读回为 0 表示读取失败。 |
| `queuedReaderActive / queuePeakSlots / queueFullDrops` | 独立读者已启动且 DTLS 正承载业务，槽占用的会话峰值，已从内核取出、最终因 32 个槽全满而丢弃的数据报。 |
| `invalidDatagrams` | 接收长度为空或大于缓冲允许的 2048 字节。 |
| `sampledDatagrams / gateWaitTotalUs / nativeTotalUs / forwardTotalUs` | 每 256 个进入处理的密文报采样一次。后三项分别累计等待 SSL 锁、向 BIO 提交密文与读取明文、经策略转发至 TUN 或其他会话的微秒数。在报文长度和流量方向相当的窗口，以时间增量除以样本数增量。 |
| `repostSamples / repostTotalUs` | 每 256 次已连接套接字接收完成取一次时间戳，到下一次投递接收时累加空档微秒数，不含等待对端来包的时间。 |

`dtlsTrial.hotPathMode` 为本次会话已生效的可逆开关。A（0）使用原路径，B（1）将单报发送移至 SSL 锁外，C（2）在 B 上启用最多四个就绪 DATA 的 Linux 组发。比较时取同一会话相同接收档位上的计数差。`negotiatedMtu` 报告服务端为当前会话采用的内层 MTU，`mssClampedSynPackets` 累计已认证入站 SYN 或 SYN-ACK 中确实下调 MSS 的包数。部署较早的版本可省略这些诊断字段。

| 分项 | 窗口平均值的计算方法 |
| --- | --- |
| `dtlsTrial.send` | 分别以锁等待、锁占用、加密写与 BIO 取报的累计微秒差除以 `sampledDataCalls` 差。每 256 个下行 DATA 尝试取一个样本，控制帧没有独立样本。 |
| 套接字发送与等待可写 | `socketSendInsideTotalUs / socketSendOutsideTotalUs` 分开报告在 SSL 锁内、锁外的发送耗时，`socketPollInsideTotalUs / socketPollOutsideTotalUs` 同理。每次系统调用的均值分别使用 `sampledSendCalls / sampledPollCalls` 作分母，分母为零表示没有观测到调用。 |
| `receive.forwardBreakdown` | 注册表锁等待、TUN 写、资源审计和流量计量均有各自的次数和总微秒数。用各自的计数差作为分母。被策略拒绝、转给本地对等会话或写设备失败的包所经历的步骤不同。 |
| `receive.forwardQueue` | 记录明文槽容量、峰值、遇满等待数、因取消或代次过期而跳过的包数。入队与排队驻留累计时间分别除以 `sampledAdmissions`、`sampledDequeues` 的区间增量。实际转发耗时包含在 `forwardTotalUs`，不含入队及驻留。 |
| `dtlsTrial.batchPreparation` | C 档以整批 DATA 为单位抽样。用持锁、加密、取密文的区间微秒数各除以该对象的 `sampledDataCalls` 增量，得到每个抽样批的平均值。`dtlsTrial.send` 单独报告逐包路径。 |
| `dtlsTrial.batchSend` | `pairs / triples / fours` 为分别按 2、3、4 报进入发送器的次数。`nativeCalls / nativeSubmittedPackets / partialCalls` 为原生调用、确认提交报数、仅确认部分前缀的调用次数。`singleAttempts / unsupportedCalls` 分别是组发路径内逐包处理的报数、内核或平台不支持组发的调用次数。 |
| 原生批量提交耗时 | `sampledNativeTotalUs` 的区间增量除以 `sampledNativeCalls` 或 `sampledNativeSubmittedPackets` 的增量，分别得到每次调用或每个成功提交报摊得的微秒数。前者包含未提交任何报的调用。`nativeCallsInsideSsl / sampledNativeInsideTotalUs` 单列遇控制报次序屏障而在 SSL 锁内提交的原生调用数和抽样耗时。分母为零时该均值无数据。 |

需要单独看测速时段时，在起止两次快照中分别以写入次数乘以平均毫秒数得到累计写入时间（零次按 0 计）。用累计时间的差除以次数的差即可得到区间平均值。次数相同表示区间内没有完成写入。最长耗时和队列峰值覆盖整条连接。

对同一连接取两次快照，区间 DATA 拒收率为 `(ΔdataQueueFullCount + ΔdataBudgetRejectedCount) / ΔdataEnqueueAttempts`。分母为零表示区间没有 DATA 入队尝试。排队 P99 覆盖本次连接已出队的抽样 DATA，两个 P99 的差没有区间百分位含义。滚动升级期间，旧数据面缺少的新指标可能省略或为 `null`。

同源管理入口的 SignalR Hub 路径为 `/api/admin/v1/realtime`。浏览器复用当前登录的 HttpOnly 管理会话 Cookie，协商 POST 携带已有的 `X-CSRF-Token`。连接与传输请求均校验来源和管理员会话，服务端在推送前复核会话有效期、账号启用状态及管理员角色。

服务端事件 `refresh` 接受一个主题数组参数，可包含 `overview`、`sessions`、`traffic`、`sessionAudit`。收到通知后，页面按当前分页、账号和筛选条件从对应管理 API 读取数据。首次连接和重连成功时也会补读当前视图。Hub 仅发送主题名，业务数据继续使用原管理接口的响应合同。[SignalR 客户端文档](https://learn.microsoft.com/en-us/aspnet/core/signalr/javascript-client?view=aspnetcore-10.0)

实时响应含 `latest / server / users`，`latest` 是最近已结束的采样秒起点，尚未采样时为 `null`。`server` 为全站曲线，`users` 按用户 ID 返回曲线。每点包含 `at / rxBytes / txBytes`。入站按从客户端收取并成功写入 TUN 或目标客户端发送队列的内层 IP 字节计，出站按成功发给客户端的内层 IP 字节计。控制帧和 TLS 封装开销不计入业务流量。可选 `persistence` 提供待写片段数、累计写失败数、累计丢弃片段数及上次写入成功的 UTC 时间。

地图响应含 `sampledAt / items`。每项包含 `id / name / sourceIp / userId / groupName / address / startedAt / uploadBitsPerSecond / downloadBitsPerSecond`。`id` 是会话 ID，`sourceIp` 为实际连接来源，`address` 为 VPN 分配地址。上行取服务端收到的业务字节增量，下行取服务端发往客户端的业务字节增量。两项均换算为 bit/s。无速率样本返回 `null`，实测空闲返回 `0`。首页收到 `sessions` 实时通知或重连成功后读取快照。采集不可用返回 HTTP 503。成功采集且无人在线时，`items` 为空数组。

历史响应含 `from / to / stepSeconds / rxBytes / txBytes / points`。区间总量由已入库的原始字节求和，同一用户多会话合并。`rxBytesExact / txBytesExact` 为相同总量的十进制字符串，供浏览器精确显示和相加。查询最多返回 600 个图点，缺少记录的时段补零。页面按各图点在查询区间内的实际时长计算平均带宽，包含补零时段。每点的 `coveredSeconds` 表示有全站历史记录的秒数，筛选用户时仍按全站计算。全站离线且没有待结算流量、采集停机或记录过期都可能导致零覆盖。

管理员可用 `GET /api/admin/v1/sessions/recent-send-diagnostics` 复盘已断开会话。`data.items` 按最近结束顺序返回，每项仅含 `sessionId`、`endedAt`、`bytesReceived`、`bytesSent` 和 `sendDiagnostics`。Daemon 在内存中最多保留最近 15 分钟的 64 条，重启后重新累计。查询正常但没有记录时返回空数组。旧版或不可用的 Daemon 返回 503。

用户、用户组均支持布尔字段 `allowIntraGroupAccess`，用户另有 `allowCrossGroupAccess`。创建时省略字段取 `true`，编辑时省略字段保留原值。SQLite v10 将存量记录的三项权限设为开启。按两条在线连接所选组的 ID 判定，同组须组和双方账号都允许组内互访，跨组须双方账号都允许跨组访问。拒绝对两个方向同时成立。

新建或更新用户组时，`fullTunnel: false` 使用 `allowedNetworks` 指定普通资源的可访问网段，并按互访设置补充 VPN 地址池路由。拆分组可保存空清单，随后会被拒绝建立隧道。`fullTunnel: true` 使用默认路由，服务端固定保存并返回 `allowedNetworks: ["0.0.0.0/0"]`，同时提交的旧 `routes` 或自定义清单不会缩小这个范围。两种隧道均在服务端校验实际租约的互访权限。`excludedRoutes` 指定客户端走本地网络的例外。

两个字段的数组元素都可包含多项，用英文逗号、中文逗号或换行分隔。服务端将每项换算成恰好覆盖指定地址的 IPv4 CIDR，保存和查询均返回 CIDR 数组。

| 输入示例 | 生效范围 |
| --- | --- |
| `192.0.2.0/24` 或 `192.0.2.0` | 整个 `192.0.2.0/24`。需要单独指定末段为零的地址时写 `192.0.2.0/32`。 |
| `192.0.2.7` | 仅 `192.0.2.7/32`。 |
| `192.0.2.1-192.0.2.20，192.0.2.30` | 从 `.1` 到 `.20`，另加 `.30`。范围端点按字面地址处理，也可跨网段。 |

每份清单的输入总长最多 8192 字符。`allowedNetworks` 的输入项和转换后 CIDR 数量分别最多为 128，`excludedRoutes` 分别最多为 64。地址格式错误、范围倒置或超过上限时，整个写入请求返回 HTTP 400。

读取旧拆分组或保存同时带有 `routes` 和 `allowedNetworks` 的拆分组时，服务端取两组网段的地址范围交集。例如原路由为 `192.0.2.0/24`，允许访问 `192.0.2.10/32`，合并结果为 `192.0.2.10/32`。旧全量组在下次保存前沿用原允许网段；以全量模式保存后，新连接使用全部 IPv4。为了兼容旧版管理台，响应也在 `routes` 中返回同一份清单。

用户组的 `welcomeBanner` 是可选的多行纯文本，最多 496 个 Unicode 码点。创建时省略则默认为空。更新时省略会保留当前值，显式发送 `null`、空字符串或纯空白会清空字幕。读取时空字幕返回 `""`。保存时统一换行为 LF，非法 XML 字符或超长文本返回 HTTP 400。成员登录 VPN 时，服务端仅在该组选定且认证成功后下发非空字幕。

## 通研 IP 适配器

设置字段为 `enabled / protocol / host / port / database / timeoutSeconds / revision`。默认关闭，查询源预填 HTTPS、`ip.tongyaninfo.com`、443、`CZ88`，超时为 2 秒。可选查询库为 `CZ88`、`ip2location`、`ip2region`、`dbip`、`ipinfo` 和 `geolite2`。保存成功后使旧配置的解析缓存失效，过期修订返回 HTTP 409。

批量查询请求形如 `{"ips":["127.0.0.1"]}`，每批 1 至 100 项。响应为 `enabled / items`。适配器在本地分类私有或保留地址，将公网地址交由配置的查询源解析。首次查询可返回 `pending`，已有结果由缓存提供。坐标使用所选查询库返回的同一对经纬度。

服务端落点响应含 `status / latitude / longitude / label / source / updatedAtUtc / stale`。`status` 为 `ready`、`pending`、`disabled` 或 `unavailable`。`source` 表示手动坐标 `coordinates`、指定公网 IP `publicIp`、VPN 公开接入主机 `publicHost` 或管理 API 的公网出口 `egress`。[落点配置](../../deploy/README.md#运行总览地图)

## 静态 IP 配置

静态 IPv4 绑定到一项用户组成员关系。列表支持 `groupId`、`search`（用户名或当前完整 IP 的部分文本）、`page` 和 `pageSize`。保存提交 `userId / groupId / address / revision`。新增时修订号为 0，修改和解除绑定须提交列表返回的修订号。地址必须是完整的点分十进制 IPv4，位于组地址池可分配范围，且未被其他成员预留。网络地址、第一个主机地址（网关）和广播地址均不可用。

SQLite v11 按地址相对组网络起点的偏移保存绑定。改变组地址池会同时改变每条绑定的有效地址。保存组地址池时可直接填写 `203.0.113.0`，系统按 `203.0.113.0/24` 保存。其他掩码请填写完整 CIDR。缩小网段时，只要有一个主机偏移落在新池可分配范围外，整次组修改就会失败。已建立的隧道保留实际租约和历史记录。用户退出某组会解除该组内的绑定。

CSV 固定三列 `username,group,ip`，分别为账号名、组名和完整 IPv4。上传正文使用 UTF-8，支持带 BOM 的文件，每个文件最多 4 MiB、10000 条。带逗号或双引号的名称使用 CSV 引号转义。导出时，可能被表格软件当作公式的名称会加单引号，回导时自动还原。导入按账号名和组名匹配已有成员关系，创建或更新绑定。错误消息标出出错行，整批回滚。导出接受与列表相同的组和关键词筛选，最多 10000 条。保存、解除绑定、导入和导出均写入管理员审计。

## 安全管理

「异常访问」和「黑名单」使用管理员登录和现有 CSRF 校验。列表支持 `ip / page / pageSize`，按事件或封禁时间倒序排列，同一时间用 ID 维持固定顺序。`ip` 接受完整 IPv4 或 IPv6，IPv4 映射地址按 IPv4 匹配。分页默认第 1 页、每页 50 条，每页允许 1–100 条。

异常事件返回 `id / occurredAt / sourceIp / entry / reasonCode / requestTarget / countsForBan`。来源和请求目标可为空。可用的请求目标原样入库与展示，包含服务器实际收到的查询串和片段。普通浏览器不会把 URL 片段发给服务端。请求头、Cookie 和正文均不属于该字段。原因码见[公共合同](../../backend/src/Tongyan.Vpn.Shared/Models/SecurityReasons.cs)。封禁返回 `id / sourceIp / bannedAt / triggerCount / triggerEventId`。

公网 VPN 的合法入口包括客户端下载首页及其资源、已启用的安装包、VPN 认证和 CSTP 建连。非法方法或路径、未发布安装包、畸形 HTTP 或认证 XML、无效认证输入或凭据、无效票据及非法 CSTP MTU 可参与计数。TLS 或 DTLS 握手失败、等待超时、组和接入策略拒绝、限速等事件供诊断。来源按 VPN 套接字对端确定。公网 Daemon 没有配置可信代理头链，HTTP 转发头不会改变来源。通过共享 NAT 或转发器接入时，封禁作用于该可见地址的全部新请求和连接。VPN 监听沿用现有的 IPv4 套接字，精确查询和地址规范化支持 IPv6。管理 HTTPS 与 MCP 继续走各自的入口策略。

规则包含 `windowSeconds / threshold / revision`，默认 120 秒内第 5 次达到阈值。允许窗口 1–3600 秒、次数 1–1000，保存携带当前修订号。规则变更后的新异常使用生效后的规则，窗口内已计入的持久化记录可以参与新异常的判定。冻结在旧规则或旧解封世代中的事件可保留为历史，不能单独触发新封禁。解封成功返回 `banGeneration`，已解除或已失效的封禁 ID 返回 409。规则修改、自动封禁、管理员解封均进入可靠操作审计。

`GET /security/status` 提供 `savedRuleRevision / savedBanGeneration`，以及数据面报告的 `appliedRuleRevision / appliedBanGeneration`。各自版本相同时可确认生效。`available: false` 表示尚无可用的 IPC 回报，应用版本及实时指标为 `null`。`queueDepth / writeFailures / droppedEvents / lastSuccessAt` 反映当前进程的排队及写入状态。队列最多容纳 1024 条待确认事件，满时舍弃新事件并累计丢弃数。后台每批最多 32 条，失败后沿用原 ID 最多重试两次，耗尽重试后记为写入未确认。程序继续用上一次成功加载的封禁快照拦截。历史查询与规则保存使用 SQLite，数据面离线时仍可按已保存状态使用。

封禁默认持续到管理员解除，已建立 VPN 隧道继续运行。异常记录和已解除封禁保留 30 天。活跃封禁和它的触发证据继续保留，证据中的请求目标到期清空且不在过期历史中显示。状态随主库恢复，系统设置的跨实例配置快照保留目标实例自己的安全规则、异常记录和封禁。

SQLite v14 新增安全管理表和索引。升级时沿用主库独占迁移事务，并在变更前保存、校验原库快照。管理面和数据面应使用同一版本，v13 程序无法直接打开 v14 库。

### 异常登录

`GET /security/login-failures` 仅供已登录的管理员查询。支持 `username / ip / entry / from / to / page / pageSize`，结果按发生时间和 ID 倒序排列。用户名支持最多 64 个字符的字面子串，英文字母不区分大小写。`ip` 按完整 IPv4 或 IPv6 地址精确匹配，IPv4 映射地址按 IPv4 匹配。`entry` 可取 `admin`（后台）或 `vpn`。`from` 包含起点，`to` 排除终点，均使用显式带时区的 ISO 8601 时间，两者同时提交时起点须早于终点。默认第 1 页、每页 50 条，每页允许 1–100 条。

记录包含 `id / occurredAt / entry / username / sourceIp / reasonCode / accountLockedUntil / sourceLockedUntil`。原因 `invalid_credentials` 表示凭据验证失败，`access_denied` 表示凭据已验证但账号或接入权限不可用，`login_denied` 用于升级前的普通登录失败审计。发生时间与锁定截止时间均为 UTC。两个截止字段仅在该条事件触发对应锁定时有值。新记录取服务器看到的连接对端 IP，保存提交的用户名并以 `U+FFFD` 替换控制字符和 Unicode 格式字符。历史记录沿用原审计中的账号，未知账号与没有依据的 IP 留空。系统只记录必要字段，口令和认证请求正文不进入记录。畸形请求与已被限速的请求沿用聚合诊断。

`GET/PUT /security/login-rule` 读取或保存 `accountThreshold / sourceThreshold / revision`。账号阈值默认 8 次，来源 IP 阈值默认 40 次，分别可设 1–1000。两个入口的对应账号及来源共用各自的失败次数。从首次失败起计 15 分钟，达到任一阈值后，相关账号或来源的后续登录在窗口结束前被拒绝。已建立的连接继续运行。成功登录清除账号失败次数，来源次数继续按原窗口计时。公网 VPN 的异常访问黑名单独立运行，可能先拒绝同一来源的连接。

写请求携带 `X-CSRF-Token` 和当前 `revision`。过期修订返回 HTTP 409。实际规则变更与 `security.login_rule.update` 审计同事务提交，原值保存沿用当前修订。规则更新后，未过期的次数在下一次实际认证失败时按新阈值判断，已触发的锁仍到原时间解除。

SQLite v17 增加登录失败明细与规则配置。升级前按现有迁移流程备份并校验主库，升级后已生效的锁保留原截止时间。管理面和数据面需同步更新。失败明细随主库操作审计保留，默认 180 天，由 `Vpn__AuditRetentionDays` 控制。恢复可跨实例迁移的设置备份时，目标实例继续使用自己的登录规则和审计记录。

## 密码策略

管理员在「系统设置 → 密码策略」设置 `minimumLength / requireUppercase / requireLowercase / requireDigit / requireSymbol`。`minimumLength` 接受 1–128 的整数，按 Unicode 码点计数。输入值按原样保存。例如保存 7 后，满足所选字符要求的 7 位密码可用，6 位密码会被拒绝。大写字母、小写字母、数字及特殊字符按 Unicode 类别判定，标点与符号可满足特殊字符要求，空白不计为特殊字符。输入容量沿用登录接口的 128 个 UTF-16 代码单元上限。默认最小长度为 9，四项字符要求均关闭。

策略保存与操作审计同事务提交，保存提交当前 `revision`。过期版本返回 409 `STATE_CONFLICT`。管理台和 MCP 创建账号或为现有账号提交新密码时，均由后端校验最新策略。不符合策略返回 400 `PASSWORD_POLICY_VIOLATION`。已有密码保持可用，编辑其他资料时可省略密码字段。首次初始化继续使用默认长度规则，配置恢复保留目标实例的密码策略。

SQLite v15 新增独立密码策略表，v16 放宽最小长度的存储范围。升级保留已保存的策略值、版本和账号密码散列。

## 设置备份与恢复

SQLite 和 JSON 使用同一份配置清单，扩展名分别为 `.sqlite3` 和 `.json`。清单包括系统标题、VPN 端口与客户端接入主机、账号及口令哈希、组与策略、成员关系及静态 IP 绑定、客户端下载配置、SMTP 设置与明文授权码、Syslog 配置、会话审计留存和自动备份计划。账号继续使用原口令。恢复旧版备份时，未配置静态 IP 的成员使用动态分配。

HTTPS 证书、私钥、证书指纹及证书保护文件均排除在备份范围外。目标实例保留自己的 HTTPS 身份、会话与流量历史、操作审计和已有备份列表。源实例上传的客户端安装包可在目标机器重新上传，缺失的文件在预检时列出，对应下载项在恢复时停用。

管理员确认恢复时，系统先备份目标当前设置，再用事务应用导入配置。旧管理会话失效，在线 VPN 隧道在授权复核后需重新连接。VPN 端口发生变化时管理面请求数据面应用，若监听仍待切换，可在常规设置中查看状态并重试。普通邮件设置接口继续仅返回授权码是否已配置。旧版 SMTP 密文在启动时用原保护文件转换为明文，无须修改表结构。若旧保护文件丢失，可在通知设置重新填写授权码。

自动备份依上海时间执行，支持单次、每日、每周和每月。保留天数为 0 表示无限期。到期清理只针对自动创建的文件。恢复前快照与手工创建或上传的备份由管理员管理。

## 通用约定

- 管理 API 统一前缀 `/api/admin/v1`。
- 业务接口返回 `ApiResult<T>`：`success / code / message / data`，并保留真实 HTTP 状态码。
- 错误不泄露堆栈、连接串、密钥、证书私钥、内部地址或宿主命令。
- 分页使用 `page`、`pageSize`、`total`；排序与筛选字段走白名单校验。
- 时间存储 UTC，传输使用带时区的 ISO 8601，界面按 Asia/Shanghai 展示。
- 长整型 ID 使用十进制字符串；ID 由服务端统一生成。
- 危险写操作需要认证、二次确认和可靠审计。
- 策略、地址池与配置更新携带版本或修订号，冲突返回 409。
- 管理员会话使用安全 Cookie，写操作带 CSRF 校验。
- 客户端接入信息（地址、账号、证书等）按权限返回，响应体不包含私钥。

## 状态和错误

| HTTP | 使用场景 |
| --- | --- |
| 200 | 查询或更新成功 |
| 201 | 创建成功 |
| 202 | 已受理但未完成（如异步下线、CRL 刷新） |
| 400 | 参数或业务校验失败 |
| 401 | 未认证或会话过期 |
| 403 | 无权限、CSRF 失败或作用范围不匹配 |
| 404 | 不存在或不可见 |
| 409 | 版本冲突或状态冲突 |
| 429 | 限速或认证锁定 |
| 500 | 脱敏系统错误 |
| 503 | SQLite、审计、Daemon 或外接认证不可用 |

规划错误码前缀：`AUTH_*`、`CERT_*`、`POOL_*`、`POLICY_*`、`SESSION_*`、`TUNNEL_*`、`RADIUS_*`、`LDAP_*`、`STORAGE_*`、`SYSTEM_*`。

## 规划接口分组

| 分组 | 内容 |
| --- | --- |
| 管理员与登录 | 登录、退出、当前管理员、口令修改、首次初始化 |
| 服务状态 | Daemon 状态、监听、TLS 证书、IP 地址、通道统计、地址池使用率 |
| 在线会话 | 会话列表、详情、流量、传输通道、强制下线（单个/按账号/按组） |
| 会话历史 | 按时间、账号、组、来源查询；断线原因；导出 |
| 用户与组 | 账号增删改查、启停、口令重置、TOTP 重置、组与策略绑定 |
| 设备与证书 | 设备列表、客户端证书签发/吊销、CRL 状态与刷新、证书到期 |
| 地址池 | 地址池 CRUD、租约查询、回收、冲突检测 |
| 策略 | 隧道模式、路由、DNS、MTU、超时、限速与版本回滚 |
| 认证来源 | RADIUS/LDAP 配置、连通性测试、启停 |
| 审计 | 操作审计查询与脱敏导出 |
| 日志与存储 | 运行日志、留存策略、数据库大小、备份与恢复 |
| 系统设置 | 监听地址与端口、Syslog、邮件通知、管理员账号 |

## 关键接口草案

以下只描述语义，字段在实现时按 `Shared` 中的 DTO 落定。

| 方法 | 路径 | 语义 |
| --- | --- | --- |
| POST | `/api/admin/v1/auth/login` | 管理员登录，返回会话 Cookie |
| POST | `/api/admin/v1/auth/logout` | 退出并吊销会话 |
| GET | `/api/admin/v1/system/status` | Daemon 状态、监听、证书、通道与地址池摘要 |
| GET | `/api/admin/v1/sessions` | 在线会话分页查询，支持账号、组、来源、通道筛选 |
| GET | `/api/admin/v1/sessions/{id}` | 会话详情：地址、流量、DPD、通道切换记录 |
| POST | `/api/admin/v1/sessions/{id}/disconnect` | 强制下线，需原因与二次确认；返回受理结果 |
| GET | `/api/admin/v1/session-history` | 历史会话查询与导出 |
| GET/POST | `/api/admin/v1/users` | 账号查询与创建 |
| POST | `/api/admin/v1/users/{id}/reset-password` | 重置口令，吊销在线会话 |
| POST | `/api/admin/v1/users/{id}/reset-totp` | 重置 TOTP 绑定 |
| GET/POST | `/api/admin/v1/groups` | 组与策略绑定 |
| GET/POST | `/api/admin/v1/certificates` | 客户端证书列表与签发 |
| POST | `/api/admin/v1/certificates/{id}/revoke` | 吊销证书，按策略让会话下线 |
| POST | `/api/admin/v1/certificates/crl/refresh` | 刷新 CRL，返回异步受理结果 |
| GET/POST | `/api/admin/v1/address-pools` | 地址池查询与创建 |
| GET | `/api/admin/v1/address-pools/{id}/leases` | 租约查询与回收 |
| GET/POST | `/api/admin/v1/policies` | 策略查询、创建与版本回滚 |
| GET/PUT | `/api/admin/v1/auth-sources` | RADIUS/LDAP 配置与测试 |
| GET | `/api/admin/v1/audit` | 可靠审计查询 |
| GET | `/api/admin/v1/logs`、`/api/admin/v1/logs/export` | 运行日志查询与导出 |
| GET/POST | `/api/admin/v1/settings/backups` | 已实现配置备份查询与创建，导入、预检、恢复和计划见[设置备份与恢复](#设置备份与恢复) |
| GET/PUT | `/api/admin/v1/settings` | 系统设置查询与更新 |

## 数据面 IPC 合同

`Api` 与 `Daemon` 通过本机 Unix Domain Socket 通信，使用类型化请求，不接受任意命令：

| 请求 | 语义 |
| --- | --- |
| `GetStatus` | 监听、证书、通道、会话数、地址池摘要 |
| `ListSessions` / `GetSession` | 在线会话查询 |
| `DisconnectSession` | 按会话标识强制下线，携带原因与操作者 |
| `ReloadPolicy` | 按版本号重新加载策略，返回生效结果 |
| `RefreshCrl` | 触发 CRL 刷新 |
| `DrainAddressPool` | 回收指定租约 |

首版落地的命令为 `sessions` 和 `disconnect`，套接字与消息见 [IPC 合同](../../backend/src/Tongyan.Vpn.Shared/Models/TunnelIpc.cs)。IPC 请求必须带请求 ID 与超时；Daemon 不可用时 Api 返回 503，不伪造空列表或「操作成功」。

TUN 名称通过 `tun.name.status` 查询，通过 `tun.name.apply` 提交带操作者和确认信息的变更。管理 API 允许变更调用最多等待 60 秒。

地图使用 `sessions.map` 读取轻量计数。每页最多 100 条，后续页用上一页的末条会话 ID 续读。API 校验同一轮分页的实例 ID、成员版本和总数，发现会话增减时从首条重读。仍未读齐则报告采集不可用。

## 契约链

后端 DTO 是唯一合同来源；前端类型随接口变更同步维护。建立代码生成后不手改生成文件；尚未建立时不在文档中虚构生成命令。合同变更需在同一变更中更新：DTO、接口、前端类型、本文档。

## MCP 与外部集成

管理台入口为「平台管理 → 系统管理 → MCP服务」。下列管理路径相对于 `/api/admin/v1/mcp`，使用现有管理员 Cookie，写请求附 CSRF token。MCP 协议入口独立使用 `/mcp` 与 Bearer API Key。服务默认关闭。[业务权限与实例规则](../spec/MCP服务与调用审计方案.md)

| 管理接口 | 功能 |
| --- | --- |
| `GET /settings`、`PUT /settings` | 读取实例标题和稳定 ID、服务状态、HTTP 端口及清理状态。保存提交 `enabled / retentionDays / revision`；缩短期限另带 `confirmed: true`。默认 30 天，可设 1–3650 天。 |
| `GET /tools` | 返回实际注册的工具、中文名称、业务分组、读写分类及输入 JSON Schema。 |
| `GET /keys`、`POST /keys` | 分页查询或签发。创建字段为 `name / mode / scopes / expiresUtc`，模式为 `read` 或 `readwrite`，空到期时间代表永久有效。响应中的 `secret` 仅在签发时交付。 |
| `POST /keys/{id}/connection-instruction` | 传入修订号获取当前实例身份并记录操作。浏览器按自身 origin 拼出完整接入地址，接入指令包含该 Key 专用的客户端环境变量名。 |
| `POST /keys/{id}/revoke`、`DELETE /keys/{id}?revision=…` | 吊销须带 `revision`，吊销后方可删除。Key 删除后历史调用仍保存当时的名称和标识。 |
| `GET /calls`、`GET /calls/{id}` | 按 `page / pageSize / keyId / tool / sourceIp / success / from / to` 查询。详情读取会留下管理员审计。原始头部以多值 JSON 保存；正文保留收到的文本，无效 UTF-8 使用 `base64:` 前缀编码。 |

外部 Agent 使用 Streamable HTTP，将 `Authorization: Bearer <API_KEY>` 放入请求头。接入后读取 `server/discover` 或旧版 `initialize` 返回的服务器标题和 ID。对用户说清操作对象后，给每个业务调用传入安装时记录的 `expectedInstanceId`。身份查询工具可省略该值。写操作另传 `operationId`（UUID），同一 Key 在审计留存期内重试同一编号时返回原调用编号。危险操作仍须满足相应工具的确认、原因、修订或预览摘要要求。通过 `tools/list` 可查看当前 Key 实际获授的工具与参数，`tools/call` 的结构化结果携带实例身份和调用编号。业务失败返回 `isError`。

HTTPS 复用管理端口。明文端口通过 `Vpn__McpHttpPort` 显式启用，监听地址由 `Vpn__McpHttpAddress` 控制，默认绑定回环。HTTP 会明文传输 Key 和业务内容。启停开关控制两个端点，管理 API 仍要求 HTTPS。使用反向代理时，复制的默认地址取浏览器的协议、主机及端口。可用 `Vpn__McpTrustedProxies` 指定实际可信代理 IP，以逗号分隔；审计同时保留连接对端 IP 和沿可信代理链解析的来源 IP。

调用详情按需求保留包括认证头在内的应用层完整请求与响应。报文存于独立 `vpn-mcp-audit.sqlite3`，使用 AES-GCM 与受限文件 `mcp-audit.wrap`；详情仅向已登录管理员开放。工具的审计查询权限只提供摘要。备份需保留原文时须一致地保存审计库和保护文件。配置导入不移植本地安装的实例身份、Key 和审计。与项目的服务端证书及 SMTP 凭据相同，数据库和保护文件应由专用服务账号管理。

每个请求上限为 256 KiB，应用层响应缓冲上限为 4 MiB。文件通过专属工具分块传输，单块上限为 48 KiB。被拒绝或中断的请求显示已收到的范围。审计先登记再执行业务，结果记录失败时通过调用编号核对。已发出的邮件、IPC 请求或已提交的写事务按原业务回执判定。服务端使用官方 C# SDK `ModelContextProtocol.AspNetCore` 2.4.0，其 NuGet 包声明 Apache-2.0。[官方版本](https://github.com/modelcontextprotocol/csharp-sdk/releases/tag/v2.4.0)

当前工具目录有 78 项。32 项可用于只读 Key，其余 46 项要求读写模式和对应叶子权限。其中 8 项为“变更并发送账号邮件”，勾选时会连选相应的基础操作；工具响应给出邮件入队状态和记录编号。审计卷剩余空间低于 128 MiB 时暂停受理新的调用，管理员可在管理页看到审计故障。新增第二套并行运行的 VPN 时，独立初始化后导入配置；整机镜像会一并复制实例身份和凭据。
