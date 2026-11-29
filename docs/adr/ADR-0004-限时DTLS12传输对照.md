# ADR-0004 限时 DTLS 1.2 传输对照

2026-11-24，已接受用于测试机对照。普通安装仍使用 CSTP。产品级多用户 DTLS 方案继续由 [ADR-0003](ADR-0003-DTLS实现方式待定.md) 跟踪。

## 决定与范围

在已认证的 CSTP CONNECT 内，只接受 Cisco DTLS 1.2 明确提供的 `ECDHE-RSA-AES256-GCM-SHA384`。与本次客户端交换的 48 字节材料及服务端随机分配的 32 字节标识，独立绑定到这条 CSTP 会话。DTLS 使用系统 OpenSSL 3.2 以上的 3.x ABI 和有界数据报 BIO。此种预置会话恢复只用于试验的独立 DTLS 上下文，要求 Finished 验证成功且确认命中指定恢复会话。保留原有控制 TLS 的证书验证及协商策略。[Cisco 协商示例](https://www.cisco.com/c/en/us/support/docs/security/anyconnect-secure-mobility-client-v4x/222430-understanding-the-anyconnect-ssl-vpn-con.html) · [OpenSSL 数据报 BIO](https://docs.openssl.org/3.5/man3/BIO_s_dgram_pair/)

人为限制到唯一来源 IPv4、一个试验 UDP 套接字与最多一小时的管理员窗口。原生库缺失、协商不匹配、端口不可用时继续使用 CSTP。只在收到经过验证的 DTLS 应用记录后切换下行，双向业务沿用既有策略、TUN、计量和审计。UDP 失败、试验到期或客户端恢复 TLS DATA 时可沿既有 TLS 会话发送。试验不支持跨地址漫游、DTLS 重协商或多会话复用同一监听端口。每个会话的协商状态和 UDP DATA 字节可经原管理 IPC 查看。

当前分发物仅包含调用系统库的托管代码。OpenSSL 3.x 使用 Apache-2.0，库本身由测试机系统提供与更新；如将库纳入将来安装包，须带上适用的许可证、版权及 NOTICE。此轮按现有自包含发布验证，未评估 Native AOT/裁剪。[OpenSSL 许可](https://openssl-library.org/source/license/)

其他候选包括托管 DTLS 和支持 OpenConnect PSK exporter 的方案。真实客户端显示哪种协商、是否承载双向流量、能否回退及吞吐数据分别记录。匿名内存握手不升级现场兼容性等级。
