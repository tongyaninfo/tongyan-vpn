namespace Tongyan.Vpn.Shared.Models;

// 断线复盘只保留会话标识、字节数和发送诊断，不复制账号、地址或报文内容。
public sealed record RecentSessionSendDiagnostics(string SessionId, DateTimeOffset EndedAt,
    long BytesReceived, long BytesSent, TunnelSendDiagnostics SendDiagnostics);
