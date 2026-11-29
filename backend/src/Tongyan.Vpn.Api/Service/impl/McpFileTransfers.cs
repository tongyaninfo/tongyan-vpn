using System.Security.Cryptography;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Service.impl;

/// <summary>分块只操作本服务创建的句柄，不接受路径和 URL。每个实例有独立注册表，句柄绑定 Key 和工具。</summary>
internal sealed class McpFileTransfers : IDisposable
{
    internal const int ChunkBytes = 48 * 1024;
    private sealed record Lease(string KeyId, string Tool, Stream Data, long Length, string? Sha256)
    {
        internal DateTimeOffset LastActive = DateTimeOffset.UtcNow;
    }
    private readonly Dictionary<string, Lease> active = new(StringComparer.Ordinal);
    private readonly object gate = new();
    private readonly string directory;
    private readonly Timer cleanup;
    public McpFileTransfers(VpnStore store)
    {
        directory = Path.Combine(store.DataDirectory, "mcp-transfers");
        cleanup = new(_ => Sweep(), null, TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(1));
    }
    private void Sweep()
    {
        lock (gate)
        {
            var expired = DateTimeOffset.UtcNow.AddMinutes(-15);
            foreach (var id in active.Where(x => x.Value.LastActive <= expired).Select(x => x.Key).ToArray())
                Close(id);
        }
    }
    private void CheckCapacity(string key)
    {
        Sweep();
        if (active.Count >= 8 || active.Values.Count(x => x.KeyId == key) >= 2)
            throw new StoreFault(429, "MCP_TRANSFER_LIMIT", "文件传输名额已满，请完成或关闭已有传输。");
    }
    private string Register(Lease lease)
    {
        string id = Guid.NewGuid().ToString("N");
        active.Add(id, lease);
        return id;
    }
    private Lease Get(string key, string tool, string? id)
    {
        if (id == null || !active.TryGetValue(id, out var lease) || lease.KeyId != key || lease.Tool != tool)
            throw StoreFault.Missing();
        if (lease.LastActive <= DateTimeOffset.UtcNow.AddMinutes(-15)) { Close(id); throw StoreFault.Missing(); }
        lease.LastActive = DateTimeOffset.UtcNow;
        return lease;
    }
    internal object StartUpload(string key, string tool, long size, long limit, string? digest)
    {
        if (size < 1 || size > limit || digest is not { Length: 64 } || !digest.All(char.IsAsciiHexDigit))
            throw StoreFault.Invalid($"请提供 1 到 {limit} 字节的文件长度和完整 SHA-256。");
        lock (gate)
        {
            CheckCapacity(key);
            if (OperatingSystem.IsWindows()) Directory.CreateDirectory(directory);
            else Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.ReadWrite,
                Share = FileShare.None, Options = FileOptions.DeleteOnClose };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            var staged = Path.Combine(directory, Guid.NewGuid().ToString("N"));
            var stream = new FileStream(staged, options);
            try
            {
                // Unix 打开后立即解除目录项。进程异常退出时由内核释放最后一个句柄及暂存空间。
                if (!OperatingSystem.IsWindows()) File.Delete(staged);
                return new { transferId = Register(new(key, tool, stream, size, digest)), chunkBytes = ChunkBytes, nextOffset = 0 };
            }
            catch { stream.Dispose(); throw; }
        }
    }
    internal object Append(string key, string tool, string? id, long? offset, string? encoded)
    {
        if (offset is null or < 0 || encoded is not { Length: > 0 and <= (ChunkBytes / 3 * 4) })
            throw StoreFault.Invalid("分块须包含有效偏移以及最多 48 KiB 的 Base64 数据。");
        byte[] bytes;
        try { bytes = Convert.FromBase64String(encoded); }
        catch (FormatException) { throw StoreFault.Invalid("分块 Base64 无效。"); }
        if (bytes.Length is 0 or > ChunkBytes) throw StoreFault.Invalid("分块长度无效。");
        lock (gate)
        {
            var lease = Get(key, tool, id);
            long length = lease.Data.Length;
            if (offset > length || offset > lease.Length - bytes.Length) throw StoreFault.Conflict("偏移超过已接收数据或文件总长度。");
            lease.Data.Position = offset.Value;
            if (offset < length)
            {
                // 允许网络中断后重传相同分块。内容不同或跨越已写边界则拒绝覆盖。
                if (offset + bytes.Length > length) throw StoreFault.Conflict("重复分块边界冲突。");
                byte[] previous = new byte[bytes.Length];
                lease.Data.ReadExactly(previous);
                if (!previous.AsSpan().SequenceEqual(bytes)) throw StoreFault.Conflict("该偏移已经接收不同内容。");
            }
            else lease.Data.Write(bytes);
            return new { transferId = id, nextOffset = lease.Data.Length };
        }
    }
    internal Stream FinishUpload(string key, string tool, string? id)
    {
        Lease lease;
        lock (gate)
        {
            lease = Get(key, tool, id);
            if (lease.Data.Length != lease.Length) throw StoreFault.Conflict("文件尚未完整上传。");
            active.Remove(id!);
        }
        try
        {
            lease.Data.Position = 0;
            string actual = Convert.ToHexString(SHA256.HashData(lease.Data));
            if (!actual.Equals(lease.Sha256, StringComparison.OrdinalIgnoreCase)) throw StoreFault.Conflict("文件摘要不匹配。");
            lease.Data.Position = 0;
            return lease.Data;
        }
        catch { lease.Data.Dispose(); throw; }
    }
    internal object StartDownload(string key, string tool, Func<(Stream Content, string Name)> open)
    {
        lock (gate)
        {
            CheckCapacity(key);
            var (stream, name) = open();
            try
            {
                var length = stream.Length;
                var id = Register(new(key, tool, stream, length, null));
                return new { transferId = id, fileName = name, size = length, chunkBytes = ChunkBytes };
            }
            catch { stream.Dispose(); throw; }
        }
    }
    internal object Read(string key, string tool, string? id, long? offset)
    {
        lock (gate)
        {
            var lease = Get(key, tool, id);
            if (offset is null or < 0 || offset > lease.Length) throw StoreFault.Invalid("下载偏移无效。");
            lease.Data.Position = offset.Value;
            var block = new byte[Math.Min((long)ChunkBytes, lease.Length - offset.Value)];
            lease.Data.ReadExactly(block);
            return new { transferId = id, offset, nextOffset = lease.Data.Position, done = lease.Data.Position == lease.Length,
                base64 = Convert.ToBase64String(block) };
        }
    }
    internal object Cancel(string key, string tool, string? id)
    {
        lock (gate) { Get(key, tool, id); Close(id!); }
        return new { closed = true };
    }
    private void Close(string id)
    {
        if (active.Remove(id, out var lease)) lease.Data.Dispose();
    }
    public void Dispose()
    {
        cleanup.Dispose();
        lock (gate)
        {
            foreach (var lease in active.Values) lease.Data.Dispose();
            active.Clear();
        }
    }
}
