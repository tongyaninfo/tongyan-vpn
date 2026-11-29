using System.Text;

namespace Tongyan.Vpn.Daemon.Common;

internal static class BoundedInput
{
    // 输入来自 BufferedStream，一字节分隔扫描不会额外读取下一条报文。
    internal static async ValueTask<byte[]> ReadLineAsync(Stream reader, int limit, CancellationToken token,
        bool requireCrlf = false)
    {
        using var line = new MemoryStream();
        byte[] next = new byte[1];
        while (line.Length <= limit)
        {
            if (await reader.ReadAsync(next, token) == 0) throw new EndOfStreamException();
            if (next[0] == '\n')
            {
                var length = (int)line.Length;
                if (length > 0 && line.GetBuffer()[length - 1] == '\r') line.SetLength(length - 1);
                else if (requireCrlf) throw new InvalidDataException("Invalid line ending.");
                return line.ToArray();
            }
            line.WriteByte(next[0]);
        }
        throw new InvalidDataException("Line too long.");
    }
}
