using System.Globalization;
using System.Text;

namespace Tongyan.Vpn.Api.Service.impl;

/// <summary>每条连接只保留一个待确认事务，限制响应大小并核对接收端回显的事务号。</summary>
internal sealed class RelpClientSession(Stream stream)
{
    private int next = 1;
    private readonly byte[] single = new byte[1];

    public async Task OpenAsync(CancellationToken token)
    {
        var result = await Command("open", "relp_version=0\ncommands=syslog"u8.ToArray(), token);
        var offers = result.Split('\n').Skip(1).ToArray();
        if (!offers.Contains("relp_version=0") || !offers.Any(x => x.StartsWith("commands=", StringComparison.Ordinal)
            && x[9..].Split(',').Contains("syslog"))) throw Invalid();
    }

    public Task<string> SendAsync(byte[] message, CancellationToken token) => Command("syslog", message, token);
    public Task<string> CloseAsync(CancellationToken token) => Command("close", [], token);

    private async Task<string> Command(string command, byte[] payload, CancellationToken token)
    {
        int transaction = next;
        next = next == 999999999 ? 1 : next + 1;
        var prefix = Encoding.ASCII.GetBytes(FormattableString.Invariant($"{transaction} {command} {payload.Length}"));
        await stream.WriteAsync(prefix, token);
        if (payload.Length > 0)
        {
            await stream.WriteAsync(" "u8.ToArray(), token);
            await stream.WriteAsync(payload, token);
        }
        await stream.WriteAsync("\n"u8.ToArray(), token);
        await stream.FlushAsync(token);

        var header = new StringBuilder(32);
        int spaces = 0;
        while (header.Length < 32)
        {
            byte c = await ReadByte(token);
            if (c == '\n' || c == ' ' && spaces == 2)
            {
                string[] parts = header.ToString().Split(' ');
                if (parts.Length != 3 || parts[0] != transaction.ToString(CultureInfo.InvariantCulture) || parts[1] != "rsp"
                    || !int.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out int length)
                    || length > 16384) throw Invalid();
                if (c == '\n' && length == 0 && command == "close") return "";
                if (c != ' ' || length < 3) throw Invalid();
                var data = new byte[length];
                await stream.ReadExactlyAsync(data, token);
                if (await ReadByte(token) != '\n') throw Invalid();
                string response = Encoding.ASCII.GetString(data);
                if (response != "200" && !response.StartsWith("200 ", StringComparison.Ordinal)
                    && !response.StartsWith("200\n", StringComparison.Ordinal)) throw new DeliveryFault("SYSLOG_RELP_REJECTED");
                return response;
            }
            if (c is < 32 or > 126) throw Invalid();
            if (c == ' ') spaces++;
            header.Append((char)c);
        }
        throw Invalid();
    }

    private async Task<byte> ReadByte(CancellationToken token)
    {
        await stream.ReadExactlyAsync(single, token);
        return single[0];
    }

    private static DeliveryFault Invalid() => new("SYSLOG_RELP_INVALID");
}
