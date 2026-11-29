namespace Tongyan.Vpn.Api.Service;

/// <summary>每个实例只面向一个已保存目标，返回协议实际确认的阶段。</summary>
internal interface ISyslogConnection : IAsyncDisposable
{
    Task<string> SendAsync(byte[] message, CancellationToken token);
}
