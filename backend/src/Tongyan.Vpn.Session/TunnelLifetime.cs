namespace Tongyan.Vpn.Session;

public enum TunnelState
{
    Establishing,
    Online,
    Disconnecting,
    Closed
}

// 租约持有者在同一会话锁内调用。断开请求进入 Disconnecting，落盘并释放后才进入 Closed。
public sealed class TunnelLifetime
{
    public TunnelState State { get; private set; } = TunnelState.Establishing;

    public bool MarkOnline()
    {
        if (State != TunnelState.Establishing) return false;
        State = TunnelState.Online;
        return true;
    }

    public bool BeginDisconnect()
    {
        if (State == TunnelState.Closed) return false;
        State = TunnelState.Disconnecting;
        return true;
    }

    public bool Complete()
    {
        if (State != TunnelState.Disconnecting) return false;
        State = TunnelState.Closed;
        return true;
    }
}
