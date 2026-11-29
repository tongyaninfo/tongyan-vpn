namespace Tongyan.Vpn.Shared.Common;

public static class VpnPaths
{
    // 两个进程分别发布或从不同工作目录启动时，仍须使用同一个数据库、服务证书与 IPC 目录。
    public static string DataDirectory
    {
        get
        {
            var configured = Environment.GetEnvironmentVariable("TONGYAN_VPN_DATA");
            if (!string.IsNullOrWhiteSpace(configured))
            {
                if (!Path.IsPathFullyQualified(configured))
                    throw new InvalidOperationException("TONGYAN_VPN_DATA 需要使用绝对路径。");
                return configured;
            }
            var home = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrEmpty(home))
                throw new InvalidOperationException("请用 TONGYAN_VPN_DATA 指定项目数据目录。");
            return Path.Combine(home, "tongyan-vpn");
        }
    }
}
