using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    public string? ActiveAdminSessionDigest(string? cookie)
    {
        if (cookie is not { Length: 64 }) return null;
        string digest = CredentialHash.Digest(cookie);
        using var db = Open();
        return One(db, null, ActiveAdminSession, digest, Now()) == null ? null : digest;
    }

    public ChangeMonitor OpenChangeMonitor()
    {
        var options = new SqliteConnectionStringBuilder(connectionString) { Mode = SqliteOpenMode.ReadOnly };
        return new ChangeMonitor(options.ToString());
    }

    // data_version 只能在同一个连接上比较。只读连接同时看到管理面和 Daemon 提交的变动，无需改表或扫描历史。
    public sealed class ChangeMonitor : IDisposable
    {
        private readonly SqliteConnection db;

        internal ChangeMonitor(string options)
        {
            db = new(options);
            try { db.Open(); }
            catch { db.Dispose(); throw; }
        }

        public long Version => (long)One(db, null, "PRAGMA data_version")!;
        public bool IsAdminSessionActive(string digest) => One(db, null, ActiveAdminSession, digest, Now()) != null;
        public void Dispose() => db.Dispose();
    }
}
