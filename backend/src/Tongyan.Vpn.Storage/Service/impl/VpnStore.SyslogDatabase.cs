using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Storage.Data;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    private sealed record DeliveryTarget(int Revision, bool Enabled, long EffectiveTicks, string Destination);

    private DeliveryTarget ReadDeliveryTarget()
    {
        // 独立短读事务获得已提交的目标，离开主库连接后才访问出站库。
        using var config = Open();
        return Rows(config, null, "SELECT revision,enabled,effective_ticks,destination FROM syslog_settings WHERE id=1",
            r => new DeliveryTarget(r.GetInt32(0), r.GetBoolean(1), r.GetInt64(2), r.GetString(3))).Single();
    }

    private SqliteConnection OpenOutbox() => OpenOutbox(ReadDeliveryTarget());

    private SqliteConnection OpenOutbox(DeliveryTarget target)
    {
        string path = Path.Combine(DataDirectory, "vpn-syslog.sqlite3");
        EnsurePrivateDatabaseFile(path);
        var db = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path, Mode = SqliteOpenMode.ReadWrite, Pooling = false, DefaultTimeout = 1
        }.ToString());
        try
        {
            db.Open();
            EnsureOutboxSchema(db);
            SynchronizeTarget(db, target);
            return db;
        }
        catch
        {
            db.Dispose();
            throw;
        }
    }

    private static (long App, long Version) OutboxVersion(SqliteConnection db, SqliteTransaction? tx) =>
        Rows(db, tx, "SELECT application_id,user_version FROM pragma_application_id,pragma_user_version",
            r => (r.GetInt64(0),r.GetInt64(1))).Single();

    private static void EnsureOutboxSchema(SqliteConnection db)
    {
        var version = OutboxVersion(db, null);
        if (version == (0, 0))
        {
            // 空文件允许首次建库。API 和 Daemon 可同时初始化，不接管身份不匹配的已有库。
            using var tx = db.BeginTransaction(deferred: false);
            version = OutboxVersion(db, tx);
            if (version == (0, 0) && Equals(One(db, tx,
                "SELECT COUNT(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'"), 0L))
            {
                Run(db, tx, Schema.OutboxV1);
                Run(db, tx, $"PRAGMA application_id={Schema.OutboxApplicationId}; PRAGMA user_version=1");
                version = (Schema.OutboxApplicationId, 1);
            }
            tx.Commit();
        }
        if (version != (Schema.OutboxApplicationId, 1))
            throw new InvalidDataException("Syslog 出站数据库版本或所属应用不匹配。");
        if (!Equals(One(db, null, "PRAGMA journal_mode"), "wal") &&
            !Equals(One(db, null, "PRAGMA journal_mode=WAL"), "wal"))
            throw new IOException("Syslog 出站数据库无法启用 WAL。");
    }

    private void SynchronizeTarget(SqliteConnection db, DeliveryTarget target)
    {
        var current = Rows(db, null, "SELECT revision,enabled,effective_ticks,destination FROM syslog_delivery_state WHERE id=1",
            r => new DeliveryTarget(r.GetInt32(0), r.GetBoolean(1), r.GetInt64(2), r.GetString(3))).Single();
        if (current == target) return;
        // 两个进程在不同时间读到主库配置。较旧读者不能倒退镜像或清空新一轮故障计数。
        if (current.Revision >= target.Revision)
        {
            target = ReadDeliveryTarget();
            if (target == current) return;
            if (target.Revision <= current.Revision)
                throw new InvalidDataException("Syslog 出站状态与已保存配置版本不一致，请核对配套备份。");
        }
        Run(db, null, """
            UPDATE syslog_delivery_state SET revision=$p0,enabled=$p1,effective_ticks=$p2,destination=$p3,
                last_stage=NULL,last_success_utc=NULL,last_error=NULL,failures=0,
                drop_since=NULL,drop_latest=NULL,drop_count=0,drop_notified=0,outage_start=NULL,last_failed_id=NULL
            WHERE id=1 AND revision<$p0
            """, target.Revision, target.Enabled, target.EffectiveTicks, target.Destination);
    }
}
