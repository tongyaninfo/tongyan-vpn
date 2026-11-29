using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed class RetentionTests
{
    [Fact]
    public void RemovesExpiredHistoryInBatchesButKeepsActiveAndRecentRecords()
    {
        var data = Path.Combine(AppContext.BaseDirectory, "run-data", Guid.NewGuid().ToString("N"));
        var store = new VpnStore(data);
        store.Migrate();
        using var db = new SqliteConnection(new SqliteConnectionStringBuilder
        { DataSource = Path.Combine(data, "vpn.sqlite3"), Pooling = false }.ToString());
        db.Open();
        var now = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        using var insert = db.CreateCommand();
        insert.CommandText = """
            WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n<513)
            INSERT INTO audit SELECT n,$old,'test','auth','item' FROM seq;
            INSERT INTO audit VALUES (999,$recent,'test','auth','item');
            INSERT INTO tunnel_history(id,user_id,username,group_name,address,remote_address,started_utc,rx,tx,ended_utc)
            VALUES ('100','1','user','group','192.0.2.2','198.51.100.1',$old,0,0,$old),
                   ('101','1','user','group','192.0.2.2','198.51.100.1',$old,0,0,NULL);
            """;
        insert.Parameters.AddWithValue("$old", now.AddDays(-181).ToString("O"));
        insert.Parameters.AddWithValue("$recent", now.AddDays(-1).ToString("O"));
        insert.ExecuteNonQuery();
        Assert.True(store.PruneExpired(now, 90, 180));
        Assert.False(store.PruneExpired(now, 90, 180));
        Assert.Equal(1, store.ListAudit().Total);
        Assert.Equal("101", Assert.Single(store.ListHistory(1, 10).Items).Id);
    }
}
