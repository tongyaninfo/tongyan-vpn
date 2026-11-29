namespace Tongyan.Vpn.Storage.Data;

internal static class Schema
{
    public const int CurrentVersion = 17;
    // 目标安装独有的 MCP 身份和授权不进入可迁移的配置备份。
    public const string McpV12 = """
        CREATE TABLE mcp_settings(id INTEGER PRIMARY KEY CHECK(id=1),instance_id TEXT NOT NULL,
            enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),retention_days INTEGER NOT NULL CHECK(retention_days BETWEEN 1 AND 3650),
            revision INTEGER NOT NULL);
        CREATE TABLE mcp_keys(id INTEGER PRIMARY KEY,name TEXT NOT NULL,prefix TEXT NOT NULL,digest TEXT NOT NULL UNIQUE,
            mode TEXT NOT NULL CHECK(mode IN ('read','readwrite')),created_utc TEXT NOT NULL,created_by TEXT NOT NULL,
            expires_utc TEXT,revoked_utc TEXT,last_used_utc TEXT,revision INTEGER NOT NULL);
        CREATE TABLE mcp_grants(key_id INTEGER NOT NULL REFERENCES mcp_keys(id) ON DELETE CASCADE,
            tool TEXT NOT NULL,is_write INTEGER NOT NULL CHECK(is_write IN (0,1)),PRIMARY KEY(key_id,tool)) WITHOUT ROWID;
        CREATE TABLE mcp_business_audits(audit_id INTEGER PRIMARY KEY REFERENCES audit(id) ON DELETE CASCADE,
            call_id TEXT NOT NULL);
        CREATE INDEX mcp_business_call ON mcp_business_audits(call_id);
        """;
    public const int McpAuditApplicationId = 0x54564d43;
    public const string McpAuditV1 = """
        CREATE TABLE calls(id INTEGER PRIMARY KEY,instance_id TEXT NOT NULL,instance_name TEXT NOT NULL,
            key_id TEXT,key_name TEXT,started_utc TEXT NOT NULL,finished_utc TEXT,source_ip TEXT NOT NULL,
            http_method TEXT NOT NULL,method TEXT,tool TEXT,status INTEGER,success INTEGER,duration_ms INTEGER,
            request BLOB NOT NULL,response BLOB);
        CREATE INDEX calls_time ON calls(started_utc DESC,id DESC);
        CREATE INDEX calls_key_time ON calls(key_id,started_utc DESC,id DESC);
        CREATE INDEX calls_tool_time ON calls(tool,started_utc DESC,id DESC);
        CREATE INDEX calls_source_time ON calls(source_ip,started_utc DESC,id DESC);
        CREATE TABLE write_receipts(key_id TEXT NOT NULL,operation_id TEXT NOT NULL,tool TEXT NOT NULL,
            call_id INTEGER NOT NULL REFERENCES calls(id) ON DELETE CASCADE,PRIMARY KEY(key_id,operation_id)) WITHOUT ROWID;
        CREATE INDEX receipts_call ON write_receipts(call_id);
        """;
    public const int ApplicationId = 0x5456504e;
    public const string Initial = """
        CREATE TABLE migration_history(version INTEGER PRIMARY KEY, applied_utc TEXT NOT NULL);
        CREATE TABLE settings(id INTEGER PRIMARY KEY CHECK(id=1),title TEXT NOT NULL,vpn_port INTEGER NOT NULL,hostname TEXT NOT NULL,
            certificate_fingerprint TEXT NOT NULL,certificate_file TEXT NOT NULL,revision INTEGER NOT NULL);
        CREATE TABLE users(id INTEGER PRIMARY KEY,username TEXT COLLATE NOCASE NOT NULL UNIQUE,role TEXT NOT NULL CHECK(role IN ('Admin','User')),
            enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),password_hash TEXT NOT NULL, revision INTEGER NOT NULL);
        CREATE TABLE vpn_groups(id INTEGER PRIMARY KEY,name TEXT COLLATE NOCASE NOT NULL UNIQUE,address_pool TEXT NOT NULL,dns TEXT NOT NULL,
            routes TEXT NOT NULL,excluded_routes TEXT NOT NULL,allowed_networks TEXT NOT NULL,timeout_minutes INTEGER NOT NULL,full_tunnel INTEGER NOT NULL,mtu INTEGER NOT NULL,max_sessions INTEGER NOT NULL,enabled INTEGER NOT NULL,revision INTEGER NOT NULL);
        CREATE TABLE policy_versions(group_id INTEGER NOT NULL,revision INTEGER NOT NULL,snapshot TEXT NOT NULL,created_utc TEXT NOT NULL,PRIMARY KEY(group_id,revision));
        CREATE TABLE memberships(user_id INTEGER REFERENCES users ON DELETE CASCADE,group_id INTEGER REFERENCES vpn_groups ON DELETE CASCADE,
            PRIMARY KEY(user_id,group_id));
        CREATE TABLE admin_sessions(token_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users ON DELETE CASCADE,expires_utc TEXT NOT NULL);
        CREATE INDEX admin_sessions_user ON admin_sessions(user_id);
        CREATE TABLE auth_failures(key TEXT PRIMARY KEY,attempts INTEGER NOT NULL,expires_utc TEXT NOT NULL);
        CREATE INDEX auth_failures_expiry ON auth_failures(expires_utc);
        CREATE TABLE audit(id INTEGER PRIMARY KEY,occurred_utc TEXT NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL,target TEXT NOT NULL);
        CREATE TABLE tunnel_history(id TEXT PRIMARY KEY,user_id TEXT NOT NULL,username TEXT NOT NULL,group_name TEXT NOT NULL,address TEXT NOT NULL,
            remote_address TEXT NOT NULL,started_utc TEXT NOT NULL,rx INTEGER NOT NULL,tx INTEGER NOT NULL,ended_utc TEXT,reason TEXT,policy_revision INTEGER,policy_group_id INTEGER);
        CREATE INDEX audit_retention ON audit(occurred_utc);
        CREATE INDEX tunnel_history_retention ON tunnel_history(ended_utc);
        CREATE TABLE leases(address TEXT PRIMARY KEY,session_id TEXT NOT NULL UNIQUE REFERENCES tunnel_history(id));
        """;

    // 主库只存配置和可靠审计；发送、清理和丢弃计数均在独立库里完成。
    public const string SyslogV2 = """
        CREATE TABLE syslog_settings(
            id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER NOT NULL, protocol TEXT NOT NULL,
            host TEXT NOT NULL, port INTEGER NOT NULL, ignore_ssl_errors INTEGER NOT NULL,
            revision INTEGER NOT NULL, effective_ticks INTEGER NOT NULL, destination TEXT NOT NULL);
        INSERT INTO syslog_settings(id,enabled,protocol,host,port,ignore_ssl_errors,revision,effective_ticks,destination)
            VALUES(1,0,'tls','',6514,0,1,0,'');
        """;

    // 存量组在升级后继续使用空字幕，无须改写历史策略快照。
    public const string WelcomeBannerV3 = "ALTER TABLE vpn_groups ADD COLUMN welcome_banner TEXT NOT NULL DEFAULT ''";

    // user_id=0 表示服务端总量；同一时间桶内的独立采集片段分别存储，重试同一片段时不重复计数。
    public const string TrafficV4 = """
        ALTER TABLE users ADD COLUMN last_vpn_login_ip TEXT;
        ALTER TABLE users ADD COLUMN last_vpn_login_utc TEXT;
        CREATE TABLE traffic_10s(
            user_id INTEGER NOT NULL CHECK(user_id>=0), bucket_utc INTEGER NOT NULL CHECK(bucket_utc%10=0),
            batch_id TEXT NOT NULL, inbound_bytes INTEGER NOT NULL CHECK(inbound_bytes>=0),
            outbound_bytes INTEGER NOT NULL CHECK(outbound_bytes>=0), coverage INTEGER NOT NULL CHECK(coverage BETWEEN 1 AND 1023),
            PRIMARY KEY(user_id,bucket_utc,batch_id)) WITHOUT ROWID;
        CREATE INDEX traffic_10s_retention ON traffic_10s(bucket_utc);
        """;

    // 旧会话没有资源采集依据，保留 uncollected。存储身份快照仍使用 tunnel_history。
    public const string SessionAuditV5 = """
        ALTER TABLE tunnel_history ADD COLUMN audit_state TEXT NOT NULL DEFAULT 'uncollected'
            CHECK(audit_state IN ('uncollected','collecting','partial','complete'));
        ALTER TABLE tunnel_history ADD COLUMN audit_sequence INTEGER NOT NULL DEFAULT 0 CHECK(audit_sequence>=0);
        CREATE INDEX tunnel_history_account ON tunnel_history(user_id,started_utc DESC,id DESC);
        CREATE TABLE session_resources(
            session_id TEXT NOT NULL REFERENCES tunnel_history(id), minute_utc INTEGER NOT NULL,
            target_ip TEXT NOT NULL, first_ticks INTEGER NOT NULL, last_ticks INTEGER NOT NULL,
            packets INTEGER NOT NULL CHECK(packets>0), bytes INTEGER NOT NULL CHECK(bytes>0),
            PRIMARY KEY(session_id,minute_utc,target_ip)) WITHOUT ROWID;
        CREATE INDEX session_resources_retention ON session_resources(minute_utc);
        CREATE INDEX session_resources_target ON session_resources(target_ip,session_id,minute_utc);
        CREATE TABLE session_audit_retention(id INTEGER PRIMARY KEY CHECK(id=1), days INTEGER CHECK(days BETWEEN 1 AND 3650),
            revision INTEGER NOT NULL, expired_before INTEGER NOT NULL);
        INSERT INTO session_audit_retention VALUES(1,NULL,1,-62135596800);
        """;

    // 保留各组原有单账号限制与历史快照，新组和升级时已存在的组使用相同的独立默认值。
    public const string GroupSessionsV6 = """
        ALTER TABLE vpn_groups ADD COLUMN max_group_sessions INTEGER NOT NULL DEFAULT 128
            CHECK(typeof(max_group_sessions)='integer' AND max_group_sessions BETWEEN 1 AND 65533);
        """;

    // 存量账号继续允许多端登录；保留迁移前的授权修订，以便复核已签发的身份。
    public const string UserMultiLoginV7 = """
        ALTER TABLE users ADD COLUMN allow_multi_login INTEGER NOT NULL DEFAULT 1 CHECK(allow_multi_login IN (0,1));
        ALTER TABLE users ADD COLUMN vpn_auth_revision INTEGER NOT NULL DEFAULT 1;
        UPDATE users SET vpn_auth_revision=revision;
        """;

    // 配置、认证审计与待发记录同库提交；SMTP 网络请求只在管理进程事务外执行。
    public const string EmailV8 = """
        ALTER TABLE users ADD COLUMN email TEXT;
        ALTER TABLE settings ADD COLUMN client_host TEXT NOT NULL DEFAULT '';
        CREATE TABLE email_settings(id INTEGER PRIMARY KEY CHECK(id=1),configuration TEXT NOT NULL,credential BLOB);
        INSERT INTO email_settings(id,configuration) VALUES(1,'{}');
        CREATE TABLE email_messages(
            id INTEGER PRIMARY KEY, audit_id INTEGER NOT NULL, kind TEXT NOT NULL, status TEXT NOT NULL,
            recipient TEXT COLLATE NOCASE NOT NULL, subject TEXT NOT NULL,prefix TEXT NOT NULL,
            context TEXT NOT NULL, event_count INTEGER NOT NULL DEFAULT 1, attempts INTEGER NOT NULL DEFAULT 0,
            occurred INTEGER NOT NULL, due INTEGER NOT NULL, claimed INTEGER, transport INTEGER NOT NULL DEFAULT 0,
            revision INTEGER, sent INTEGER, error TEXT, html TEXT,plain TEXT);
        CREATE UNIQUE INDEX email_event_once ON email_messages(audit_id,kind,recipient);
        CREATE INDEX email_delivery ON email_messages(status,due,id);
        CREATE INDEX email_history ON email_messages(occurred DESC,id DESC);
        CREATE INDEX email_recipient ON email_messages(recipient,occurred DESC);
        CREATE TABLE email_windows(key TEXT PRIMARY KEY,until_tick INTEGER NOT NULL,repeat_id INTEGER);
        CREATE INDEX email_window_expiry ON email_windows(until_tick);
        CREATE TABLE email_attempts(message_id INTEGER NOT NULL,attempt INTEGER NOT NULL,started INTEGER NOT NULL,
            priority INTEGER NOT NULL,PRIMARY KEY(message_id,attempt));
        CREATE INDEX email_attempt_time ON email_attempts(started);
        CREATE TABLE email_lock_context(key TEXT PRIMARY KEY REFERENCES auth_failures(key) ON DELETE CASCADE,context TEXT NOT NULL);
        """;

    public const string ClientDownloadsV9 = """
        CREATE TABLE client_download_settings(
            id INTEGER PRIMARY KEY CHECK(id=1),revision INTEGER NOT NULL CHECK(revision>=1),items_json TEXT NOT NULL);
        """;

    // 新建与升级的账号、组都默认开启互访，已归档的策略快照保持其记录时的内容。
    public const string PeerAccessV10 = """
        ALTER TABLE vpn_groups ADD COLUMN allow_intra_group_access INTEGER NOT NULL DEFAULT 1 CHECK(allow_intra_group_access IN (0,1));
        ALTER TABLE users ADD COLUMN allow_intra_group_access INTEGER NOT NULL DEFAULT 1 CHECK(allow_intra_group_access IN (0,1));
        ALTER TABLE users ADD COLUMN allow_cross_group_access INTEGER NOT NULL DEFAULT 1 CHECK(allow_cross_group_access IN (0,1));
        """;

    // 旧成员继续动态分配；组内相同主机号只能绑定给一个成员。
    public const string StaticIpv4V11 = """
        ALTER TABLE memberships ADD COLUMN static_ipv4_offset INTEGER CHECK(static_ipv4_offset IS NULL OR
            (typeof(static_ipv4_offset)='integer' AND static_ipv4_offset BETWEEN 2 AND 65534));
        ALTER TABLE memberships ADD COLUMN static_ipv4_revision INTEGER NOT NULL DEFAULT 0 CHECK(static_ipv4_revision >= 0);
        CREATE UNIQUE INDEX memberships_static_ipv4 ON memberships(group_id,static_ipv4_offset) WHERE static_ipv4_offset IS NOT NULL;
        """;

    public const string IPLocationV13 = """
        ALTER TABLE settings ADD COLUMN ip_location_enabled INTEGER NOT NULL DEFAULT 0 CHECK(ip_location_enabled IN (0,1));
        ALTER TABLE settings ADD COLUMN ip_location_protocol TEXT NOT NULL DEFAULT 'https' CHECK(ip_location_protocol IN ('http','https'));
        ALTER TABLE settings ADD COLUMN ip_location_host TEXT NOT NULL DEFAULT 'ip.tongyaninfo.com';
        ALTER TABLE settings ADD COLUMN ip_location_port INTEGER NOT NULL DEFAULT 443 CHECK(ip_location_port BETWEEN 1 AND 65535);
        ALTER TABLE settings ADD COLUMN ip_location_database TEXT NOT NULL DEFAULT 'CZ88';
        ALTER TABLE settings ADD COLUMN ip_location_timeout REAL NOT NULL DEFAULT 2 CHECK(ip_location_timeout BETWEEN 0.1 AND 30);
        ALTER TABLE settings ADD COLUMN ip_location_revision INTEGER NOT NULL DEFAULT 1 CHECK(ip_location_revision > 0);
        """;

    // 封禁与触发事件同库写入。已解除条目的世代用于隔离该来源此前采集但尚未落盘的事件。
    public const string SecurityV14 = """
        CREATE TABLE security_state(
            id INTEGER PRIMARY KEY CHECK(id=1),window_seconds INTEGER NOT NULL CHECK(window_seconds BETWEEN 1 AND 3600),
            threshold INTEGER NOT NULL CHECK(threshold BETWEEN 1 AND 1000),revision INTEGER NOT NULL CHECK(revision>0),
            ban_generation INTEGER NOT NULL CHECK(ban_generation>=0),expired_before_ticks INTEGER NOT NULL);
        INSERT INTO security_state VALUES(1,120,5,1,0,0);
        CREATE TABLE security_events(
            id INTEGER PRIMARY KEY,occurred_ticks INTEGER NOT NULL,source_ip TEXT,entry TEXT NOT NULL,reason_code TEXT NOT NULL,
            request_target TEXT,counts_for_ban INTEGER NOT NULL CHECK(counts_for_ban IN (0,1)),release_generation INTEGER);
        CREATE INDEX security_events_time ON security_events(occurred_ticks DESC,id DESC);
        CREATE INDEX security_events_ip_time ON security_events(source_ip,occurred_ticks DESC,id DESC);
        CREATE INDEX security_events_count ON security_events(source_ip,release_generation,occurred_ticks)
            WHERE counts_for_ban=1;
        CREATE TABLE security_bans(
            id INTEGER PRIMARY KEY,source_ip TEXT NOT NULL,banned_ticks INTEGER NOT NULL,
            trigger_count INTEGER NOT NULL CHECK(trigger_count>0),trigger_event_id INTEGER NOT NULL UNIQUE,
            released_ticks INTEGER,released_generation INTEGER,
            CHECK((released_ticks IS NULL)=(released_generation IS NULL)));
        CREATE UNIQUE INDEX security_bans_active_ip ON security_bans(source_ip) WHERE released_ticks IS NULL;
        CREATE INDEX security_bans_active_time ON security_bans(banned_ticks DESC,id DESC) WHERE released_ticks IS NULL;
        CREATE INDEX security_bans_released_time ON security_bans(released_ticks) WHERE released_ticks IS NOT NULL;
        CREATE INDEX security_bans_last_release ON security_bans(source_ip,released_generation DESC)
            WHERE released_generation IS NOT NULL;
        """;

    // 默认沿用升级前的长度要求。复杂度开关只约束之后设置的新口令。
    public const string PasswordPolicyV15 = """
        CREATE TABLE password_policy(
            id INTEGER PRIMARY KEY CHECK(id=1),
            minimum_length INTEGER NOT NULL CHECK(typeof(minimum_length)='integer' AND minimum_length BETWEEN 9 AND 128),
            require_uppercase INTEGER NOT NULL CHECK(require_uppercase IN (0,1)),
            require_lowercase INTEGER NOT NULL CHECK(require_lowercase IN (0,1)),
            require_digit INTEGER NOT NULL CHECK(require_digit IN (0,1)),
            require_symbol INTEGER NOT NULL CHECK(require_symbol IN (0,1)),
            revision INTEGER NOT NULL CHECK(revision>0));
        INSERT INTO password_policy VALUES(1,9,0,0,0,0,1);
        """;

    // SQLite 不能直接修改 CHECK 约束。事务内重建此单行表，保留全部选项及原修订号。
    public const string PasswordPolicyV16 = """
        CREATE TABLE password_policy_next(
            id INTEGER PRIMARY KEY CHECK(id=1),
            minimum_length INTEGER NOT NULL CHECK(typeof(minimum_length)='integer' AND minimum_length BETWEEN 1 AND 128),
            require_uppercase INTEGER NOT NULL CHECK(require_uppercase IN (0,1)),
            require_lowercase INTEGER NOT NULL CHECK(require_lowercase IN (0,1)),
            require_digit INTEGER NOT NULL CHECK(require_digit IN (0,1)),
            require_symbol INTEGER NOT NULL CHECK(require_symbol IN (0,1)),
            revision INTEGER NOT NULL CHECK(revision>0));
        INSERT INTO password_policy_next(id,minimum_length,require_uppercase,require_lowercase,require_digit,require_symbol,revision)
        SELECT id,minimum_length,require_uppercase,require_lowercase,require_digit,require_symbol,revision FROM password_policy;
        DROP TABLE password_policy;
        ALTER TABLE password_policy_next RENAME TO password_policy;
        """;

    // 锁定标记与失败计数分开，改动阈值不能追溯改变已触发的锁定。
    public const string SecurityLoginV17 = """
        CREATE TABLE security_login_rule(
            id INTEGER PRIMARY KEY CHECK(id=1),
            account_threshold INTEGER NOT NULL CHECK(account_threshold BETWEEN 1 AND 1000),
            source_threshold INTEGER NOT NULL CHECK(source_threshold BETWEEN 1 AND 1000),
            revision INTEGER NOT NULL CHECK(revision>0));
        INSERT INTO security_login_rule VALUES(1,8,40,1);
        ALTER TABLE auth_failures ADD COLUMN locked INTEGER NOT NULL DEFAULT 0 CHECK(locked IN (0,1));
        UPDATE auth_failures SET locked=1 WHERE (key LIKE 'name:%' AND attempts>=8)
            OR (key LIKE 'source:%' AND attempts>=40);
        CREATE TABLE auth_login_failures(
            audit_id INTEGER PRIMARY KEY REFERENCES audit(id) ON DELETE CASCADE,
            username TEXT NOT NULL,source_ip TEXT,
            reason_code TEXT NOT NULL CHECK(reason_code IN ('invalid_credentials','access_denied')),
            account_locked_until TEXT,source_locked_until TEXT);
        CREATE INDEX auth_login_audit_time ON audit(occurred_utc DESC,id DESC)
            WHERE action IN ('admin.login.denied','vpn.login.denied');
        """;

    public const int OutboxApplicationId = 0x5456534c;
    public const string OutboxV1 = """
        CREATE TABLE syslog_delivery_state(
            id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER NOT NULL DEFAULT 0,
            revision INTEGER NOT NULL DEFAULT 0, effective_ticks INTEGER NOT NULL DEFAULT 0, destination TEXT NOT NULL DEFAULT '',
            queued_bytes INTEGER NOT NULL DEFAULT 0, dropped TEXT NOT NULL DEFAULT '[0,0,0,0,0,0,0,0]',
            drop_since INTEGER,drop_latest INTEGER,drop_count INTEGER NOT NULL DEFAULT 0,drop_notified INTEGER NOT NULL DEFAULT 0,
            last_stage TEXT,last_success_utc TEXT,last_error TEXT,failures INTEGER NOT NULL DEFAULT 0,
            outage_start TEXT,last_failed_id INTEGER,retries INTEGER NOT NULL DEFAULT 0);
        INSERT INTO syslog_delivery_state(id) VALUES(1);
        CREATE TABLE syslog_outbox(
            id INTEGER PRIMARY KEY, destination TEXT NOT NULL,occurred_ticks INTEGER NOT NULL,
            hostname TEXT NOT NULL,process_id INTEGER NOT NULL,app_name TEXT NOT NULL,event_code TEXT NOT NULL,
            severity INTEGER NOT NULL CHECK(severity BETWEEN 0 AND 7),fields TEXT NOT NULL,size_bytes INTEGER NOT NULL);
        CREATE INDEX syslog_expiry ON syslog_outbox(occurred_ticks);
        CREATE INDEX syslog_destination ON syslog_outbox(destination,occurred_ticks,id);
        CREATE TRIGGER syslog_insert_size AFTER INSERT ON syslog_outbox BEGIN
            UPDATE syslog_delivery_state SET queued_bytes=queued_bytes+NEW.size_bytes WHERE id=1; END;
        CREATE TRIGGER syslog_delete_size AFTER DELETE ON syslog_outbox BEGIN
            UPDATE syslog_delivery_state SET queued_bytes=queued_bytes-OLD.size_bytes WHERE id=1; END;
        """;
}
