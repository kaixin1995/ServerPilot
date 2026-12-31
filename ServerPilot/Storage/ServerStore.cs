using System.Collections.Concurrent;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Data.Sqlite;

namespace ServerPilot;

public sealed record ServerInput(string? Name, string? Host, int Port, string? Username, string? AuthType, string? Password, string? PrivateKey, string? Passphrase, string? HostFingerprint, string? Tags, string? Notes,
    bool UseServiceKey = false, bool TryKeyboard = false, string? Proxy = null, string? AllowedRemotePaths = null, string? SharedKeyId = null, string? JumpServerId = null,
    string? Provider = null, string? Region = null, string? ExpiresAt = null, string? BillingCycle = null, string? RenewalPrice = null,
    double? TrafficLimitGb = null, int? TrafficResetDay = null, bool Disabled = false, string? SecurityTier = null, bool IsCanary = false,
    string? Transport = null, string? OsType = null);
public sealed record SharedKeyInput(string? Name, string? PrivateKey, string? Passphrase, string? Notes = null);
public sealed record ServerView(string Id, string Name, string Host, int Port, string Username, string AuthType, string HostFingerprint, string Tags, string Notes, string UpdatedAt,
    bool UseServiceKey, bool TryKeyboard, string Proxy, string AllowedRemotePaths, string JumpServerId = "", string SharedKeyId = "",
    string Provider = "", string Region = "", string ExpiresAt = "", string BillingCycle = "", string RenewalPrice = "",
    double? TrafficLimitGb = null, int? TrafficResetDay = null, bool Disabled = false, string SecurityTier = "standard", bool TierLocked = false, bool IsCanary = false,
    string Transport = "ssh", string OsType = "linux");
public sealed record Credential(string? Password, string? PrivateKey, string? Passphrase, string? ProxyUrl = null);
public sealed record StoredServer(ServerView View, Credential Credential);

public sealed class ServerStore(AppOptions options, VaultKeyManager vault, TierVaultManager tierVault)
{
    public static readonly AsyncLocal<bool> BatchDecryptScope = new();
    private readonly string _connectionString = new SqliteConnectionStringBuilder { DataSource = Path.Combine(options.DataDirectory, "serverpilot.db"), Mode = SqliteOpenMode.ReadWriteCreate }.ToString();
    private readonly ConcurrentDictionary<string, (string Name, string Version, DateTimeOffset At)> _mcpIdentityCache = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _authFailAuditCooldown = new(StringComparer.Ordinal);
    private readonly object _keyBackupLock = new();
    private readonly object _sessionEpochLock = new();
    private volatile string? _sessionEpochCache;

    private string KeyBackupDirectory => Path.Combine(options.DataDirectory, "key-backups");

    public event Action<string>? ServerChanged;

    private SqliteConnection Open()
    {
        var c = new SqliteConnection(_connectionString); c.Open();
        using var cmd = c.CreateCommand(); cmd.CommandText = "PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON; PRAGMA secure_delete=ON;"; cmd.ExecuteNonQuery();
        return c;
    }

    public void Initialize()
    {
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;";
        cmd.ExecuteNonQuery();
        cmd.CommandText = """
            CREATE TABLE IF NOT EXISTS servers(
                id TEXT PRIMARY KEY, name TEXT NOT NULL COLLATE NOCASE UNIQUE, host TEXT NOT NULL,
                port INTEGER NOT NULL, username TEXT NOT NULL, auth_type TEXT NOT NULL,
                host_fingerprint TEXT NOT NULL, tags TEXT NOT NULL, notes TEXT NOT NULL,
                credential TEXT NOT NULL, updated_at TEXT NOT NULL,
                use_service_key INTEGER NOT NULL DEFAULT 0, try_keyboard INTEGER NOT NULL DEFAULT 0, proxy TEXT NOT NULL DEFAULT '',
                allowed_remote_paths TEXT NOT NULL DEFAULT '', jump_server_id TEXT NOT NULL DEFAULT '', shared_key_id TEXT NOT NULL DEFAULT '',
                provider TEXT NOT NULL DEFAULT '', region TEXT NOT NULL DEFAULT '', expires_at TEXT NOT NULL DEFAULT '',
                billing_cycle TEXT NOT NULL DEFAULT '', renewal_price TEXT NOT NULL DEFAULT '',
                traffic_limit_gb REAL, traffic_reset_day INTEGER, disabled INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS audit(
                id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, actor TEXT NOT NULL,
                server_name TEXT NOT NULL, action TEXT NOT NULL, result TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT '', exit_code INTEGER, duration_ms INTEGER,
                client_ip TEXT NOT NULL DEFAULT '', client_name TEXT NOT NULL DEFAULT '');
            CREATE INDEX IF NOT EXISTS audit_at_idx ON audit(at);
            CREATE TABLE IF NOT EXISTS mcp_clients(
                id TEXT PRIMARY KEY, client_key TEXT NOT NULL UNIQUE,
                auth_kind TEXT NOT NULL, token_id TEXT NOT NULL DEFAULT '',
                token_name TEXT NOT NULL DEFAULT '', token_prefix TEXT NOT NULL DEFAULT '',
                client_name TEXT NOT NULL DEFAULT '', client_version TEXT NOT NULL DEFAULT '',
                user_agent TEXT NOT NULL DEFAULT '', client_ip TEXT NOT NULL DEFAULT '',
                init_count INTEGER NOT NULL DEFAULT 0, list_count INTEGER NOT NULL DEFAULT 0,
                tool_count INTEGER NOT NULL DEFAULT 0, fail_count INTEGER NOT NULL DEFAULT 0,
                last_method TEXT NOT NULL DEFAULT '', last_tool TEXT NOT NULL DEFAULT '',
                first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS mcp_clients_last_seen_idx ON mcp_clients(last_seen_at);
            CREATE TABLE IF NOT EXISTS shared_keys(
                id TEXT PRIMARY KEY, name TEXT NOT NULL COLLATE NOCASE UNIQUE, credential TEXT NOT NULL, created_at TEXT NOT NULL,
                algorithm TEXT NOT NULL DEFAULT '', fingerprint TEXT NOT NULL DEFAULT '', public_key TEXT NOT NULL DEFAULT '',
                has_passphrase INTEGER NOT NULL DEFAULT 0, notes TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT '');
            CREATE TABLE IF NOT EXISTS shared_key_history(
                id TEXT PRIMARY KEY, original_key_id TEXT NOT NULL, name TEXT NOT NULL,
                algorithm TEXT NOT NULL DEFAULT '', fingerprint TEXT NOT NULL DEFAULT '', public_key TEXT NOT NULL DEFAULT '',
                has_passphrase INTEGER NOT NULL DEFAULT 0, notes TEXT NOT NULL DEFAULT '',
                credential TEXT NOT NULL, reason TEXT NOT NULL, archived_at TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS shared_key_hist_at_idx ON shared_key_history(archived_at DESC);
            CREATE TABLE IF NOT EXISTS server_credential_history(
                id TEXT PRIMARY KEY, server_id TEXT NOT NULL, server_name TEXT NOT NULL,
                auth_type TEXT NOT NULL, shared_key_id TEXT NOT NULL DEFAULT '', shared_key_name TEXT NOT NULL DEFAULT '',
                credential TEXT NOT NULL, reason TEXT NOT NULL, archived_at TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS srv_cred_hist_idx ON server_credential_history(server_id, archived_at DESC);
            CREATE TABLE IF NOT EXISTS mcp_tokens(
                id TEXT PRIMARY KEY, name TEXT NOT NULL COLLATE NOCASE UNIQUE, prefix TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE, read_only INTEGER NOT NULL DEFAULT 0,
                allowed_tags TEXT NOT NULL DEFAULT '', allowed_server_ids TEXT NOT NULL DEFAULT '',
                expires_at TEXT, last_used_at TEXT, created_at TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS snippets(
                id TEXT PRIMARY KEY, name TEXT NOT NULL COLLATE NOCASE UNIQUE, category TEXT NOT NULL DEFAULT '通用',
                command TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS settings(
                key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS server_snapshots(
                server_id TEXT PRIMARY KEY, payload TEXT NOT NULL, checked_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS direct_leases(
                id TEXT PRIMARY KEY, server_id TEXT NOT NULL, server_name TEXT NOT NULL,
                host TEXT NOT NULL, port INTEGER NOT NULL, username TEXT NOT NULL,
                comment_tag TEXT NOT NULL, key_match TEXT NOT NULL, consume_token_hash TEXT NOT NULL,
                status TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL, expires_at TEXT NOT NULL,
                consumed_at TEXT, revoked_at TEXT, cleaned_at TEXT);
            CREATE INDEX IF NOT EXISTS direct_leases_cleanup_idx ON direct_leases(cleaned_at, expires_at);
            CREATE TABLE IF NOT EXISTS staging_meta(
                file_name TEXT PRIMARY KEY,
                owner_actor TEXT NOT NULL DEFAULT '',
                source_server_id TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS agent_enroll_tickets(
                id TEXT PRIMARY KEY,
                token_hash TEXT NOT NULL UNIQUE,
                hub_auth_key_enc TEXT NOT NULL,
                issued_by TEXT NOT NULL DEFAULT 'web',
                base_url TEXT NOT NULL,
                default_name TEXT NOT NULL DEFAULT '',
                default_tags TEXT NOT NULL DEFAULT '',
                default_port INTEGER NOT NULL DEFAULT 9527,
                allow_overwrite INTEGER NOT NULL DEFAULT 1,
                insecure_hub INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                max_uses INTEGER NOT NULL DEFAULT 1,
                uses INTEGER NOT NULL DEFAULT 0,
                revoked INTEGER NOT NULL DEFAULT 0,
                registered_json TEXT NOT NULL DEFAULT '[]');
            CREATE INDEX IF NOT EXISTS agent_enroll_exp_idx ON agent_enroll_tickets(expires_at);
            """;
        cmd.ExecuteNonQuery();
        EnsureColumns(c);
        SeedDefaultSnippets(c);
        CleanupAudit();
        if (!vault.IsSealed)
            RunPostUnsealMaintenanceCore(c);
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(Path.Combine(options.DataDirectory, "serverpilot.db"), UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    public void RunPostUnsealMaintenance()
    {
        if (vault.IsSealed) return;
        using var c = Open();
        RunPostUnsealMaintenanceCore(c);
    }

    private void RunPostUnsealMaintenanceCore(SqliteConnection c)
    {
        BackfillSharedKeyMetadata(c);
        EnsureInitialKeyBackup();
    }

    private static void EnsureColumns(SqliteConnection c)
    {
        EnsureTableColumns(c, "servers", [
            ("use_service_key", "ALTER TABLE servers ADD COLUMN use_service_key INTEGER NOT NULL DEFAULT 0"),
            ("try_keyboard", "ALTER TABLE servers ADD COLUMN try_keyboard INTEGER NOT NULL DEFAULT 0"),
            ("proxy", "ALTER TABLE servers ADD COLUMN proxy TEXT NOT NULL DEFAULT ''"),
            ("allowed_remote_paths", "ALTER TABLE servers ADD COLUMN allowed_remote_paths TEXT NOT NULL DEFAULT ''"),
            ("jump_server_id", "ALTER TABLE servers ADD COLUMN jump_server_id TEXT NOT NULL DEFAULT ''"),
            ("shared_key_id", "ALTER TABLE servers ADD COLUMN shared_key_id TEXT NOT NULL DEFAULT ''"),
            ("provider", "ALTER TABLE servers ADD COLUMN provider TEXT NOT NULL DEFAULT ''"),
            ("region", "ALTER TABLE servers ADD COLUMN region TEXT NOT NULL DEFAULT ''"),
            ("expires_at", "ALTER TABLE servers ADD COLUMN expires_at TEXT NOT NULL DEFAULT ''"),
            ("billing_cycle", "ALTER TABLE servers ADD COLUMN billing_cycle TEXT NOT NULL DEFAULT ''"),
            ("renewal_price", "ALTER TABLE servers ADD COLUMN renewal_price TEXT NOT NULL DEFAULT ''"),
            ("traffic_limit_gb", "ALTER TABLE servers ADD COLUMN traffic_limit_gb REAL"),
            ("traffic_reset_day", "ALTER TABLE servers ADD COLUMN traffic_reset_day INTEGER"),
            ("disabled", "ALTER TABLE servers ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0"),
            ("security_tier", "ALTER TABLE servers ADD COLUMN security_tier TEXT NOT NULL DEFAULT 'standard'"),
            ("is_canary", "ALTER TABLE servers ADD COLUMN is_canary INTEGER NOT NULL DEFAULT 0"),
            ("transport", "ALTER TABLE servers ADD COLUMN transport TEXT NOT NULL DEFAULT 'ssh'"),
            ("os_type", "ALTER TABLE servers ADD COLUMN os_type TEXT NOT NULL DEFAULT 'linux'")
        ]);
        EnsureTableColumns(c, "shared_keys", [
            ("algorithm", "ALTER TABLE shared_keys ADD COLUMN algorithm TEXT NOT NULL DEFAULT ''"),
            ("fingerprint", "ALTER TABLE shared_keys ADD COLUMN fingerprint TEXT NOT NULL DEFAULT ''"),
            ("public_key", "ALTER TABLE shared_keys ADD COLUMN public_key TEXT NOT NULL DEFAULT ''"),
            ("has_passphrase", "ALTER TABLE shared_keys ADD COLUMN has_passphrase INTEGER NOT NULL DEFAULT 0"),
            ("notes", "ALTER TABLE shared_keys ADD COLUMN notes TEXT NOT NULL DEFAULT ''"),
            ("updated_at", "ALTER TABLE shared_keys ADD COLUMN updated_at TEXT NOT NULL DEFAULT ''")
        ]);
        EnsureTableColumns(c, "audit", [
            ("detail", "ALTER TABLE audit ADD COLUMN detail TEXT NOT NULL DEFAULT ''"),
            ("exit_code", "ALTER TABLE audit ADD COLUMN exit_code INTEGER"),
            ("duration_ms", "ALTER TABLE audit ADD COLUMN duration_ms INTEGER"),
            ("client_ip", "ALTER TABLE audit ADD COLUMN client_ip TEXT NOT NULL DEFAULT ''"),
            ("client_name", "ALTER TABLE audit ADD COLUMN client_name TEXT NOT NULL DEFAULT ''")
        ]);
    }

    private static void EnsureTableColumns(SqliteConnection c, string table, (string Name, string Ddl)[] specs)
    {
        using var info = c.CreateCommand(); info.CommandText = $"PRAGMA table_info({table})";
        var columns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using (var r = info.ExecuteReader()) while (r.Read()) columns.Add(r.GetString(1));
        foreach (var (name, ddl) in specs)
        {
            if (columns.Contains(name)) continue;
            using var alter = c.CreateCommand(); alter.CommandText = ddl; alter.ExecuteNonQuery();
        }
    }

    private static void SeedDefaultSnippets(SqliteConnection c)
    {
        using var check = c.CreateCommand();
        check.CommandText = "SELECT value FROM settings WHERE key='snippets_seeded'";
        if (check.ExecuteScalar() is not null) return;

        var now = DateTimeOffset.UtcNow.ToString("O");
        var defaults = new (string Name, string Category, string Command, string Desc)[]
        {
            ("系统资源概览", "巡检", "uname -a && uptime && free -h && df -h -x tmpfs -x devtmpfs", "查看系统版本、运行时间、内存与磁盘使用情况"),
            ("监听端口列表", "网络", "ss -tulnp 2>/dev/null || netstat -tulnp 2>/dev/null", "查看本机所有 TCP/UDP 监听端口及对应进程"),
            ("Docker 容器状态", "容器", "docker ps -a --format 'table {{.Names}}\\t{{.Status}}\\t{{.Ports}}'", "列出所有 Docker 容器运行状态与端口映射"),
            ("Nginx 配置检测与重载", "Web服务", "nginx -t && systemctl reload nginx", "检查 Nginx 配置语法并无损重载"),
            ("异常 Systemd 服务", "巡检", "systemctl --failed --no-pager", "排查当前处于 failed 状态的系统服务"),
            ("磁盘大目录 Top15", "存储", "du -xhd 2 / 2>/dev/null | sort -hr | head -n 15", "快速定位根分区占用空间最大的目录")
        };

        foreach (var (name, category, command, desc) in defaults)
        {
            using var ins = c.CreateCommand();
            ins.CommandText = "INSERT OR IGNORE INTO snippets(id,name,category,command,description,updated_at) VALUES($id,$name,$cat,$cmd,$desc,$at)";
            ins.Parameters.AddWithValue("$id", Guid.NewGuid().ToString("N"));
            ins.Parameters.AddWithValue("$name", name);
            ins.Parameters.AddWithValue("$cat", category);
            ins.Parameters.AddWithValue("$cmd", command);
            ins.Parameters.AddWithValue("$desc", desc);
            ins.Parameters.AddWithValue("$at", now);
            ins.ExecuteNonQuery();
        }

        using var mark = c.CreateCommand();
        mark.CommandText = "INSERT OR REPLACE INTO settings(key,value,updated_at) VALUES('snippets_seeded','1',$at)";
        mark.Parameters.AddWithValue("$at", now);
        mark.ExecuteNonQuery();
    }

    public static string NormalizeTransport(string? transport) =>
        string.Equals(transport?.Trim(), "agent", StringComparison.OrdinalIgnoreCase) ? "agent" : "ssh";

    public static string NormalizeOsType(string? osType, string transport)
    {
        var t = (osType ?? "").Trim().ToLowerInvariant();
        if (t is "windows" or "win") return "windows";
        if (t is "linux" or "unix" or "posix") return "linux";
        return transport == "agent" ? "windows" : "linux";
    }

    private ServerView View(SqliteDataReader r)
    {
        var id = r.GetString(0);
        var tier = TierVaultManager.NormalizeTier(r.IsDBNull(24) ? "standard" : r.GetString(24));
        var isCanary = !r.IsDBNull(25) && r.GetInt32(25) != 0;
        var transport = NormalizeTransport(r.IsDBNull(26) ? "ssh" : r.GetString(26));
        var osType = NormalizeOsType(r.IsDBNull(27) ? null : r.GetString(27), transport);
        var tierLocked = tier != "standard" && tierVault.IsLocked(tier);
        var rawNotes = r.GetString(8);
        var notes = tierLocked ? "" : DecryptTextForTierOrLegacy(rawNotes, $"servers.notes:{id}", tier);
        return new(
            id, r.GetString(1), r.GetString(2), r.GetInt32(3), r.GetString(4),
            r.GetString(5), r.GetString(6), r.GetString(7), notes, r.GetString(9),
            r.GetInt32(10) != 0, r.GetInt32(11) != 0, MaskProxy(r.GetString(12)), r.GetString(13), r.GetString(14), r.GetString(15),
            r.GetString(16), r.GetString(17), r.GetString(18), r.GetString(19), r.GetString(20),
            r.IsDBNull(21) ? null : r.GetDouble(21), r.IsDBNull(22) ? null : r.GetInt32(22), r.GetInt32(23) != 0,
            tier, tierLocked, isCanary, transport, osType);
    }

    public List<ServerView> List()
    {
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT id,name,host,port,username,auth_type,host_fingerprint,tags,notes,updated_at,use_service_key,try_keyboard,proxy,allowed_remote_paths,jump_server_id,shared_key_id,provider,region,expires_at,billing_cycle,renewal_price,traffic_limit_gb,traffic_reset_day,disabled,security_tier,is_canary,transport,os_type FROM servers ORDER BY name";
        using var r = cmd.ExecuteReader(); var rows = new List<ServerView>(); while (r.Read()) rows.Add(View(r)); return rows;
    }

    public StoredServer Get(string idOrName)
    {
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT id,name,host,port,username,auth_type,host_fingerprint,tags,notes,updated_at,use_service_key,try_keyboard,proxy,allowed_remote_paths,jump_server_id,shared_key_id,provider,region,expires_at,billing_cycle,renewal_price,traffic_limit_gb,traffic_reset_day,disabled,security_tier,is_canary,transport,os_type,credential FROM servers WHERE id=$id OR name=$id COLLATE NOCASE";
        cmd.Parameters.AddWithValue("$id", idOrName);
        using var r = cmd.ExecuteReader();
        if (!r.Read()) throw new ArgumentException("找不到指定服务器。请使用服务器 ID 或名称。");
        var view = View(r);
        if (view.TierLocked)
            throw new TierVaultSealedException(view.SecurityTier);
        var cred = DecryptCredentialForTier(r.GetString(28), $"servers.cred:{view.Id}", view.SecurityTier);
        if (string.IsNullOrWhiteSpace(cred.ProxyUrl) && !string.IsNullOrWhiteSpace(r.GetString(12)))
            cred = cred with { ProxyUrl = r.GetString(12) };
        if (view.Transport == "ssh" && view.AuthType == "privateKey" && !string.IsNullOrEmpty(view.SharedKeyId))
        {
            var shared = GetSharedKey(view.SharedKeyId);
            cred = new Credential(null, shared.PrivateKey, shared.Passphrase, cred.ProxyUrl);
        }
        return new(view, cred);
    }

    public ServerView Save(string? id, ServerInput input)
    {
        var previous = id is null ? null : Get(id); // Throws TierVaultSealedException if previous tier is locked
        var transport = NormalizeTransport(input.Transport ?? previous?.View.Transport);
        var osType = NormalizeOsType(input.OsType ?? previous?.View.OsType, transport);

        var name = Required(input.Name, "名称", 80); var host = Required(input.Host, "地址", 255);
        var username = transport == "agent"
            ? (string.IsNullOrWhiteSpace(input.Username) ? "agent" : Optional(input.Username, 128))
            : Required(input.Username, "用户名", 128);
        var auth = transport == "agent"
            ? "agentToken"
            : Required(input.AuthType, "认证方式", 20);
        var fingerprint = Required(input.HostFingerprint, transport == "agent" ? "Agent TLS 证书指纹" : "SSH 主机指纹", 100);
        if (!Regex.IsMatch(fingerprint, @"^SHA256:[A-Za-z0-9+/]{43}$"))
            throw new ArgumentException(transport == "agent" ? "TLS 证书指纹应为 SHA256: 开头的指纹。" : "主机指纹应为 SHA256: 开头的 OpenSSH 指纹。");
        if (input.Port is < 1 or > 65535) throw new ArgumentException(transport == "agent" ? "Agent 端口无效。" : "SSH 端口无效。");
        if (transport == "ssh" && auth is not ("password" or "privateKey" or "sshCert"))
            throw new ArgumentException("请选择密码、私钥或 ZeroGate SSH CA 短期证书认证。");
        if (host.Any(char.IsWhiteSpace) || host.Contains('/') || host.Contains('@')) throw new ArgumentException("服务器地址无效。");

        var targetTier = TierVaultManager.NormalizeTier(input.SecurityTier ?? previous?.View.SecurityTier ?? "standard");
        if (targetTier != "standard")
        {
            if (!tierVault.IsInitialized(targetTier))
                throw new InvalidOperationException($"安全域「{TierVaultManager.GetTierLabel(targetTier)}」尚未初始化，请先在「安全与设置 → 零信任分域保险库」设置独立解锁口令。");
            if (tierVault.IsLocked(targetTier))
                throw new TierVaultSealedException(targetTier);
        }
        var isCanary = input.IsCanary;
        var tierChanged = previous is not null && !string.Equals(previous.View.SecurityTier, targetTier, StringComparison.OrdinalIgnoreCase);

        var rawProxyInput = (input.Proxy ?? "").Trim();
        string? effectiveProxyUrl;
        if (rawProxyInput.Length == 0)
        {
            effectiveProxyUrl = null;
        }
        else if (previous is not null && rawProxyInput == previous.View.Proxy && !string.IsNullOrWhiteSpace(previous.Credential.ProxyUrl))
        {
            effectiveProxyUrl = previous.Credential.ProxyUrl;
        }
        else
        {
            if (rawProxyInput.Length > 2048 || rawProxyInput.Contains('\0')) throw new ArgumentException("代理地址无效。");
            ValidateProxy(rawProxyInput);
            effectiveProxyUrl = rawProxyInput;
        }
        var maskedProxy = effectiveProxyUrl is null ? "" : MaskProxy(effectiveProxyUrl);

        var jumpServerId = (input.JumpServerId ?? "").Trim();
        var allowedRemote = NormalizeRemoteRoots(input.AllowedRemotePaths, osType);
        var sameAuth = previous?.View.AuthType == auth;
        var sharedKeyId = transport == "ssh" && auth == "privateKey" ? (input.SharedKeyId ?? "").Trim() : "";

        Credential credential;
        if (transport == "agent")
        {
            var tokenVal = !string.IsNullOrEmpty(input.Password) ? input.Password.Trim() : sameAuth ? previous?.Credential.Password : null;
            credential = new Credential(tokenVal, null, null, effectiveProxyUrl);
        }
        else if (auth == "privateKey" && !string.IsNullOrEmpty(sharedKeyId))
        {
            var shared = GetSharedKey(sharedKeyId);
            if (targetTier != "standard")
            {
                // Blast-radius isolation: never let Tier 1/2 servers depend on Tier 0 shared_keys!
                credential = new Credential(null, shared.PrivateKey, shared.Passphrase, effectiveProxyUrl);
                sharedKeyId = "";
            }
            else
            {
                credential = new Credential(null, null, null, effectiveProxyUrl);
            }
        }
        else if (auth == "sshCert")
        {
            // Ephemeral OpenSSH User Certificate mode: ZERO static private key or password stored in SQLite!
            credential = new Credential(null, null, null, effectiveProxyUrl);
        }
        else if (auth == "password")
        {
            credential = new Credential(!string.IsNullOrEmpty(input.Password) ? input.Password : sameAuth ? previous?.Credential.Password : null, null, null, effectiveProxyUrl);
        }
        else
        {
            var prevWasInline = sameAuth && string.IsNullOrEmpty(previous?.View.SharedKeyId);
            credential = new Credential(null,
                !string.IsNullOrWhiteSpace(input.PrivateKey) ? input.PrivateKey : prevWasInline ? previous?.Credential.PrivateKey : null,
                !string.IsNullOrEmpty(input.PrivateKey) ? input.Passphrase : !string.IsNullOrEmpty(input.Passphrase) ? input.Passphrase : prevWasInline ? previous?.Credential.Passphrase : null,
                effectiveProxyUrl);
        }

        if (transport == "agent")
        {
            if (string.IsNullOrWhiteSpace(credential.Password)) throw new ArgumentException("请输入 Windows Agent 认证密钥。");
        }
        else if (!input.UseServiceKey && string.IsNullOrEmpty(sharedKeyId) && auth != "sshCert")
        {
            if (auth == "password" && string.IsNullOrEmpty(credential.Password)) throw new ArgumentException("请输入 SSH 密码。");
            if (auth == "privateKey" && string.IsNullOrWhiteSpace(credential.PrivateKey)) throw new ArgumentException("请选择共享密钥或输入 SSH 私钥。");
        }
        if ((credential.Password?.Length ?? 0) > 4096 || (credential.PrivateKey?.Length ?? 0) > 65536 || (credential.Passphrase?.Length ?? 0) > 4096) throw new ArgumentException("凭据过长。");
        id ??= Guid.NewGuid().ToString("N");

        if (!string.IsNullOrEmpty(jumpServerId))
            ValidateJumpChain(id, jumpServerId);

        var provider = Optional(input.Provider, 80);
        var region = Optional(input.Region, 80);
        var expiresAt = (input.ExpiresAt ?? "").Trim();
        if (expiresAt.Length > 0 && !DateOnly.TryParseExact(expiresAt, "yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out _))
            throw new ArgumentException("到期日期格式应为 YYYY-MM-DD。");
        var billingCycle = Optional(input.BillingCycle, 40);
        var renewalPrice = Optional(input.RenewalPrice, 40);
        var trafficLimitGb = input.TrafficLimitGb;
        if (trafficLimitGb.HasValue && (double.IsNaN(trafficLimitGb.Value) || double.IsInfinity(trafficLimitGb.Value) || trafficLimitGb.Value <= 0 || trafficLimitGb.Value > 10_000_000))
            throw new ArgumentException("月流量限额应在 0–10000000 GB 之间。");
        var trafficResetDay = input.TrafficResetDay;
        if (trafficResetDay.HasValue && trafficResetDay.Value is < 1 or > 31)
            throw new ArgumentException("流量重置日应在 1–31 之间。");

        var notes = Optional(input.Notes, 1000);
        var updated = DateTimeOffset.UtcNow.ToString("O");
        using var c = Open();
        using var tx = c.BeginTransaction();
        if (previous is not null)
        {
            var credChanged = !string.Equals(previous.View.AuthType, auth, StringComparison.OrdinalIgnoreCase)
                || !string.Equals(previous.View.SharedKeyId, sharedKeyId, StringComparison.OrdinalIgnoreCase)
                || !string.IsNullOrEmpty(input.Password)
                || !string.IsNullOrWhiteSpace(input.PrivateKey)
                || !string.IsNullOrEmpty(input.Passphrase);
            if (credChanged) ArchiveServerCredential(c, previous, "server_update", targetTier, tx);
            if (tierChanged) ReencryptServerHistoryAndSnapshotTx(c, tx, id, targetTier);
        }
        using var cmd = c.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO servers (id,name,host,port,username,auth_type,host_fingerprint,tags,notes,credential,updated_at,use_service_key,try_keyboard,proxy,allowed_remote_paths,jump_server_id,shared_key_id,provider,region,expires_at,billing_cycle,renewal_price,traffic_limit_gb,traffic_reset_day,disabled,security_tier,is_canary,transport,os_type)
            VALUES ($id,$name,$host,$port,$username,$auth,$fp,$tags,$notes,$credential,$updated,$serviceKey,$keyboard,$proxy,$allowed,$jump,$sharedKey,$provider,$region,$expiresAt,$billingCycle,$renewalPrice,$trafficLimit,$trafficReset,$disabled,$tier,$canary,$transport,$osType)
            ON CONFLICT(id) DO UPDATE SET name=$name,host=$host,port=$port,username=$username,auth_type=$auth,
              host_fingerprint=$fp,tags=$tags,notes=$notes,credential=$credential,updated_at=$updated,
              use_service_key=$serviceKey,try_keyboard=$keyboard,proxy=$proxy,allowed_remote_paths=$allowed,jump_server_id=$jump,shared_key_id=$sharedKey,
              provider=$provider,region=$region,expires_at=$expiresAt,billing_cycle=$billingCycle,renewal_price=$renewalPrice,traffic_limit_gb=$trafficLimit,traffic_reset_day=$trafficReset,disabled=$disabled,security_tier=$tier,is_canary=$canary,transport=$transport,os_type=$osType
            """;
        var effectiveUseServiceKey = transport == "ssh" && input.UseServiceKey;
        var effectiveTryKeyboard = transport == "ssh" && input.TryKeyboard;
        foreach (var (k, v) in new Dictionary<string, object>
        {
            ["$id"] = id, ["$name"] = name, ["$host"] = host, ["$port"] = input.Port, ["$username"] = username,
            ["$auth"] = auth, ["$fp"] = fingerprint, ["$tags"] = Optional(input.Tags, 300), ["$notes"] = EncryptTextForTier(notes, $"servers.notes:{id}", targetTier),
            ["$credential"] = EncryptCredentialForTier(credential, $"servers.cred:{id}", targetTier), ["$updated"] = updated, ["$serviceKey"] = effectiveUseServiceKey ? 1 : 0,
            ["$keyboard"] = effectiveTryKeyboard ? 1 : 0, ["$proxy"] = maskedProxy, ["$allowed"] = allowedRemote, ["$jump"] = jumpServerId, ["$sharedKey"] = sharedKeyId,
            ["$provider"] = provider, ["$region"] = region, ["$expiresAt"] = expiresAt, ["$billingCycle"] = billingCycle, ["$renewalPrice"] = renewalPrice,
            ["$trafficLimit"] = (object?)trafficLimitGb ?? DBNull.Value, ["$trafficReset"] = (object?)trafficResetDay ?? DBNull.Value,
            ["$disabled"] = input.Disabled ? 1 : 0, ["$tier"] = targetTier, ["$canary"] = isCanary ? 1 : 0,
            ["$transport"] = transport, ["$osType"] = osType
        }) cmd.Parameters.AddWithValue(k, v);
        try { cmd.ExecuteNonQuery(); } catch (SqliteException e) when (e.SqliteErrorCode == 19) { throw new ArgumentException("服务器名称已存在。"); }
        tx.Commit();
        var auditDetail = tierChanged ? $"安全域变更：{previous!.View.SecurityTier} -> {targetTier}{(isCanary ? "（蜜罐）" : "")}" : (isCanary ? "已标记为安全蜜罐诱饵主机" : "");
        Audit("web", name, previous is null ? "server.create" : "server.update", "success", auditDetail, alwaysRecordDetail: auditDetail.Length > 0);
        ServerChanged?.Invoke(id);
        return new(id, name, host, input.Port, username, auth, fingerprint, Optional(input.Tags, 300), notes, updated,
            effectiveUseServiceKey, effectiveTryKeyboard, maskedProxy, allowedRemote, jumpServerId, sharedKeyId,
            provider, region, expiresAt, billingCycle, renewalPrice, trafficLimitGb, trafficResetDay, input.Disabled,
            targetTier, false, isCanary, transport, osType);
    }

    public ServerView SetServerDisabled(string id, bool disabled)
    {
        var server = Get(id).View;
        var updated = DateTimeOffset.UtcNow.ToString("O");
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "UPDATE servers SET disabled=$d, updated_at=$at WHERE id=$id";
        cmd.Parameters.AddWithValue("$d", disabled ? 1 : 0);
        cmd.Parameters.AddWithValue("$at", updated);
        cmd.Parameters.AddWithValue("$id", server.Id);
        cmd.ExecuteNonQuery();
        Audit("web", server.Name, disabled ? "server.disable" : "server.enable", "success",
            disabled ? "已禁用：从 MCP 中隐藏且停止探针扫描" : "已启用：恢复 MCP 可见性与探针扫描", alwaysRecordDetail: true);
        ServerChanged?.Invoke(server.Id);
        return server with { Disabled = disabled, UpdatedAt = updated };
    }

    public void BindServerToSharedKey(string serverId, string sharedKeyId)
    {
        var server = Get(serverId);
        if (server.View.SecurityTier != "standard")
            throw new InvalidOperationException($"安全域「{TierVaultManager.GetTierLabel(server.View.SecurityTier)}」服务器禁止绑定日常域共享密钥，以防止爆炸半径扩散。请使用「一键转为一机一密」。");
        var key = GetSharedKeySummary(sharedKeyId);
        var newCred = new Credential(null, null, null, server.Credential.ProxyUrl);
        var updated = DateTimeOffset.UtcNow.ToString("O");
        using (var c = Open())
        using (var tx = c.BeginTransaction())
        {
            ArchiveServerCredential(c, server, "bind_key", server.View.SecurityTier, tx);
            using var cmd = c.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = "UPDATE servers SET auth_type='privateKey', shared_key_id=$keyId, credential=$cred, updated_at=$at WHERE id=$id";
            cmd.Parameters.AddWithValue("$keyId", sharedKeyId);
            cmd.Parameters.AddWithValue("$cred", EncryptCredentialForTier(newCred, $"servers.cred:{server.View.Id}", server.View.SecurityTier));
            cmd.Parameters.AddWithValue("$at", updated);
            cmd.Parameters.AddWithValue("$id", server.View.Id);
            cmd.ExecuteNonQuery();
            tx.Commit();
        }
        try { Audit("web", server.View.Name, "server.bind_key", "success", $"绑定密钥：{key.Name} ({key.Algorithm} · {key.Fingerprint})（原凭证已自动归档）", alwaysRecordDetail: true); } catch { }
        try { ServerChanged?.Invoke(server.View.Id); } catch { }
    }

    public void ApplySshCertAuth(string serverId, string caFingerprint, bool clearHistory, string actor)
    {
        var server = Get(serverId);
        var tier = server.View.SecurityTier;
        var updated = DateTimeOffset.UtcNow.ToString("O");
        var newCred = new Credential(null, null, null, server.Credential.ProxyUrl);
        using var c = Open();
        using var tx = c.BeginTransaction();
        if (!clearHistory && server.View.AuthType != "sshCert")
            ArchiveServerCredential(c, server, "enable_ssh_ca", tier, tx);
        if (clearHistory)
        {
            using var del = c.CreateCommand();
            del.Transaction = tx;
            del.CommandText = "DELETE FROM server_credential_history WHERE server_id=$sid";
            del.Parameters.AddWithValue("$sid", server.View.Id);
            del.ExecuteNonQuery();
        }
        using var cmd = c.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "UPDATE servers SET auth_type='sshCert', shared_key_id='', credential=$cred, updated_at=$at WHERE id=$id";
        cmd.Parameters.AddWithValue("$cred", EncryptCredentialForTier(newCred, $"servers.cred:{server.View.Id}", tier));
        cmd.Parameters.AddWithValue("$at", updated);
        cmd.Parameters.AddWithValue("$id", server.View.Id);
        cmd.ExecuteNonQuery();
        tx.Commit();
        var detail = $"已切换为 ZeroGate SSH CA 短期证书认证（零静态私钥 · CA {caFingerprint}）{(clearHistory ? " · 已清除旧静态凭证历史" : " · 旧凭证已归档可回滚")}";
        Audit(actor, server.View.Name, "server.enable_ssh_ca", "success", detail, alwaysRecordDetail: true);
        try { ServerChanged?.Invoke(server.View.Id); } catch { }
    }

    public void ApplyUniqueKeyRotation(string serverId, string privateKeyPem, string? passphrase, string fingerprint, bool restrictedFromIp, bool removedOldKey, string actor)
    {
        var server = Get(serverId);
        var tier = server.View.SecurityTier;
        var updated = DateTimeOffset.UtcNow.ToString("O");
        var newCred = new Credential(null, privateKeyPem, string.IsNullOrEmpty(passphrase) ? null : passphrase, server.Credential.ProxyUrl);
        using var c = Open();
        using var tx = c.BeginTransaction();
        ArchiveServerCredential(c, server, "rotate_unique_key", tier, tx);
        using var cmd = c.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "UPDATE servers SET auth_type='privateKey', shared_key_id='', credential=$cred, updated_at=$at WHERE id=$id";
        cmd.Parameters.AddWithValue("$cred", EncryptCredentialForTier(newCred, $"servers.cred:{server.View.Id}", tier));
        cmd.Parameters.AddWithValue("$at", updated);
        cmd.Parameters.AddWithValue("$id", server.View.Id);
        cmd.ExecuteNonQuery();
        tx.Commit();
        var detail = $"已切换为一机一密（Ed25519 · {fingerprint}）{(string.IsNullOrEmpty(passphrase) ? "" : " · 含私钥口令")}{(restrictedFromIp ? " · 已绑定来源 IP" : "")}{(removedOldKey ? " · 已移除旧公钥" : " · 保留旧登录方式防失联")}（原凭证已归档可回滚）";
        Audit(actor, server.View.Name, "server.rotate_unique_key", "success", detail, alwaysRecordDetail: true);
        try { ServerChanged?.Invoke(server.View.Id); } catch { }
    }

    private void ArchiveServerCredential(SqliteConnection c, StoredServer prev, string reason, string? targetTier = null, SqliteTransaction? tx = null)
    {
        var tier = TierVaultManager.NormalizeTier(targetTier ?? prev.View.SecurityTier);
        var sharedName = "";
        if (!string.IsNullOrEmpty(prev.View.SharedKeyId))
        {
            using var sk = c.CreateCommand();
            sk.Transaction = tx;
            sk.CommandText = "SELECT name FROM shared_keys WHERE id=$id";
            sk.Parameters.AddWithValue("$id", prev.View.SharedKeyId);
            sharedName = sk.ExecuteScalar() as string ?? "";
        }
        var histId = Guid.NewGuid().ToString("N");
        using var ins = c.CreateCommand();
        ins.Transaction = tx;
        ins.CommandText = """
            INSERT INTO server_credential_history(id,server_id,server_name,auth_type,shared_key_id,shared_key_name,credential,reason,archived_at)
            VALUES($id,$sid,$sname,$auth,$skid,$skname,$cred,$reason,$at)
            """;
        ins.Parameters.AddWithValue("$id", histId);
        ins.Parameters.AddWithValue("$sid", prev.View.Id);
        ins.Parameters.AddWithValue("$sname", prev.View.Name);
        ins.Parameters.AddWithValue("$auth", prev.View.AuthType);
        ins.Parameters.AddWithValue("$skid", prev.View.SharedKeyId);
        ins.Parameters.AddWithValue("$skname", sharedName);
        ins.Parameters.AddWithValue("$cred", EncryptCredentialForTier(prev.Credential, $"server_cred_history.cred:{histId}", tier));
        ins.Parameters.AddWithValue("$reason", reason);
        ins.Parameters.AddWithValue("$at", DateTimeOffset.UtcNow.ToString("O"));
        ins.ExecuteNonQuery();

        using var prune = c.CreateCommand();
        prune.Transaction = tx;
        prune.CommandText = """
            DELETE FROM server_credential_history
            WHERE server_id=$sid AND id NOT IN (
                SELECT id FROM server_credential_history WHERE server_id=$sid ORDER BY archived_at DESC LIMIT 15
            )
            """;
        prune.Parameters.AddWithValue("$sid", prev.View.Id);
        prune.ExecuteNonQuery();
    }

    public List<ServerCredentialHistoryView> ListServerCredentialHistory(string serverId)
    {
        var server = Get(serverId);
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = """
            SELECT id,server_id,server_name,auth_type,shared_key_id,shared_key_name,reason,archived_at
            FROM server_credential_history
            WHERE server_id=$sid
            ORDER BY archived_at DESC LIMIT 15
            """;
        cmd.Parameters.AddWithValue("$sid", server.View.Id);
        using var r = cmd.ExecuteReader();
        var list = new List<ServerCredentialHistoryView>();
        while (r.Read())
        {
            var authType = r.GetString(3);
            var skid = r.GetString(4);
            var skname = r.GetString(5);
            var summary = authType == "agentToken"
                ? "Windows Agent 独立密钥"
                : authType == "sshCert"
                    ? "ZeroGate SSH CA 短期证书（零静态私钥）"
                    : authType == "password"
                        ? "SSH 密码认证"
                        : !string.IsNullOrEmpty(skid)
                            ? $"共享密钥：{(string.IsNullOrEmpty(skname) ? skid : skname)}"
                            : "服务器独立私钥";
            list.Add(new(r.GetString(0), r.GetString(1), r.GetString(2), authType, skid, skname, summary, r.GetString(6), r.GetString(7)));
        }
        return list;
    }

    public ServerView RestoreServerCredentialHistory(string serverId, string historyId)
    {
        var current = Get(serverId);
        using var c = Open();
        string authType, sharedKeyId, sharedKeyName, encCred;
        using (var sel = c.CreateCommand())
        {
            sel.CommandText = "SELECT auth_type,shared_key_id,shared_key_name,credential FROM server_credential_history WHERE id=$hid AND server_id=$sid";
            sel.Parameters.AddWithValue("$hid", historyId);
            sel.Parameters.AddWithValue("$sid", current.View.Id);
            using var r = sel.ExecuteReader();
            if (!r.Read()) throw new ArgumentException("找不到指定的历史凭证记录。");
            authType = r.GetString(0);
            sharedKeyId = r.GetString(1);
            sharedKeyName = r.GetString(2);
            encCred = r.GetString(3);
        }

        var restoredCred = DecryptCredentialForTier(encCred, $"server_cred_history.cred:{historyId}", current.View.SecurityTier);
        var effectiveSharedKeyId = sharedKeyId;
        var effectiveCred = new Credential(restoredCred.Password, restoredCred.PrivateKey, restoredCred.Passphrase, current.Credential.ProxyUrl ?? restoredCred.ProxyUrl);

        if (authType == "privateKey" && !string.IsNullOrEmpty(sharedKeyId))
        {
            // Ensure referenced shared key still exists; if deleted, recover private key material from shared_key_history as inline privateKey
            using var chk = c.CreateCommand();
            chk.CommandText = "SELECT COUNT(*) FROM shared_keys WHERE id=$id";
            chk.Parameters.AddWithValue("$id", sharedKeyId);
            if ((long)chk.ExecuteScalar()! == 0)
            {
                using var hsel = c.CreateCommand();
                hsel.CommandText = "SELECT id, credential FROM shared_key_history WHERE original_key_id=$id ORDER BY archived_at DESC LIMIT 1";
                hsel.Parameters.AddWithValue("$id", sharedKeyId);
                using var hr = hsel.ExecuteReader();
                if (hr.Read())
                {
                    var hk = Decrypt(hr.GetString(1), $"shared_key_history.cred:{hr.GetString(0)}");
                    effectiveSharedKeyId = "";
                    effectiveCred = new Credential(null, hk.PrivateKey, hk.Passphrase, current.Credential.ProxyUrl);
                }
                else
                {
                    throw new ArgumentException("原关联的共享密钥已不存在且无历史归档，无法恢复。");
                }
            }
            else if (current.View.SecurityTier != "standard")
            {
                // Detach from Tier 0 shared_keys when restoring into Tier 1/2
                var sk = GetSharedKey(sharedKeyId);
                effectiveSharedKeyId = "";
                effectiveCred = new Credential(null, sk.PrivateKey, sk.Passphrase, current.Credential.ProxyUrl);
            }
        }

        ArchiveServerCredential(c, current, "before_restore", current.View.SecurityTier);
        var updated = DateTimeOffset.UtcNow.ToString("O");
        using (var upd = c.CreateCommand())
        {
            upd.CommandText = "UPDATE servers SET auth_type=$auth, shared_key_id=$skid, credential=$cred, updated_at=$at WHERE id=$id";
            upd.Parameters.AddWithValue("$auth", authType);
            upd.Parameters.AddWithValue("$skid", effectiveSharedKeyId);
            upd.Parameters.AddWithValue("$cred", EncryptCredentialForTier(effectiveCred, $"servers.cred:{current.View.Id}", current.View.SecurityTier));
            upd.Parameters.AddWithValue("$at", updated);
            upd.Parameters.AddWithValue("$id", current.View.Id);
            upd.ExecuteNonQuery();
        }
        var desc = authType == "password" ? "SSH 密码认证" : (!string.IsNullOrEmpty(sharedKeyName) ? $"共享密钥 {sharedKeyName}" : "独立私钥");
        Audit("web", current.View.Name, "server.restore_credential", "success", $"已回滚至历史凭证：{desc}", alwaysRecordDetail: true);
        ServerChanged?.Invoke(current.View.Id);
        return Get(current.View.Id).View;
    }

    private void ValidateJumpChain(string serverId, string jumpServerId)
    {
        if (string.Equals(serverId, jumpServerId, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("不能将服务器自身设为跳板机。");
        var all = List().ToDictionary(s => s.Id, StringComparer.OrdinalIgnoreCase);
        if (!all.TryGetValue(jumpServerId, out var current))
            throw new ArgumentException("指定的跳板机服务器不存在。");
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { serverId };
        var depth = 0;
        while (current is not null)
        {
            if (current.Transport != "ssh")
                throw new ArgumentException($"跳板机「{current.Name}」不是 SSH 服务器，跳板链路仅支持 Linux/SSH 主机。");
            if (!visited.Add(current.Id))
                throw new ArgumentException("跳板机链路存在循环依赖，请重新选择。");
            depth++;
            if (depth > 3)
                throw new ArgumentException("跳板机级联层数最多支持 3 级。");
            if (string.IsNullOrEmpty(current.JumpServerId)) break;
            all.TryGetValue(current.JumpServerId, out current);
        }
    }

    public void Delete(string id)
    {
        var s = Get(id);
        using var c = Open();
        using (var check = c.CreateCommand())
        {
            check.CommandText = "SELECT name FROM servers WHERE jump_server_id=$id LIMIT 1";
            check.Parameters.AddWithValue("$id", s.View.Id);
            if (check.ExecuteScalar() is string dependent)
                throw new ArgumentException($"服务器「{dependent}」正在使用该主机作为跳板机，请先修改其跳板机配置。");
        }
        using var cmd = c.CreateCommand();
        cmd.CommandText = "DELETE FROM servers WHERE id=$id";
        cmd.Parameters.AddWithValue("$id", s.View.Id);
        cmd.ExecuteNonQuery();
        DeleteSnapshot(s.View.Id);
        Audit("web", s.View.Name, "server.delete", "success");
        ServerChanged?.Invoke(s.View.Id);
    }

    public void SaveSnapshot(ServerSnapshot snap)
    {
        var tier = GetServerTierUnsafe(snap.ServerId);
        if (tier != "standard" && tierVault.IsLocked(tier)) return;
        var json = JsonSerializer.SerializeToUtf8Bytes(snap, ApiJsonContext.Default.ServerSnapshot);
        string payload;
        try { payload = EncryptBytesForTier(json, $"server_snapshots:{snap.ServerId}", tier); }
        finally { CryptographicOperations.ZeroMemory(json); }
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "INSERT OR REPLACE INTO server_snapshots(server_id, payload, checked_at) VALUES ($id, $payload, $at)";
        cmd.Parameters.AddWithValue("$id", snap.ServerId);
        cmd.Parameters.AddWithValue("$payload", payload);
        cmd.Parameters.AddWithValue("$at", snap.CheckedAt);
        cmd.ExecuteNonQuery();
    }

    public List<ServerSnapshot> LoadSnapshots(HashSet<string>? onlyServerIds = null)
    {
        var list = new List<ServerSnapshot>();
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT s.server_id, s.payload FROM server_snapshots s INNER JOIN servers srv ON srv.id = s.server_id";
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            var sid = r.GetString(0);
            if (onlyServerIds is not null && !onlyServerIds.Contains(sid)) continue;
            try
            {
                var raw = r.GetString(1);
                ServerSnapshot? snap;
                if (raw.StartsWith("v2:", StringComparison.Ordinal) || raw.StartsWith("t1:", StringComparison.Ordinal) || raw.StartsWith("t2:", StringComparison.Ordinal))
                {
                    var plain = DecryptBytesAnyTier(raw, $"server_snapshots:{sid}");
                    try { snap = JsonSerializer.Deserialize(plain, ApiJsonContext.Default.ServerSnapshot); }
                    finally { CryptographicOperations.ZeroMemory(plain); }
                }
                else
                {
                    snap = JsonSerializer.Deserialize(raw, ApiJsonContext.Default.ServerSnapshot);
                }
                if (snap is not null) list.Add(snap);
            }
            catch (VaultSealedException) { throw; }
            catch (TierVaultSealedException) { /* Skip locked tier snapshot cleanly */ }
            catch { }
        }
        return list;
    }

    public void DeleteSnapshot(string serverId)
    {
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "DELETE FROM server_snapshots WHERE server_id=$id";
        cmd.Parameters.AddWithValue("$id", serverId);
        cmd.ExecuteNonQuery();
    }

    // --- Audit ---
    public void Audit(string actor, string server, string action, string result, string? detail = null, int? exitCode = null, long? durationMs = null, string? clientIp = null, bool alwaysRecordDetail = false, string? clientName = null)
    {
        var ambient = RequestAuditContext.Current.Value;
        var effectiveIp = !string.IsNullOrWhiteSpace(clientIp) ? clientIp.Trim() : (ambient?.ClientIp ?? "");
        var effectiveClient = !string.IsNullOrWhiteSpace(clientName) ? clientName.Trim() : (ambient?.ClientName ?? "");
        if (effectiveClient.Length > 120) effectiveClient = effectiveClient[..120];
        var storedDetail = !string.IsNullOrEmpty(detail) && (alwaysRecordDetail || GetAuditRecordDetails()) ? RedactDetail(detail) : "";
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "INSERT INTO audit(at,actor,server_name,action,result,detail,exit_code,duration_ms,client_ip,client_name) VALUES ($at,$actor,$server,$action,$result,$detail,$exitCode,$durationMs,$clientIp,$clientName)";
        cmd.Parameters.AddWithValue("$at", DateTimeOffset.UtcNow.ToString("O"));
        cmd.Parameters.AddWithValue("$actor", actor);
        cmd.Parameters.AddWithValue("$server", server);
        cmd.Parameters.AddWithValue("$action", action);
        cmd.Parameters.AddWithValue("$result", result);
        cmd.Parameters.AddWithValue("$detail", storedDetail);
        cmd.Parameters.AddWithValue("$exitCode", exitCode.HasValue ? exitCode.Value : DBNull.Value);
        cmd.Parameters.AddWithValue("$durationMs", durationMs.HasValue ? durationMs.Value : DBNull.Value);
        cmd.Parameters.AddWithValue("$clientIp", effectiveIp);
        cmd.Parameters.AddWithValue("$clientName", effectiveClient);
        cmd.ExecuteNonQuery();
    }

    public static string RedactDetail(string input)
    {
        var s = input.Replace("\r", " ").Replace("\n", " ").Trim();
        s = Regex.Replace(s, @"-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----.*?-----END [A-Z0-9 ]+PRIVATE KEY-----", "[REDACTED_KEY]", RegexOptions.Singleline);
        s = Regex.Replace(s, @"(?i)(password|passwd|pwd|token|secret|api[_-]?key|passphrase)(\s*[:=]\s*)(\S+)", "$1$2***");
        s = Regex.Replace(s, @"(?i)(Bearer\s+)([A-Za-z0-9\-._~+/]+=*)", "$1***");
        s = Regex.Replace(s, @"(?i)(sshpass\s+-p\s+)(\S+)", "$1***");
        s = Regex.Replace(s, @"(?i)(mysql[^\n]*?\s-p)([^\s;]+)", "$1***");
        return s.Length > 1000 ? s[..1000] + "…" : s;
    }

    public const int McpClientRetentionDays = 7;

    public void CleanupAudit()
    {
        var auditCutoff = DateTimeOffset.UtcNow.AddDays(-30).ToString("O");
        var clientCutoff = DateTimeOffset.UtcNow.AddDays(-McpClientRetentionDays).ToString("O");
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "DELETE FROM audit WHERE at < $cutoff";
        cmd.Parameters.AddWithValue("$cutoff", auditCutoff);
        cmd.ExecuteNonQuery();

        using var cleanClients = c.CreateCommand();
        cleanClients.CommandText = "DELETE FROM mcp_clients WHERE last_seen_at < $cutoff";
        cleanClients.Parameters.AddWithValue("$cutoff", clientCutoff);
        if (cleanClients.ExecuteNonQuery() > 0)
            _mcpIdentityCache.Clear();
    }

    private static (string Where, Dictionary<string, object> Params) BuildAuditFilter(string? server, string? actor, string? result, string? query, string? category = null)
    {
        var clauses = new List<string>();
        var p = new Dictionary<string, object>();
        if (!string.IsNullOrWhiteSpace(server)) { clauses.Add("server_name LIKE $server"); p["$server"] = "%" + server.Trim() + "%"; }
        if (!string.IsNullOrWhiteSpace(actor)) { clauses.Add("actor LIKE $actor"); p["$actor"] = "%" + actor.Trim() + "%"; }
        if (!string.IsNullOrWhiteSpace(result)) { clauses.Add("result = $result"); p["$result"] = result.Trim(); }
        if (!string.IsNullOrWhiteSpace(category))
        {
            switch (category.Trim().ToLowerInvariant())
            {
                case "keys":
                    clauses.Add("(action LIKE 'key.%' OR action LIKE 'mcp_token.%' OR action LIKE 'direct.%' OR action = 'server.bind_key' OR action = 'server.restore_credential')");
                    break;
                case "mcp":
                    clauses.Add("(actor LIKE 'mcp:%' OR action LIKE 'mcp.%')");
                    break;
                case "ssh":
                    clauses.Add("(action LIKE 'ssh.%' OR action LIKE 'sftp.%' OR action LIKE 'docker.%' OR action LIKE 'service.%')");
                    break;
                case "security":
                    clauses.Add("(action LIKE 'command.guard%' OR action LIKE 'security.%' OR action LIKE 'auth.%' OR action = 'mcp.auth_failed')");
                    break;
            }
        }
        if (!string.IsNullOrWhiteSpace(query))
        {
            clauses.Add("(server_name LIKE $q OR action LIKE $q OR detail LIKE $q OR actor LIKE $q OR client_ip LIKE $q OR client_name LIKE $q)");
            p["$q"] = "%" + query.Trim() + "%";
        }
        return (clauses.Count > 0 ? " WHERE " + string.Join(" AND ", clauses) : "", p);
    }

    public AuditPageResult AuditList(int page, int pageSize, string? server = null, string? actor = null, string? result = null, string? query = null, string? category = null)
    {
        if (page < 1 || pageSize is < 1 or > 100) throw new ArgumentException("页码无效，每页数量应在 1–100 之间。");
        CleanupAudit();
        var (where, parameters) = BuildAuditFilter(server, actor, result, query, category);
        using var c = Open(); using var transaction = c.BeginTransaction();
        using var count = c.CreateCommand(); count.Transaction = transaction; count.CommandText = "SELECT COUNT(*) FROM audit" + where;
        foreach (var (k, v) in parameters) count.Parameters.AddWithValue(k, v);
        var total = (long)count.ExecuteScalar()!; var totalPages = Math.Max(1, (total + pageSize - 1) / pageSize); page = (int)Math.Min(page, totalPages);
        using var cmd = c.CreateCommand(); cmd.Transaction = transaction;
        cmd.CommandText = "SELECT at,actor,server_name,action,result,detail,exit_code,duration_ms,client_ip,client_name FROM audit" + where + " ORDER BY id DESC LIMIT $limit OFFSET $offset";
        foreach (var (k, v) in parameters) cmd.Parameters.AddWithValue(k, v);
        cmd.Parameters.AddWithValue("$limit", pageSize); cmd.Parameters.AddWithValue("$offset", ((long)page - 1) * pageSize);
        using var r = cmd.ExecuteReader(); var rows = new List<AuditItem>();
        while (r.Read()) rows.Add(ReadAuditItem(r));
        return new(rows, page, pageSize, total, totalPages);
    }

    public List<AuditItem> AuditExport(string? server = null, string? actor = null, string? result = null, string? query = null, string? category = null)
    {
        CleanupAudit();
        var (where, parameters) = BuildAuditFilter(server, actor, result, query, category);
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT at,actor,server_name,action,result,detail,exit_code,duration_ms,client_ip,client_name FROM audit" + where + " ORDER BY id DESC LIMIT 5000";
        foreach (var (k, v) in parameters) cmd.Parameters.AddWithValue(k, v);
        using var r = cmd.ExecuteReader(); var rows = new List<AuditItem>();
        while (r.Read()) rows.Add(ReadAuditItem(r));
        return rows;
    }

    private static AuditItem ReadAuditItem(SqliteDataReader r) => new(
        r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4),
        r.IsDBNull(5) ? "" : r.GetString(5),
        r.IsDBNull(6) ? null : r.GetInt32(6),
        r.IsDBNull(7) ? null : r.GetInt64(7),
        r.IsDBNull(8) ? "" : r.GetString(8),
        r.IsDBNull(9) ? "" : r.GetString(9));

    // --- Shared Keys (Reference-Bound Key Vault) ---
    internal sealed record KeyMetadata(string Algorithm, string Fingerprint, string PublicKey, bool HasPassphrase);

    internal static KeyMetadata InspectPrivateKey(string privateKey, string? passphrase, string comment)
    {
        try
        {
            using var stream = new MemoryStream(Encoding.UTF8.GetBytes(privateKey));
            using var key = string.IsNullOrEmpty(passphrase) ? new Renci.SshNet.PrivateKeyFile(stream) : new Renci.SshNet.PrivateKeyFile(stream, passphrase);
            var alg = key.HostKeyAlgorithms.FirstOrDefault(a => a.Name == "ssh-rsa")
                ?? key.HostKeyAlgorithms.FirstOrDefault()
                ?? throw new ArgumentException("无法识别私钥算法。");
            var label = alg.Name switch
            {
                "ssh-ed25519" => "ED25519",
                "ssh-rsa" or "rsa-sha2-256" or "rsa-sha2-512" => "RSA",
                var s when s.StartsWith("ecdsa-", StringComparison.OrdinalIgnoreCase) => "ECDSA",
                var s => s.ToUpperInvariant()
            };
            var fp = "SHA256:" + Convert.ToBase64String(SHA256.HashData(alg.Data)).TrimEnd('=');
            var safeComment = Regex.Replace(comment, @"\s+", "-").Trim();
            if (safeComment.Length == 0) safeComment = "serverpilot";
            var pubKey = $"{alg.Name} {Convert.ToBase64String(alg.Data)} {safeComment}";
            return new(label, fp, pubKey, !string.IsNullOrEmpty(passphrase));
        }
        catch (Exception exception) when (exception is Renci.SshNet.Common.SshException or CryptographicException or ArgumentException or FormatException)
        {
            throw new ArgumentException("无法读取私钥，请检查文件格式和口令。");
        }
    }

    internal static string GeneratePrivateKeyPem(string algorithm, string? comment = null, string? passphrase = null) =>
        OpenSshKeyGenerator.Generate(algorithm, comment ?? "serverpilot", passphrase);

    private void BackfillSharedKeyMetadata(SqliteConnection c)
    {
        var pending = new List<(string Id, string Name, string Cred, string CreatedAt)>();
        using (var sel = c.CreateCommand())
        {
            sel.CommandText = "SELECT id,name,credential,created_at FROM shared_keys WHERE fingerprint='' OR public_key=''";
            using var r = sel.ExecuteReader();
            while (r.Read()) pending.Add((r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3)));
        }
        foreach (var (id, name, enc, createdAt) in pending)
        {
            try
            {
                var cred = Decrypt(enc, $"shared_keys.cred:{id}");
                if (string.IsNullOrWhiteSpace(cred.PrivateKey)) continue;
                var meta = InspectPrivateKey(cred.PrivateKey, cred.Passphrase, name);
                using var upd = c.CreateCommand();
                upd.CommandText = "UPDATE shared_keys SET algorithm=$alg,fingerprint=$fp,public_key=$pub,has_passphrase=$hp,updated_at=CASE WHEN updated_at='' THEN $at ELSE updated_at END WHERE id=$id";
                upd.Parameters.AddWithValue("$alg", meta.Algorithm);
                upd.Parameters.AddWithValue("$fp", meta.Fingerprint);
                upd.Parameters.AddWithValue("$pub", meta.PublicKey);
                upd.Parameters.AddWithValue("$hp", meta.HasPassphrase ? 1 : 0);
                upd.Parameters.AddWithValue("$at", createdAt);
                upd.Parameters.AddWithValue("$id", id);
                upd.ExecuteNonQuery();
            }
            catch { /* Ignore corrupted legacy rows during startup backfill */ }
        }
    }

    public List<SharedKeySummary> ListSharedKeys()
    {
        using var c = Open();
        var boundMap = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        using (var sCmd = c.CreateCommand())
        {
            sCmd.CommandText = "SELECT shared_key_id, name FROM servers WHERE shared_key_id != '' ORDER BY name";
            using var sr = sCmd.ExecuteReader();
            while (sr.Read())
            {
                var kid = sr.GetString(0);
                if (!boundMap.TryGetValue(kid, out var list)) boundMap[kid] = list = [];
                list.Add(sr.GetString(1));
            }
        }
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT id,name,algorithm,fingerprint,public_key,has_passphrase,notes,created_at,updated_at FROM shared_keys ORDER BY name";
        using var r = cmd.ExecuteReader();
        var rows = new List<SharedKeySummary>();
        while (r.Read())
        {
            var id = r.GetString(0);
            var created = r.GetString(7);
            var updated = r.GetString(8);
            rows.Add(new(id, r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetInt32(5) != 0, r.GetString(6), created, string.IsNullOrEmpty(updated) ? created : updated, boundMap.GetValueOrDefault(id) ?? []));
        }
        return rows;
    }

    public SharedKeySummary GetSharedKeySummary(string id) =>
        ListSharedKeys().FirstOrDefault(k => string.Equals(k.Id, id, StringComparison.OrdinalIgnoreCase))
        ?? throw new ArgumentException("找不到指定的共享私钥。");

    internal Credential GetSharedKeyCredential(string id) => GetSharedKey(id);

    private Credential GetSharedKey(string id)
    {
        using var c = Open(); using var cmd = c.CreateCommand(); cmd.CommandText = "SELECT credential FROM shared_keys WHERE id=$id"; cmd.Parameters.AddWithValue("$id", id);
        var encrypted = cmd.ExecuteScalar() as string ?? throw new ArgumentException("找不到指定的共享私钥。"); return Decrypt(encrypted, $"shared_keys.cred:{id}");
    }

    public SharedKeySummary AddSharedKey(SharedKeyInput input) => AddSharedKeyCore(input, generated: false);

    private SharedKeySummary AddSharedKeyCore(SharedKeyInput input, bool generated)
    {
        var name = Required(input.Name, "密钥名称", 80); var privateKey = input.PrivateKey;
        var notes = Optional(input.Notes, 500);
        if (string.IsNullOrWhiteSpace(privateKey) || privateKey.Length > 65536 || (input.Passphrase?.Length ?? 0) > 4096) throw new ArgumentException("私钥为空或过长。");
        var meta = InspectPrivateKey(privateKey, input.Passphrase, name);
        var id = Guid.NewGuid().ToString("N");
        var now = DateTimeOffset.UtcNow.ToString("O");
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "INSERT INTO shared_keys(id,name,credential,created_at,algorithm,fingerprint,public_key,has_passphrase,notes,updated_at) VALUES($id,$name,$credential,$created,$alg,$fp,$pub,$hp,$notes,$updated)";
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$name", name);
        cmd.Parameters.AddWithValue("$credential", Encrypt(new Credential(null, privateKey, input.Passphrase), $"shared_keys.cred:{id}"));
        cmd.Parameters.AddWithValue("$created", now);
        cmd.Parameters.AddWithValue("$alg", meta.Algorithm);
        cmd.Parameters.AddWithValue("$fp", meta.Fingerprint);
        cmd.Parameters.AddWithValue("$pub", meta.PublicKey);
        cmd.Parameters.AddWithValue("$hp", meta.HasPassphrase ? 1 : 0);
        cmd.Parameters.AddWithValue("$notes", notes);
        cmd.Parameters.AddWithValue("$updated", now);
        try { cmd.ExecuteNonQuery(); } catch (SqliteException exception) when (exception.SqliteErrorCode == 19) { throw new ArgumentException("密钥名称已存在。"); }
        var action = generated ? "key.generate" : "key.import";
        var detail = $"{(generated ? "在线生成密钥" : "导入私钥")}：{name} · 算法：{meta.Algorithm} · 指纹：{meta.Fingerprint}{(meta.HasPassphrase ? " · 含口令" : "")}";
        Audit("web", "-", action, "success", detail, alwaysRecordDetail: true);
        SafeWriteAutoKeyBackup();
        return new(id, name, meta.Algorithm, meta.Fingerprint, meta.PublicKey, meta.HasPassphrase, notes, now, now, []);
    }

    public SharedKeySummary GenerateSharedKey(GenerateKeyInput input)
    {
        var name = Required(input.Name, "密钥名称", 80);
        var passphrase = string.IsNullOrEmpty(input.Passphrase) ? null : input.Passphrase;
        if (passphrase is not null && passphrase.Length is < 4 or > 1024)
            throw new ArgumentException("私钥保护口令长度应在 4–1024 个字符之间（留空则生成无口令密钥）。");

        var privateKey = GeneratePrivateKeyPem(input.Algorithm ?? "ed25519", name, passphrase);
        return AddSharedKeyCore(new SharedKeyInput(name, privateKey, passphrase, input.Notes), generated: true);
    }

    public SharedKeySummary UpdateSharedKey(string id, SharedKeyUpdateInput input)
    {
        var existing = GetSharedKeySummary(id);
        var name = Required(input.Name, "密钥名称", 80);
        var notes = Optional(input.Notes, 500);
        var now = DateTimeOffset.UtcNow.ToString("O");
        var rotating = !string.IsNullOrWhiteSpace(input.PrivateKey);
        KeyMetadata? rotatedMeta = null;
        using var c = Open();
        using var cmd = c.CreateCommand();
        if (rotating)
        {
            if (input.PrivateKey!.Length > 65536 || (input.Passphrase?.Length ?? 0) > 4096) throw new ArgumentException("私钥或口令过长。");
            var meta = InspectPrivateKey(input.PrivateKey, input.Passphrase, name);
            rotatedMeta = meta;
            ArchiveSharedKey(c, existing.Id, "rotated");
            cmd.CommandText = "UPDATE shared_keys SET name=$name,credential=$cred,algorithm=$alg,fingerprint=$fp,public_key=$pub,has_passphrase=$hp,notes=$notes,updated_at=$at WHERE id=$id";
            cmd.Parameters.AddWithValue("$cred", Encrypt(new Credential(null, input.PrivateKey, input.Passphrase), $"shared_keys.cred:{existing.Id}"));
            cmd.Parameters.AddWithValue("$alg", meta.Algorithm);
            cmd.Parameters.AddWithValue("$fp", meta.Fingerprint);
            cmd.Parameters.AddWithValue("$pub", meta.PublicKey);
            cmd.Parameters.AddWithValue("$hp", meta.HasPassphrase ? 1 : 0);
        }
        else
        {
            cmd.CommandText = "UPDATE shared_keys SET name=$name,notes=$notes,updated_at=$at WHERE id=$id";
        }
        cmd.Parameters.AddWithValue("$name", name);
        cmd.Parameters.AddWithValue("$notes", notes);
        cmd.Parameters.AddWithValue("$at", now);
        cmd.Parameters.AddWithValue("$id", existing.Id);
        try { cmd.ExecuteNonQuery(); } catch (SqliteException e) when (e.SqliteErrorCode == 19) { throw new ArgumentException("密钥名称已存在。"); }
        if (rotating) ServerChanged?.Invoke(existing.Id);
        var detail = rotating && rotatedMeta is not null
            ? $"轮换密钥：{name} · 新算法：{rotatedMeta.Algorithm} · 新指纹：{rotatedMeta.Fingerprint}（原指纹：{existing.Fingerprint}，旧密钥已自动归档至历史）"
            : $"更新密钥：{name} · 算法：{existing.Algorithm} · 指纹：{existing.Fingerprint}";
        Audit("web", "-", rotating ? "key.rotate" : "key.update", "success", detail, alwaysRecordDetail: true);
        if (rotating) SafeWriteAutoKeyBackup();
        return GetSharedKeySummary(existing.Id);
    }

    public void DeleteSharedKey(string id)
    {
        using var c = Open();
        string keyName = "", keyAlg = "", keyFp = "";
        using (var info = c.CreateCommand())
        {
            info.CommandText = "SELECT name, algorithm, fingerprint FROM shared_keys WHERE id=$id";
            info.Parameters.AddWithValue("$id", id);
            using var r = info.ExecuteReader();
            if (!r.Read()) throw new ArgumentException("找不到指定的共享私钥。");
            keyName = r.GetString(0);
            keyAlg = r.GetString(1);
            keyFp = r.GetString(2);
        }
        using (var chk = c.CreateCommand())
        {
            chk.CommandText = "SELECT name FROM servers WHERE shared_key_id=$id ORDER BY name";
            chk.Parameters.AddWithValue("$id", id);
            var names = new List<string>();
            using var r = chk.ExecuteReader();
            while (r.Read()) names.Add(r.GetString(0));
            if (names.Count > 0)
            {
                var sample = string.Join("、", names.Take(3)) + (names.Count > 3 ? $" 等 {names.Count} 台" : "");
                throw new ArgumentException($"该密钥正被服务器（{sample}）使用，请先更换这些服务器的认证方式后再删除。");
            }
        }
        ArchiveSharedKey(c, id, "deleted");
        using var cmd = c.CreateCommand(); cmd.CommandText = "DELETE FROM shared_keys WHERE id=$id"; cmd.Parameters.AddWithValue("$id", id);
        if (cmd.ExecuteNonQuery() == 0) throw new ArgumentException("找不到指定的共享私钥。");
        Audit("web", "-", "key.delete", "success", $"删除密钥：{keyName} · 算法：{keyAlg} · 指纹：{keyFp}（已自动归档至历史密钥）", alwaysRecordDetail: true);
        SafeWriteAutoKeyBackup();
    }

    private void ArchiveSharedKey(SqliteConnection c, string keyId, string reason, SqliteTransaction? tx = null)
    {
        string name = "", cred = "", alg = "", fp = "", pub = "", notes = "";
        int hp = 0;
        using (var sel = c.CreateCommand())
        {
            sel.Transaction = tx;
            sel.CommandText = "SELECT name,credential,algorithm,fingerprint,public_key,has_passphrase,notes FROM shared_keys WHERE id=$id";
            sel.Parameters.AddWithValue("$id", keyId);
            using var r = sel.ExecuteReader();
            if (!r.Read()) return;
            name = r.GetString(0);
            cred = r.GetString(1);
            alg = r.GetString(2);
            fp = r.GetString(3);
            pub = r.GetString(4);
            hp = r.GetInt32(5);
            notes = r.GetString(6);
        }
        var histId = Guid.NewGuid().ToString("N");
        var plainCred = Decrypt(cred, $"shared_keys.cred:{keyId}");
        var rewrappedCred = Encrypt(plainCred, $"shared_key_history.cred:{histId}");
        using var ins = c.CreateCommand();
        ins.Transaction = tx;
        ins.CommandText = """
            INSERT INTO shared_key_history(id,original_key_id,name,credential,algorithm,fingerprint,public_key,has_passphrase,notes,reason,archived_at)
            VALUES($id,$orig,$name,$cred,$alg,$fp,$pub,$hp,$notes,$reason,$at)
            """;
        ins.Parameters.AddWithValue("$id", histId);
        ins.Parameters.AddWithValue("$orig", keyId);
        ins.Parameters.AddWithValue("$name", name);
        ins.Parameters.AddWithValue("$cred", rewrappedCred);
        ins.Parameters.AddWithValue("$alg", alg);
        ins.Parameters.AddWithValue("$fp", fp);
        ins.Parameters.AddWithValue("$pub", pub);
        ins.Parameters.AddWithValue("$hp", hp);
        ins.Parameters.AddWithValue("$notes", notes);
        ins.Parameters.AddWithValue("$reason", reason);
        ins.Parameters.AddWithValue("$at", DateTimeOffset.UtcNow.ToString("O"));
        ins.ExecuteNonQuery();
    }

    public List<SharedKeyHistoryView> ListSharedKeyHistory()
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT id,original_key_id,name,algorithm,fingerprint,public_key,has_passphrase,notes,reason,archived_at FROM shared_key_history ORDER BY archived_at DESC LIMIT 200";
        using var r = cmd.ExecuteReader();
        var list = new List<SharedKeyHistoryView>();
        while (r.Read())
        {
            list.Add(new(
                r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3),
                r.GetString(4), r.GetString(5), r.GetInt32(6) != 0, r.GetString(7),
                r.GetString(8), r.GetString(9)));
        }
        return list;
    }

    public SharedKeySummary RestoreSharedKeyFromHistory(string historyId, string? newName = null)
    {
        using var c = Open();
        string origName, encCred, alg, fp, pub, notes;
        int hp;
        using (var sel = c.CreateCommand())
        {
            sel.CommandText = "SELECT name,credential,algorithm,fingerprint,public_key,has_passphrase,notes FROM shared_key_history WHERE id=$id";
            sel.Parameters.AddWithValue("$id", historyId);
            using var r = sel.ExecuteReader();
            if (!r.Read()) throw new ArgumentException("找不到指定的历史密钥记录。");
            origName = r.GetString(0);
            encCred = r.GetString(1);
            alg = r.GetString(2);
            fp = r.GetString(3);
            pub = r.GetString(4);
            hp = r.GetInt32(5);
            notes = r.GetString(6);
        }

        // Decrypt historical credential with history AAD and re-encrypt under the new shared_keys row ID AAD
        var credObj = Decrypt(encCred, $"shared_key_history.cred:{historyId}");

        var baseName = string.IsNullOrWhiteSpace(newName) ? origName : Required(newName, "密钥名称", 80);
        var finalName = baseName;
        var exists = false;
        using (var chk = c.CreateCommand())
        {
            chk.CommandText = "SELECT COUNT(*) FROM shared_keys WHERE name=$name COLLATE NOCASE";
            chk.Parameters.AddWithValue("$name", finalName);
            exists = (long)chk.ExecuteScalar()! > 0;
        }
        if (exists)
        {
            var stamp = DateTimeOffset.UtcNow.ToString("MMddHHmmss");
            var prefix = baseName.Length > 62 ? baseName[..62] : baseName;
            finalName = $"{prefix}-恢复-{stamp}";
        }

        var id = Guid.NewGuid().ToString("N");
        var now = DateTimeOffset.UtcNow.ToString("O");
        using (var ins = c.CreateCommand())
        {
            ins.CommandText = "INSERT INTO shared_keys(id,name,credential,created_at,algorithm,fingerprint,public_key,has_passphrase,notes,updated_at) VALUES($id,$name,$cred,$created,$alg,$fp,$pub,$hp,$notes,$updated)";
            ins.Parameters.AddWithValue("$id", id);
            ins.Parameters.AddWithValue("$name", finalName);
            ins.Parameters.AddWithValue("$cred", Encrypt(credObj, $"shared_keys.cred:{id}"));
            ins.Parameters.AddWithValue("$created", now);
            ins.Parameters.AddWithValue("$alg", alg);
            ins.Parameters.AddWithValue("$fp", fp);
            ins.Parameters.AddWithValue("$pub", pub);
            ins.Parameters.AddWithValue("$hp", hp);
            ins.Parameters.AddWithValue("$notes", notes);
            ins.Parameters.AddWithValue("$updated", now);
            ins.ExecuteNonQuery();
        }
        Audit("web", "-", "key.restore", "success", $"从历史密钥恢复：{finalName}（原名：{origName} · 算法：{alg} · 指纹：{fp}）", alwaysRecordDetail: true);
        SafeWriteAutoKeyBackup();
        return GetSharedKeySummary(id);
    }

    public void DeleteSharedKeyHistory(string historyId)
    {
        using var c = Open();
        string name = "", alg = "", fp = "";
        using (var sel = c.CreateCommand())
        {
            sel.CommandText = "SELECT name,algorithm,fingerprint FROM shared_key_history WHERE id=$id";
            sel.Parameters.AddWithValue("$id", historyId);
            using var r = sel.ExecuteReader();
            if (!r.Read()) throw new ArgumentException("找不到指定的历史密钥记录。");
            name = r.GetString(0);
            alg = r.GetString(1);
            fp = r.GetString(2);
        }
        using var del = c.CreateCommand();
        del.CommandText = "DELETE FROM shared_key_history WHERE id=$id";
        del.Parameters.AddWithValue("$id", historyId);
        del.ExecuteNonQuery();
        Audit("web", "-", "key.history_delete", "success", $"永久清理历史密钥：{name} · 算法：{alg} · 指纹：{fp}", alwaysRecordDetail: true);
        SafeWriteAutoKeyBackup();
    }

    private void EnsureInitialKeyBackup()
    {
        try
        {
            var status = GetKeyBackupStatus();
            if (status.AutoBackupCount == 0 && (status.ActiveKeyCount > 0 || status.HistoryKeyCount > 0))
                WriteAutoKeyBackup();
        }
        catch { /* Non-fatal on startup */ }
    }

    private void SafeWriteAutoKeyBackup()
    {
        if (vault.IsSealed) return;
        try { WriteAutoKeyBackup(); }
        catch { /* Avoid failing key mutations if backup dir temporarily unavailable */ }
    }

    private byte[] DeriveAutoBackupKey() => vault.DeriveAutoBackupKey();

    private KeyVaultBackupBundle BuildKeyVaultBundle(List<string>? keyIds = null, bool includeHistory = true)
    {
        var filterSet = keyIds is { Count: > 0 }
            ? keyIds.Where(x => !string.IsNullOrWhiteSpace(x)).ToHashSet(StringComparer.OrdinalIgnoreCase)
            : null;

        var keys = new List<BackupSharedKeyRecord>();
        var history = new List<BackupKeyHistoryRecord>();
        using var c = Open();
        using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = "SELECT id,name,credential,created_at,algorithm,fingerprint,public_key,has_passphrase,notes,updated_at FROM shared_keys ORDER BY name";
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                var id = r.GetString(0);
                var name = r.GetString(1);
                if (filterSet is not null && !filterSet.Contains(id) && !filterSet.Contains(name)) continue;
                keys.Add(new(id, name, Decrypt(r.GetString(2), $"shared_keys.cred:{id}"), r.GetString(3), r.GetString(4), r.GetString(5), r.GetString(6), r.GetInt32(7) != 0, r.GetString(8), r.GetString(9)));
            }
        }
        if (includeHistory)
        {
            using var cmd = c.CreateCommand();
            cmd.CommandText = "SELECT id,original_key_id,name,algorithm,fingerprint,public_key,has_passphrase,notes,credential,reason,archived_at FROM shared_key_history ORDER BY archived_at DESC";
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                var origId = r.GetString(1);
                var name = r.GetString(2);
                if (filterSet is not null && !filterSet.Contains(origId) && !filterSet.Contains(name)) continue;
                history.Add(new(r.GetString(0), origId, name, r.GetString(3), r.GetString(4), r.GetString(5), r.GetInt32(6) != 0, r.GetString(7), Decrypt(r.GetString(8), $"shared_key_history.cred:{r.GetString(0)}"), r.GetString(9), r.GetString(10)));
            }
        }
        return new KeyVaultBackupBundle(1, DateTimeOffset.UtcNow.ToString("O"), keys, history);
    }

    public void WriteAutoKeyBackup()
    {
        lock (_keyBackupLock)
        {
            var bundle = BuildKeyVaultBundle(null, includeHistory: true);
            if (bundle.Keys.Count == 0 && bundle.History.Count == 0) return;

            Directory.CreateDirectory(KeyBackupDirectory);
            if (!OperatingSystem.IsWindows())
            {
                try { File.SetUnixFileMode(KeyBackupDirectory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute); }
                catch { }
            }

            var plain = JsonSerializer.SerializeToUtf8Bytes(bundle, StorageJsonContext.Default.KeyVaultBackupBundle);
            var nonce = RandomNumberGenerator.GetBytes(12);
            var tag = new byte[16];
            var cipher = new byte[plain.Length];
            var key = DeriveAutoBackupKey();
            try
            {
                using var aes = new AesGcm(key, 16);
                aes.Encrypt(nonce, plain, cipher, tag);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plain);
                CryptographicOperations.ZeroMemory(key);
            }

            var now = DateTimeOffset.UtcNow;
            var env = new BackupEnvelope(2, now.ToString("O"), "auto-master-key-v1", Convert.ToBase64String(nonce), Convert.ToBase64String(tag), Convert.ToBase64String(cipher));
            var json = JsonSerializer.SerializeToUtf8Bytes(env, StorageJsonContext.Default.BackupEnvelope);

            var fileName = $"keys-auto-{now:yyyyMMdd-HHmmss-fff}.spkeys.enc";
            var finalPath = Path.Combine(KeyBackupDirectory, fileName);
            var tempPath = finalPath + ".tmp";
            File.WriteAllBytes(tempPath, json);
            if (!OperatingSystem.IsWindows())
            {
                try { File.SetUnixFileMode(tempPath, UnixFileMode.UserRead | UnixFileMode.UserWrite); }
                catch { }
            }
            File.Move(tempPath, finalPath, overwrite: true);

            // Retain latest 30 automatic encrypted snapshots
            var files = Directory.GetFiles(KeyBackupDirectory, "keys-auto-*.spkeys.enc")
                .OrderByDescending(f => f, StringComparer.OrdinalIgnoreCase)
                .ToList();
            for (var i = 30; i < files.Count; i++)
            {
                try { File.Delete(files[i]); } catch { }
            }
        }
    }

    public KeyBackupStatusView GetKeyBackupStatus()
    {
        var activeCount = 0;
        var historyCount = 0;
        using (var c = Open())
        {
            using (var cmd = c.CreateCommand())
            {
                cmd.CommandText = "SELECT COUNT(*) FROM shared_keys";
                activeCount = Convert.ToInt32(cmd.ExecuteScalar());
            }
            using (var cmd = c.CreateCommand())
            {
                cmd.CommandText = "SELECT COUNT(*) FROM shared_key_history";
                historyCount = Convert.ToInt32(cmd.ExecuteScalar());
            }
        }

        int backupCount = 0;
        string? latestAt = null;
        if (Directory.Exists(KeyBackupDirectory))
        {
            var files = Directory.GetFiles(KeyBackupDirectory, "keys-auto-*.spkeys.enc")
                .Select(p => new FileInfo(p))
                .OrderByDescending(fi => fi.LastWriteTimeUtc)
                .ToList();
            backupCount = files.Count;
            if (files.Count > 0)
                latestAt = new DateTimeOffset(files[0].LastWriteTimeUtc, TimeSpan.Zero).ToString("O");
        }
        return new KeyBackupStatusView(backupCount, latestAt, "data/key-backups", activeCount, historyCount);
    }

    private static byte[] EncryptOpenSslAes256Cbc(byte[] plain, string passphrase)
    {
        var salt = RandomNumberGenerator.GetBytes(8);
        var keyAndIv = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(passphrase), salt, 200_000, HashAlgorithmName.SHA256, 48);
        try
        {
            using var aes = Aes.Create();
            aes.KeySize = 256;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            aes.Key = keyAndIv[..32];
            aes.IV = keyAndIv[32..48];
            using var ms = new MemoryStream();
            ms.Write("Salted__"u8);
            ms.Write(salt);
            using (var cs = new CryptoStream(ms, aes.CreateEncryptor(), CryptoStreamMode.Write, leaveOpen: true))
                cs.Write(plain, 0, plain.Length);
            return ms.ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyAndIv);
        }
    }

    private static string SanitizeArchiveFileName(string name)
    {
        var sb = new StringBuilder(name.Length);
        foreach (var ch in name.Trim())
        {
            if (char.IsLetterOrDigit(ch) || ch is '-' or '_' or '.') sb.Append(ch);
            else if (ch > 127 && !char.IsControl(ch) && ch is not ('/' or '\\')) sb.Append(ch);
            else sb.Append('_');
        }
        var res = sb.ToString().Trim('.', '_', '-');
        if (string.IsNullOrWhiteSpace(res)) res = "ssh-key";
        return res.Length > 64 ? res[..64] : res;
    }

    private static string NormalizePrivateKeyText(string raw)
    {
        var text = (raw ?? "").Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n').TrimEnd('\n', ' ', '\t');
        return text.Length == 0 ? "" : text + "\n";
    }

    public (byte[] Bytes, string ContentType, string FileName) ExportSingleKeyFile(string id, bool fromHistory, string format, string? zipPassphrase = null)
    {
        var fmt = (format ?? "key").Trim().ToLowerInvariant();
        if (fmt is not ("key" or "pem" or "pub" or "zip"))
            throw new ArgumentException("不支持的下载格式，仅支持 key、pem、pub 或 zip。");

        string name, alg, fp, pubKey, encCred;
        bool hasPass;
        using (var c = Open())
        using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = fromHistory
                ? "SELECT name,algorithm,fingerprint,public_key,has_passphrase,credential FROM shared_key_history WHERE id=$id"
                : "SELECT name,algorithm,fingerprint,public_key,has_passphrase,credential FROM shared_keys WHERE id=$id";
            cmd.Parameters.AddWithValue("$id", id);
            using var r = cmd.ExecuteReader();
            if (!r.Read()) throw new ArgumentException(fromHistory ? "找不到指定的历史密钥记录。" : "找不到指定的共享私钥。");
            name = r.GetString(0);
            alg = r.GetString(1);
            fp = r.GetString(2);
            pubKey = r.GetString(3);
            hasPass = r.GetInt32(4) != 0;
            encCred = r.GetString(5);
        }

        var stem = SanitizeArchiveFileName(name) + (fromHistory ? "-history" : "");
        var srcLabel = fromHistory ? "历史归档密钥" : "活跃密钥";

        if (fmt == "pub")
        {
            if (string.IsNullOrWhiteSpace(pubKey)) throw new InvalidOperationException("该密钥缺少可用公钥。");
            Audit("web", "-", "key.download", "success", $"下载公钥（.pub）· {srcLabel}：{name} · 算法：{alg} · 指纹：{fp}", alwaysRecordDetail: true);
            return (Encoding.UTF8.GetBytes(pubKey.Trim() + "\n"), "text/plain; charset=utf-8", stem + ".pub");
        }

        var cred = Decrypt(encCred, fromHistory ? $"shared_key_history.cred:{id}" : $"shared_keys.cred:{id}");
        var pem = NormalizePrivateKeyText(cred.PrivateKey ?? "");
        if (string.IsNullOrWhiteSpace(pem)) throw new InvalidOperationException("该密钥缺少可用私钥内容。");

        if (fmt is "key" or "pem")
        {
            var ext = fmt == "pem" ? ".pem" : ".key";
            Audit("web", "-", "key.download", "success", $"下载私钥文件（{ext}）· {srcLabel}：{name} · 算法：{alg} · 指纹：{fp}", alwaysRecordDetail: true);
            return (Encoding.UTF8.GetBytes(pem), "application/x-pem-file", stem + ext);
        }

        // fmt == "zip": standard .key + .pub (+ README), optionally WinZip AES-256 protected
        var useZipPass = !string.IsNullOrWhiteSpace(zipPassphrase);
        if (useZipPass && zipPassphrase!.Length is < 8 or > 1024)
            throw new ArgumentException("ZIP 解压密码长度应在 8–1024 个字符之间（留空则导出无解压密码的压缩包）。");

        using var ms = new MemoryStream();
        using (var zw = new WinZipAes256Writer(ms, leaveOpen: true))
        {
            var keyBytes = Encoding.UTF8.GetBytes(pem);
            try
            {
                if (useZipPass) zw.AddAes256Entry($"{stem}.key", keyBytes, zipPassphrase!);
                else zw.AddPlainEntry($"{stem}.key", keyBytes);
            }
            finally { CryptographicOperations.ZeroMemory(keyBytes); }

            if (!string.IsNullOrWhiteSpace(pubKey))
                zw.AddPlainEntry($"{stem}.pub", Encoding.UTF8.GetBytes(pubKey.Trim() + "\n"));

            if (!string.IsNullOrEmpty(cred.Passphrase) && useZipPass)
            {
                var ppBytes = Encoding.UTF8.GetBytes(cred.Passphrase);
                try { zw.AddAes256Entry($"{stem}.passphrase.txt", ppBytes, zipPassphrase!); }
                finally { CryptographicOperations.ZeroMemory(ppBytes); }
            }

            var readme = $"""
                ServerPilot SSH 密钥导出包
                ======================================
                密钥名称: {name}
                算法: {alg}
                指纹: {fp}
                自带私钥口令: {(hasPass ? "是（导入 SSH 工具时需输入该私钥原口令）" : "否")}
                ZIP 加密方式: {(useZipPass ? "WinZip AES-256（请使用 7-Zip / WinRAR / Bandizip / macOS 输入解压密码解压）" : "未加密（请妥善保管后删除临时压缩包）")}

                【导入本地 SSH 工具】
                - Xshell / Termius / FinalShell / MobaXterm / WindTerm / Tabby：
                  直接导入解压后的 {stem}.key 即可使用。
                - OpenSSH 命令行（Windows / Linux / macOS）：
                  Linux / macOS 先执行：chmod 600 {stem}.key
                  然后连接：ssh -i {stem}.key <用户名>@<主机IP>
                """;
            zw.AddPlainEntry("README.txt", Encoding.UTF8.GetBytes(readme));
        }

        Audit("web", "-", "key.download", "success", $"下载密钥压缩包（.zip{(useZipPass ? " · AES-256加密" : "")}）· {srcLabel}：{name} · 算法：{alg} · 指纹：{fp}", alwaysRecordDetail: true);
        return (ms.ToArray(), "application/zip", $"{stem}-ssh-key.zip");
    }

    public byte[] ExportKeysZip(string passphrase, List<string>? keyIds, bool includeHistory, string? mode = "zip_aes256")
    {
        if (string.IsNullOrWhiteSpace(passphrase) || passphrase.Length is < 8 or > 1024)
            throw new ArgumentException("导出加密口令长度应在 8–1024 个字符之间。");

        var exportMode = string.Equals(mode?.Trim(), "openssl", StringComparison.OrdinalIgnoreCase) ? "openssl" : "zip_aes256";
        var bundle = BuildKeyVaultBundle(keyIds, includeHistory);
        if (bundle.Keys.Count == 0 && bundle.History.Count == 0)
            throw new ArgumentException("没有可导出的 SSH 密钥。");

        var boundMap = ListSharedKeys().ToDictionary(k => k.Id, k => k.ServerNames, StringComparer.OrdinalIgnoreCase);

        // 1. Encrypt vault.spkeys.enc using AES-256-GCM + PBKDF2-SHA256 (150k)
        var vaultPlain = JsonSerializer.SerializeToUtf8Bytes(bundle, StorageJsonContext.Default.KeyVaultBackupBundle);
        var vaultSalt = RandomNumberGenerator.GetBytes(16);
        var vaultNonce = RandomNumberGenerator.GetBytes(12);
        var vaultTag = new byte[16];
        var vaultCipher = new byte[vaultPlain.Length];
        var vaultKey = DeriveBackupKey(passphrase, vaultSalt);
        try
        {
            using var aes = new AesGcm(vaultKey, 16);
            aes.Encrypt(vaultNonce, vaultPlain, vaultCipher, vaultTag);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(vaultPlain);
            CryptographicOperations.ZeroMemory(vaultKey);
        }
        var vaultEnvelope = new BackupEnvelope(1, bundle.ExportedAt, Convert.ToBase64String(vaultSalt), Convert.ToBase64String(vaultNonce), Convert.ToBase64String(vaultTag), Convert.ToBase64String(vaultCipher));
        var vaultBytes = JsonSerializer.SerializeToUtf8Bytes(vaultEnvelope, StorageJsonContext.Default.BackupEnvelope);

        using var zipMs = new MemoryStream();
        var manifestItems = new List<KeyVaultManifestItem>();
        var usedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        string UniqueBase(string folder, string rawName)
        {
            var baseName = SanitizeArchiveFileName(rawName);
            var candidate = $"{folder}/{baseName}";
            var seq = 2;
            while (!usedPaths.Add(candidate))
            {
                candidate = $"{folder}/{baseName}-{seq++}";
            }
            return candidate;
        }

        if (exportMode == "zip_aes256")
        {
            using var zw = new WinZipAes256Writer(zipMs, leaveOpen: true);
            zw.AddPlainEntry("vault.spkeys.enc", vaultBytes);

            foreach (var k in bundle.Keys)
            {
                var stem = UniqueBase("keys", k.Name);
                var pubPath = stem + ".pub";
                var keyPath = stem + ".key";
                zw.AddPlainEntry(pubPath, Encoding.UTF8.GetBytes((k.PublicKey ?? "").Trim() + "\n"));
                var pkBytes = Encoding.UTF8.GetBytes(NormalizePrivateKeyText(k.Credential.PrivateKey ?? ""));
                try { zw.AddAes256Entry(keyPath, pkBytes, passphrase); }
                finally { CryptographicOperations.ZeroMemory(pkBytes); }
                if (!string.IsNullOrEmpty(k.Credential.Passphrase))
                {
                    var ppBytes = Encoding.UTF8.GetBytes(k.Credential.Passphrase);
                    try { zw.AddAes256Entry(stem + ".passphrase.txt", ppBytes, passphrase); }
                    finally { CryptographicOperations.ZeroMemory(ppBytes); }
                }
                manifestItems.Add(new(k.Name, k.Algorithm, k.Fingerprint, pubPath, keyPath, k.HasPassphrase, false, "", boundMap.GetValueOrDefault(k.Id) ?? []));
            }

            foreach (var h in bundle.History)
            {
                var stamp = DateTimeOffset.TryParse(h.ArchivedAt, out var dt) ? dt.UtcDateTime.ToString("yyyyMMdd-HHmmss") : "archive";
                var stem = UniqueBase("history", $"{h.Name}-{stamp}");
                var pubPath = stem + ".pub";
                var keyPath = stem + ".key";
                zw.AddPlainEntry(pubPath, Encoding.UTF8.GetBytes((h.PublicKey ?? "").Trim() + "\n"));
                var pkBytes = Encoding.UTF8.GetBytes(NormalizePrivateKeyText(h.Credential.PrivateKey ?? ""));
                try { zw.AddAes256Entry(keyPath, pkBytes, passphrase); }
                finally { CryptographicOperations.ZeroMemory(pkBytes); }
                if (!string.IsNullOrEmpty(h.Credential.Passphrase))
                {
                    var ppBytes = Encoding.UTF8.GetBytes(h.Credential.Passphrase);
                    try { zw.AddAes256Entry(stem + ".passphrase.txt", ppBytes, passphrase); }
                    finally { CryptographicOperations.ZeroMemory(ppBytes); }
                }
                manifestItems.Add(new(h.Name, h.Algorithm, h.Fingerprint, pubPath, keyPath, h.HasPassphrase, true, h.ArchivedAt, []));
            }

            var manifest = new KeyVaultManifest(1, bundle.ExportedAt, "WinZip AES-256 (AE-2) + AES-256-GCM (vault.spkeys.enc)", "PBKDF2-HMAC-SHA1 (WinZip AES) / PBKDF2-HMAC-SHA256 (vault)", 150_000, manifestItems);
            zw.AddPlainEntry("MANIFEST.json", JsonSerializer.SerializeToUtf8Bytes(manifest, StorageJsonContext.Default.KeyVaultManifest));

            var readme = $"""
                ServerPilot SSH 密钥加密备份包（标准密码 ZIP · 解压即得可用 .key 文件）
                ======================================================================
                导出时间 (UTC): {bundle.ExportedAt}
                活跃密钥数量: {bundle.Keys.Count}
                历史归档密钥数量: {bundle.History.Count}

                ⚠️ 安全提示：压缩包内绝不包含任何明文私钥或口令！
                所有 .key / .passphrase.txt 均以标准 WinZip AES-256 加密，vault.spkeys.enc 以 AES-256-GCM 加密。

                【方式一：解压并直接导入本地 SSH 工具（推荐）】
                1. 使用 7-Zip / WinRAR / Bandizip / macOS 归档工具解压本 ZIP，输入导出时设置的加密口令；
                2. 解压后 keys/（和 history/）目录内即为标准 OpenSSH / PEM 格式的 <密钥名>.key 和 <密钥名>.pub；
                3. 直接将 .key 文件导入 Xshell / Termius / FinalShell / MobaXterm / WindTerm / Tabby，
                   或在终端执行：chmod 600 <密钥名>.key && ssh -i <密钥名>.key <用户名>@<主机IP>

                【方式二：在 ServerPilot 网页端一键恢复全部密钥与历史】
                打开 ServerPilot「SSH 密钥管理」→「恢复加密备份」→ 直接上传本 .zip 并输入同一口令即可。
                """;
            zw.AddPlainEntry("README.txt", Encoding.UTF8.GetBytes(readme));
        }
        else
        {
            using var archive = new ZipArchive(zipMs, ZipArchiveMode.Create, leaveOpen: true, Encoding.UTF8);
            static void WriteEntry(ZipArchive z, string entryName, byte[] data)
            {
                var e = z.CreateEntry(entryName, CompressionLevel.Optimal);
                using var s = e.Open();
                s.Write(data, 0, data.Length);
            }

            WriteEntry(archive, "vault.spkeys.enc", vaultBytes);

            foreach (var k in bundle.Keys)
            {
                var stem = UniqueBase("keys", k.Name);
                var pubPath = stem + ".pub";
                var keyEncPath = stem + ".key.enc";
                WriteEntry(archive, pubPath, Encoding.UTF8.GetBytes((k.PublicKey ?? "").Trim() + "\n"));
                var pkBytes = Encoding.UTF8.GetBytes(NormalizePrivateKeyText(k.Credential.PrivateKey ?? ""));
                try { WriteEntry(archive, keyEncPath, EncryptOpenSslAes256Cbc(pkBytes, passphrase)); }
                finally { CryptographicOperations.ZeroMemory(pkBytes); }
                if (!string.IsNullOrEmpty(k.Credential.Passphrase))
                {
                    var ppBytes = Encoding.UTF8.GetBytes(k.Credential.Passphrase);
                    try { WriteEntry(archive, stem + ".passphrase.enc", EncryptOpenSslAes256Cbc(ppBytes, passphrase)); }
                    finally { CryptographicOperations.ZeroMemory(ppBytes); }
                }
                manifestItems.Add(new(k.Name, k.Algorithm, k.Fingerprint, pubPath, keyEncPath, k.HasPassphrase, false, "", boundMap.GetValueOrDefault(k.Id) ?? []));
            }

            foreach (var h in bundle.History)
            {
                var stamp = DateTimeOffset.TryParse(h.ArchivedAt, out var dt) ? dt.UtcDateTime.ToString("yyyyMMdd-HHmmss") : "archive";
                var stem = UniqueBase("history", $"{h.Name}-{stamp}");
                var pubPath = stem + ".pub";
                var keyEncPath = stem + ".key.enc";
                WriteEntry(archive, pubPath, Encoding.UTF8.GetBytes((h.PublicKey ?? "").Trim() + "\n"));
                var pkBytes = Encoding.UTF8.GetBytes(NormalizePrivateKeyText(h.Credential.PrivateKey ?? ""));
                try { WriteEntry(archive, keyEncPath, EncryptOpenSslAes256Cbc(pkBytes, passphrase)); }
                finally { CryptographicOperations.ZeroMemory(pkBytes); }
                if (!string.IsNullOrEmpty(h.Credential.Passphrase))
                {
                    var ppBytes = Encoding.UTF8.GetBytes(h.Credential.Passphrase);
                    try { WriteEntry(archive, stem + ".passphrase.enc", EncryptOpenSslAes256Cbc(ppBytes, passphrase)); }
                    finally { CryptographicOperations.ZeroMemory(ppBytes); }
                }
                manifestItems.Add(new(h.Name, h.Algorithm, h.Fingerprint, pubPath, keyEncPath, h.HasPassphrase, true, h.ArchivedAt, []));
            }

            var manifest = new KeyVaultManifest(1, bundle.ExportedAt, "AES-256-CBC (OpenSSL Salted__) + AES-256-GCM (vault.spkeys.enc)", "PBKDF2-HMAC-SHA256", 200_000, manifestItems);
            WriteEntry(archive, "MANIFEST.json", JsonSerializer.SerializeToUtf8Bytes(manifest, StorageJsonContext.Default.KeyVaultManifest));

            var readme = $"""
                ServerPilot SSH 密钥加密备份包（OpenSSL 逐文件加密模式）
                ============================================
                导出时间 (UTC): {bundle.ExportedAt}
                活跃密钥数量: {bundle.Keys.Count}
                历史归档密钥数量: {bundle.History.Count}

                ⚠️ 安全提示：本压缩包中不包含任何明文私钥或口令！
                所有私钥均已使用您设置的加密口令加密存储。

                【方式一：在 ServerPilot 网页端一键恢复（推荐）】
                1. 打开 ServerPilot「SSH 密钥管理」页面；
                2. 点击「恢复加密备份」，直接上传本 .zip 文件（或解压出的 vault.spkeys.enc）；
                3. 输入导出时设置的加密口令即可恢复全部密钥及历史记录。

                【方式二：脱离 ServerPilot 离线恢复单把私钥（OpenSSL）】
                本压缩包的 keys/ 和 history/ 目录中，每把密钥均提供标准 OpenSSL 加密格式（.key.enc）：
                Linux / macOS / Git Bash 执行：

                  openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -md sha256 \
                    -in keys/<密钥名>.key.enc \
                    -out <密钥名>.key
                  chmod 600 <密钥名>.key

                若该私钥本身带有私钥口令，对应同名的 .passphrase.enc 可用同一条 openssl 命令解密。
                """;
            WriteEntry(archive, "README.txt", Encoding.UTF8.GetBytes(readme));
        }

        Audit("web", "-", "key.export_zip", "success", $"批量加密导出密钥压缩包（{(exportMode == "zip_aes256" ? "WinZip AES-256" : "OpenSSL 逐文件")}）· 活跃 {bundle.Keys.Count} 把 · 历史 {bundle.History.Count} 把", alwaysRecordDetail: true);
        return zipMs.ToArray();
    }

    public KeyRestoreResult ImportKeysArchive(string passphrase, byte[] archiveBytes, bool overwriteExisting)
    {
        if (archiveBytes is null || archiveBytes.Length < 16 || archiveBytes.Length > 16 * 1024 * 1024)
            throw new ArgumentException("备份文件为空、格式无效或超过 16 MiB。");

        string envelopeJson;
        if (archiveBytes.Length >= 4 && archiveBytes[0] == 0x50 && archiveBytes[1] == 0x4B)
        {
            using var ms = new MemoryStream(archiveBytes, writable: false);
            using var zip = new ZipArchive(ms, ZipArchiveMode.Read);
            var entry = zip.GetEntry("vault.spkeys.enc")
                ?? zip.Entries.FirstOrDefault(e => e.Name.Equals("vault.spkeys.enc", StringComparison.OrdinalIgnoreCase))
                ?? throw new ArgumentException("压缩包中未找到 vault.spkeys.enc 加密密钥库文件。");
            if (entry.Length > 10 * 1024 * 1024)
                throw new ArgumentException("压缩包内的密钥库文件超过 10 MiB 限制。");
            using var es = entry.Open();
            using var outMs = new MemoryStream();
            var buf = new byte[8192];
            int n;
            while ((n = es.Read(buf, 0, buf.Length)) > 0)
            {
                if (outMs.Length + n > 10 * 1024 * 1024)
                    throw new ArgumentException("压缩包内的密钥库文件超过 10 MiB 限制。");
                outMs.Write(buf, 0, n);
            }
            envelopeJson = Encoding.UTF8.GetString(outMs.ToArray());
        }
        else
        {
            envelopeJson = Encoding.UTF8.GetString(archiveBytes);
        }

        BackupEnvelope envelope;
        try { envelope = JsonSerializer.Deserialize(envelopeJson, StorageJsonContext.Default.BackupEnvelope) ?? throw new ArgumentException("密钥备份文件格式无效。"); }
        catch { throw new ArgumentException("密钥备份文件 JSON 格式无效。"); }

        byte[] nonce, tag, cipher;
        try
        {
            nonce = Convert.FromBase64String(envelope.Nonce);
            tag = Convert.FromBase64String(envelope.Tag);
            cipher = Convert.FromBase64String(envelope.Ciphertext);
        }
        catch { throw new ArgumentException("密钥备份文件数据损坏。"); }

        byte[] derivedKey;
        if (envelope.Version == 1)
        {
            if (string.IsNullOrWhiteSpace(passphrase))
                throw new ArgumentException("请输入导出时设置的加密口令。");
            byte[] salt;
            try { salt = Convert.FromBase64String(envelope.Salt); }
            catch { throw new ArgumentException("密钥备份文件盐值损坏。"); }
            derivedKey = DeriveBackupKey(passphrase, salt);
        }
        else if (envelope.Version == 2 && string.Equals(envelope.Salt, "auto-master-key-v1", StringComparison.Ordinal))
        {
            derivedKey = DeriveAutoBackupKey();
        }
        else
        {
            throw new ArgumentException("不支持的密钥备份版本。");
        }

        var plain = new byte[cipher.Length];
        KeyVaultBackupBundle bundle;
        try
        {
            using var aes = new AesGcm(derivedKey, 16);
            aes.Decrypt(nonce, cipher, tag, plain);
            bundle = JsonSerializer.Deserialize(plain, StorageJsonContext.Default.KeyVaultBackupBundle) ?? throw new ArgumentException("密钥备份内容无效。");
        }
        catch (CryptographicException)
        {
            throw new ArgumentException(envelope.Version == 2
                ? "无法使用当前实例主密钥解密此自动备份文件，请确认 SERVERPILOT_ENCRYPTION_KEY 未变更。"
                : "加密口令不正确或备份文件已损坏。");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
            CryptographicOperations.ZeroMemory(derivedKey);
        }

        int keysImported = 0, keysSkipped = 0, historyImported = 0;
        var changedIds = new List<string>();
        using var c = Open();
        using var tx = c.BeginTransaction();

        foreach (var k in bundle.Keys)
        {
            string? existingId = null;
            using (var chk = c.CreateCommand())
            {
                chk.Transaction = tx;
                chk.CommandText = "SELECT id FROM shared_keys WHERE id=$id OR name=$name COLLATE NOCASE LIMIT 1";
                chk.Parameters.AddWithValue("$id", k.Id);
                chk.Parameters.AddWithValue("$name", k.Name);
                existingId = chk.ExecuteScalar() as string;
            }
            if (existingId is not null && !overwriteExisting)
            {
                keysSkipped++;
                continue;
            }
            if (existingId is not null)
            {
                ArchiveSharedKey(c, existingId, "replaced_by_import", tx);
                using var upd = c.CreateCommand();
                upd.Transaction = tx;
                upd.CommandText = "UPDATE shared_keys SET name=$name,credential=$cred,algorithm=$alg,fingerprint=$fp,public_key=$pub,has_passphrase=$hp,notes=$notes,updated_at=$upd WHERE id=$id";
                upd.Parameters.AddWithValue("$id", existingId);
                upd.Parameters.AddWithValue("$name", k.Name);
                upd.Parameters.AddWithValue("$cred", Encrypt(k.Credential, $"shared_keys.cred:{existingId}"));
                upd.Parameters.AddWithValue("$alg", k.Algorithm ?? "");
                upd.Parameters.AddWithValue("$fp", k.Fingerprint ?? "");
                upd.Parameters.AddWithValue("$pub", k.PublicKey ?? "");
                upd.Parameters.AddWithValue("$hp", k.HasPassphrase ? 1 : 0);
                upd.Parameters.AddWithValue("$notes", k.Notes ?? "");
                upd.Parameters.AddWithValue("$upd", string.IsNullOrEmpty(k.UpdatedAt) ? k.CreatedAt : k.UpdatedAt);
                upd.ExecuteNonQuery();
                changedIds.Add(existingId);
                keysImported++;
            }
            else
            {
                using var ins = c.CreateCommand();
                ins.Transaction = tx;
                ins.CommandText = "INSERT INTO shared_keys(id,name,credential,created_at,algorithm,fingerprint,public_key,has_passphrase,notes,updated_at) VALUES($id,$name,$cred,$at,$alg,$fp,$pub,$hp,$notes,$upd)";
                ins.Parameters.AddWithValue("$id", k.Id);
                ins.Parameters.AddWithValue("$name", k.Name);
                ins.Parameters.AddWithValue("$cred", Encrypt(k.Credential, $"shared_keys.cred:{k.Id}"));
                ins.Parameters.AddWithValue("$at", k.CreatedAt);
                ins.Parameters.AddWithValue("$alg", k.Algorithm ?? "");
                ins.Parameters.AddWithValue("$fp", k.Fingerprint ?? "");
                ins.Parameters.AddWithValue("$pub", k.PublicKey ?? "");
                ins.Parameters.AddWithValue("$hp", k.HasPassphrase ? 1 : 0);
                ins.Parameters.AddWithValue("$notes", k.Notes ?? "");
                ins.Parameters.AddWithValue("$upd", string.IsNullOrEmpty(k.UpdatedAt) ? k.CreatedAt : k.UpdatedAt);
                ins.ExecuteNonQuery();
                changedIds.Add(k.Id);
                keysImported++;
            }
        }

        foreach (var h in bundle.History)
        {
            using var ins = c.CreateCommand();
            ins.Transaction = tx;
            ins.CommandText = """
                INSERT OR IGNORE INTO shared_key_history(id,original_key_id,name,credential,algorithm,fingerprint,public_key,has_passphrase,notes,reason,archived_at)
                VALUES($id,$orig,$name,$cred,$alg,$fp,$pub,$hp,$notes,$reason,$at)
                """;
            ins.Parameters.AddWithValue("$id", h.Id);
            ins.Parameters.AddWithValue("$orig", h.OriginalKeyId);
            ins.Parameters.AddWithValue("$name", h.Name);
            ins.Parameters.AddWithValue("$cred", Encrypt(h.Credential, $"shared_key_history.cred:{h.Id}"));
            ins.Parameters.AddWithValue("$alg", h.Algorithm ?? "");
            ins.Parameters.AddWithValue("$fp", h.Fingerprint ?? "");
            ins.Parameters.AddWithValue("$pub", h.PublicKey ?? "");
            ins.Parameters.AddWithValue("$hp", h.HasPassphrase ? 1 : 0);
            ins.Parameters.AddWithValue("$notes", h.Notes ?? "");
            ins.Parameters.AddWithValue("$reason", h.Reason ?? "imported");
            ins.Parameters.AddWithValue("$at", h.ArchivedAt);
            historyImported += ins.ExecuteNonQuery();
        }

        tx.Commit();
        foreach (var cid in changedIds) ServerChanged?.Invoke(cid);
        Audit("web", "-", "key.import_backup", "success", $"从加密备份恢复密钥 · 恢复活跃 {keysImported} 把 · 跳过 {keysSkipped} 把 · 恢复历史 {historyImported} 条", alwaysRecordDetail: true);
        SafeWriteAutoKeyBackup();
        return new KeyRestoreResult(keysImported, keysSkipped, historyImported);
    }

    // --- MCP Tokens ---
    public List<McpTokenView> ListMcpTokens()
    {
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT id,name,prefix,read_only,allowed_tags,allowed_server_ids,expires_at,last_used_at,created_at,revoked FROM mcp_tokens ORDER BY created_at DESC";
        using var r = cmd.ExecuteReader(); var rows = new List<McpTokenView>();
        while (r.Read()) rows.Add(ReadMcpTokenView(r));
        return rows;
    }

    private static McpTokenView ReadMcpTokenView(SqliteDataReader r) => new(
        r.GetString(0), r.GetString(1), r.GetString(2), r.GetInt32(3) != 0, r.GetString(4),
        r.GetString(5).Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).ToList(),
        r.IsDBNull(6) ? null : r.GetString(6), r.IsDBNull(7) ? null : r.GetString(7), r.GetString(8), r.GetInt32(9) != 0);

    public McpTokenCreatedResult CreateMcpToken(McpTokenInput input)
    {
        var name = Required(input.Name, "令牌名称", 80);
        if (input.ExpiresInDays is < 1 or > 3650) throw new ArgumentException("有效期应在 1–3650 天之间。");
        var tags = Optional(input.AllowedTags, 300);
        var serverIds = (input.AllowedServerIds ?? []).Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var plainToken = "sp_" + WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        var prefix = plainToken[..12] + "…";
        var hash = HashToken(plainToken);
        var id = Guid.NewGuid().ToString("N");
        var now = DateTimeOffset.UtcNow;
        var createdAt = now.ToString("O");
        var expiresAt = input.ExpiresInDays.HasValue ? now.AddDays(input.ExpiresInDays.Value).ToString("O") : null;

        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "INSERT INTO mcp_tokens(id,name,prefix,token_hash,read_only,allowed_tags,allowed_server_ids,expires_at,last_used_at,created_at,revoked) VALUES($id,$name,$prefix,$hash,$ro,$tags,$sids,$exp,NULL,$at,0)";
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$name", name);
        cmd.Parameters.AddWithValue("$prefix", prefix);
        cmd.Parameters.AddWithValue("$hash", hash);
        cmd.Parameters.AddWithValue("$ro", input.ReadOnly ? 1 : 0);
        cmd.Parameters.AddWithValue("$tags", tags);
        cmd.Parameters.AddWithValue("$sids", string.Join(',', serverIds));
        cmd.Parameters.AddWithValue("$exp", expiresAt is null ? DBNull.Value : expiresAt);
        cmd.Parameters.AddWithValue("$at", createdAt);
        try { cmd.ExecuteNonQuery(); } catch (SqliteException e) when (e.SqliteErrorCode == 19) { throw new ArgumentException("令牌名称已存在。"); }
        var scopeDesc = string.IsNullOrEmpty(tags) ? "全部服务器" : "标签 " + tags;
        var expDesc = input.ExpiresInDays.HasValue ? $"{input.ExpiresInDays.Value} 天" : "永不过期";
        Audit("web", "-", "mcp_token.create", "success", $"签发令牌：{name} ({prefix}) · 权限：{(input.ReadOnly ? "只读" : "读写")} · 范围：{scopeDesc} · 有效期：{expDesc}", alwaysRecordDetail: true);
        return new(new McpTokenView(id, name, prefix, input.ReadOnly, tags, serverIds, expiresAt, null, createdAt, false), plainToken);
    }

    public sealed record McpTokenInspection(McpTokenView? ValidToken, string FailureReason, string? TokenId = null, string? TokenName = null, string? TokenPrefix = null);

    public McpTokenInspection InspectMcpToken(string bearerToken)
    {
        if (string.IsNullOrWhiteSpace(bearerToken) || !bearerToken.StartsWith("sp_", StringComparison.Ordinal) || bearerToken.Length > 256)
            return new(null, "bad_format");
        var hash = HashToken(bearerToken);
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT id,name,prefix,read_only,allowed_tags,allowed_server_ids,expires_at,last_used_at,created_at,revoked FROM mcp_tokens WHERE token_hash=$hash";
        cmd.Parameters.AddWithValue("$hash", hash);
        using var r = cmd.ExecuteReader();
        if (!r.Read()) return new(null, "unknown_token");
        var token = ReadMcpTokenView(r);
        r.Close();
        if (token.Revoked) return new(null, "token_revoked", token.Id, token.Name, token.Prefix);
        if (!string.IsNullOrEmpty(token.ExpiresAt) && DateTimeOffset.TryParse(token.ExpiresAt, out var exp) && exp < DateTimeOffset.UtcNow)
            return new(null, "token_expired", token.Id, token.Name, token.Prefix);
        using var upd = c.CreateCommand();
        upd.CommandText = "UPDATE mcp_tokens SET last_used_at=$at WHERE id=$id";
        upd.Parameters.AddWithValue("$at", DateTimeOffset.UtcNow.ToString("O"));
        upd.Parameters.AddWithValue("$id", token.Id);
        upd.ExecuteNonQuery();
        return new(token, "", token.Id, token.Name, token.Prefix);
    }

    public McpTokenView? AuthenticateMcpToken(string bearerToken) => InspectMcpToken(bearerToken).ValidToken;

    public void RevokeMcpToken(string id)
    {
        using var c = Open();
        string tokName = "", tokPrefix = "";
        using (var info = c.CreateCommand())
        {
            info.CommandText = "SELECT name, prefix FROM mcp_tokens WHERE id=$id";
            info.Parameters.AddWithValue("$id", id);
            using var r = info.ExecuteReader();
            if (!r.Read()) throw new ArgumentException("找不到指定的 MCP 令牌。");
            tokName = r.GetString(0);
            tokPrefix = r.GetString(1);
        }
        using var cmd = c.CreateCommand();
        cmd.CommandText = "UPDATE mcp_tokens SET revoked=1 WHERE id=$id";
        cmd.Parameters.AddWithValue("$id", id);
        if (cmd.ExecuteNonQuery() == 0) throw new ArgumentException("找不到指定的 MCP 令牌。");
        Audit("web", "-", "mcp_token.revoke", "success", $"吊销令牌：{tokName} ({tokPrefix})", alwaysRecordDetail: true);
    }

    public void DeleteMcpToken(string id)
    {
        using var c = Open();
        string tokName = "", tokPrefix = "";
        bool wasRevoked = false;
        using (var info = c.CreateCommand())
        {
            info.CommandText = "SELECT name, prefix, revoked FROM mcp_tokens WHERE id=$id";
            info.Parameters.AddWithValue("$id", id);
            using var r = info.ExecuteReader();
            if (!r.Read()) throw new ArgumentException("找不到指定的 MCP 令牌。");
            tokName = r.GetString(0);
            tokPrefix = r.GetString(1);
            wasRevoked = r.GetInt32(2) != 0;
        }
        using var cmd = c.CreateCommand();
        cmd.CommandText = "DELETE FROM mcp_tokens WHERE id=$id";
        cmd.Parameters.AddWithValue("$id", id);
        if (cmd.ExecuteNonQuery() == 0) throw new ArgumentException("找不到指定的 MCP 令牌。");
        Audit("web", "-", "mcp_token.delete", "success", $"删除令牌：{tokName} ({tokPrefix} · 原状态：{(wasRevoked ? "已吊销" : "有效")})", alwaysRecordDetail: true);
    }

    // --- MCP Client Discovery & Attribution ---
    private static string Trunc(string? v, int max)
    {
        if (string.IsNullOrWhiteSpace(v)) return "";
        var clean = v.Replace('\r', ' ').Replace('\n', ' ').Trim();
        return clean.Length > max ? clean[..max] : clean;
    }

    public static string InferClientFromUserAgent(string? ua)
    {
        var s = (ua ?? "").Trim();
        if (s.Length == 0) return "未声明客户端";
        if (s.Contains("claude-code", StringComparison.OrdinalIgnoreCase) || s.Contains("claude", StringComparison.OrdinalIgnoreCase)) return "Claude Code / Anthropic";
        if (s.Contains("codex", StringComparison.OrdinalIgnoreCase)) return "Codex CLI";
        if (s.Contains("cursor", StringComparison.OrdinalIgnoreCase)) return "Cursor";
        if (s.Contains("antigravity", StringComparison.OrdinalIgnoreCase)) return "Antigravity";
        if (s.Contains("openmaus", StringComparison.OrdinalIgnoreCase)) return "OpenMausBot";
        if (s.Contains("windsurf", StringComparison.OrdinalIgnoreCase)) return "Windsurf";
        if (s.Contains("cline", StringComparison.OrdinalIgnoreCase)) return "Cline";
        if (s.Contains("cherry", StringComparison.OrdinalIgnoreCase)) return "Cherry Studio";
        if (s.Contains("powershell", StringComparison.OrdinalIgnoreCase)) return "PowerShell";
        if (s.Contains("curl/", StringComparison.OrdinalIgnoreCase)) return "curl";
        if (s.Contains("python-httpx", StringComparison.OrdinalIgnoreCase) || s.Contains("python-requests", StringComparison.OrdinalIgnoreCase)) return "Python HTTP";
        if (s.Contains("go-http-client", StringComparison.OrdinalIgnoreCase)) return "Go HTTP Client";
        if (s.Contains("undici", StringComparison.OrdinalIgnoreCase) || s.Contains("node", StringComparison.OrdinalIgnoreCase)) return "Node.js MCP Client";
        var tok = s.Split(' ', StringSplitOptions.RemoveEmptyEntries)[0];
        return tok.Length > 48 ? tok[..48] : tok;
    }

    public string RecordMcpAccess(
        string authKind,
        string tokenId,
        string tokenName,
        string tokenPrefix,
        string clientIp,
        string userAgent,
        string? rpcMethod,
        string? initName,
        string? initVersion,
        string? toolName)
    {
        var nowOffset = DateTimeOffset.UtcNow;
        var now = nowOffset.ToString("O");
        var ip = Trunc(clientIp, 64);
        var ua = Trunc(userAgent, 300);
        var tid = Trunc(tokenId, 64);
        var tname = Trunc(tokenName, 80);
        var tprefix = Trunc(tokenPrefix, 32);
        var method = Trunc(rpcMethod, 64);
        var tool = Trunc(toolName, 80);

        var authKey = authKind == "token" ? "token:" + tid : authKind;
        var cacheKey = $"{authKey}|{ip}|{ua}";
        string resolvedName;
        string resolvedVersion;

        if (!string.IsNullOrWhiteSpace(initName))
        {
            resolvedName = Trunc(initName, 80);
            resolvedVersion = Trunc(initVersion, 40);
            if (_mcpIdentityCache.Count > 2048) _mcpIdentityCache.Clear();
            _mcpIdentityCache[cacheKey] = (resolvedName, resolvedVersion, nowOffset);
        }
        else if (_mcpIdentityCache.TryGetValue(cacheKey, out var cached))
        {
            resolvedName = cached.Name;
            resolvedVersion = cached.Version;
        }
        else
        {
            resolvedName = "";
            resolvedVersion = "";
            using (var lookupConn = Open())
            using (var lookupCmd = lookupConn.CreateCommand())
            {
                lookupCmd.CommandText = """
                    SELECT client_name, client_version
                    FROM mcp_clients
                    WHERE auth_kind=$ak AND token_id=$tid AND client_ip=$ip AND user_agent=$ua AND client_name != ''
                    ORDER BY last_seen_at DESC LIMIT 1
                    """;
                lookupCmd.Parameters.AddWithValue("$ak", authKind);
                lookupCmd.Parameters.AddWithValue("$tid", tid);
                lookupCmd.Parameters.AddWithValue("$ip", ip);
                lookupCmd.Parameters.AddWithValue("$ua", ua);
                using var lr = lookupCmd.ExecuteReader();
                if (lr.Read())
                {
                    resolvedName = lr.GetString(0);
                    resolvedVersion = lr.GetString(1);
                }
            }
            if (string.IsNullOrEmpty(resolvedName))
                resolvedName = InferClientFromUserAgent(ua);
            else
                _mcpIdentityCache[cacheKey] = (resolvedName, resolvedVersion, nowOffset);
        }

        var displayLabel = string.IsNullOrEmpty(resolvedVersion) || resolvedName.EndsWith(resolvedVersion, StringComparison.OrdinalIgnoreCase)
            ? resolvedName
            : $"{resolvedName} {resolvedVersion}";
        if (displayLabel.Length > 120) displayLabel = displayLabel[..120];

        var clientKey = HashToken($"{authKey}|{resolvedName}|{ip}|{ua}");
        var isInit = string.Equals(method, "initialize", StringComparison.OrdinalIgnoreCase);
        var isList = string.Equals(method, "tools/list", StringComparison.OrdinalIgnoreCase);
        var isTool = string.Equals(method, "tools/call", StringComparison.OrdinalIgnoreCase);
        var isFail = string.Equals(authKind, "auth_failed", StringComparison.OrdinalIgnoreCase);
        var lastMethodDisplay = !string.IsNullOrEmpty(tool) ? $"tools/call: {tool}" : method;

        bool isNew;
        using (var c = Open())
        {
            using (var chk = c.CreateCommand())
            {
                chk.CommandText = "SELECT id FROM mcp_clients WHERE client_key=$ck LIMIT 1";
                chk.Parameters.AddWithValue("$ck", clientKey);
                isNew = chk.ExecuteScalar() is null;
            }
            using var cmd = c.CreateCommand();
            cmd.CommandText = """
                INSERT INTO mcp_clients(
                    id,client_key,auth_kind,token_id,token_name,token_prefix,
                    client_name,client_version,user_agent,client_ip,
                    init_count,list_count,tool_count,fail_count,
                    last_method,last_tool,first_seen_at,last_seen_at)
                VALUES(
                    $id,$ck,$ak,$tid,$tname,$tprefix,
                    $cname,$cver,$ua,$ip,
                    $ic,$lc,$tc,$fc,
                    $lm,$lt,$at,$at)
                ON CONFLICT(client_key) DO UPDATE SET
                    token_name=CASE WHEN excluded.token_name != '' THEN excluded.token_name ELSE mcp_clients.token_name END,
                    client_version=CASE WHEN excluded.client_version != '' THEN excluded.client_version ELSE mcp_clients.client_version END,
                    init_count=mcp_clients.init_count + excluded.init_count,
                    list_count=mcp_clients.list_count + excluded.list_count,
                    tool_count=mcp_clients.tool_count + excluded.tool_count,
                    fail_count=mcp_clients.fail_count + excluded.fail_count,
                    last_method=CASE WHEN excluded.last_method != '' THEN excluded.last_method ELSE mcp_clients.last_method END,
                    last_tool=CASE WHEN excluded.last_tool != '' THEN excluded.last_tool ELSE mcp_clients.last_tool END,
                    last_seen_at=excluded.last_seen_at
                """;
            cmd.Parameters.AddWithValue("$id", Guid.NewGuid().ToString("N"));
            cmd.Parameters.AddWithValue("$ck", clientKey);
            cmd.Parameters.AddWithValue("$ak", authKind);
            cmd.Parameters.AddWithValue("$tid", tid);
            cmd.Parameters.AddWithValue("$tname", tname);
            cmd.Parameters.AddWithValue("$tprefix", tprefix);
            cmd.Parameters.AddWithValue("$cname", resolvedName);
            cmd.Parameters.AddWithValue("$cver", resolvedVersion);
            cmd.Parameters.AddWithValue("$ua", ua);
            cmd.Parameters.AddWithValue("$ip", ip);
            cmd.Parameters.AddWithValue("$ic", isInit ? 1 : 0);
            cmd.Parameters.AddWithValue("$lc", isList ? 1 : 0);
            cmd.Parameters.AddWithValue("$tc", isTool ? 1 : 0);
            cmd.Parameters.AddWithValue("$fc", isFail ? 1 : 0);
            cmd.Parameters.AddWithValue("$lm", Trunc(lastMethodDisplay, 120));
            cmd.Parameters.AddWithValue("$lt", tool);
            cmd.Parameters.AddWithValue("$at", now);
            cmd.ExecuteNonQuery();
        }

        if (isFail)
        {
            if (_authFailAuditCooldown.Count > 2048) _authFailAuditCooldown.Clear();
            var failKey = $"{ip}|{method}|{tname}|{ua}";
            var shouldAudit = !_authFailAuditCooldown.TryGetValue(failKey, out var prevAt) || (nowOffset - prevAt).TotalSeconds >= 60;
            if (shouldAudit)
            {
                _authFailAuditCooldown[failKey] = nowOffset;
                var detail = string.IsNullOrEmpty(tname)
                    ? $"MCP 鉴权被拒绝 ({method})"
                    : $"MCP 鉴权被拒绝 ({method}) · 令牌：{tname} {tprefix}".Trim();
                Audit("mcp:unauthenticated", "-", "mcp.auth_failed", "failed", detail, clientIp: ip, alwaysRecordDetail: true, clientName: displayLabel);
            }
        }
        else if (isNew)
        {
            var actor = authKind == "admin_password" ? "mcp:admin" : $"mcp:{tname}";
            var credDesc = authKind == "admin_password" ? "管理员密码" : $"令牌 {tname} ({tprefix})";
            Audit(actor, "-", "mcp.client_discovered", "success", $"新 AI 客户端接入：{displayLabel} · {credDesc} · 动作 {lastMethodDisplay}", clientIp: ip, alwaysRecordDetail: true, clientName: displayLabel);
        }

        return displayLabel;
    }

    public List<McpClientView> ListMcpClients()
    {
        CleanupAudit();
        var raw = new List<McpClientView>();
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = """
            SELECT mc.id, mc.auth_kind, mc.token_id, mc.token_name, mc.token_prefix,
                   mc.client_name, mc.client_version, mc.user_agent, mc.client_ip,
                   mc.init_count, mc.list_count, mc.tool_count, mc.fail_count,
                   mc.last_method, mc.last_tool, mc.first_seen_at, mc.last_seen_at,
                   COALESCE(mt.revoked, 0)
            FROM mcp_clients mc
            LEFT JOIN mcp_tokens mt ON mc.token_id != '' AND mc.token_id = mt.id
            ORDER BY mc.last_seen_at DESC
            LIMIT 200
            """;
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            raw.Add(new McpClientView(
                r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4),
                r.GetString(5), r.GetString(6), r.GetString(7), r.GetString(8),
                r.GetInt64(9), r.GetInt64(10), r.GetInt64(11), r.GetInt64(12),
                r.GetString(13), r.GetString(14), r.GetString(15), r.GetString(16),
                r.GetInt32(17) != 0));
        }

        var tokenIps = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        var tokenNames = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        foreach (var item in raw)
        {
            if (item.AuthKind != "token" || string.IsNullOrEmpty(item.TokenId)) continue;
            if (!tokenIps.TryGetValue(item.TokenId, out var ips)) tokenIps[item.TokenId] = ips = new(StringComparer.Ordinal);
            if (!string.IsNullOrEmpty(item.ClientIp)) ips.Add(item.ClientIp);
            if (!tokenNames.TryGetValue(item.TokenId, out var names)) tokenNames[item.TokenId] = names = new(StringComparer.OrdinalIgnoreCase);
            if (!string.IsNullOrEmpty(item.ClientName)) names.Add(item.ClientName);
        }

        return raw.Select(item =>
        {
            if (item.AuthKind != "token" || string.IsNullOrEmpty(item.TokenId)) return item;
            var multiIp = tokenIps.TryGetValue(item.TokenId, out var ips) && ips.Count > 1;
            var multiName = tokenNames.TryGetValue(item.TokenId, out var names) && names.Count > 1;
            return item with { MultiIpWarning = multiIp, MultiClientWarning = multiName };
        }).ToList();
    }

    public void DeleteMcpClient(string id)
    {
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "DELETE FROM mcp_clients WHERE id=$id";
        cmd.Parameters.AddWithValue("$id", id);
        if (cmd.ExecuteNonQuery() == 0) throw new ArgumentException("找不到指定的客户端记录。");
    }

    public void ClearMcpClients()
    {
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "DELETE FROM mcp_clients";
        cmd.ExecuteNonQuery();
        _mcpIdentityCache.Clear();
        Audit("web", "-", "mcp_client.clear", "success");
    }

    private static string HashToken(string token) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

    // --- Ephemeral Direct Connection Leases ---
    public (string PrivateKey, string PublicKey, string MatchToken) GenerateEphemeralEd25519KeyPair(string comment)
    {
        var pem = GeneratePrivateKeyPem("ed25519");
        var meta = InspectPrivateKey(pem, null, comment);
        var parts = meta.PublicKey.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var matchToken = parts.Length >= 2 ? parts[0] + " " + parts[1] : meta.PublicKey;
        return (pem, meta.PublicKey, matchToken);
    }

    public sealed record DirectLeaseRecord(DirectLeaseView View, string KeyMatch, string ConsumeTokenHash);

    public string CreateDirectLease(ServerView server, string leaseId, string commentTag, string keyMatch, string consumeToken, int ttlSeconds, string? note, string expiresAt)
    {
        var createdAt = DateTimeOffset.UtcNow.ToString("O");
        var cleanNote = Optional(note, 200);
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = """
            INSERT INTO direct_leases(id,server_id,server_name,host,port,username,comment_tag,key_match,consume_token_hash,status,note,created_at,expires_at)
            VALUES($id,$sid,$sname,$host,$port,$user,$tag,$match,$hash,'active',$note,$cat,$exp)
            """;
        cmd.Parameters.AddWithValue("$id", leaseId);
        cmd.Parameters.AddWithValue("$sid", server.Id);
        cmd.Parameters.AddWithValue("$sname", server.Name);
        cmd.Parameters.AddWithValue("$host", server.Host);
        cmd.Parameters.AddWithValue("$port", server.Port);
        cmd.Parameters.AddWithValue("$user", server.Username);
        cmd.Parameters.AddWithValue("$tag", commentTag);
        cmd.Parameters.AddWithValue("$match", keyMatch);
        cmd.Parameters.AddWithValue("$hash", HashToken(consumeToken));
        cmd.Parameters.AddWithValue("$note", cleanNote);
        cmd.Parameters.AddWithValue("$cat", createdAt);
        cmd.Parameters.AddWithValue("$exp", expiresAt);
        cmd.ExecuteNonQuery();
        return createdAt;
    }

    private static DirectLeaseRecord ReadDirectLeaseRecord(SqliteDataReader r) => new(
        new DirectLeaseView(
            r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetInt32(4), r.GetString(5),
            r.GetString(6), r.GetString(8), r.GetString(10), r.GetString(11),
            r.IsDBNull(12) ? null : r.GetString(12),
            r.IsDBNull(13) ? null : r.GetString(13),
            r.IsDBNull(14) ? null : r.GetString(14),
            r.GetString(9)),
        r.GetString(7),
        r.GetString(15));

    public DirectLeaseRecord? GetDirectLease(string leaseId)
    {
        if (string.IsNullOrWhiteSpace(leaseId) || leaseId.Length > 64) return null;
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT id,server_id,server_name,host,port,username,comment_tag,key_match,status,note,created_at,expires_at,consumed_at,revoked_at,cleaned_at,consume_token_hash FROM direct_leases WHERE id=$id";
        cmd.Parameters.AddWithValue("$id", leaseId.Trim());
        using var r = cmd.ExecuteReader();
        return r.Read() ? ReadDirectLeaseRecord(r) : null;
    }

    public bool VerifyDirectLeaseConsumeToken(string leaseId, string bearerToken)
    {
        if (string.IsNullOrWhiteSpace(bearerToken) || bearerToken.Length > 256) return false;
        var rec = GetDirectLease(leaseId);
        if (rec is null) return false;
        return Secrets.Equal(rec.ConsumeTokenHash, HashToken(bearerToken.Trim()));
    }

    public List<DirectLeaseView> ListDirectLeases(string? serverId = null)
    {
        using var c = Open(); using var cmd = c.CreateCommand();
        var where = string.IsNullOrWhiteSpace(serverId) ? "" : " WHERE server_id=$sid";
        cmd.CommandText = "SELECT id,server_id,server_name,host,port,username,comment_tag,key_match,status,note,created_at,expires_at,consumed_at,revoked_at,cleaned_at,consume_token_hash FROM direct_leases" + where + " ORDER BY created_at DESC LIMIT 40";
        if (!string.IsNullOrWhiteSpace(serverId)) cmd.Parameters.AddWithValue("$sid", serverId.Trim());
        using var r = cmd.ExecuteReader();
        var list = new List<DirectLeaseView>();
        while (r.Read()) list.Add(ReadDirectLeaseRecord(r).View);
        return list;
    }

    public List<DirectLeaseRecord> GetPendingCleanupLeases()
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT id,server_id,server_name,host,port,username,comment_tag,key_match,status,note,created_at,expires_at,consumed_at,revoked_at,cleaned_at,consume_token_hash FROM direct_leases WHERE cleaned_at IS NULL AND (status IN ('cleanup_pending','consumed','revoked') OR expires_at <= $now)";
        cmd.Parameters.AddWithValue("$now", now);
        using var r = cmd.ExecuteReader();
        var list = new List<DirectLeaseRecord>();
        while (r.Read()) list.Add(ReadDirectLeaseRecord(r));
        return list;
    }

    public void MarkDirectLeaseCleaned(string leaseId, string status, bool consumed)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = """
            UPDATE direct_leases
            SET status=$st,
                consumed_at=COALESCE(consumed_at, $cat),
                revoked_at=COALESCE(revoked_at, $rat),
                cleaned_at=$cln
            WHERE id=$id
            """;
        cmd.Parameters.AddWithValue("$st", status);
        cmd.Parameters.AddWithValue("$cat", consumed ? now : DBNull.Value);
        cmd.Parameters.AddWithValue("$rat", consumed ? DBNull.Value : now);
        cmd.Parameters.AddWithValue("$cln", now);
        cmd.Parameters.AddWithValue("$id", leaseId);
        cmd.ExecuteNonQuery();
    }

    public void MarkDirectLeaseCleanupPending(string leaseId, bool consumed)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = """
            UPDATE direct_leases
            SET status='cleanup_pending',
                consumed_at=COALESCE(consumed_at, $cat),
                revoked_at=COALESCE(revoked_at, $rat)
            WHERE id=$id AND cleaned_at IS NULL
            """;
        cmd.Parameters.AddWithValue("$cat", consumed ? now : DBNull.Value);
        cmd.Parameters.AddWithValue("$rat", consumed ? DBNull.Value : now);
        cmd.Parameters.AddWithValue("$id", leaseId);
        cmd.ExecuteNonQuery();
    }

    public void CleanupOldDirectLeases()
    {
        var cutoff = DateTimeOffset.UtcNow.AddDays(-7).ToString("O");
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "DELETE FROM direct_leases WHERE cleaned_at IS NOT NULL AND cleaned_at < $cutoff";
        cmd.Parameters.AddWithValue("$cutoff", cutoff);
        cmd.ExecuteNonQuery();
    }

    // --- Snippets ---
    public List<SnippetView> ListSnippets()
    {
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT id,name,category,command,description,updated_at FROM snippets ORDER BY category, name";
        using var r = cmd.ExecuteReader(); var rows = new List<SnippetView>();
        while (r.Read()) rows.Add(new(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5)));
        return rows;
    }

    public SnippetView SaveSnippet(string? id, SnippetInput input)
    {
        var name = Required(input.Name, "片段名称", 80);
        var category = string.IsNullOrWhiteSpace(input.Category) ? "通用" : Optional(input.Category, 40);
        var command = Required(input.Command, "命令内容", 16384);
        var desc = Optional(input.Description, 300);
        id ??= Guid.NewGuid().ToString("N");
        var updated = DateTimeOffset.UtcNow.ToString("O");
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = """
            INSERT INTO snippets(id,name,category,command,description,updated_at) VALUES($id,$name,$cat,$cmd,$desc,$at)
            ON CONFLICT(id) DO UPDATE SET name=$name,category=$cat,command=$cmd,description=$desc,updated_at=$at
            """;
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$name", name);
        cmd.Parameters.AddWithValue("$cat", category);
        cmd.Parameters.AddWithValue("$cmd", command);
        cmd.Parameters.AddWithValue("$desc", desc);
        cmd.Parameters.AddWithValue("$at", updated);
        try { cmd.ExecuteNonQuery(); } catch (SqliteException e) when (e.SqliteErrorCode == 19) { throw new ArgumentException("片段名称已存在。"); }
        Audit("web", "-", "snippet.save", "success", name);
        return new(id, name, category, command, desc, updated);
    }

    public void DeleteSnippet(string id)
    {
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "DELETE FROM snippets WHERE id=$id";
        cmd.Parameters.AddWithValue("$id", id);
        if (cmd.ExecuteNonQuery() == 0) throw new ArgumentException("找不到指定的命令片段。");
        Audit("web", "-", "snippet.delete", "success");
    }

    // --- System Settings & Notifications ---
    internal string? GetSetting(string key)
    {
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT value FROM settings WHERE key=$k";
        cmd.Parameters.AddWithValue("$k", key);
        return cmd.ExecuteScalar() as string;
    }

    internal void SetSetting(string key, string value)
    {
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "INSERT OR REPLACE INTO settings(key,value,updated_at) VALUES($k,$v,$at)";
        cmd.Parameters.AddWithValue("$k", key);
        cmd.Parameters.AddWithValue("$v", value);
        cmd.Parameters.AddWithValue("$at", DateTimeOffset.UtcNow.ToString("O"));
        cmd.ExecuteNonQuery();
    }

    public bool GetAuditRecordDetails() => GetSetting("audit_record_details") == "1";
    public bool GetAllowAdminPasswordForMcp() => GetSetting("allow_admin_password_mcp") != "0";
    public bool GetCommandGuardEnabled() => GetSetting("command_guard_enabled") != "0";
    public bool GetCommandGuardBlockMcpHighRisk() => GetSetting("command_guard_block_mcp") != "0";
    public string GetCommandGuardCustomRules() => GetSetting("command_guard_custom_rules") ?? "";
    public const int DefaultStagingRetentionHours = 24;
    public const int MinStagingRetentionHours = 1;
    public const int MaxStagingRetentionHours = 168;

    public bool GetAllowDirectConnect() => GetSetting("allow_direct_connect") == "1";

    public int GetStagingRetentionHours()
    {
        var raw = GetSetting("staging_retention_hours");
        return int.TryParse(raw, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var hours)
            ? Math.Clamp(hours, MinStagingRetentionHours, MaxStagingRetentionHours)
            : DefaultStagingRetentionHours;
    }

    public string GetSessionEpoch()
    {
        var cached = _sessionEpochCache;
        if (!string.IsNullOrEmpty(cached)) return cached;
        lock (_sessionEpochLock)
        {
            if (!string.IsNullOrEmpty(_sessionEpochCache)) return _sessionEpochCache;
            var existing = GetSetting("session_epoch");
            if (string.IsNullOrWhiteSpace(existing))
            {
                existing = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
                SetSetting("session_epoch", existing);
            }
            _sessionEpochCache = existing;
            return existing;
        }
    }

    public string RotateSessionEpoch()
    {
        lock (_sessionEpochLock)
        {
            var next = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
            SetSetting("session_epoch", next);
            _sessionEpochCache = next;
            return next;
        }
    }

    public List<string> GetKnownLoginIps()
    {
        var raw = GetSetting("known_login_ips") ?? "";
        return raw.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).ToList();
    }

    public bool IsKnownLoginIp(string? ip)
    {
        var clean = (ip ?? "").Trim();
        if (string.IsNullOrEmpty(clean) || clean == "unknown") return false;
        return GetKnownLoginIps().Any(x => string.Equals(x, clean, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Records a successful web login IP and returns true when it is a brand-new IP (and at least one previous login IP existed).
    /// </summary>
    public bool RecordKnownLoginIp(string ip)
    {
        var clean = (ip ?? "").Trim();
        if (string.IsNullOrEmpty(clean) || clean == "unknown") return false;
        lock (_sessionEpochLock)
        {
            var list = GetKnownLoginIps();
            var hadHistory = list.Count > 0;
            var existed = list.Any(x => string.Equals(x, clean, StringComparison.OrdinalIgnoreCase));
            list.RemoveAll(x => string.Equals(x, clean, StringComparison.OrdinalIgnoreCase));
            list.Insert(0, clean);
            if (list.Count > 20) list = list.Take(20).ToList();
            SetSetting("known_login_ips", string.Join(',', list));
            return hadHistory && !existed;
        }
    }

    public NotificationConfig GetNotificationConfig()
    {
        var raw = GetSetting("notification_config_enc");
        if (string.IsNullOrWhiteSpace(raw))
            return new(false, "generic", "", "", "", true, true, true, false);
        try
        {
            var plain = DecryptRaw(raw, "settings:notification_config");
            try { return JsonSerializer.Deserialize(plain, StorageJsonContext.Default.NotificationConfig) ?? new(false, "generic", "", "", "", true, true, true, false); }
            finally { CryptographicOperations.ZeroMemory(plain); }
        }
        catch (VaultSealedException) { throw; }
        catch { return new(false, "generic", "", "", "", true, true, true, false); }
    }

    public ExternalAuthConfig GetExternalAuthConfig()
    {
        var raw = GetSetting("external_auth_config_enc");
        if (string.IsNullOrWhiteSpace(raw))
            return ExternalAuthConfig.Disabled;
        try
        {
            var plain = DecryptRaw(raw, "settings:external_auth");
            try { return JsonSerializer.Deserialize(plain, StorageJsonContext.Default.ExternalAuthConfig) ?? ExternalAuthConfig.Disabled; }
            finally { CryptographicOperations.ZeroMemory(plain); }
        }
        catch (VaultSealedException) { throw; }
        catch { return ExternalAuthConfig.Disabled; }
    }

    public ExternalAuthConfigView GetExternalAuthConfigView()
    {
        var c = GetExternalAuthConfig();
        return new ExternalAuthConfigView(
            c.Enabled,
            string.IsNullOrWhiteSpace(c.DisplayName) ? "ZeroGate 零信任中心" : c.DisplayName,
            c.IssuerUrl,
            c.ClientId,
            !string.IsNullOrEmpty(c.ClientSecret),
            c.AllowedSubjects,
            c.UseForApprovals);
    }

    public ExternalAuthConfigView SaveExternalAuthConfig(ExternalAuthConfigInput input)
    {
        var prev = GetExternalAuthConfig();
        var displayName = string.IsNullOrWhiteSpace(input.DisplayName) ? "ZeroGate 零信任中心" : input.DisplayName.Trim();
        if (displayName.Length > 64) displayName = displayName[..64];
        var issuerUrl = (input.IssuerUrl ?? "").Trim().TrimEnd('/');
        var clientId = (input.ClientId ?? "").Trim();
        var clientSecret = string.IsNullOrWhiteSpace(input.ClientSecret) ? prev.ClientSecret : input.ClientSecret.Trim();
        var allowedSubjects = (input.AllowedSubjects ?? "").Trim();
        if (allowedSubjects.Length > 1000) allowedSubjects = allowedSubjects[..1000];

        if (!string.IsNullOrEmpty(issuerUrl))
        {
            if (!Uri.TryCreate(issuerUrl, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https"))
                throw new ArgumentException("外置认证中心地址（Issuer URL）必须以 http:// 或 https:// 开头。");
        }
        if (input.Enabled)
        {
            if (string.IsNullOrEmpty(issuerUrl))
                throw new ArgumentException("启用外置零信任认证前，请填写认证中心地址（Issuer URL）。");
            if (string.IsNullOrEmpty(clientId))
                throw new ArgumentException("启用外置零信任认证前，请填写 Client ID。");
        }

        var next = new ExternalAuthConfig(input.Enabled, displayName, issuerUrl, clientId, clientSecret, allowedSubjects, input.UseForApprovals);
        var plain = JsonSerializer.SerializeToUtf8Bytes(next, StorageJsonContext.Default.ExternalAuthConfig);
        try { SetSetting("external_auth_config_enc", EncryptRaw(plain, "settings:external_auth")); }
        finally { CryptographicOperations.ZeroMemory(plain); }

        Audit("web", "-", "settings.external_auth", "success",
            input.Enabled
                ? $"已启用外置零信任中心「{displayName}」({issuerUrl} · 统一审批={(input.UseForApprovals ? "开" : "关")})"
                : "已关闭外置零信任中心接入",
            alwaysRecordDetail: true);
        return GetExternalAuthConfigView();
    }

    public bool GetAnomalyAutoSealTiers() => GetSetting("anomaly_autoseal_tiers") != "0";
    public int GetAnomalyThresholdPerMin() =>
        int.TryParse(GetSetting("anomaly_threshold_per_min"), out var v) ? Math.Clamp(v, 5, 200) : 15;
    public bool GetCanaryAutoSealTiers() => GetSetting("canary_autoseal_tiers") != "0";
    public string GetPushApproveChannel() => PushApprovalService.NormalizeChannelPref(GetSetting("push_approve_channel"));
    public string GetPushApproveBaseUrl() => (GetSetting("push_approve_base_url") ?? "").Trim();
    public int GetTrustedDeviceDays() =>
        int.TryParse(GetSetting("trusted_device_days"), out var v) ? Math.Clamp(v, 0, 30) : 7;

    public SystemSettingsView GetSystemSettings()
    {
        var n = GetNotificationConfig();
        return new(
            GetAuditRecordDetails(),
            GetAllowAdminPasswordForMcp(),
            MaskNotificationConfig(n),
            GetCommandGuardEnabled(),
            GetCommandGuardBlockMcpHighRisk(),
            GetCommandGuardCustomRules(),
            GetAllowDirectConnect(),
            GetStagingRetentionHours(),
            GetAnomalyAutoSealTiers(),
            GetAnomalyThresholdPerMin(),
            GetCanaryAutoSealTiers(),
            GetPushApproveChannel(),
            GetPushApproveBaseUrl(),
            GetTrustedDeviceDays());
    }

    public SystemSettingsView SaveSystemSettings(SystemSettingsInput input)
    {
        if (input.CommandGuardCustomRules is not null)
            CommandGuard.ValidateCustomRules(input.CommandGuardCustomRules);
        if (input.StagingRetentionHours is { } retentionHours &&
            (retentionHours < MinStagingRetentionHours || retentionHours > MaxStagingRetentionHours))
        {
            throw new ArgumentException($"暂存区保留时长必须在 {MinStagingRetentionHours} 至 {MaxStagingRetentionHours} 小时（最长 7 天）之间，且不允许关闭自动清理。");
        }
        if (input.AnomalyThresholdPerMin is { } thresh && thresh is < 5 or > 200)
            throw new ArgumentException("异常提取阈值必须在 5–200 次/分钟之间。");
        var prevAllowDirect = GetAllowDirectConnect();
        SetSetting("audit_record_details", input.AuditRecordDetails ? "1" : "0");
        SetSetting("allow_admin_password_mcp", input.AllowAdminPasswordForMcp ? "1" : "0");
        SetSetting("command_guard_enabled", input.CommandGuardEnabled ? "1" : "0");
        SetSetting("command_guard_block_mcp", input.CommandGuardBlockMcpHighRisk ? "1" : "0");
        SetSetting("allow_direct_connect", input.AllowDirectConnect ? "1" : "0");
        if (input.AnomalyAutoSealTiers is { } aAuto)
            SetSetting("anomaly_autoseal_tiers", aAuto ? "1" : "0");
        if (input.AnomalyThresholdPerMin is { } aThresh)
            SetSetting("anomaly_threshold_per_min", aThresh.ToString(System.Globalization.CultureInfo.InvariantCulture));
        if (input.CanaryAutoSealTiers is { } cAuto)
            SetSetting("canary_autoseal_tiers", cAuto ? "1" : "0");
        if (input.PushApproveChannel is not null)
            SetSetting("push_approve_channel", PushApprovalService.NormalizeChannelPref(input.PushApproveChannel));
        if (input.PushApproveBaseUrl is not null)
        {
            var baseUrl = input.PushApproveBaseUrl.Trim().TrimEnd('/');
            if (!string.IsNullOrEmpty(baseUrl) && (!Uri.TryCreate(baseUrl, UriKind.Absolute, out var bu) || bu.Scheme is not ("http" or "https")))
                throw new ArgumentException("推送审批面板访问地址必须以 http:// 或 https:// 开头。");
            SetSetting("push_approve_base_url", baseUrl);
        }
        if (input.TrustedDeviceDays is { } tdDays)
        {
            if (tdDays is < 0 or > 30)
                throw new ArgumentException("信任设备免动态码天数应在 0–30 天之间（0 表示关闭）。");
            SetSetting("trusted_device_days", tdDays.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        if (input.StagingRetentionHours is { } validRetention)
            SetSetting("staging_retention_hours", validRetention.ToString(System.Globalization.CultureInfo.InvariantCulture));
        if (input.CommandGuardCustomRules is not null)
            SetSetting("command_guard_custom_rules", input.CommandGuardCustomRules.Trim());
        if (input.Notifications is not null)
        {
            var prev = GetNotificationConfig();
            var channel = (input.Notifications.Channel ?? "generic").Trim().ToLowerInvariant();
            if (channel is not ("generic" or "feishu" or "dingtalk" or "wecom" or "telegram" or "gotify"))
                throw new ArgumentException("通知渠道无效。");
            var webhookUrl = string.IsNullOrWhiteSpace(input.Notifications.WebhookUrl)
                ? (input.Notifications.WebhookUrl is null ? prev.WebhookUrl : "")
                : input.Notifications.WebhookUrl.Trim();
            if (webhookUrl == MaskUrl(prev.WebhookUrl) && !string.IsNullOrEmpty(prev.WebhookUrl))
                webhookUrl = prev.WebhookUrl;
            if (!string.IsNullOrEmpty(webhookUrl))
            {
                if (!Uri.TryCreate(webhookUrl, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https"))
                    throw new ArgumentException("Webhook 地址必须以 http:// 或 https:// 开头。");
            }
            var tgToken = string.IsNullOrWhiteSpace(input.Notifications.TelegramBotToken) ? prev.TelegramBotToken : input.Notifications.TelegramBotToken.Trim();
            var tgChatId = input.Notifications.TelegramChatId is null ? prev.TelegramChatId : input.Notifications.TelegramChatId.Trim();
            var gotifyUrl = input.Notifications.GotifyUrl is null ? (prev.GotifyUrl ?? "") : input.Notifications.GotifyUrl.Trim().TrimEnd('/');
            if (!string.IsNullOrEmpty(gotifyUrl))
            {
                if (!Uri.TryCreate(gotifyUrl, UriKind.Absolute, out var guri) || guri.Scheme is not ("http" or "https"))
                    throw new ArgumentException("Gotify 服务地址必须以 http:// 或 https:// 开头。");
            }
            var gotifyToken = string.IsNullOrWhiteSpace(input.Notifications.GotifyToken) ? (prev.GotifyToken ?? "") : input.Notifications.GotifyToken.Trim();
            var gotifyPriority = input.Notifications.GotifyPriority ?? prev.GotifyPriority;
            if (gotifyPriority is < 0 or > 10)
                throw new ArgumentException("Gotify 优先级应在 0–10 之间。");
            var notifyOnSecurity = input.Notifications.NotifyOnSecurity ?? prev.NotifyOnSecurity;
            var notifyOnResourceAlert = input.Notifications.NotifyOnResourceAlert ?? prev.NotifyOnResourceAlert;
            var next = new NotificationConfig(
                input.Notifications.Enabled, channel, webhookUrl, tgToken, tgChatId,
                input.Notifications.NotifyOnLogin, input.Notifications.NotifyOnPasswordChange,
                input.Notifications.NotifyOnServerAlert, input.Notifications.NotifyOnJobEvent,
                gotifyUrl, gotifyToken, gotifyPriority, notifyOnSecurity, notifyOnResourceAlert);
            var plain = JsonSerializer.SerializeToUtf8Bytes(next, StorageJsonContext.Default.NotificationConfig);
            try { SetSetting("notification_config_enc", EncryptRaw(plain, "settings:notification_config")); }
            finally { CryptographicOperations.ZeroMemory(plain); }
        }
        var settingsDetail = prevAllowDirect != input.AllowDirectConnect
            ? (input.AllowDirectConnect ? "已开启「本机直连」功能" : "已全局关闭「本机直连」功能")
            : "";
        Audit("web", "-", "settings.update", "success", settingsDetail, alwaysRecordDetail: settingsDetail.Length > 0);
        return GetSystemSettings();
    }

    private static NotificationConfigView MaskNotificationConfig(NotificationConfig c) => new(
        c.Enabled, c.Channel, MaskUrl(c.WebhookUrl), !string.IsNullOrEmpty(c.WebhookUrl),
        !string.IsNullOrEmpty(c.TelegramBotToken), c.TelegramChatId,
        c.NotifyOnLogin, c.NotifyOnPasswordChange, c.NotifyOnServerAlert, c.NotifyOnJobEvent,
        c.GotifyUrl ?? "", !string.IsNullOrEmpty(c.GotifyToken), Math.Clamp(c.GotifyPriority, 0, 10),
        c.NotifyOnSecurity, c.NotifyOnResourceAlert);

    private static string MaskUrl(string url)
    {
        if (string.IsNullOrWhiteSpace(url)) return "";
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return "***";
        var path = uri.AbsolutePath;
        var visible = path.Length > 12 ? path[..12] + "…" : path;
        return $"{uri.Scheme}://{uri.Authority}{visible}";
    }

    // --- OpenSSH ~/.ssh/config Parser ---
    public SshConfigParseResult ParseSshConfig(string configText)
    {
        if (string.IsNullOrWhiteSpace(configText) || configText.Length > 262144)
            throw new ArgumentException("SSH 配置内容为空或超过 256 KiB。");
        var existingNames = List().Select(s => s.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var result = new List<ParsedSshHost>();
        string? currentName = null, hostName = null, user = null, identityFile = null, proxyJump = null;
        int port = 22;

        void Flush()
        {
            if (string.IsNullOrWhiteSpace(currentName)) return;
            var resolvedHost = string.IsNullOrWhiteSpace(hostName) ? currentName : hostName;
            result.Add(new ParsedSshHost(currentName, resolvedHost, port, string.IsNullOrWhiteSpace(user) ? "root" : user, identityFile, proxyJump, existingNames.Contains(currentName)));
        }

        foreach (var rawLine in configText.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            var commentIx = line.IndexOf('#');
            if (commentIx > 0) line = line[..commentIx].Trim();
            var match = Regex.Match(line, @"^(\S+)[\s=]+(.+)$");
            if (!match.Success) continue;
            var key = match.Groups[1].Value.ToLowerInvariant();
            var val = match.Groups[2].Value.Trim().Trim('"');
            switch (key)
            {
                case "host":
                    Flush();
                    var firstToken = val.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
                    currentName = (firstToken is null || firstToken.Contains('*') || firstToken.Contains('?')) ? null : firstToken;
                    hostName = null; user = null; identityFile = null; proxyJump = null; port = 22;
                    break;
                case "hostname": if (currentName is not null) hostName = val; break;
                case "user": if (currentName is not null) user = val; break;
                case "port": if (currentName is not null && int.TryParse(val, out var p) && p is >= 1 and <= 65535) port = p; break;
                case "identityfile": if (currentName is not null && identityFile is null) identityFile = val; break;
                case "proxyjump": if (currentName is not null) proxyJump = val; break;
            }
        }
        Flush();
        return new(result);
    }

    // --- Encrypted Backup Export & Import ---
    public (BackupBundle Bundle, List<string> SkippedLockedTiers) BuildBackupBundleForAutoBackup()
    {
        var servers = new List<BackupServerRecord>();
        var skippedTiers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var prevBatch = BatchDecryptScope.Value;
        BatchDecryptScope.Value = true;
        try
        {
            foreach (var view in List())
            {
                if (view.TierLocked)
                {
                    skippedTiers.Add(TierVaultManager.GetTierLabel(view.SecurityTier));
                    continue;
                }
                var stored = Get(view.Id);
                servers.Add(new(stored.View, stored.Credential));
            }
        }
        finally { BatchDecryptScope.Value = prevBatch; }

        var sharedKeys = new List<BackupSharedKeyRecord>();
        using (var c = Open())
        using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = "SELECT id,name,credential,created_at,algorithm,fingerprint,public_key,has_passphrase,notes,updated_at FROM shared_keys ORDER BY name";
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                var kid = r.GetString(0);
                sharedKeys.Add(new(kid, r.GetString(1), Decrypt(r.GetString(2), $"shared_keys.cred:{kid}"), r.GetString(3), r.GetString(4), r.GetString(5), r.GetString(6), r.GetInt32(7) != 0, r.GetString(8), r.GetString(9)));
            }
        }

        var bundle = new BackupBundle(
            1,
            DateTimeOffset.UtcNow.ToString("O"),
            servers,
            sharedKeys,
            ListSnippets(),
            GetAuditRecordDetails(),
            GetAllowAdminPasswordForMcp(),
            GetCommandGuardEnabled(),
            GetCommandGuardBlockMcpHighRisk(),
            GetCommandGuardCustomRules(),
            GetAllowDirectConnect(),
            GetStagingRetentionHours());
        return (bundle, skippedTiers.ToList());
    }

    public BackupEnvelope ExportBackup(string passphrase)
    {
        if (string.IsNullOrWhiteSpace(passphrase) || passphrase.Length is < 8 or > 1024)
            throw new ArgumentException("备份口令长度应在 8–1024 个字符之间。");

        var servers = new List<BackupServerRecord>();
        var prevBatch = BatchDecryptScope.Value;
        BatchDecryptScope.Value = true;
        try
        {
            foreach (var view in List())
            {
                if (view.TierLocked)
                    throw new TierVaultSealedException(view.SecurityTier, $"安全域「{TierVaultManager.GetTierLabel(view.SecurityTier)}」处于锁定状态，导出全量备份前请先临时解锁。");
                var stored = Get(view.Id);
                servers.Add(new(stored.View, stored.Credential));
            }
        }
        finally { BatchDecryptScope.Value = prevBatch; }

        var sharedKeys = new List<BackupSharedKeyRecord>();
        using (var c = Open())
        using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = "SELECT id,name,credential,created_at,algorithm,fingerprint,public_key,has_passphrase,notes,updated_at FROM shared_keys ORDER BY name";
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                var kid = r.GetString(0);
                sharedKeys.Add(new(kid, r.GetString(1), Decrypt(r.GetString(2), $"shared_keys.cred:{kid}"), r.GetString(3), r.GetString(4), r.GetString(5), r.GetString(6), r.GetInt32(7) != 0, r.GetString(8), r.GetString(9)));
            }
        }

        var bundle = new BackupBundle(
            1,
            DateTimeOffset.UtcNow.ToString("O"),
            servers,
            sharedKeys,
            ListSnippets(),
            GetAuditRecordDetails(),
            GetAllowAdminPasswordForMcp(),
            GetCommandGuardEnabled(),
            GetCommandGuardBlockMcpHighRisk(),
            GetCommandGuardCustomRules(),
            GetAllowDirectConnect(),
            GetStagingRetentionHours());
        var plain = JsonSerializer.SerializeToUtf8Bytes(bundle, StorageJsonContext.Default.BackupBundle);
        var salt = RandomNumberGenerator.GetBytes(16);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var tag = new byte[16];
        var cipher = new byte[plain.Length];
        var derivedKey = DeriveBackupKey(passphrase, salt);
        try
        {
            using var aes = new AesGcm(derivedKey, 16);
            aes.Encrypt(nonce, plain, cipher, tag);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
            CryptographicOperations.ZeroMemory(derivedKey);
        }
        Audit("web", "-", "backup.export", "success");
        return new(1, DateTimeOffset.UtcNow.ToString("O"), Convert.ToBase64String(salt), Convert.ToBase64String(nonce), Convert.ToBase64String(tag), Convert.ToBase64String(cipher));
    }

    public BackupImportResult ImportBackup(string passphrase, string envelopeJson, bool overwriteExisting)
    {
        if (string.IsNullOrWhiteSpace(passphrase)) throw new ArgumentException("请输入备份口令。");
        if (string.IsNullOrWhiteSpace(envelopeJson) || envelopeJson.Length > 10 * 1024 * 1024)
            throw new ArgumentException("备份文件为空或过大。");

        BackupEnvelope envelope;
        try { envelope = JsonSerializer.Deserialize(envelopeJson, StorageJsonContext.Default.BackupEnvelope) ?? throw new ArgumentException("备份文件格式无效。"); }
        catch { throw new ArgumentException("备份文件 JSON 格式无效。"); }
        if (envelope.Version is not (1 or 2)) throw new ArgumentException("不支持的备份版本。");

        BackupBundle bundle;
        if (envelope.Version == 2)
        {
            var plainV2 = AutoBackupService.DecryptEnvelopeV2(envelope, passphrase);
            try
            {
                bundle = JsonSerializer.Deserialize(plainV2, StorageJsonContext.Default.BackupBundle) ?? throw new ArgumentException("备份内容无效。");
            }
            finally { CryptographicOperations.ZeroMemory(plainV2); }
        }
        else
        {
            byte[] salt, nonce, tag, cipher;
            try
            {
                salt = Convert.FromBase64String(envelope.Salt);
                nonce = Convert.FromBase64String(envelope.Nonce);
                tag = Convert.FromBase64String(envelope.Tag);
                cipher = Convert.FromBase64String(envelope.Ciphertext);
            }
            catch { throw new ArgumentException("备份文件数据损坏。"); }

            var derivedKey = DeriveBackupKey(passphrase, salt);
            var plain = new byte[cipher.Length];
            try
            {
                using var aes = new AesGcm(derivedKey, 16);
                aes.Decrypt(nonce, cipher, tag, plain);
                bundle = JsonSerializer.Deserialize(plain, StorageJsonContext.Default.BackupBundle) ?? throw new ArgumentException("备份内容无效。");
            }
            catch (CryptographicException) { throw new ArgumentException("备份口令不正确或备份文件已损坏。"); }
            finally
            {
                CryptographicOperations.ZeroMemory(plain);
                CryptographicOperations.ZeroMemory(derivedKey);
            }
        }

        int serversImported = 0, serversSkipped = 0, keysImported = 0, snippetsImported = 0;
        using var c = Open();
        using var tx = c.BeginTransaction();

        foreach (var k in bundle.SharedKeys)
        {
            using var cmd = c.CreateCommand(); cmd.Transaction = tx;
            cmd.CommandText = overwriteExisting
                ? "INSERT OR REPLACE INTO shared_keys(id,name,credential,created_at,algorithm,fingerprint,public_key,has_passphrase,notes,updated_at) VALUES($id,$name,$cred,$at,$alg,$fp,$pub,$hp,$notes,$upd)"
                : "INSERT OR IGNORE INTO shared_keys(id,name,credential,created_at,algorithm,fingerprint,public_key,has_passphrase,notes,updated_at) VALUES($id,$name,$cred,$at,$alg,$fp,$pub,$hp,$notes,$upd)";
            cmd.Parameters.AddWithValue("$id", k.Id);
            cmd.Parameters.AddWithValue("$name", k.Name);
            cmd.Parameters.AddWithValue("$cred", Encrypt(k.Credential, $"shared_keys.cred:{k.Id}"));
            cmd.Parameters.AddWithValue("$at", k.CreatedAt);
            cmd.Parameters.AddWithValue("$alg", k.Algorithm ?? "");
            cmd.Parameters.AddWithValue("$fp", k.Fingerprint ?? "");
            cmd.Parameters.AddWithValue("$pub", k.PublicKey ?? "");
            cmd.Parameters.AddWithValue("$hp", k.HasPassphrase ? 1 : 0);
            cmd.Parameters.AddWithValue("$notes", k.Notes ?? "");
            cmd.Parameters.AddWithValue("$upd", string.IsNullOrEmpty(k.UpdatedAt) ? k.CreatedAt : k.UpdatedAt);
            keysImported += cmd.ExecuteNonQuery();
        }

        foreach (var sn in bundle.Snippets)
        {
            using var cmd = c.CreateCommand(); cmd.Transaction = tx;
            cmd.CommandText = overwriteExisting
                ? "INSERT OR REPLACE INTO snippets(id,name,category,command,description,updated_at) VALUES($id,$name,$cat,$cmd,$desc,$at)"
                : "INSERT OR IGNORE INTO snippets(id,name,category,command,description,updated_at) VALUES($id,$name,$cat,$cmd,$desc,$at)";
            cmd.Parameters.AddWithValue("$id", sn.Id);
            cmd.Parameters.AddWithValue("$name", sn.Name);
            cmd.Parameters.AddWithValue("$cat", sn.Category);
            cmd.Parameters.AddWithValue("$cmd", sn.Command);
            cmd.Parameters.AddWithValue("$desc", sn.Description);
            cmd.Parameters.AddWithValue("$at", sn.UpdatedAt);
            snippetsImported += cmd.ExecuteNonQuery();
        }

        var importedKeysById = bundle.SharedKeys.ToDictionary(k => k.Id, k => k.Credential, StringComparer.OrdinalIgnoreCase);
        foreach (var s in bundle.Servers)
        {
            var exists = false;
            using (var chk = c.CreateCommand())
            {
                chk.Transaction = tx;
                chk.CommandText = "SELECT COUNT(*) FROM servers WHERE id=$id OR name=$name COLLATE NOCASE";
                chk.Parameters.AddWithValue("$id", s.View.Id);
                chk.Parameters.AddWithValue("$name", s.View.Name);
                exists = (long)chk.ExecuteScalar()! > 0;
            }
            if (exists && !overwriteExisting) { serversSkipped++; continue; }

            var desiredTier = TierVaultManager.NormalizeTier(s.View.SecurityTier);
            string effectiveTier;
            if (desiredTier != "standard")
            {
                if (tierVault.IsInitialized(desiredTier) && tierVault.IsLocked(desiredTier))
                    throw new TierVaultSealedException(desiredTier, $"备份包含「{TierVaultManager.GetTierLabel(desiredTier)}」主机，请先临时解锁该安全域后再导入备份。");
                effectiveTier = tierVault.IsInitialized(desiredTier) ? desiredTier : "standard";
            }
            else
            {
                effectiveTier = "standard";
            }

            string effectiveSharedKeyId;
            Credential effectiveCred;
            string notesCipher, credCipher;
            if (effectiveTier != "standard")
            {
                effectiveSharedKeyId = "";
                effectiveCred = (!string.IsNullOrEmpty(s.View.SharedKeyId)
                    && string.IsNullOrEmpty(s.Credential.PrivateKey)
                    && importedKeysById.TryGetValue(s.View.SharedKeyId, out var skCred))
                    ? new Credential(null, skCred.PrivateKey, skCred.Passphrase, s.Credential.ProxyUrl)
                    : s.Credential;
                notesCipher = EncryptTextForTier(s.View.Notes ?? "", $"servers.notes:{s.View.Id}", effectiveTier);
                credCipher = EncryptCredentialForTier(effectiveCred, $"servers.cred:{s.View.Id}", effectiveTier);
            }
            else
            {
                effectiveSharedKeyId = s.View.SharedKeyId ?? "";
                effectiveCred = string.IsNullOrEmpty(effectiveSharedKeyId)
                    ? s.Credential
                    : new Credential(null, null, null, s.Credential.ProxyUrl);
                notesCipher = EncryptText(s.View.Notes ?? "", $"servers.notes:{s.View.Id}");
                credCipher = Encrypt(effectiveCred, $"servers.cred:{s.View.Id}");
            }

            var impTransport = NormalizeTransport(s.View.Transport);
            var impOsType = NormalizeOsType(s.View.OsType, impTransport);
            using var cmd = c.CreateCommand(); cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT OR REPLACE INTO servers (id,name,host,port,username,auth_type,host_fingerprint,tags,notes,credential,updated_at,use_service_key,try_keyboard,proxy,allowed_remote_paths,jump_server_id,shared_key_id,provider,region,expires_at,billing_cycle,renewal_price,traffic_limit_gb,traffic_reset_day,disabled,security_tier,is_canary,transport,os_type)
                VALUES ($id,$name,$host,$port,$username,$auth,$fp,$tags,$notes,$cred,$at,$sk,$kb,$proxy,$allowed,$jump,$sharedKey,$provider,$region,$expiresAt,$billingCycle,$renewalPrice,$trafficLimit,$trafficReset,$disabled,$tier,$canary,$transport,$osType)
                """;
            cmd.Parameters.AddWithValue("$id", s.View.Id);
            cmd.Parameters.AddWithValue("$name", s.View.Name);
            cmd.Parameters.AddWithValue("$host", s.View.Host);
            cmd.Parameters.AddWithValue("$port", s.View.Port);
            cmd.Parameters.AddWithValue("$username", s.View.Username);
            cmd.Parameters.AddWithValue("$auth", s.View.AuthType);
            cmd.Parameters.AddWithValue("$fp", s.View.HostFingerprint);
            cmd.Parameters.AddWithValue("$tags", s.View.Tags);
            cmd.Parameters.AddWithValue("$notes", notesCipher);
            cmd.Parameters.AddWithValue("$cred", credCipher);
            cmd.Parameters.AddWithValue("$at", s.View.UpdatedAt);
            cmd.Parameters.AddWithValue("$sk", s.View.UseServiceKey ? 1 : 0);
            cmd.Parameters.AddWithValue("$kb", s.View.TryKeyboard ? 1 : 0);
            cmd.Parameters.AddWithValue("$proxy", string.IsNullOrWhiteSpace(effectiveCred.ProxyUrl) ? s.View.Proxy : MaskProxy(effectiveCred.ProxyUrl));
            cmd.Parameters.AddWithValue("$allowed", s.View.AllowedRemotePaths);
            cmd.Parameters.AddWithValue("$jump", s.View.JumpServerId ?? "");
            cmd.Parameters.AddWithValue("$sharedKey", effectiveSharedKeyId);
            cmd.Parameters.AddWithValue("$provider", s.View.Provider ?? "");
            cmd.Parameters.AddWithValue("$region", s.View.Region ?? "");
            cmd.Parameters.AddWithValue("$expiresAt", s.View.ExpiresAt ?? "");
            cmd.Parameters.AddWithValue("$billingCycle", s.View.BillingCycle ?? "");
            cmd.Parameters.AddWithValue("$renewalPrice", s.View.RenewalPrice ?? "");
            cmd.Parameters.AddWithValue("$trafficLimit", (object?)s.View.TrafficLimitGb ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$trafficReset", (object?)s.View.TrafficResetDay ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$disabled", s.View.Disabled ? 1 : 0);
            cmd.Parameters.AddWithValue("$tier", effectiveTier);
            cmd.Parameters.AddWithValue("$canary", s.View.IsCanary ? 1 : 0);
            cmd.Parameters.AddWithValue("$transport", impTransport);
            cmd.Parameters.AddWithValue("$osType", impOsType);
            cmd.ExecuteNonQuery();
            serversImported++;
        }

        tx.Commit();
        SetSetting("audit_record_details", bundle.AuditRecordDetails ? "1" : "0");
        SetSetting("allow_admin_password_mcp", bundle.AllowAdminPasswordForMcp ? "1" : "0");
        SetSetting("command_guard_enabled", (bundle.CommandGuardEnabled ?? true) ? "1" : "0");
        SetSetting("command_guard_block_mcp", (bundle.CommandGuardBlockMcpHighRisk ?? true) ? "1" : "0");
        SetSetting("command_guard_custom_rules", bundle.CommandGuardCustomRules ?? "");
        SetSetting("allow_direct_connect", (bundle.AllowDirectConnect ?? false) ? "1" : "0");
        var importedRetention = Math.Clamp(bundle.StagingRetentionHours ?? DefaultStagingRetentionHours, MinStagingRetentionHours, MaxStagingRetentionHours);
        SetSetting("staging_retention_hours", importedRetention.ToString(System.Globalization.CultureInfo.InvariantCulture));
        foreach (var s in bundle.Servers) ServerChanged?.Invoke(s.View.Id);
        if (keysImported > 0) SafeWriteAutoKeyBackup();
        Audit("web", "-", "backup.import", "success", $"servers={serversImported},keys={keysImported},snippets={snippetsImported}");
        return new(serversImported, serversSkipped, keysImported, snippetsImported);
    }

    private static byte[] DeriveBackupKey(string passphrase, byte[] salt)
    {
        using var derive = new Rfc2898DeriveBytes(passphrase, salt, 150_000, HashAlgorithmName.SHA256);
        return derive.GetBytes(32);
    }

    // --- Vault Status, Anti-Exfiltration Rekey & Encryption Helpers ---
    public VaultStatusView GetVaultStatus()
    {
        var snap = vault.GetSnapshot();
        int credCount, encNotesCount, encSnapCount, legacyCount;
        using (var c = Open())
        {
            static int ScalarInt(SqliteConnection conn, string sql)
            {
                using var cmd = conn.CreateCommand();
                cmd.CommandText = sql;
                return Convert.ToInt32(cmd.ExecuteScalar() ?? 0);
            }

            var srvCred = ScalarInt(c, "SELECT COUNT(*) FROM servers WHERE credential != ''");
            var skCred = ScalarInt(c, "SELECT COUNT(*) FROM shared_keys WHERE credential != ''");
            var skHistCred = ScalarInt(c, "SELECT COUNT(*) FROM shared_key_history WHERE credential != ''");
            var srvHistCred = ScalarInt(c, "SELECT COUNT(*) FROM server_credential_history WHERE credential != ''");
            var hasNotif = ScalarInt(c, "SELECT COUNT(*) FROM settings WHERE key='notification_config_enc' AND value != ''");
            var hasExtAuth = ScalarInt(c, "SELECT COUNT(*) FROM settings WHERE key='external_auth_config_enc' AND value != ''");
            var enrollTickets = ScalarInt(c, "SELECT COUNT(*) FROM agent_enroll_tickets WHERE hub_auth_key_enc != ''");
            credCount = srvCred + skCred + skHistCred + srvHistCred + hasNotif + hasExtAuth + enrollTickets;

            encNotesCount = ScalarInt(c, "SELECT COUNT(*) FROM servers WHERE notes LIKE 'v2:%' OR notes LIKE 't1:%' OR notes LIKE 't2:%'");
            encSnapCount = ScalarInt(c, "SELECT COUNT(*) FROM server_snapshots WHERE payload LIKE 'v2:%' OR payload LIKE 't1:%' OR payload LIKE 't2:%'");

            var legNotes = ScalarInt(c, "SELECT COUNT(*) FROM servers WHERE notes != '' AND notes NOT LIKE 'v2:%' AND notes NOT LIKE 't1:%' AND notes NOT LIKE 't2:%'");
            var legSnap = ScalarInt(c, "SELECT COUNT(*) FROM server_snapshots WHERE payload != '' AND payload NOT LIKE 'v2:%' AND payload NOT LIKE 't1:%' AND payload NOT LIKE 't2:%'");
            var legSrvCred = ScalarInt(c, "SELECT COUNT(*) FROM servers WHERE credential != '' AND credential NOT LIKE 'v2:%' AND credential NOT LIKE 't1:%' AND credential NOT LIKE 't2:%'");
            var legSkCred = ScalarInt(c, "SELECT COUNT(*) FROM shared_keys WHERE credential != '' AND credential NOT LIKE 'v2:%'");
            var legSkHist = ScalarInt(c, "SELECT COUNT(*) FROM shared_key_history WHERE credential != '' AND credential NOT LIKE 'v2:%'");
            var legSrvHist = ScalarInt(c, "SELECT COUNT(*) FROM server_credential_history WHERE credential != '' AND credential NOT LIKE 'v2:%' AND credential NOT LIKE 't1:%' AND credential NOT LIKE 't2:%'");
            var legNotif = ScalarInt(c, "SELECT COUNT(*) FROM settings WHERE key='notification_config_enc' AND value != '' AND value NOT LIKE 'v2:%'");
            var legExtAuth = ScalarInt(c, "SELECT COUNT(*) FROM settings WHERE key='external_auth_config_enc' AND value != '' AND value NOT LIKE 'v2:%'");
            var legEnroll = ScalarInt(c, "SELECT COUNT(*) FROM agent_enroll_tickets WHERE hub_auth_key_enc != '' AND hub_auth_key_enc NOT LIKE 'v2:%'");
            legacyCount = legNotes + legSnap + legSrvCred + legSkCred + legSkHist + legSrvHist + legNotif + legExtAuth + legEnroll;
        }

        var autoBackup = GetKeyBackupStatus();
        return new VaultStatusView(
            snap.KeyMode,
            snap.KeyModeLabel,
            snap.RiskLevel,
            snap.RiskSummary,
            snap.SealEnabled,
            snap.IsSealed,
            snap.KeyId,
            snap.KdfIterations,
            credCount,
            encNotesCount,
            encSnapCount,
            legacyCount,
            snap.UpdatedAt,
            snap.UnsealedAt,
            autoBackup.LatestBackupAt,
            snap.ExternalKeyConfigured,
            snap.ZeroGateKmsEnabled,
            snap.ZeroGateKmsKeyId,
            snap.ZeroGateKmsLeaseId,
            snap.EnvKeyStillPresent);
    }

    public VaultRekeyResult UpgradeAndRekeyAllRecords(string? masterPassphrase, bool rotateDek)
    {
        int updated;
        string? newRecoveryKey = null;
        if (rotateDek)
        {
            var res = vault.RotateDek(masterPassphrase, (oldDek, nextDek, persistBeforeCommit) => ReencryptAllRowsCore(oldDek, nextDek, persistBeforeCommit));
            updated = res.RowsUpdated;
            newRecoveryKey = res.NewRecoveryKey;
            SafeWriteAutoKeyBackup();
            Audit("web", "-", "vault.rekey", "success", $"轮换主加密密钥 (DEK -> {res.KeyId}) 并全量重加密 {updated} 条加密记录（v2-AAD + SQLite secure_delete）", alwaysRecordDetail: true);
        }
        else
        {
            updated = vault.UpgradeCiphertextsInPlace(dek => ReencryptAllRowsCore(dek, dek, null));
            SafeWriteAutoKeyBackup();
            Audit("web", "-", "vault.upgrade_cipher", "success", $"全量升级并绑定表/行级 AAD 上下文认证，共处理 {updated} 条数据库记录", alwaysRecordDetail: true);
        }
        return new VaultRekeyResult(updated, GetVaultStatus(), newRecoveryKey);
    }

    private int ReencryptAllRowsCore(byte[] readKey, byte[] writeKey, Action? persistBeforeCommit)
    {
        using var c = Open();
        using var tx = c.BeginTransaction();
        var updated = 0;

        static List<(string Id, string Col1, string Col2)> ReadRows(SqliteConnection conn, SqliteTransaction t, string sql, bool twoCols)
        {
            var list = new List<(string, string, string)>();
            using var cmd = conn.CreateCommand();
            cmd.Transaction = t;
            cmd.CommandText = sql;
            using var r = cmd.ExecuteReader();
            while (r.Read())
                list.Add((r.GetString(0), r.GetString(1), twoCols ? r.GetString(2) : ""));
            return list;
        }

        // 1. servers (notes + credential) — skip isolated Tier 1/2 rows encrypted under separate DEKs
        foreach (var (id, notesRaw, credRaw) in ReadRows(c, tx, "SELECT id, notes, credential FROM servers WHERE security_tier='standard'", twoCols: true))
        {
            if (TierVaultManager.TryGetCipherTier(notesRaw) is not null || TierVaultManager.TryGetCipherTier(credRaw) is not null)
                continue;
            var newNotes = "";
            if (!string.IsNullOrEmpty(notesRaw))
            {
                var notesPlain = notesRaw.StartsWith("v2:", StringComparison.Ordinal)
                    ? VaultKeyManager.DecryptAnyWithKey(readKey, notesRaw, Encoding.UTF8.GetBytes($"servers.notes:{id}"))
                    : Encoding.UTF8.GetBytes(notesRaw);
                try { newNotes = VaultKeyManager.EncryptV2WithKey(writeKey, notesPlain, Encoding.UTF8.GetBytes($"servers.notes:{id}")); }
                finally { CryptographicOperations.ZeroMemory(notesPlain); }
            }

            var newCred = credRaw;
            if (!string.IsNullOrEmpty(credRaw))
            {
                var credPlain = VaultKeyManager.DecryptAnyWithKey(readKey, credRaw, Encoding.UTF8.GetBytes($"servers.cred:{id}"));
                try { newCred = VaultKeyManager.EncryptV2WithKey(writeKey, credPlain, Encoding.UTF8.GetBytes($"servers.cred:{id}")); }
                finally { CryptographicOperations.ZeroMemory(credPlain); }
            }

            using var upd = c.CreateCommand();
            upd.Transaction = tx;
            upd.CommandText = "UPDATE servers SET notes=$notes, credential=$cred WHERE id=$id";
            upd.Parameters.AddWithValue("$notes", newNotes);
            upd.Parameters.AddWithValue("$cred", newCred);
            upd.Parameters.AddWithValue("$id", id);
            updated += upd.ExecuteNonQuery();
        }

        // 2. shared_keys
        foreach (var (id, credRaw, _) in ReadRows(c, tx, "SELECT id, credential FROM shared_keys", twoCols: false))
        {
            if (string.IsNullOrEmpty(credRaw)) continue;
            var plain = VaultKeyManager.DecryptAnyWithKey(readKey, credRaw, Encoding.UTF8.GetBytes($"shared_keys.cred:{id}"));
            string nextCred;
            try { nextCred = VaultKeyManager.EncryptV2WithKey(writeKey, plain, Encoding.UTF8.GetBytes($"shared_keys.cred:{id}")); }
            finally { CryptographicOperations.ZeroMemory(plain); }
            using var upd = c.CreateCommand();
            upd.Transaction = tx;
            upd.CommandText = "UPDATE shared_keys SET credential=$cred WHERE id=$id";
            upd.Parameters.AddWithValue("$cred", nextCred);
            upd.Parameters.AddWithValue("$id", id);
            updated += upd.ExecuteNonQuery();
        }

        // 3. shared_key_history
        foreach (var (id, credRaw, _) in ReadRows(c, tx, "SELECT id, credential FROM shared_key_history", twoCols: false))
        {
            if (string.IsNullOrEmpty(credRaw)) continue;
            var plain = VaultKeyManager.DecryptAnyWithKey(readKey, credRaw, Encoding.UTF8.GetBytes($"shared_key_history.cred:{id}"));
            string nextCred;
            try { nextCred = VaultKeyManager.EncryptV2WithKey(writeKey, plain, Encoding.UTF8.GetBytes($"shared_key_history.cred:{id}")); }
            finally { CryptographicOperations.ZeroMemory(plain); }
            using var upd = c.CreateCommand();
            upd.Transaction = tx;
            upd.CommandText = "UPDATE shared_key_history SET credential=$cred WHERE id=$id";
            upd.Parameters.AddWithValue("$cred", nextCred);
            upd.Parameters.AddWithValue("$id", id);
            updated += upd.ExecuteNonQuery();
        }

        // 4. server_credential_history — skip isolated Tier 1/2 rows
        foreach (var (id, credRaw, _) in ReadRows(c, tx, "SELECT id, credential FROM server_credential_history", twoCols: false))
        {
            if (string.IsNullOrEmpty(credRaw) || TierVaultManager.TryGetCipherTier(credRaw) is not null) continue;
            var plain = VaultKeyManager.DecryptAnyWithKey(readKey, credRaw, Encoding.UTF8.GetBytes($"server_cred_history.cred:{id}"));
            string nextCred;
            try { nextCred = VaultKeyManager.EncryptV2WithKey(writeKey, plain, Encoding.UTF8.GetBytes($"server_cred_history.cred:{id}")); }
            finally { CryptographicOperations.ZeroMemory(plain); }
            using var upd = c.CreateCommand();
            upd.Transaction = tx;
            upd.CommandText = "UPDATE server_credential_history SET credential=$cred WHERE id=$id";
            upd.Parameters.AddWithValue("$cred", nextCred);
            upd.Parameters.AddWithValue("$id", id);
            updated += upd.ExecuteNonQuery();
        }

        // 5. server_snapshots — skip isolated Tier 1/2 rows; self-heal if cache table B-tree was corrupted
        try
        {
            foreach (var (sid, payloadRaw, _) in ReadRows(c, tx, "SELECT server_id, payload FROM server_snapshots", twoCols: false))
            {
                if (string.IsNullOrEmpty(payloadRaw) || TierVaultManager.TryGetCipherTier(payloadRaw) is not null) continue;
                var plain = payloadRaw.StartsWith("v2:", StringComparison.Ordinal)
                    ? VaultKeyManager.DecryptAnyWithKey(readKey, payloadRaw, Encoding.UTF8.GetBytes($"server_snapshots:{sid}"))
                    : Encoding.UTF8.GetBytes(payloadRaw);
                string nextPayload;
                try { nextPayload = VaultKeyManager.EncryptV2WithKey(writeKey, plain, Encoding.UTF8.GetBytes($"server_snapshots:{sid}")); }
                finally { CryptographicOperations.ZeroMemory(plain); }
                using var upd = c.CreateCommand();
                upd.Transaction = tx;
                upd.CommandText = "UPDATE server_snapshots SET payload=$p WHERE server_id=$id";
                upd.Parameters.AddWithValue("$p", nextPayload);
                upd.Parameters.AddWithValue("$id", sid);
                updated += upd.ExecuteNonQuery();
            }
        }
        catch (SqliteException)
        {
            using var heal = c.CreateCommand();
            heal.Transaction = tx;
            heal.CommandText = "DROP TABLE IF EXISTS server_snapshots; CREATE TABLE server_snapshots(server_id TEXT PRIMARY KEY, payload TEXT NOT NULL, checked_at TEXT NOT NULL);";
            heal.ExecuteNonQuery();
        }

        // 6. settings:notification_config_enc
        string? notifRaw = null;
        using (var sel = c.CreateCommand())
        {
            sel.Transaction = tx;
            sel.CommandText = "SELECT value FROM settings WHERE key='notification_config_enc'";
            notifRaw = sel.ExecuteScalar() as string;
        }
        if (!string.IsNullOrEmpty(notifRaw))
        {
            var plain = VaultKeyManager.DecryptAnyWithKey(readKey, notifRaw, Encoding.UTF8.GetBytes("settings:notification_config"));
            string nextNotif;
            try { nextNotif = VaultKeyManager.EncryptV2WithKey(writeKey, plain, Encoding.UTF8.GetBytes("settings:notification_config")); }
            finally { CryptographicOperations.ZeroMemory(plain); }
            using var upd = c.CreateCommand();
            upd.Transaction = tx;
            upd.CommandText = "UPDATE settings SET value=$v, updated_at=$at WHERE key='notification_config_enc'";
            upd.Parameters.AddWithValue("$v", nextNotif);
            upd.Parameters.AddWithValue("$at", DateTimeOffset.UtcNow.ToString("O"));
            updated += upd.ExecuteNonQuery();
        }

        // 7. settings:external_auth_config_enc
        string? extAuthRaw = null;
        using (var sel = c.CreateCommand())
        {
            sel.Transaction = tx;
            sel.CommandText = "SELECT value FROM settings WHERE key='external_auth_config_enc'";
            extAuthRaw = sel.ExecuteScalar() as string;
        }
        if (!string.IsNullOrEmpty(extAuthRaw))
        {
            var plain = VaultKeyManager.DecryptAnyWithKey(readKey, extAuthRaw, Encoding.UTF8.GetBytes("settings:external_auth"));
            string nextExt;
            try { nextExt = VaultKeyManager.EncryptV2WithKey(writeKey, plain, Encoding.UTF8.GetBytes("settings:external_auth")); }
            finally { CryptographicOperations.ZeroMemory(plain); }
            using var upd = c.CreateCommand();
            upd.Transaction = tx;
            upd.CommandText = "UPDATE settings SET value=$v, updated_at=$at WHERE key='external_auth_config_enc'";
            upd.Parameters.AddWithValue("$v", nextExt);
            upd.Parameters.AddWithValue("$at", DateTimeOffset.UtcNow.ToString("O"));
            updated += upd.ExecuteNonQuery();
        }

        // 8. agent_enroll_tickets (hub_auth_key_enc)
        foreach (var (id, hubKeyRaw, _) in ReadRows(c, tx, "SELECT id, hub_auth_key_enc FROM agent_enroll_tickets", twoCols: false))
        {
            if (string.IsNullOrEmpty(hubKeyRaw)) continue;
            var plain = hubKeyRaw.StartsWith("v2:", StringComparison.Ordinal)
                ? VaultKeyManager.DecryptAnyWithKey(readKey, hubKeyRaw, Encoding.UTF8.GetBytes($"agent_enroll.hub_key:{id}"))
                : Encoding.UTF8.GetBytes(hubKeyRaw);
            string nextHubKey;
            try { nextHubKey = VaultKeyManager.EncryptV2WithKey(writeKey, plain, Encoding.UTF8.GetBytes($"agent_enroll.hub_key:{id}")); }
            finally { CryptographicOperations.ZeroMemory(plain); }
            using var upd = c.CreateCommand();
            upd.Transaction = tx;
            upd.CommandText = "UPDATE agent_enroll_tickets SET hub_auth_key_enc=$k WHERE id=$id";
            upd.Parameters.AddWithValue("$k", nextHubKey);
            upd.Parameters.AddWithValue("$id", id);
            updated += upd.ExecuteNonQuery();
        }

        persistBeforeCommit?.Invoke();
        tx.Commit();
        try
        {
            using var ckpt = c.CreateCommand();
            ckpt.CommandText = "PRAGMA wal_checkpoint(TRUNCATE);";
            ckpt.ExecuteNonQuery();
        }
        catch { /* Best-effort WAL flush so secure_delete takes effect immediately on main DB file */ }
        return updated;
    }

    private string EncryptRaw(byte[] plain, string aad) =>
        vault.EncryptV2(plain, Encoding.UTF8.GetBytes(aad));

    private byte[] DecryptRaw(string text, string aad) =>
        vault.DecryptAny(text, Encoding.UTF8.GetBytes(aad));

    private string EncryptText(string plainText, string aad)
    {
        if (string.IsNullOrEmpty(plainText)) return "";
        var plain = Encoding.UTF8.GetBytes(plainText);
        try { return EncryptRaw(plain, aad); }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    private string DecryptTextOrLegacy(string stored, string aad)
    {
        if (string.IsNullOrEmpty(stored)) return "";
        if (!stored.StartsWith("v2:", StringComparison.Ordinal)) return stored;
        try
        {
            var plain = DecryptRaw(stored, aad);
            try { return Encoding.UTF8.GetString(plain); }
            finally { CryptographicOperations.ZeroMemory(plain); }
        }
        catch (VaultSealedException) { throw; }
        catch (Exception e) when (e is CryptographicException or FormatException)
        {
            throw new InvalidOperationException("无法解密文本字段，请确认加密密钥或保险库状态正常。");
        }
    }

    private string Encrypt(Credential value, string aad)
    {
        var plain = JsonSerializer.SerializeToUtf8Bytes(value, StorageJsonContext.Default.Credential);
        try { return EncryptRaw(plain, aad); }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    private Credential Decrypt(string text, string aad)
    {
        try
        {
            var plain = DecryptRaw(text, aad);
            try { return JsonSerializer.Deserialize(plain, StorageJsonContext.Default.Credential) ?? throw new InvalidOperationException("无法读取凭据。"); }
            finally { CryptographicOperations.ZeroMemory(plain); }
        }
        catch (VaultSealedException) { throw; }
        catch (Exception e) when (e is CryptographicException or FormatException) { throw new InvalidOperationException("无法解密凭据，请确认加密密钥没有改变。"); }
    }

    private static string Required(string? v, string label, int max) => string.IsNullOrWhiteSpace(v) || v.Trim().Length > max ? throw new ArgumentException($"{label}不能为空且长度不能超过 {max}。") : v.Trim();
    private static string Optional(string? v, int max) => (v ?? "").Trim().Length > max ? throw new ArgumentException("输入内容过长。") : (v ?? "").Trim();

    public static void ValidateProxy(string proxy)
    {
        if (!Uri.TryCreate(proxy, UriKind.Absolute, out var uri) ||
            uri.Scheme is not ("socks4" or "socks5" or "http") ||
            string.IsNullOrWhiteSpace(uri.Host))
            throw new ArgumentException("代理应使用 socks5://、socks4:// 或 http:// 地址。HTTPS 代理请改用可用的 HTTP CONNECT 代理。");
        if (uri.Port is < 1 or > 65535) throw new ArgumentException("代理端口无效。");
        if (!string.IsNullOrEmpty(uri.AbsolutePath) && uri.AbsolutePath != "/") throw new ArgumentException("代理地址不应包含路径。");
    }

    public static string MaskProxy(string proxy)
    {
        if (string.IsNullOrWhiteSpace(proxy)) return "";
        if (!Uri.TryCreate(proxy, UriKind.Absolute, out var uri)) return proxy;
        if (string.IsNullOrEmpty(uri.UserInfo)) return $"{uri.Scheme}://{uri.Host}:{uri.Port}";
        var user = Uri.UnescapeDataString(uri.UserInfo.Split(':', 2)[0]);
        return $"{uri.Scheme}://{user}:***@{uri.Host}:{uri.Port}";
    }

    public ServerView? TryGetServerView(string id)
    {
        if (string.IsNullOrWhiteSpace(id)) return null;
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT id,name,host,port,username,auth_type,host_fingerprint,tags,notes,updated_at,use_service_key,try_keyboard,proxy,allowed_remote_paths,jump_server_id,shared_key_id,provider,region,expires_at,billing_cycle,renewal_price,traffic_limit_gb,traffic_reset_day,disabled,security_tier,is_canary,transport,os_type FROM servers WHERE id=$id";
        cmd.Parameters.AddWithValue("$id", id);
        using var r = cmd.ExecuteReader();
        return r.Read() ? View(r) : null;
    }

    public HashSet<string> ListServerIdsByTier(string tier)
    {
        var norm = TierVaultManager.NormalizeTier(tier);
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT id FROM servers WHERE security_tier=$tier";
        cmd.Parameters.AddWithValue("$tier", norm);
        using var r = cmd.ExecuteReader();
        while (r.Read()) set.Add(r.GetString(0));
        return set;
    }

    public ZeroTrustPostureView GetZeroTrustPosture(MfaSecurityService mfa)
    {
        var mainVault = GetVaultStatus();
        var mfaStatus = mfa.GetStatus();
        int total = 0, stdCount = 0, prodCount = 0, coreCount = 0, canaryCount = 0, sharedCount = 0, uniqueCount = 0, passCount = 0, sshCertCount = 0;
        using (var c = Open())
        using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = "SELECT security_tier, is_canary, auth_type, shared_key_id FROM servers";
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                total++;
                var tier = TierVaultManager.NormalizeTier(r.IsDBNull(0) ? "standard" : r.GetString(0));
                if (tier == "production") prodCount++;
                else if (tier == "core") coreCount++;
                else stdCount++;
                if (!r.IsDBNull(1) && r.GetInt32(1) != 0) canaryCount++;
                var auth = r.IsDBNull(2) ? "" : r.GetString(2);
                var sk = r.IsDBNull(3) ? "" : r.GetString(3);
                if (auth == "sshCert") { sshCertCount++; uniqueCount++; }
                else if (auth == "password") passCount++;
                else if (!string.IsNullOrEmpty(sk)) sharedCount++;
                else uniqueCount++;
            }
        }

        var prodStatus = tierVault.GetTierStatus("production", prodCount);
        var coreStatus = tierVault.GetTierStatus("core", coreCount);
        var tiers = new List<TierVaultStatusView> { prodStatus, coreStatus };

        var extAuth = GetExternalAuthConfig();
        var zeroGateCreds = !string.IsNullOrWhiteSpace(extAuth.IssuerUrl) && !string.IsNullOrWhiteSpace(extAuth.ClientId) && !string.IsNullOrWhiteSpace(extAuth.ClientSecret);
        var zeroGateLogin = extAuth.Enabled && !string.IsNullOrWhiteSpace(extAuth.IssuerUrl) && !string.IsNullOrWhiteSpace(extAuth.ClientId);
        var zeroGateApprovals = zeroGateCreds && extAuth.UseForApprovals;

        var score = 0;
        var recs = new List<string>();
        // 1. 防整盘拖库主加密 (30 分)
        if (mainVault.KeyMode == "zerogate_kms" && !mainVault.EnvKeyStillPresent) score += 30;
        else if (mainVault.KeyMode == "zerogate_kms") { score += 26; recs.Add("已启用 ZeroGate 远程 KMS 托管！请从 runtime.env 删除旧环境变量 SERVERPILOT_ENCRYPTION_KEY 并重启，实现磁盘零明文密钥。"); }
        else if (mainVault.KeyMode is "vault_sealed" or "external_key_file") score += 28;
        else if (mainVault.KeyMode == "external_env") { score += 22; recs.Add("建议启用「ZeroGate 远程 KMS 托管解封（方案 A）」，移除本机明文环境变量，实现整盘被拷走仍 100% 不可解。"); }
        else recs.Add("高危：当前主密钥文件与 SQLite 同目录，请立即启用「ZeroGate 远程 KMS 托管解封（方案 A）」。");

        // 2. ZeroGate 统一认证审批 + 本地 TOTP 兜底 (35 分)
        if (zeroGateLogin && zeroGateApprovals) score += 35;
        else if (zeroGateApprovals)
        {
            score += 31;
            recs.Add("已接入 ZeroGate 统一审批中心；可按需勾选「启用 ZeroGate 统一登录（OIDC）」获得 Passkey 指纹一键登录。");
        }
        else if (zeroGateLogin)
        {
            score += 28;
            recs.Add("已启用 ZeroGate 统一登录；建议同时勾选「启用 ZeroGate 统一审批中心」收口高危操作审批。");
        }
        else if (mfaStatus.TotpEnabled || mfaStatus.Passkeys.Count > 0)
        {
            score += 26;
            recs.Add("已启用本地二次验证兜底；建议接入 ZeroGate 零信任中心，解锁 Passkey 统一登录、远程 KMS 防拖库与 SSH 短期证书。");
        }
        else recs.Add("请接入 ZeroGate 零信任中心（并开启本地 TOTP 动态口令作为断网应急兜底）。");

        // 3. ZeroGate SSH CA 短期证书 / 一机一密 (35 分)
        if (total == 0 || (sharedCount == 0 && passCount == 0)) score += 35;
        else
        {
            var ratio = total > 0 ? (double)uniqueCount / total : 0;
            score += (int)Math.Round(ratio * 28);
            if (sharedCount > 0) recs.Add($"仍有 {sharedCount} 台服务器共用共享私钥，建议切换为 ZeroGate SSH CA 短期证书（或一机一密）。");
            if (passCount > 0) recs.Add($"仍有 {passCount} 台服务器使用 SSH 密码登录，建议升级为 ZeroGate SSH CA 短期证书（或一机一密 Ed25519 私钥）。");
        }

        score = Math.Clamp(score, 0, 100);
        var level = score >= 80 ? "high" : (score >= 50 ? "medium" : "low");
        return new ZeroTrustPostureView(
            score, level, mainVault, tiers, mfaStatus,
            total, stdCount, prodCount, coreCount, canaryCount,
            sharedCount, uniqueCount, passCount,
            GetAnomalyAutoSealTiers(), GetAnomalyThresholdPerMin(), GetCanaryAutoSealTiers(), recs,
            zeroGateLogin, zeroGateApprovals, sshCertCount);
    }

    private string GetServerTierUnsafe(string serverId)
    {
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT security_tier FROM servers WHERE id=$id";
        cmd.Parameters.AddWithValue("$id", serverId);
        return TierVaultManager.NormalizeTier(cmd.ExecuteScalar() as string);
    }

    private void ReencryptServerHistoryAndSnapshotTx(SqliteConnection c, SqliteTransaction tx, string serverId, string targetTier)
    {
        var histRows = new List<(string Id, string Cred)>();
        using (var sel = c.CreateCommand())
        {
            sel.Transaction = tx;
            sel.CommandText = "SELECT id, credential FROM server_credential_history WHERE server_id=$sid";
            sel.Parameters.AddWithValue("$sid", serverId);
            using var r = sel.ExecuteReader();
            while (r.Read()) histRows.Add((r.GetString(0), r.GetString(1)));
        }
        foreach (var (hid, rawCred) in histRows)
        {
            if (string.IsNullOrEmpty(rawCred)) continue;
            var plain = DecryptBytesAnyTier(rawCred, $"server_cred_history.cred:{hid}");
            string nextCred;
            try { nextCred = EncryptBytesForTier(plain, $"server_cred_history.cred:{hid}", targetTier); }
            finally { CryptographicOperations.ZeroMemory(plain); }
            using var upd = c.CreateCommand();
            upd.Transaction = tx;
            upd.CommandText = "UPDATE server_credential_history SET credential=$cred WHERE id=$id";
            upd.Parameters.AddWithValue("$cred", nextCred);
            upd.Parameters.AddWithValue("$id", hid);
            upd.ExecuteNonQuery();
        }

        string? snapRaw;
        using (var sel = c.CreateCommand())
        {
            sel.Transaction = tx;
            sel.CommandText = "SELECT payload FROM server_snapshots WHERE server_id=$sid";
            sel.Parameters.AddWithValue("$sid", serverId);
            snapRaw = sel.ExecuteScalar() as string;
        }
        if (!string.IsNullOrEmpty(snapRaw))
        {
            var plain = (snapRaw.StartsWith("v2:", StringComparison.Ordinal) || snapRaw.StartsWith("t1:", StringComparison.Ordinal) || snapRaw.StartsWith("t2:", StringComparison.Ordinal))
                ? DecryptBytesAnyTier(snapRaw, $"server_snapshots:{serverId}")
                : Encoding.UTF8.GetBytes(snapRaw);
            string nextPayload;
            try { nextPayload = EncryptBytesForTier(plain, $"server_snapshots:{serverId}", targetTier); }
            finally { CryptographicOperations.ZeroMemory(plain); }
            using var upd = c.CreateCommand();
            upd.Transaction = tx;
            upd.CommandText = "UPDATE server_snapshots SET payload=$p WHERE server_id=$sid";
            upd.Parameters.AddWithValue("$p", nextPayload);
            upd.Parameters.AddWithValue("$sid", serverId);
            upd.ExecuteNonQuery();
        }
    }

    private string EncryptBytesForTier(byte[] plain, string aad, string tier)
    {
        var norm = TierVaultManager.NormalizeTier(tier);
        return norm == "standard" ? EncryptRaw(plain, aad) : tierVault.EncryptForTier(norm, plain, aad);
    }

    private byte[] DecryptBytesAnyTier(string ciphertext, string aad)
    {
        var tier = TierVaultManager.TryGetCipherTier(ciphertext);
        return tier is not null ? tierVault.DecryptTierCipher(ciphertext, aad) : DecryptRaw(ciphertext, aad);
    }

    private string EncryptTextForTier(string plainText, string aad, string tier)
    {
        if (string.IsNullOrEmpty(plainText)) return "";
        var plain = Encoding.UTF8.GetBytes(plainText);
        try { return EncryptBytesForTier(plain, aad, tier); }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    private string DecryptTextForTierOrLegacy(string stored, string aad, string tier)
    {
        if (string.IsNullOrEmpty(stored)) return "";
        var cipherTier = TierVaultManager.TryGetCipherTier(stored);
        if (cipherTier is null && !stored.StartsWith("v2:", StringComparison.Ordinal)) return stored;
        try
        {
            var plain = cipherTier is not null ? tierVault.DecryptTierCipher(stored, aad) : DecryptRaw(stored, aad);
            try { return Encoding.UTF8.GetString(plain); }
            finally { CryptographicOperations.ZeroMemory(plain); }
        }
        catch (VaultSealedException) { throw; }
        catch (TierVaultSealedException) { throw; }
        catch (Exception e) when (e is CryptographicException or FormatException)
        {
            throw new InvalidOperationException($"无法解密 {TierVaultManager.GetTierLabel(tier)} 文本字段。");
        }
    }

    private string EncryptCredentialForTier(Credential value, string aad, string tier)
    {
        var plain = JsonSerializer.SerializeToUtf8Bytes(value, StorageJsonContext.Default.Credential);
        try { return EncryptBytesForTier(plain, aad, tier); }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    private Credential DecryptCredentialForTier(string text, string aad, string expectedTier)
    {
        try
        {
            var cipherTier = TierVaultManager.TryGetCipherTier(text);
            if (expectedTier != "standard" && cipherTier != expectedTier)
                throw new CryptographicException("Tier ciphertext mismatch.");
            if (expectedTier == "standard" && cipherTier is not null)
                throw new CryptographicException("Unexpected isolated tier ciphertext in standard row.");
            var plain = cipherTier is not null ? tierVault.DecryptTierCipher(text, aad) : DecryptRaw(text, aad);
            try { return JsonSerializer.Deserialize(plain, StorageJsonContext.Default.Credential) ?? throw new InvalidOperationException("无法读取凭据。"); }
            finally { CryptographicOperations.ZeroMemory(plain); }
        }
        catch (VaultSealedException) { throw; }
        catch (TierVaultSealedException) { throw; }
        catch (Exception e) when (e is CryptographicException or FormatException)
        {
            throw new InvalidOperationException("无法解密凭据，请确认安全域与主加密密钥没有被篡改。");
        }
    }

    public void SetStagingMeta(string fileName, string ownerActor, string sourceServerId)
    {
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "INSERT OR REPLACE INTO staging_meta(file_name, owner_actor, source_server_id, created_at) VALUES($name, $actor, $sid, $at)";
        cmd.Parameters.AddWithValue("$name", fileName);
        cmd.Parameters.AddWithValue("$actor", ownerActor ?? "");
        cmd.Parameters.AddWithValue("$sid", sourceServerId ?? "");
        cmd.Parameters.AddWithValue("$at", DateTimeOffset.UtcNow.ToString("O"));
        cmd.ExecuteNonQuery();
    }

    public StagingFileMeta? GetStagingMeta(string fileName)
    {
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT file_name, owner_actor, source_server_id, created_at FROM staging_meta WHERE file_name=$name";
        cmd.Parameters.AddWithValue("$name", fileName);
        using var r = cmd.ExecuteReader();
        return r.Read() ? new(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3)) : null;
    }

    public void DeleteStagingMeta(string fileName)
    {
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "DELETE FROM staging_meta WHERE file_name=$name";
        cmd.Parameters.AddWithValue("$name", fileName);
        cmd.ExecuteNonQuery();
    }

    public void ClearStagingMeta()
    {
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "DELETE FROM staging_meta";
        cmd.ExecuteNonQuery();
    }

    // --- Windows Agent Enrollment Tickets (Persistent across restarts, hub_auth_key encrypted at rest) ---
    public sealed record StoredAgentEnrollTicket(
        string Id,
        string TokenHash,
        string HubAuthKey,
        string IssuedBy,
        string BaseUrl,
        string DefaultName,
        string DefaultTags,
        int DefaultPort,
        bool AllowOverwrite,
        bool InsecureHub,
        DateTime CreatedAtUtc,
        DateTime ExpiresAtUtc,
        int MaxUses,
        int Uses,
        bool Revoked,
        List<AgentEnrolledServerItem> Registered);

    private StoredAgentEnrollTicket ReadAgentEnrollTicket(SqliteDataReader r)
    {
        var id = r.GetString(0);
        var hubKey = DecryptTextOrLegacy(r.GetString(2), $"agent_enroll.hub_key:{id}");
        var created = DateTime.TryParse(r.GetString(10), null, System.Globalization.DateTimeStyles.RoundtripKind, out var cDt) ? cDt.ToUniversalTime() : DateTime.UtcNow;
        var expires = DateTime.TryParse(r.GetString(11), null, System.Globalization.DateTimeStyles.RoundtripKind, out var eDt) ? eDt.ToUniversalTime() : DateTime.UtcNow;
        List<AgentEnrolledServerItem> reg;
        try { reg = JsonSerializer.Deserialize(r.GetString(15), ApiJsonContext.Default.ListAgentEnrolledServerItem) ?? []; }
        catch { reg = []; }
        return new StoredAgentEnrollTicket(
            id, r.GetString(1), hubKey, r.GetString(3), r.GetString(4),
            r.GetString(5), r.GetString(6), r.GetInt32(7),
            r.GetInt32(8) != 0, r.GetInt32(9) != 0,
            created, expires, r.GetInt32(12), r.GetInt32(13), r.GetInt32(14) != 0, reg);
    }

    public void SaveAgentEnrollTicket(StoredAgentEnrollTicket t)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = """
            INSERT INTO agent_enroll_tickets(
                id,token_hash,hub_auth_key_enc,issued_by,base_url,default_name,default_tags,default_port,
                allow_overwrite,insecure_hub,created_at,expires_at,max_uses,uses,revoked,registered_json)
            VALUES(
                $id,$hash,$hubKey,$issuedBy,$baseUrl,$name,$tags,$port,
                $overwrite,$insecure,$created,$expires,$maxUses,$uses,$revoked,$reg)
            """;
        cmd.Parameters.AddWithValue("$id", t.Id);
        cmd.Parameters.AddWithValue("$hash", t.TokenHash);
        cmd.Parameters.AddWithValue("$hubKey", EncryptText(t.HubAuthKey, $"agent_enroll.hub_key:{t.Id}"));
        cmd.Parameters.AddWithValue("$issuedBy", t.IssuedBy);
        cmd.Parameters.AddWithValue("$baseUrl", t.BaseUrl);
        cmd.Parameters.AddWithValue("$name", t.DefaultName);
        cmd.Parameters.AddWithValue("$tags", t.DefaultTags);
        cmd.Parameters.AddWithValue("$port", t.DefaultPort);
        cmd.Parameters.AddWithValue("$overwrite", t.AllowOverwrite ? 1 : 0);
        cmd.Parameters.AddWithValue("$insecure", t.InsecureHub ? 1 : 0);
        cmd.Parameters.AddWithValue("$created", t.CreatedAtUtc.ToString("O"));
        cmd.Parameters.AddWithValue("$expires", t.ExpiresAtUtc.ToString("O"));
        cmd.Parameters.AddWithValue("$maxUses", t.MaxUses);
        cmd.Parameters.AddWithValue("$uses", t.Uses);
        cmd.Parameters.AddWithValue("$revoked", t.Revoked ? 1 : 0);
        cmd.Parameters.AddWithValue("$reg", JsonSerializer.Serialize(t.Registered, ApiJsonContext.Default.ListAgentEnrolledServerItem));
        cmd.ExecuteNonQuery();
    }

    public StoredAgentEnrollTicket? GetAgentEnrollTicketById(string id)
    {
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT id,token_hash,hub_auth_key_enc,issued_by,base_url,default_name,default_tags,default_port,allow_overwrite,insecure_hub,created_at,expires_at,max_uses,uses,revoked,registered_json FROM agent_enroll_tickets WHERE id=$id";
        cmd.Parameters.AddWithValue("$id", id);
        using var r = cmd.ExecuteReader();
        return r.Read() ? ReadAgentEnrollTicket(r) : null;
    }

    public StoredAgentEnrollTicket? GetAgentEnrollTicketByHash(string tokenHash)
    {
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT id,token_hash,hub_auth_key_enc,issued_by,base_url,default_name,default_tags,default_port,allow_overwrite,insecure_hub,created_at,expires_at,max_uses,uses,revoked,registered_json FROM agent_enroll_tickets WHERE token_hash=$hash";
        cmd.Parameters.AddWithValue("$hash", tokenHash);
        using var r = cmd.ExecuteReader();
        return r.Read() ? ReadAgentEnrollTicket(r) : null;
    }

    public List<StoredAgentEnrollTicket> ListAgentEnrollTickets(int limit = 20)
    {
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT id,token_hash,hub_auth_key_enc,issued_by,base_url,default_name,default_tags,default_port,allow_overwrite,insecure_hub,created_at,expires_at,max_uses,uses,revoked,registered_json FROM agent_enroll_tickets ORDER BY created_at DESC LIMIT $lim";
        cmd.Parameters.AddWithValue("$lim", Math.Clamp(limit, 1, 100));
        using var r = cmd.ExecuteReader();
        var list = new List<StoredAgentEnrollTicket>();
        while (r.Read()) list.Add(ReadAgentEnrollTicket(r));
        return list;
    }

    public void UpdateAgentEnrollTicketProgress(string id, int uses, List<AgentEnrolledServerItem> registered)
    {
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "UPDATE agent_enroll_tickets SET uses=$uses, registered_json=$reg WHERE id=$id";
        cmd.Parameters.AddWithValue("$uses", uses);
        cmd.Parameters.AddWithValue("$reg", JsonSerializer.Serialize(registered, ApiJsonContext.Default.ListAgentEnrolledServerItem));
        cmd.Parameters.AddWithValue("$id", id);
        cmd.ExecuteNonQuery();
    }

    public bool RevokeAgentEnrollTicket(string id)
    {
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "UPDATE agent_enroll_tickets SET revoked=1 WHERE id=$id";
        cmd.Parameters.AddWithValue("$id", id);
        return cmd.ExecuteNonQuery() > 0;
    }

    public void PruneOldAgentEnrollTickets()
    {
        var cutoff = DateTime.UtcNow.AddDays(-14).ToString("O");
        using var c = Open(); using var cmd = c.CreateCommand();
        cmd.CommandText = "DELETE FROM agent_enroll_tickets WHERE expires_at < $cutoff";
        cmd.Parameters.AddWithValue("$cutoff", cutoff);
        cmd.ExecuteNonQuery();
    }

    public static string NormalizeRemoteRoots(string? value, string osType = "linux")
    {
        var isWindows = string.Equals(osType, "windows", StringComparison.OrdinalIgnoreCase);
        var comparer = isWindows ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var roots = (value ?? "").Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Distinct(comparer).ToList();
        if (isWindows)
        {
            var normalized = new List<string>(roots.Count);
            foreach (var raw in roots)
            {
                var root = raw.Replace('/', '\\').Trim();
                if (root.Length > 4096 || root.Contains('\0') || root.Contains("..", StringComparison.Ordinal) ||
                    !Regex.IsMatch(root, @"^[A-Za-z]:\\"))
                    throw new ArgumentException("Windows 允许路径必须是盘符绝对路径（如 C:\\App），且不能包含 ..。每行一个。");
                normalized.Add(root.Length > 3 ? root.TrimEnd('\\') : root);
            }
            return string.Join('\n', normalized.Distinct(StringComparer.OrdinalIgnoreCase));
        }

        foreach (var root in roots)
            if (!root.StartsWith('/') || root.Length > 4096 || root.Contains('\0') || root.Contains("..", StringComparison.Ordinal))
                throw new ArgumentException("远端允许路径必须是 Linux 绝对路径，且不能包含 ..。每行一个。");
        return string.Join('\n', roots);
    }
}
