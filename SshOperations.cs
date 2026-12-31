using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.WebUtilities;
using Renci.SshNet;
using Renci.SshNet.Common;
using Renci.SshNet.Sftp;

namespace ServerPilot;

public sealed record CommandResult(int? ExitCode, string? ExitSignal, string Stdout, string Stderr, bool OutputTruncated);
public sealed record TextReadResult(string Content, long Size, long Offset, long BytesRead, long? NextOffset, bool IsBinary, string? Sha256 = null);

public abstract class TerminalSession : IDisposable
{
    public abstract int Read(byte[] buffer, int offset, int count);
    public abstract void Write(byte[] buffer, int offset, int count);
    public abstract void Resize(int cols, int rows);
    public abstract void Dispose();
}

public sealed class SshTerminalSession : TerminalSession
{
    public SshClient Client { get; }
    public ShellStream Stream { get; }
    private readonly IDisposable? _tunnel;
    private int _disposed;

    internal SshTerminalSession(SshClient client, ShellStream stream, IDisposable? tunnel)
    {
        Client = client;
        Stream = stream;
        _tunnel = tunnel;
    }

    public override int Read(byte[] buffer, int offset, int count) => Stream.Read(buffer, offset, count);

    public override void Write(byte[] buffer, int offset, int count)
    {
        Stream.Write(buffer, offset, count);
        Stream.Flush();
    }

    public override void Resize(int cols, int rows)
    {
        var c = (uint)Math.Clamp(cols, 20, 400);
        var r = (uint)Math.Clamp(rows, 5, 200);
        try { Stream.ChangeWindowSize(c, r, 0, 0); } catch { }
    }

    public override void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try { Stream.Dispose(); } catch { }
        try { Client.Dispose(); } catch { }
        try { _tunnel?.Dispose(); } catch { }
    }
}

public sealed class SshOperations : IDisposable
{
    private const long MaxFileBytes = 512L * 1024 * 1024;
    private const int MaxOutputBytes = 512 * 1024;
    private const int MaxReadBytes = 1024 * 1024;
    private const int MaxIdlePerServer = 4;
    private const int MaxChannelsPerSsh = 4;
    private static readonly TimeSpan IdleTimeout = TimeSpan.FromHours(1);

    private readonly ServerStore store;
    private readonly AppOptions options;
    private readonly VaultKeyManager vault;
    private readonly TierVaultManager tierVault;
    private readonly PanelSecurityService security;
    private readonly NotificationService notifications;
    private readonly CommandApprovalService approvals;
    private readonly PushApprovalService pushApprovals;
    private readonly ExternalAuthService externalAuth;
    private readonly ZeroGateKmsAndSshCaService zgSecurity;
    private readonly StagingDownloadTokenService downloadTokens;
    private readonly AgentOperations agent;
    private readonly ILogger<SshOperations> logger;

    private sealed class ServerAlertState
    {
        public bool? Online { get; set; }
        public bool ResourceAlertActive { get; set; }
    }

    private readonly ConcurrentDictionary<string, SharedSshSlot> _sshSlots = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ConcurrentStack<PooledItem<SftpClient>>> _sftpPool = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ServerSnapshot> _snapshots = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, ServerAlertState> _alertStates = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _alertStateLock = new();
    private readonly ConcurrentDictionary<string, SemaphoreSlim> _authKeyLocks = new(StringComparer.OrdinalIgnoreCase);
    private readonly Timer _evictionTimer;

    public SshOperations(ServerStore store, AppOptions options, VaultKeyManager vault, TierVaultManager tierVault, PanelSecurityService security, NotificationService notifications, CommandApprovalService approvals, PushApprovalService pushApprovals, ExternalAuthService externalAuth, ZeroGateKmsAndSshCaService zgSecurity, StagingDownloadTokenService downloadTokens, AgentOperations agent, ILogger<SshOperations> logger)
    {
        this.store = store;
        this.options = options;
        this.vault = vault;
        this.tierVault = tierVault;
        this.security = security;
        this.notifications = notifications;
        this.approvals = approvals;
        this.pushApprovals = pushApprovals;
        this.externalAuth = externalAuth;
        this.zgSecurity = zgSecurity;
        this.downloadTokens = downloadTokens;
        this.agent = agent;
        this.logger = logger;
        this.agent.ConfigureHostBridge(OpenJumpTunnelForTarget, GuardServerAccess, EnsureCommandAllowedAsync);
        ReloadSnapshotsFromStore();
        store.ServerChanged += InvalidateServerPool;
        _evictionTimer = new Timer(_ => EvictIdle(), null, TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(5));
    }

    internal (string Host, int Port, IDisposable? Tunnel) OpenJumpTunnelForTarget(StoredServer target)
    {
        var tunnel = BuildJumpTunnel(target);
        return (tunnel?.BoundHost ?? target.View.Host, tunnel?.BoundPort ?? target.View.Port, tunnel);
    }

    public void ReloadSnapshotsFromStore(HashSet<string>? onlyServerIds = null)
    {
        if (vault.IsSealed) return;
        var enabledIds = store.List().Where(s => !s.Disabled && !s.TierLocked && !s.IsCanary).Select(s => s.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var snap in store.LoadSnapshots(onlyServerIds))
        {
            if (!enabledIds.Contains(snap.ServerId)) continue;
            _snapshots[snap.ServerId] = snap;
            _alertStates[snap.ServerId] = new ServerAlertState
            {
                Online = snap.Online,
                ResourceAlertActive = snap.Online && ((snap.DiskPercent ?? 0) >= 90 || (snap.MemPercent ?? 0) >= 90)
            };
        }
    }

    public void CloseConnectionsForServers(HashSet<string> serverIds)
    {
        if (serverIds.Count == 0) return;
        foreach (var k in _sshSlots.Keys.ToList())
        {
            if (serverIds.Any(id => k.Contains(id, StringComparison.OrdinalIgnoreCase)))
                if (_sshSlots.TryRemove(k, out var slot)) try { slot.Dispose(); } catch { }
        }
        foreach (var k in _sftpPool.Keys.ToList())
        {
            if (serverIds.Any(id => k.Contains(id, StringComparison.OrdinalIgnoreCase)))
                if (_sftpPool.TryRemove(k, out var st)) while (st.TryPop(out var item)) try { item.Dispose(); } catch { }
        }
        foreach (var sid in serverIds)
        {
            _snapshots.TryRemove(sid, out _);
            lock (_alertStateLock) { _alertStates.TryRemove(sid, out _); }
        }
        agent.CloseConnectionsForServers(serverIds);
    }

    public void CloseAllConnectionsForSeal()
    {
        foreach (var k in _sshSlots.Keys.ToList())
            if (_sshSlots.TryRemove(k, out var slot)) try { slot.Dispose(); } catch { }
        foreach (var k in _sftpPool.Keys.ToList())
            if (_sftpPool.TryRemove(k, out var st)) while (st.TryPop(out var item)) try { item.Dispose(); } catch { }
        agent.CloseAllConnectionsForSeal();
        zgSecurity.ClearSshCertCache();
        _snapshots.Clear();
        lock (_alertStateLock) { _alertStates.Clear(); }
    }

    private void GuardServerAccess(StoredServer server, string actor, bool countTowardBurst = true)
    {
        if (server.View.IsCanary)
        {
            store.Audit(actor, server.View.Name, "security.canary_triggered", "blocked",
                $"触发安全蜜罐诱饵主机访问！来源：{actor}（已立即拦截）", alwaysRecordDetail: true);
            notifications.Fire("security", "🚨 最高危告警：触发安全蜜罐诱饵 (Canary)",
                $"来源：{actor}\n诱饵主机：{server.View.Name} ({server.View.Host})\n处置：已拦截该请求{(store.GetCanaryAutoSealTiers() ? "，并已自动锁定 Tier 1/2 高安全域！" : "")}", highPriority: true);
            if (store.GetCanaryAutoSealTiers())
            {
                var sealedTiers = tierVault.SealAllTiers();
                foreach (var t in sealedTiers)
                    CloseConnectionsForServers(store.ListServerIdsByTier(t));
            }
            throw new InvalidOperationException("触发安全蜜罐告警：操作已拦截并已上报安全审计。");
        }

        if (countTowardBurst && !ServerStore.BatchDecryptScope.Value)
        {
            var burst = security.RecordCredentialAccess(actor, server.View.Id, store.GetAnomalyThresholdPerMin());
            if (burst.Triggered)
            {
                var autoSeal = store.GetAnomalyAutoSealTiers();
                store.Audit(actor, "-", "security.harvest_anomaly", "blocked",
                    $"检测到异常高频跨主机凭据提取：60 秒内访问 {burst.DistinctServersInMinute} 台不同主机（阈值 {burst.Threshold}）{(autoSeal ? "，已自动密封锁定 Tier 1/2 高安全域" : "")}", alwaysRecordDetail: true);
                notifications.Fire("security", "🚨 安全告警：检测到异常批量凭据提取行为",
                    $"触发来源：{actor}\n频次：60 秒内访问 {burst.DistinctServersInMinute} 台不同服务器（阈值 {burst.Threshold}）\n处置：{(autoSeal ? "已自动锁定 Tier 1 (生产域) 与 Tier 2 (核心域) 并擦除内存密钥" : "仅告警记录")}", highPriority: true);
                if (autoSeal)
                {
                    var sealedTiers = tierVault.SealAllTiers();
                    foreach (var t in sealedTiers)
                        CloseConnectionsForServers(store.ListServerIdsByTier(t));
                }
            }
        }
    }

    private sealed class JumpTunnel : IDisposable
    {
        private readonly List<IDisposable> _resources = [];
        public string BoundHost { get; }
        public int BoundPort { get; }

        public JumpTunnel(string boundHost, int boundPort, List<IDisposable> resources)
        {
            BoundHost = boundHost;
            BoundPort = boundPort;
            _resources = resources;
        }

        public bool IsAlive => _resources.OfType<SshClient>().All(c => c.IsConnected)
            && _resources.OfType<ForwardedPortLocal>().All(p => p.IsStarted);

        public void Dispose()
        {
            for (var i = _resources.Count - 1; i >= 0; i--)
            {
                try
                {
                    if (_resources[i] is ForwardedPortLocal fp && fp.IsStarted) fp.Stop();
                }
                catch { }
                try { _resources[i].Dispose(); } catch { }
            }
        }
    }

    private sealed class PooledItem<T>(T client, JumpTunnel? tunnel) : IDisposable where T : BaseClient
    {
        private int _refs = 1;
        private int _disposed;
        public T Client { get; } = client;
        public JumpTunnel? Tunnel { get; } = tunnel;
        public DateTime LastUsedUtc { get; set; } = DateTime.UtcNow;
        public bool IsAlive => Volatile.Read(ref _disposed) == 0 && Client.IsConnected && (Tunnel?.IsAlive ?? true);
        public int RefCount => Volatile.Read(ref _refs);

        public bool TryAddRef()
        {
            while (true)
            {
                var cur = Volatile.Read(ref _refs);
                if (cur <= 0) return false;
                if (Interlocked.CompareExchange(ref _refs, cur + 1, cur) == cur) return true;
            }
        }

        public void ReleaseRef()
        {
            if (Interlocked.Decrement(ref _refs) == 0) Dispose();
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            try { Client.Dispose(); } catch { }
            try { Tunnel?.Dispose(); } catch { }
        }
    }

    private sealed class SharedSshSlot : IDisposable
    {
        private readonly SemaphoreSlim _connectGate = new(1, 1);
        private readonly SemaphoreSlim _channelGate = new(MaxChannelsPerSsh, MaxChannelsPerSsh);
        private PooledItem<SshClient>? _current;
        private DateTime _lastUsedUtc = DateTime.UtcNow;
        private volatile bool _disposed;

        public async Task<(PooledItem<SshClient> Item, bool Reused)> AcquireAsync(Func<PooledItem<SshClient>> factory, CancellationToken ct)
        {
            await _channelGate.WaitAsync(ct);
            try
            {
                var cur = Volatile.Read(ref _current);
                if (cur is not null && cur.IsAlive && cur.TryAddRef())
                {
                    _lastUsedUtc = DateTime.UtcNow;
                    return (cur, true);
                }

                await _connectGate.WaitAsync(ct);
                try
                {
                    if (_disposed) throw new ObjectDisposedException(nameof(SharedSshSlot));
                    cur = _current;
                    if (cur is not null && cur.IsAlive && cur.TryAddRef())
                    {
                        _lastUsedUtc = DateTime.UtcNow;
                        return (cur, true);
                    }

                    var old = Interlocked.Exchange(ref _current, null);
                    old?.ReleaseRef();

                    var created = await Task.Factory.StartNew(factory, ct, TaskCreationOptions.LongRunning, TaskScheduler.Default);
                    if (_disposed)
                    {
                        created.Dispose();
                        throw new ObjectDisposedException(nameof(SharedSshSlot));
                    }
                    created.TryAddRef(); // Caller ref (owner ref is initial 1)
                    _current = created;
                    _lastUsedUtc = DateTime.UtcNow;
                    return (created, false);
                }
                finally
                {
                    _connectGate.Release();
                }
            }
            catch
            {
                _channelGate.Release();
                throw;
            }
        }

        public void Release(PooledItem<SshClient> item, bool broken)
        {
            _lastUsedUtc = DateTime.UtcNow;
            item.LastUsedUtc = _lastUsedUtc;
            if (broken && Interlocked.CompareExchange(ref _current, null, item) == item)
                item.ReleaseRef(); // Drop owner ref
            item.ReleaseRef(); // Drop caller ref
            _channelGate.Release();
        }

        public bool TryEvictIfIdle(DateTime cutoff)
        {
            if (!_connectGate.Wait(0)) return false;
            try
            {
                var cur = _current;
                if (cur is null) return _lastUsedUtc < cutoff;
                if (cur.RefCount > 1) return false; // Still in use by active exec channel(s)
                if (_lastUsedUtc < cutoff || !cur.IsAlive)
                {
                    _current = null;
                    cur.ReleaseRef();
                    return true;
                }
                return false;
            }
            finally
            {
                _connectGate.Release();
            }
        }

        public void Dispose()
        {
            _disposed = true;
            var cur = Interlocked.Exchange(ref _current, null);
            cur?.ReleaseRef();
        }
    }

    private sealed class Lease<T>(SshOperations owner, ConcurrentDictionary<string, ConcurrentStack<PooledItem<T>>> pool, string key, PooledItem<T> item) : IDisposable where T : BaseClient
    {
        public T Client => item.Client;
        private bool _broken;
        private int _disposed;
        public void MarkBroken() => _broken = true;
        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            if (_broken || !item.IsAlive) { item.Dispose(); return; }
            item.LastUsedUtc = DateTime.UtcNow;
            var stack = pool.GetOrAdd(key, _ => new ConcurrentStack<PooledItem<T>>());
            if (stack.Count >= MaxIdlePerServer) { item.Dispose(); return; }
            stack.Push(item);
            _ = owner;
        }
    }

    private void InvalidateServerPool(string serverId)
    {
        // Evict all keys referencing this server (or jump chains that might involve it)
        foreach (var k in _sshSlots.Keys.ToList())
            if (_sshSlots.TryRemove(k, out var slot)) try { slot.Dispose(); } catch { }
        foreach (var k in _sftpPool.Keys.ToList())
            if (_sftpPool.TryRemove(k, out var st)) while (st.TryPop(out var item)) try { item.Dispose(); } catch { }
        _snapshots.TryRemove(serverId, out _);
        lock (_alertStateLock) { _alertStates.TryRemove(serverId, out _); }
        try { store.DeleteSnapshot(serverId); }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Failed to delete cached snapshot during pool invalidation for server {ServerId}", serverId);
        }
    }

    private void EvictIdle()
    {
        var cutoff = DateTime.UtcNow - IdleTimeout;
        foreach (var (key, slot) in _sshSlots)
        {
            if (slot.TryEvictIfIdle(cutoff))
                _sshSlots.TryRemove(key, out _);
        }
        EvictPool(_sftpPool);
    }

    private static void EvictPool<T>(ConcurrentDictionary<string, ConcurrentStack<PooledItem<T>>> pool) where T : BaseClient
    {
        var cutoff = DateTime.UtcNow - IdleTimeout;
        foreach (var (key, stack) in pool)
        {
            var kept = new List<PooledItem<T>>();
            while (stack.TryPop(out var item))
            {
                if (item.LastUsedUtc < cutoff || !item.IsAlive) item.Dispose();
                else kept.Add(item);
            }
            for (var i = kept.Count - 1; i >= 0; i--) stack.Push(kept[i]);
            if (stack.IsEmpty) pool.TryRemove(key, out _);
        }
    }

    public void Dispose()
    {
        _evictionTimer.Dispose();
        store.ServerChanged -= InvalidateServerPool;
        foreach (var (_, slot) in _sshSlots) slot.Dispose();
        foreach (var (_, stack) in _sftpPool) while (stack.TryPop(out var item)) item.Dispose();
    }

    private string PoolKey(StoredServer server)
    {
        var sb = new StringBuilder();
        sb.Append(server.View.Id).Append('|').Append(server.View.UpdatedAt);
        var cur = server;
        var depth = 0;
        while (!string.IsNullOrEmpty(cur.View.JumpServerId) && depth < 3)
        {
            var jump = store.Get(cur.View.JumpServerId);
            sb.Append("->").Append(jump.View.Id).Append('|').Append(jump.View.UpdatedAt);
            cur = jump;
            depth++;
        }
        return sb.ToString();
    }

    private Renci.SshNet.ConnectionInfo Connection(StoredServer server, AppOptions options, string? overrideHost = null, int? overridePort = null)
    {
        var methods = new List<AuthenticationMethod>();
        var view = server.View;
        if (view.AuthType == "password" && !string.IsNullOrEmpty(server.Credential.Password))
            methods.Add(new PasswordAuthenticationMethod(view.Username, server.Credential.Password));
        var keys = new List<IPrivateKeySource>();
        if (view.AuthType == "sshCert")
        {
            var (privBytes, certBytes) = zgSecurity.GetOrMintEphemeralSshCertBytes(view, "serverpilot");
            try
            {
                using var privMs = new MemoryStream(privBytes, writable: false);
                using var certMs = new MemoryStream(certBytes, writable: false);
                keys.Add(new PrivateKeyFile(privMs, null, certMs));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(privBytes);
                CryptographicOperations.ZeroMemory(certBytes);
            }
        }
        else if (view.AuthType == "privateKey" && !string.IsNullOrEmpty(server.Credential.PrivateKey))
        {
            var keyBytes = Encoding.UTF8.GetBytes(server.Credential.PrivateKey);
            try
            {
                using var stream = new MemoryStream(keyBytes, writable: false);
                var key = string.IsNullOrEmpty(server.Credential.Passphrase) ? new PrivateKeyFile(stream) : new PrivateKeyFile(stream, server.Credential.Passphrase);
                keys.Add(key);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(keyBytes);
            }
        }
        if (view.UseServiceKey)
        {
            if (string.IsNullOrEmpty(options.ServiceKeyPath)) throw new InvalidOperationException("服务器启用了服务端密钥认证，但未配置 SERVERPILOT_SERVICE_KEY_PATH。");
            var serviceKey = string.IsNullOrEmpty(options.ServiceKeyPassphrase) ? new PrivateKeyFile(options.ServiceKeyPath) : new PrivateKeyFile(options.ServiceKeyPath, options.ServiceKeyPassphrase);
            keys.Add(serviceKey);
        }
        if (keys.Count > 0) methods.Add(new PrivateKeyAuthenticationMethod(view.Username, keys.ToArray()));
        if (view.TryKeyboard)
        {
            var keyboard = new KeyboardInteractiveAuthenticationMethod(view.Username);
            keyboard.AuthenticationPrompt += (_, e) =>
            {
                foreach (var prompt in e.Prompts)
                {
                    var text = prompt.Request.ToLowerInvariant();
                    if (text.Contains("password") || text.Contains("密码")) prompt.Response = server.Credential.Password ?? "";
                    else if (text.Contains("passphrase") || text.Contains("口令")) prompt.Response = server.Credential.Passphrase ?? "";
                    else if (text.Contains("otp") || text.Contains("one-time") || text.Contains("verification") || text.Contains("code") || text.Contains("验证码")) prompt.Response = options.TwoFactorCode ?? "";
                    else prompt.Response = "";
                }
            };
            methods.Add(keyboard);
        }
        if (methods.Count == 0) throw new InvalidOperationException("服务器没有可用的 SSH 认证方式。");

        var targetHost = overrideHost ?? view.Host;
        var targetPort = overridePort ?? view.Port;
        var proxyUrl = overrideHost is not null ? null : (server.Credential.ProxyUrl ?? (string.IsNullOrWhiteSpace(view.Proxy) ? null : view.Proxy));

        Renci.SshNet.ConnectionInfo info;
        if (string.IsNullOrWhiteSpace(proxyUrl))
            info = new Renci.SshNet.ConnectionInfo(targetHost, targetPort, view.Username, methods.ToArray());
        else
        {
            ServerStore.ValidateProxy(proxyUrl);
            var uri = new Uri(proxyUrl);
            var type = uri.Scheme switch
            {
                "socks4" => ProxyTypes.Socks4,
                "socks5" => ProxyTypes.Socks5,
                _ => ProxyTypes.Http
            };
            var proxyUser = string.IsNullOrEmpty(uri.UserInfo) ? "" : Uri.UnescapeDataString(uri.UserInfo.Split(':', 2)[0]);
            var proxyPass = uri.UserInfo.Contains(':') ? Uri.UnescapeDataString(uri.UserInfo.Split(':', 2)[1]) : "";
            info = new Renci.SshNet.ConnectionInfo(targetHost, targetPort, view.Username, type, uri.Host, uri.Port, proxyUser, proxyPass, methods.ToArray());
        }
        info.Timeout = TimeSpan.FromSeconds(15);
        return info;
    }

    private static void Pin(BaseClient client, ServerView server) =>
        client.HostKeyReceived += (_, args) => args.CanTrust = Secrets.Equal("SHA256:" + args.FingerPrintSHA256, server.HostFingerprint);

    private JumpTunnel? BuildJumpTunnel(StoredServer target)
    {
        if (string.IsNullOrEmpty(target.View.JumpServerId)) return null;
        var chain = new List<StoredServer>();
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { target.View.Id };
        var jumpId = target.View.JumpServerId;
        while (!string.IsNullOrEmpty(jumpId))
        {
            if (chain.Count >= 3 || !visited.Add(jumpId))
                throw new InvalidOperationException("跳板机链路无效或存在循环。");
            var hop = store.Get(jumpId);
            chain.Add(hop);
            jumpId = hop.View.JumpServerId;
        }
        // chain[0] is closest to target, chain[^1] is outermost bastion
        chain.Reverse();
        var resources = new List<IDisposable>();
        try
        {
            string? nextHost = null;
            int? nextPort = null;
            for (var i = 0; i < chain.Count; i++)
            {
                var hop = chain[i];
                var hopClient = new SshClient(Connection(hop, options, nextHost, nextPort));
                hopClient.KeepAliveInterval = TimeSpan.FromSeconds(25);
                Pin(hopClient, hop.View);
                hopClient.Connect();
                resources.Add(hopClient);

                var destHost = i + 1 < chain.Count ? chain[i + 1].View.Host : target.View.Host;
                var destPort = (uint)(i + 1 < chain.Count ? chain[i + 1].View.Port : target.View.Port);
                var fwd = new ForwardedPortLocal("127.0.0.1", 0, destHost, destPort);
                hopClient.AddForwardedPort(fwd);
                fwd.Start();
                resources.Add(fwd);

                nextHost = "127.0.0.1";
                nextPort = (int)fwd.BoundPort;
            }
            return new JumpTunnel(nextHost!, nextPort!.Value, resources);
        }
        catch
        {
            for (var i = resources.Count - 1; i >= 0; i--)
            {
                try { if (resources[i] is ForwardedPortLocal fp && fp.IsStarted) fp.Stop(); } catch { }
                try { resources[i].Dispose(); } catch { }
            }
            throw;
        }
    }

    private PooledItem<SshClient> CreateSsh(StoredServer server)
    {
        var tunnel = BuildJumpTunnel(server);
        SshClient? client = null;
        try
        {
            client = new SshClient(Connection(server, options, tunnel?.BoundHost, tunnel?.BoundPort));
            client.KeepAliveInterval = TimeSpan.FromSeconds(25);
            Pin(client, server.View);
            client.Connect();
            return new PooledItem<SshClient>(client, tunnel);
        }
        catch
        {
            try { client?.Dispose(); } catch { }
            try { tunnel?.Dispose(); } catch { }
            throw;
        }
    }

    private PooledItem<SftpClient> CreateSftp(StoredServer server)
    {
        var tunnel = BuildJumpTunnel(server);
        SftpClient? client = null;
        try
        {
            client = new SftpClient(Connection(server, options, tunnel?.BoundHost, tunnel?.BoundPort))
            {
                OperationTimeout = TimeSpan.FromMinutes(3),
                KeepAliveInterval = TimeSpan.FromSeconds(25)
            };
            Pin(client, server.View);
            client.Connect();
            return new PooledItem<SftpClient>(client, tunnel);
        }
        catch
        {
            try { client?.Dispose(); } catch { }
            try { tunnel?.Dispose(); } catch { }
            throw;
        }
    }

    private Lease<SftpClient> RentSftp(StoredServer server, out bool fromPool)
    {
        var key = PoolKey(server);
        if (_sftpPool.TryGetValue(key, out var stack))
        {
            while (stack.TryPop(out var pooled))
            {
                if (pooled.IsAlive) { fromPool = true; return new Lease<SftpClient>(this, _sftpPool, key, pooled); }
                pooled.Dispose();
            }
        }
        fromPool = false;
        return new Lease<SftpClient>(this, _sftpPool, key, CreateSftp(server));
    }

    private static bool IsTransientPoolFailure(Exception e, PooledItem<SshClient> item, CancellationToken callerCt) =>
        e is Renci.SshNet.Common.SshException
        || e is ObjectDisposedException
        || e is IOException
        || e is System.Net.Sockets.SocketException
        || e is TimeoutException
        || (e is OperationCanceledException && !callerCt.IsCancellationRequested)
        || !item.IsAlive;

    private async Task<T> WithSshAsync<T>(StoredServer server, Func<SshClient, Task<T>> action, CancellationToken ct)
    {
        var key = PoolKey(server);
        for (var attempt = 0; attempt < 2; attempt++)
        {
            var slot = _sshSlots.GetOrAdd(key, _ => new SharedSshSlot());
            var (item, reused) = await slot.AcquireAsync(() => CreateSsh(server), ct);
            var broken = false;
            try
            {
                return await action(item.Client);
            }
            catch (Exception e) when (attempt == 0 && reused && IsTransientPoolFailure(e, item, ct))
            {
                broken = true;
            }
            catch (Exception e)
            {
                if (IsTransientPoolFailure(e, item, ct))
                    broken = true;
                throw;
            }
            finally
            {
                slot.Release(item, broken);
            }
        }
        throw new InvalidOperationException("SSH 连接重试失败。");
    }

    private T WithSftp<T>(StoredServer server, Func<SftpClient, T> action)
    {
        for (var attempt = 0; attempt < 2; attempt++)
        {
            using var handle = RentSftp(server, out var fromPool);
            try { return action(handle.Client); }
            catch (Exception e) when (attempt == 0 && fromPool && e is SshConnectionException or ObjectDisposedException or IOException or System.Net.Sockets.SocketException)
            {
                handle.MarkBroken();
            }
            catch (Exception e)
            {
                if (e is SshConnectionException or ObjectDisposedException or IOException or System.Net.Sockets.SocketException)
                    handle.MarkBroken();
                throw;
            }
        }
        throw new InvalidOperationException("SFTP 连接重试失败。");
    }

    private async Task<T> Logged<T>(string serverId, string actor, string action, Func<StoredServer, Task<T>> perform, string? detail = null, Func<T, int?>? exitCodeSelector = null, bool alwaysRecordDetail = false)
    {
        var server = store.Get(serverId);
        if (server.View.Transport != "ssh")
            throw new NotSupportedException("SSH 一机一密轮换仅适用于 Linux SSH 服务器；Windows Agent 可在目标机使用 --rotate-token 轮换随机密钥。");
        GuardServerAccess(server, actor);
        var sw = Stopwatch.StartNew();
        try
        {
            var result = await perform(server);
            sw.Stop();
            store.Audit(actor, server.View.Name, action, "success", detail, exitCodeSelector?.Invoke(result), sw.ElapsedMilliseconds, alwaysRecordDetail: alwaysRecordDetail);
            return result;
        }
        catch (Exception e)
        {
            sw.Stop();
            logger.LogWarning("SSH operation {Action} failed for {Server}; error type {ErrorType} ({Detail})", action, server.View.Name, e.GetType().Name, e is System.Net.Sockets.SocketException se ? se.SocketErrorCode.ToString() : e.HResult.ToString("X8"));
            store.Audit(actor, server.View.Name, action, "failed", detail, null, sw.ElapsedMilliseconds, alwaysRecordDetail: alwaysRecordDetail);
            throw;
        }
    }

    // --- Core SSH / Windows Agent Ops ---
    public Task<ConnectionTestResult> Test(string id, string actor)
    {
        var srv = store.Get(id);
        if (srv.View.Transport == "agent")
            return agent.TestAsync(srv, actor);
        return Logged(id, actor, "ssh.test", async s =>
        {
            var sw = Stopwatch.StartNew();
            await ExecuteCoreAsync(s, ":", 15, CancellationToken.None);
            sw.Stop();
            return new ConnectionTestResult(true, s.View.Name, sw.ElapsedMilliseconds);
        });
    }

    public Task<ProbeResult> Probe(string host, int port, string? transport = null)
    {
        if (string.Equals(transport, "agent", StringComparison.OrdinalIgnoreCase))
            return agent.ProbeAsync(host, port);
        if (string.IsNullOrWhiteSpace(host) || host.Length > 255 || host.Any(char.IsWhiteSpace) || host.Contains('/') || host.Contains('@') || port is < 1 or > 65535)
            throw new ArgumentException("服务器地址或端口无效。");
        return Task.Run(() =>
        {
            using var client = new SshClient(host, port, "serverpilot-probe", "unused");
            client.ConnectionInfo.Timeout = TimeSpan.FromSeconds(15);
            string? fingerprint = null, algorithm = null;
            client.HostKeyReceived += (_, e) => { fingerprint = "SHA256:" + e.FingerPrintSHA256; algorithm = e.HostKeyName; e.CanTrust = false; };
            try { client.Connect(); } catch when (fingerprint is not null) { /* Stop before authentication. */ }
            if (fingerprint is null) throw new InvalidOperationException("未能获取主机指纹，请检查地址和网络。");
            return new ProbeResult(fingerprint, algorithm ?? "", "此指纹来自当前网络连接，必须通过可信渠道独立核对。");
        });
    }

    public async Task<CommandResult> Execute(string id, string command, int seconds, string actor, CancellationToken ct, bool confirmDangerous = false, string? shell = null, string? workingDirectory = null)
    {
        if (string.IsNullOrWhiteSpace(command) || command.Length > 32768) throw new ArgumentException("命令为空或过长。");
        if (seconds is < 1 or > 1800) throw new ArgumentException("超时应在 1–1800 秒之间。");
        var stored = store.Get(id);
        if (stored.View.Transport == "agent")
            return await agent.ExecuteAsync(stored, command, seconds, actor, ct, confirmDangerous, shell, workingDirectory);
        await EnsureCommandAllowedAsync(stored.View.Name, command, actor, confirmDangerous, stored.View.OsType, ct);
        return await ExecuteLoggedUnchecked(id, command, seconds, actor, ct);
    }

    internal async Task<CommandResult> ExecuteLoggedUnchecked(string id, string command, int seconds, string actor, CancellationToken ct)
    {
        var guardMatch = CommandGuard.Evaluate(command, store.GetCommandGuardEnabled(), store.GetCommandGuardCustomRules());
        var analysis = CommandExplainer.Explain(command, guardMatch);
        var detail = store.GetAuditRecordDetails()
            ? $"含义：{analysis.Summary} · 影响：{analysis.Impact} · 风险：{analysis.RiskLevel} | 命令：{command}"
            : $"含义：{analysis.Summary} · 影响：{analysis.Impact} · 风险：{analysis.RiskLevel}";
        var res = await Logged(id, actor, "ssh.execute", s => ExecuteCoreAsync(s, command, seconds, ct), detail, r => r.ExitCode, alwaysRecordDetail: true);
        if (actor.StartsWith("mcp:", StringComparison.OrdinalIgnoreCase))
        {
            var outText = CommandGuard.RedactPrivateKeys(res.Stdout, out var r1);
            var errText = CommandGuard.RedactPrivateKeys(res.Stderr, out var r2);
            if (r1 || r2)
            {
                var srv = store.Get(id).View;
                store.Audit(actor, srv.Name, "security.anti_bypass", "blocked", "命令输出包含私钥内容，已强制脱敏拦截", alwaysRecordDetail: true);
                notifications.Fire("security", $"🚨 安全告警：命令输出疑似私钥已拦截脱敏（{srv.Name}）",
                    $"来源：{actor}\n说明：检测到远程输出包含私钥块，已阻止原文返回给 MCP 客户端。", highPriority: true);
                return res with { Stdout = outText, Stderr = errText };
            }
        }
        return res;
    }

    internal Task EnsureCommandAllowedAsync(string serverLabel, string command, string actor, bool confirmDangerous, CancellationToken ct = default)
        => EnsureCommandAllowedAsync(serverLabel, command, actor, confirmDangerous, "linux", ct);

    internal async Task EnsureCommandAllowedAsync(string serverLabel, string command, string actor, bool confirmDangerous, string osType, CancellationToken ct = default)
    {
        var isWindows = string.Equals(osType, "windows", StringComparison.OrdinalIgnoreCase);
        var isMcp = actor.StartsWith("mcp:", StringComparison.OrdinalIgnoreCase);
        if (isMcp)
        {
            var bypassMatch = isWindows ? CommandGuard.EvaluateWindowsBypass(command) : CommandGuard.EvaluateSshBypass(command);
            if (bypassMatch is not null)
            {
                var bypassAnalysis = CommandExplainer.Explain(command, bypassMatch);
                var bypassDetail = store.GetAuditRecordDetails()
                    ? $"[L1-防绕过] {bypassMatch.Rule} · 含义：{bypassAnalysis.Summary} · 影响：{bypassAnalysis.Impact} | 命令：{command}"
                    : $"[L1-防绕过] {bypassMatch.Rule} · 含义：{bypassAnalysis.Summary} · 影响：{bypassAnalysis.Impact}";
                store.Audit(actor, serverLabel, "security.anti_bypass", "blocked", bypassDetail, alwaysRecordDetail: true);
                notifications.Fire("security", $"🚨 安全拦截：已阻止 AI 绕过面板直连/操作凭据（{serverLabel}）",
                    $"来源：{actor}\n含义：{bypassAnalysis.Summary}\n影响：{bypassAnalysis.Impact}\n规则：{bypassMatch.Rule}\n原命令：{ServerStore.RedactDetail(command)}", highPriority: true);
                throw new CommandGuardException(
                    $"[L1 安全强制拦截 - {bypassMatch.Rule}] {bypassMatch.Reason}（禁止 AI 绕过 ServerPilot 获取凭据或建立直连，不可审批绕过。）",
                    "L1", bypassMatch.Rule, bypassAnalysis.Summary, bypassAnalysis.Impact);
            }
        }
        if (!store.GetCommandGuardEnabled()) return;
        var match = CommandGuard.Evaluate(command, true, store.GetCommandGuardCustomRules(), osType);
        if (match is null) return;

        var analysis = CommandExplainer.Explain(command, match);
        var auditDetail = store.GetAuditRecordDetails()
            ? $"[{match.Level}] {match.Rule} · 含义：{analysis.Summary} · 影响：{analysis.Impact} | 命令：{command}"
            : $"[{match.Level}] {match.Rule} · 含义：{analysis.Summary} · 影响：{analysis.Impact}";

        if (match.Level == "L1")
        {
            store.Audit(actor, serverLabel, "command.guard", "blocked", auditDetail, alwaysRecordDetail: true);
            notifications.Fire("guard", $"高危命令已被硬性拦截（{serverLabel}）",
                $"来源：{actor}\n含义：{analysis.Summary}\n影响：{analysis.Impact}\n规则：{match.Rule}\n原命令：{ServerStore.RedactDetail(command)}", highPriority: true);
            throw new CommandGuardException(
                $"[L1 安全拦截 - {match.Rule}] {analysis.Summary}：{analysis.Impact}（毁灭性操作，禁止绕过。）",
                "L1", match.Rule, analysis.Summary, analysis.Impact);
        }

        if (isMcp)
        {
            if (!store.GetCommandGuardBlockMcpHighRisk())
            {
                notifications.Fire("guard", $"AI 正在执行高危命令（告警放行：{serverLabel}）",
                    $"来源：{actor}\n含义：{analysis.Summary}\n影响：{analysis.Impact}\n规则：{match.Rule}\n原命令：{ServerStore.RedactDetail(command)}");
                return;
            }

            var ambient = RequestAuditContext.Current.Value;
            var clientName = ambient?.ClientName ?? "";
            var clientIp = ambient?.ClientIp ?? "";

            if (approvals.TryConsumePreApproved(actor, serverLabel, command, out var preId))
            {
                store.Audit(actor, serverLabel, "command.guard_approve", "success", $"[L2] 已使用预先批准单 #{preId} 放行 · 含义：{analysis.Summary} · 影响：{analysis.Impact} | 命令：{command}", alwaysRecordDetail: true);
                return;
            }

            var (pendingId, waitTask, _) = approvals.CreateOrAttachPending(
                actor, clientName, clientIp, serverLabel, match.Level, match.Rule, match.Reason, analysis.Summary, analysis.Impact, command);

            var externalBridged = await externalAuth.TryBridgeCommandApprovalAsync(
                pendingId, waitTask, serverLabel, actor, clientName, clientIp, match.Rule, analysis.Summary, analysis.Impact, command, approvals, ct);

            if (!externalBridged)
            {
                if (pushApprovals.GetCapability().Enabled)
                {
                    pushApprovals.TryFireForCommandApproval(
                        pendingId, serverLabel, actor, clientName, clientIp, match.Rule, analysis.Summary, analysis.Impact, command, ambient?.BaseUrl);
                }
                else
                {
                    notifications.Fire("guard", $"AI 高危命令等待审批（{serverLabel}）",
                        $"客户端：{(string.IsNullOrEmpty(clientName) ? actor : clientName)} ({clientIp})\n含义：{analysis.Summary}\n影响：{analysis.Impact}\n命中规则：{match.Rule}\n原命令：{ServerStore.RedactDetail(command)}\n请在 ServerPilot Web 控制台点击「批准」或「拒绝」（90 秒内有效）。", highPriority: true);
                }
            }

            var (outcome, approvalId) = await approvals.WaitForApprovalAsync(
                actor, clientName, clientIp, serverLabel, match.Level, match.Rule, match.Reason, analysis.Summary, analysis.Impact, command, ct);

            if (outcome == CommandApprovalService.Decision.Approved)
            {
                store.Audit(actor, serverLabel, "command.guard_approve", "success", $"[L2] Web 控制台批准放行（#{approvalId}）· 含义：{analysis.Summary} · 影响：{analysis.Impact} | 命令：{command}", alwaysRecordDetail: true);
                return;
            }

            if (outcome == CommandApprovalService.Decision.Rejected)
            {
                store.Audit(actor, serverLabel, "command.guard_reject", "blocked", $"[L2] Web 控制台拒绝放行（#{approvalId}）· 含义：{analysis.Summary} · 影响：{analysis.Impact} | 命令：{command}", alwaysRecordDetail: true);
                throw new CommandGuardException(
                    $"[L2 审批已拒绝 - {match.Rule}] 管理员拒绝了「{analysis.Summary}」（审批单 #{approvalId}）。",
                    "L2", match.Rule, analysis.Summary, analysis.Impact);
            }

            store.Audit(actor, serverLabel, "command.guard", "blocked", $"[L2] 等待 Web 审批超时（#{approvalId}）· 含义：{analysis.Summary} · 影响：{analysis.Impact} | 命令：{command}", alwaysRecordDetail: true);
            throw new CommandGuardException(
                $"[L2 高危审批超时 - {match.Rule}] {analysis.Summary}（{analysis.Impact}）已在控制台弹出审批单（#{approvalId}），90 秒内未批准已暂停拦截。",
                "L2", match.Rule, analysis.Summary, analysis.Impact);
        }

        if (!confirmDangerous)
            throw new CommandGuardException($"[L2 高危提醒 - {match.Rule}] {analysis.Impact}", "L2", match.Rule, analysis.Summary, analysis.Impact);
    }

    internal Task<CommandResult> ExecuteInternalAsync(StoredServer server, string command, int seconds, CancellationToken ct) =>
        ExecuteCoreAsync(server, command, seconds, ct);

    private Task<CommandResult> ExecuteCoreAsync(StoredServer server, string command, int seconds, CancellationToken ct) =>
        WithSshAsync(server, async client =>
        {
            var cmd = client.CreateCommand(command);
            try
            {
                cmd.CommandTimeout = TimeSpan.FromSeconds(seconds);
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
                linked.CancelAfter(TimeSpan.FromSeconds(seconds));
                using var ioCts = CancellationTokenSource.CreateLinkedTokenSource(linked.Token);
                var stdout = ReadBounded(cmd.OutputStream, ioCts.Token);
                var stderr = ReadBounded(cmd.ExtendedOutputStream, ioCts.Token);
                try
                {
                    await cmd.ExecuteAsync(linked.Token);
                    await Task.WhenAll(stdout, stderr);
                    return new CommandResult(cmd.ExitStatus, cmd.ExitSignal, stdout.Result.Text, stderr.Result.Text, stdout.Result.Truncated || stderr.Result.Truncated);
                }
                catch
                {
                    ioCts.Cancel();
                    try { cmd.Dispose(); } catch { }
                    try { await Task.WhenAll(stdout, stderr); } catch { }
                    throw;
                }
            }
            finally
            {
                try { cmd.Dispose(); } catch { }
            }
        }, ct);

    private static async Task<(string Text, bool Truncated)> ReadBounded(Stream stream, CancellationToken ct)
    {
        using var buffer = new MemoryStream(); var bytes = new byte[8192]; bool truncated = false; int n;
        while ((n = await stream.ReadAsync(bytes, ct)) > 0)
        {
            var keep = (int)Math.Min(n, MaxOutputBytes - buffer.Length);
            if (keep > 0) buffer.Write(bytes, 0, keep);
            if (keep < n) truncated = true;
        }
        return (Encoding.UTF8.GetString(buffer.ToArray()), truncated);
    }

    // --- WebSSH / Windows ConPTY Interactive Terminal ---
    public TerminalSession OpenTerminal(string id, int cols, int rows, string actor, string? shell = null)
    {
        var server = store.Get(id);
        if (server.View.Transport == "agent")
            return agent.OpenTerminalAsync(server, cols, rows, actor, shell).GetAwaiter().GetResult();
        GuardServerAccess(server, actor, countTowardBurst: true);
        var c = (uint)Math.Clamp(cols, 20, 400);
        var r = (uint)Math.Clamp(rows, 5, 200);
        var tunnel = BuildJumpTunnel(server);
        SshClient? client = null;
        try
        {
            client = new SshClient(Connection(server, options, tunnel?.BoundHost, tunnel?.BoundPort));
            client.KeepAliveInterval = TimeSpan.FromSeconds(25);
            Pin(client, server.View);
            client.Connect();
            var stream = client.CreateShellStream("xterm-256color", c, r, 0, 0, 65536);
            store.Audit(actor, server.View.Name, "ssh.terminal", "success");
            return new SshTerminalSession(client, stream, tunnel);
        }
        catch
        {
            try { client?.Dispose(); } catch { }
            try { tunnel?.Dispose(); } catch { }
            store.Audit(actor, server.View.Name, "ssh.terminal", "failed");
            throw;
        }
    }

    // --- Server Snapshot / Health Monitoring ---
    public List<ServerSnapshot> GetCachedSnapshots()
    {
        var enabledIds = store.List().Where(s => !s.Disabled && !s.TierLocked && !s.IsCanary).Select(s => s.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return _snapshots.Values.Where(s => enabledIds.Contains(s.ServerId)).OrderBy(s => s.ServerName, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public async Task<ServerSnapshot> GetSnapshot(string id, string actor, CancellationToken ct = default, bool lite = false)
    {
        var server = store.Get(id);
        if (server.View.Disabled)
        {
            _snapshots.TryRemove(server.View.Id, out _);
            lock (_alertStateLock) { _alertStates.TryRemove(server.View.Id, out _); }
            store.DeleteSnapshot(server.View.Id);
            return new ServerSnapshot(
                server.View.Id, server.View.Name, false, 0, DateTimeOffset.UtcNow.ToString("O"),
                null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, "服务器已禁用，跳过扫描");
        }
        GuardServerAccess(server, actor, countTowardBurst: actor.StartsWith("mcp", StringComparison.OrdinalIgnoreCase));
        if (server.View.Transport == "agent")
        {
            var agentSw = Stopwatch.StartNew();
            try
            {
                var snap = await agent.CollectSnapshotDataAsync(server, actor, lite, ct);
                if (lite && _snapshots.TryGetValue(server.View.Id, out var prevAgent) && prevAgent.Online)
                {
                    snap = snap with
                    {
                        ListeningPortsCount = prevAgent.ListeningPortsCount,
                        ListeningPorts = prevAgent.ListeningPorts,
                        FailedServices = prevAgent.FailedServices
                    };
                }
                _snapshots[server.View.Id] = snap;
                store.SaveSnapshot(snap);
                UpdateAlertStateOnOnline(server.View, snap.LatencyMs, snap.MemPercent, snap.DiskPercent);
                return snap;
            }
            catch (Exception e)
            {
                agentSw.Stop();
                var snap = new ServerSnapshot(
                    server.View.Id, server.View.Name, false, agentSw.ElapsedMilliseconds, DateTimeOffset.UtcNow.ToString("O"),
                    null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, Errors.Public(e));
                _snapshots[server.View.Id] = snap;
                store.SaveSnapshot(snap);
                UpdateAlertStateOnOffline(server.View, Errors.Public(e));
                return snap;
            }
        }
        _snapshots.TryGetValue(server.View.Id, out var prev);
        var hasRecentNetBaseline = lite && prev is { Online: true, NetRxTotalBytes: not null, NetTxTotalBytes: not null }
            && DateTimeOffset.TryParse(prev.CheckedAt, out var prevCheckedAt)
            && (DateTimeOffset.UtcNow - prevCheckedAt).TotalSeconds is > 0.5 and < 180;
        var sw = Stopwatch.StartNew();
        var script = BuildProbeScript(lite, hasRecentNetBaseline);
        try
        {
            var canDirectTcp = string.IsNullOrWhiteSpace(server.View.Proxy) && string.IsNullOrWhiteSpace(server.View.JumpServerId);
            var reusePrevRtt = lite && prev is { Online: true, LatencyMs: > 0 }
                && DateTimeOffset.TryParse(prev.CheckedAt, out var prevRttAt)
                && (DateTimeOffset.UtcNow - prevRttAt).TotalSeconds < 60;
            long? rttMs = reusePrevRtt
                ? prev!.LatencyMs
                : (canDirectTcp ? await MeasureTcpRttAsync(server.View.Host, server.View.Port, ct) : null);
            CommandResult res;
            try
            {
                res = await ExecuteCoreAsync(server, script, 25, ct);
            }
            catch (Exception ex) when (!lite && !ct.IsCancellationRequested && (ex is TimeoutException or OperationCanceledException || (ex is Renci.SshNet.Common.SshException && ex is not Renci.SshNet.Common.SshConnectionException && ex is not Renci.SshNet.Common.SshAuthenticationException)))
            {
                // Fallback once with lightweight probe in case docker/systemd/slow subsystem stalled full probe
                res = await ExecuteCoreAsync(server, BuildProbeScript(lite: true, singleNetSample: true), 20, ct);
            }
            sw.Stop();
            if (rttMs is null && !canDirectTcp && !lite)
            {
                try
                {
                    var pingSw = Stopwatch.StartNew();
                    await ExecuteCoreAsync(server, ":", 10, ct);
                    pingSw.Stop();
                    rttMs = Math.Max(1, pingSw.ElapsedMilliseconds);
                }
                catch { }
            }
            var latencyMs = rttMs ?? sw.ElapsedMilliseconds;
            var kv = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var rawMounts = new List<(string MountPoint, string Filesystem, long TotalKb, long UsedKb, long AvailKb)>();
            foreach (var line in res.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                if (line.StartsWith("DISK_MOUNT=", StringComparison.OrdinalIgnoreCase))
                {
                    var parts = line[11..].Split('\t');
                    if (parts.Length >= 5 && long.TryParse(parts[2], out var tKb) && long.TryParse(parts[3], out var uKb) && long.TryParse(parts[4], out var aKb) && tKb > 0)
                        rawMounts.Add((parts[0].Trim(), parts[1].Trim(), tKb, uKb, aKb));
                    continue;
                }
                var ix = line.IndexOf('=');
                if (ix > 0) kv[line[..ix].Trim()] = line[(ix + 1)..].Trim();
            }

            // Deduplicate shared block devices (e.g. btrfs subvolumes/bind mounts), keeping "/" first
            var diskMounts = new List<DiskMountInfo>();
            var seenFs = new HashSet<string>(StringComparer.Ordinal);
            var seenMp = new HashSet<string>(StringComparer.Ordinal);
            foreach (var m in rawMounts.OrderByDescending(x => x.MountPoint == "/").ThenBy(x => x.MountPoint, StringComparer.Ordinal))
            {
                if (!seenMp.Add(m.MountPoint)) continue;
                if (!string.IsNullOrEmpty(m.Filesystem) && m.Filesystem.StartsWith('/') && !seenFs.Add(m.Filesystem)) continue;
                diskMounts.Add(new DiskMountInfo(
                    m.MountPoint, m.Filesystem,
                    m.TotalKb / 1024, m.UsedKb / 1024, m.AvailKb / 1024,
                    Math.Round(m.UsedKb * 100.0 / m.TotalKb, 1)));
            }

            int? cores = int.TryParse(kv.GetValueOrDefault("CORES"), out var cVal) ? cVal : null;
            double? cpuPct = double.TryParse(kv.GetValueOrDefault("CPU"), CultureInfo.InvariantCulture, out var cpuVal) ? Math.Round(cpuVal, 1) : null;
            long? memTotal = null, memUsed = null; double? memPct = null;
            var memParts = (kv.GetValueOrDefault("MEM") ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (memParts.Length >= 2 && long.TryParse(memParts[0], out var mt) && long.TryParse(memParts[1], out var mu) && mt > 0)
            {
                memTotal = mt; memUsed = mu; memPct = Math.Round(mu * 100.0 / mt, 1);
            }
            long? swapTotal = null, swapUsed = null; double? swapPct = null;
            var swapParts = (kv.GetValueOrDefault("SWAP") ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (swapParts.Length >= 2 && long.TryParse(swapParts[0], out var st) && long.TryParse(swapParts[1], out var su) && st >= 0)
            {
                swapTotal = st; swapUsed = Math.Max(0, su);
                swapPct = st > 0 ? Math.Round(swapUsed.Value * 100.0 / st, 1) : null;
            }
            else if (memTotal.HasValue)
            {
                swapTotal = 0; swapUsed = 0;
            }
            long? diskTotal = null, diskUsed = null, diskTotalMb = null, diskUsedMb = null; double? diskPct = null;
            var diskKbParts = (kv.GetValueOrDefault("DISK_KB") ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (diskKbParts.Length >= 3 && long.TryParse(diskKbParts[0], out var dtKb) && long.TryParse(diskKbParts[1], out var duKb) && double.TryParse(diskKbParts[2], CultureInfo.InvariantCulture, out var dpKb))
            {
                diskTotalMb = dtKb / 1024;
                diskUsedMb = duKb / 1024;
                diskTotal = (long)Math.Round(dtKb / 1048576.0);
                diskUsed = (long)Math.Round(duKb / 1048576.0);
                diskPct = dtKb > 0 ? Math.Round(duKb * 100.0 / dtKb, 1) : Math.Round(dpKb, 1);
            }
            else
            {
                var diskParts = (kv.GetValueOrDefault("DISK") ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (diskParts.Length >= 3 && long.TryParse(diskParts[0], out var dt) && long.TryParse(diskParts[1], out var du) && double.TryParse(diskParts[2], CultureInfo.InvariantCulture, out var dp))
                {
                    diskTotal = dt; diskUsed = du; diskPct = Math.Round(dp, 1);
                    diskTotalMb = dt * 1024; diskUsedMb = du * 1024;
                }
            }
            var portsStr = kv.GetValueOrDefault("PORTS") ?? "";
            var portsList = portsStr.Split(',', StringSplitOptions.RemoveEmptyEntries);
            int? dockerRun = null, dockerTot = null;
            if (kv.TryGetValue("DOCKER", out var dStr) && dStr.Contains('/'))
            {
                var dp2 = dStr.Split('/');
                if (int.TryParse(dp2[0], out var dr) && int.TryParse(dp2[1], out var dtt)) { dockerRun = dr; dockerTot = dtt; }
            }
            int? failedSvc = int.TryParse(kv.GetValueOrDefault("FAILED_SVC"), out var fs) ? fs : null;

            long? netRxRate = null, netTxRate = null, netRxTotal = null, netTxTotal = null;
            string? netSource = null;
            var n2 = (kv.GetValueOrDefault("NET2") ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries);
            var n1 = (kv.GetValueOrDefault("NET1") ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (n1.Length >= 2 && n2.Length >= 2 &&
                long.TryParse(n1[0], out var rx1) && long.TryParse(n1[1], out var tx1) &&
                long.TryParse(n2[0], out var rx2) && long.TryParse(n2[1], out var tx2))
            {
                double dtMs = double.TryParse(kv.GetValueOrDefault("NET_SL"), out var sl) && sl > 0 ? sl : 400.0;
                if (long.TryParse(kv.GetValueOrDefault("NET_T1"), out var t1) &&
                    long.TryParse(kv.GetValueOrDefault("NET_T2"), out var t2) && t2 > t1)
                {
                    dtMs = (t2 - t1) / 1_000_000.0;
                }
                if (dtMs > 10)
                {
                    netRxRate = Math.Max(0, (long)Math.Round((rx2 - rx1) * 1000.0 / dtMs));
                    netTxRate = Math.Max(0, (long)Math.Round((tx2 - tx1) * 1000.0 / dtMs));
                }
                netRxTotal = rx2;
                netTxTotal = tx2;
                netSource = "boot";
            }
            else if (n2.Length >= 2 && long.TryParse(n2[0], out var rxNow) && long.TryParse(n2[1], out var txNow))
            {
                netRxTotal = rxNow;
                netTxTotal = txNow;
                netSource = "boot";
                if (hasRecentNetBaseline && prev?.NetRxTotalBytes is long pRx && prev.NetTxTotalBytes is long pTx &&
                    DateTimeOffset.TryParse(prev.CheckedAt, out var pTime))
                {
                    var elapsedSec = (DateTimeOffset.UtcNow - pTime).TotalSeconds;
                    if (elapsedSec > 0.2 && rxNow >= pRx && txNow >= pTx)
                    {
                        netRxRate = (long)Math.Round((rxNow - pRx) / elapsedSec);
                        netTxRate = (long)Math.Round((txNow - pTx) / elapsedSec);
                    }
                }
            }

            var nowIso = DateTimeOffset.UtcNow.ToString("O");
            var snap = new ServerSnapshot(
                server.View.Id, server.View.Name, true, latencyMs, nowIso,
                lite ? (prev?.Hostname ?? kv.GetValueOrDefault("HOST")) : kv.GetValueOrDefault("HOST"),
                lite ? (prev?.OsName ?? kv.GetValueOrDefault("OS")) : kv.GetValueOrDefault("OS"),
                lite ? (prev?.Kernel ?? kv.GetValueOrDefault("KERNEL")) : kv.GetValueOrDefault("KERNEL"),
                kv.GetValueOrDefault("UPTIME"),
                cores, cpuPct, memTotal, memUsed, memPct, diskTotal, diskUsed, diskPct,
                kv.GetValueOrDefault("LOAD"),
                lite ? prev?.ListeningPortsCount : portsList.Length,
                lite ? prev?.ListeningPorts : (portsList.Length > 0 ? string.Join(", ", portsList.Take(20)) : ""),
                lite ? prev?.DockerRunning : dockerRun,
                lite ? prev?.DockerTotal : dockerTot,
                lite ? prev?.FailedServices : failedSvc,
                null, diskTotalMb, diskUsedMb, swapTotal, swapUsed, swapPct,
                diskMounts.Count > 0 ? diskMounts : null, netRxRate, netTxRate, netRxTotal, netTxTotal, netSource);

            _snapshots[server.View.Id] = snap;
            store.SaveSnapshot(snap);

            bool fireRecoveredOnline = false;
            bool fireResourceAlert = false;
            bool fireResourceRecovered = false;
            lock (_alertStateLock)
            {
                var alertState = _alertStates.GetOrAdd(server.View.Id, _ => new ServerAlertState());
                if (alertState.Online == false) fireRecoveredOnline = true;
                alertState.Online = true;

                var overHigh = (diskPct.HasValue && diskPct.Value >= 90) || (memPct.HasValue && memPct.Value >= 90);
                var belowRecover = (!diskPct.HasValue || diskPct.Value < 85) && (!memPct.HasValue || memPct.Value < 85);
                if (!alertState.ResourceAlertActive && overHigh)
                {
                    alertState.ResourceAlertActive = true;
                    fireResourceAlert = true;
                }
                else if (alertState.ResourceAlertActive && belowRecover)
                {
                    alertState.ResourceAlertActive = false;
                    fireResourceRecovered = true;
                }
            }
            if (fireRecoveredOnline)
                notifications.Fire("alert", $"服务器已恢复在线：{server.View.Name}", $"主机 {server.View.Host}:{server.View.Port} 已恢复连接（延迟 {latencyMs}ms）。");
            if (fireResourceAlert)
                notifications.Fire("resource", $"服务器资源告警：{server.View.Name}", $"内存：{memPct?.ToString("0.0") ?? "-"}%，磁盘：{diskPct?.ToString("0.0") ?? "-"}%");
            else if (fireResourceRecovered)
                notifications.Fire("resource", $"服务器资源告警已恢复：{server.View.Name}", $"内存：{memPct?.ToString("0.0") ?? "-"}%，磁盘：{diskPct?.ToString("0.0") ?? "-"}%");
            return snap;
        }
        catch (Exception e)
        {
            sw.Stop();
            var snap = new ServerSnapshot(
                server.View.Id, server.View.Name, false, sw.ElapsedMilliseconds, DateTimeOffset.UtcNow.ToString("O"),
                null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, Errors.Public(e));
            _snapshots[server.View.Id] = snap;
            store.SaveSnapshot(snap);

            bool fireOffline = false;
            lock (_alertStateLock)
            {
                var alertState = _alertStates.GetOrAdd(server.View.Id, _ => new ServerAlertState());
                if (alertState.Online != false)
                {
                    alertState.Online = false;
                    fireOffline = true;
                }
            }
            if (fireOffline)
                notifications.Fire("alert", $"服务器离线告警：{server.View.Name}", $"主机 {server.View.Host}:{server.View.Port} 连接失败：{Errors.Public(e)}");
            return snap;
        }
    }

    private static string BuildProbeScript(bool lite, bool singleNetSample)
    {
        var sb = new StringBuilder();
        sb.Append("""
            export LC_ALL=C
            if command -v timeout >/dev/null 2>&1 && timeout 1 true 2>/dev/null; then
              run_to() { timeout 4 "$@"; }
            else
              run_to() { "$@"; }
            fi
            echo "UPTIME=$(uptime -p 2>/dev/null || uptime 2>/dev/null | sed 's/.*up *//; s/, *[0-9]* user.*//')"
            echo "CORES=$(nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null || echo 1)"
            echo "LOAD=$(cat /proc/loadavg 2>/dev/null | awk '{print $1" "$2" "$3}' || uptime 2>/dev/null | awk -F'load average:' '{print $2}' | xargs)"
            echo "CPU=$(awk '/^cpu /{u=$2+$4; t=$2+$4+$5; if(t>0) printf "%.1f", (u*100)/t}' /proc/stat 2>/dev/null || echo '')"
            echo "MEM=$(free -m 2>/dev/null | awk '/^Mem:/{print $2" "$3}' || echo '')"
            SWAP_VAL=$(free -m 2>/dev/null | awk '/^Swap:/{print $2" "$3}')
            if [ -z "$SWAP_VAL" ] && [ -r /proc/meminfo ]; then
              SWAP_VAL=$(awk '/^SwapTotal:/{t=int($2/1024); has=1} /^SwapFree:/{f=int($2/1024)} END{if(has) print t" "(t>f ? t-f : 0)}' /proc/meminfo 2>/dev/null)
            fi
            echo "SWAP=$SWAP_VAL"
            DISK_LINE=$(run_to df -Pk / 2>/dev/null | awk 'NR==2{gsub(/%/,"",$5); print $2" "$3" "$5}')
            if [ -z "$DISK_LINE" ]; then
              DISK_LINE=$(run_to df -k / 2>/dev/null | awk 'NR>1 && NF>=5 {gsub(/%/,"",$(NF-1)); print $(NF-4)" "$(NF-3)" "$(NF-1); exit}')
            fi
            echo "DISK_KB=$DISK_LINE"
            (run_to df -PkT -l 2>/dev/null || run_to df -Pk -l 2>/dev/null || run_to df -Pk 2>/dev/null) | awk '
              NR>1 && NF>=6 {
                if (NF>=7) { fs=$1; type=$2; tot=$3; used=$4; avail=$5; mp=$7; for(i=8;i<=NF;i++) mp=mp" "$i }
                else { fs=$1; type=""; tot=$2; used=$3; avail=$4; mp=$6; for(i=7;i<=NF;i++) mp=mp" "$i }
                if (type ~ /^(tmpfs|devtmpfs|squashfs|overlay|proc|sysfs|cgroup|cgroup2|devpts|mqueue|hugetlbfs|autofs|fusectl|securityfs|pstore|efivarfs|debugfs|tracefs|ramfs|rpc_pipefs|nsfs|nfs|nfs4|cifs|smb3|smbfs|ceph|glusterfs|fuse\.sshfs)$/) next
                if (fs ~ /^(tmpfs|devtmpfs|udev|none|overlay)$/) next
                if (mp ~ /^\/(dev|proc|sys|run|snap)(\/|$)/ || mp ~ /\/(docker|containerd)\/(overlay2|aufs|containers|image|volumes)\// || mp == "/boot/efi") next
                if (tot+0 <= 0) next
                print "DISK_MOUNT=" mp "\t" fs "\t" tot "\t" used "\t" avail
              }'
            net_sum() {
              awk -F':' 'NR>2 && NF==2 {
                iface=$1; gsub(/^[ \t]+|[ \t]+$/,"",iface);
                if (iface=="" || iface=="lo" || iface ~ /^(veth|docker|br-|virbr|cni|flannel|cali|kube)/) next;
                val=$2; sub(/^[ \t]+/,"",val);
                n=split(val, f, /[ \t]+/);
                if (n>=9) { rx += f[1]; tx += f[9] }
              } END { printf "%.0f %.0f", rx, tx }' /proc/net/dev 2>/dev/null
            }
            """);
        if (singleNetSample)
        {
            sb.Append("""

                if [ -r /proc/net/dev ]; then
                  echo "NET2=$(net_sum)"
                fi
                """);
        }
        else
        {
            sb.Append("""

                if [ -r /proc/net/dev ]; then
                  T1=$(date +%s%N 2>/dev/null || echo "")
                  N1=$(net_sum)
                  if sleep 0.4 2>/dev/null; then SL=400; else sleep 1; SL=1000; fi
                  T2=$(date +%s%N 2>/dev/null || echo "")
                  N2=$(net_sum)
                  echo "NET1=$N1"
                  echo "NET2=$N2"
                  echo "NET_T1=$T1"
                  echo "NET_T2=$T2"
                  echo "NET_SL=$SL"
                fi
                """);
        }
        if (!lite)
        {
            sb.Append("""

                echo "HOST=$(hostname 2>/dev/null || echo unknown)"
                echo "OS=$(. /etc/os-release 2>/dev/null && printf '%s' "${PRETTY_NAME:-$NAME}" || uname -s)"
                echo "KERNEL=$(uname -r 2>/dev/null)"
                PORTS=$(run_to ss -tlnH 2>/dev/null | awk '{print $4}' | sed 's/.*://' | sort -nu | tr '\n' ',' | sed 's/,$//' || true)
                echo "PORTS=$PORTS"
                if command -v docker >/dev/null 2>&1; then
                  DR=$(run_to docker ps -q 2>/dev/null | wc -l | tr -d ' ')
                  DT=$(run_to docker ps -aq 2>/dev/null | wc -l | tr -d ' ')
                  echo "DOCKER=$DR/$DT"
                fi
                if command -v systemctl >/dev/null 2>&1; then
                  FS=$(run_to systemctl --failed --no-legend 2>/dev/null | wc -l | tr -d ' ')
                  echo "FAILED_SVC=$FS"
                fi
                """);
        }
        return sb.ToString();
    }

    public async Task<List<ServerSnapshot>> RefreshAllSnapshots(string actor, CancellationToken ct = default)
    {
        var servers = store.List().Where(s => !s.Disabled && !s.TierLocked && !s.IsCanary).ToList();
        using var sem = new SemaphoreSlim(6);
        var tasks = servers.Select(async s =>
        {
            await sem.WaitAsync(ct);
            var prevBatch = ServerStore.BatchDecryptScope.Value;
            ServerStore.BatchDecryptScope.Value = true;
            try { return await GetSnapshot(s.Id, actor, ct); }
            finally { ServerStore.BatchDecryptScope.Value = prevBatch; sem.Release(); }
        });
        return (await Task.WhenAll(tasks)).OrderBy(s => s.ServerName, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static Task<long?> MeasureTcpRttAsync(string host, int port, CancellationToken ct) =>
        Task.Factory.StartNew(() =>
        {
            try
            {
                IPAddress addr;
                if (!IPAddress.TryParse(host, out addr!))
                {
                    var addrs = Dns.GetHostAddresses(host);
                    if (addrs.Length == 0) return (long?)null;
                    addr = addrs.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? addrs[0];
                }
                using var socket = new Socket(addr.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                socket.Blocking = false;
                var sw = Stopwatch.StartNew();
                try
                {
                    socket.Connect(new IPEndPoint(addr, port));
                }
                catch (SocketException ex) when (ex.SocketErrorCode == SocketError.WouldBlock || ex.SocketErrorCode == SocketError.InProgress)
                {
                    if (!socket.Poll(3_000_000, SelectMode.SelectWrite)) return null;
                }
                sw.Stop();
                if (socket.GetSocketOption(SocketOptionLevel.Socket, SocketOptionName.Error) is int err && err != 0)
                    return null;
                return Math.Max(1, (long)Math.Round(sw.Elapsed.TotalMilliseconds));
            }
            catch
            {
                return null;
            }
        }, ct, TaskCreationOptions.LongRunning, TaskScheduler.Default);

    private void UpdateAlertStateOnOnline(ServerView view, long latencyMs, double? memPct, double? diskPct)
    {
        bool fireRecoveredOnline = false, fireResourceAlert = false, fireResourceRecovered = false;
        lock (_alertStateLock)
        {
            var alertState = _alertStates.GetOrAdd(view.Id, _ => new ServerAlertState());
            if (alertState.Online == false) fireRecoveredOnline = true;
            alertState.Online = true;
            var overHigh = (diskPct.HasValue && diskPct.Value >= 90) || (memPct.HasValue && memPct.Value >= 90);
            var belowRecover = (!diskPct.HasValue || diskPct.Value < 85) && (!memPct.HasValue || memPct.Value < 85);
            if (!alertState.ResourceAlertActive && overHigh) { alertState.ResourceAlertActive = true; fireResourceAlert = true; }
            else if (alertState.ResourceAlertActive && belowRecover) { alertState.ResourceAlertActive = false; fireResourceRecovered = true; }
        }
        if (fireRecoveredOnline)
            notifications.Fire("alert", $"服务器已恢复在线：{view.Name}", $"主机 {view.Host}:{view.Port} 已恢复连接（延迟 {latencyMs}ms）。");
        if (fireResourceAlert)
            notifications.Fire("resource", $"服务器资源告警：{view.Name}", $"内存：{memPct?.ToString("0.0") ?? "-"}%，磁盘：{diskPct?.ToString("0.0") ?? "-"}%");
        else if (fireResourceRecovered)
            notifications.Fire("resource", $"服务器资源告警已恢复：{view.Name}", $"内存：{memPct?.ToString("0.0") ?? "-"}%，磁盘：{diskPct?.ToString("0.0") ?? "-"}%");
    }

    private void UpdateAlertStateOnOffline(ServerView view, string error)
    {
        bool fireOffline = false;
        lock (_alertStateLock)
        {
            var alertState = _alertStates.GetOrAdd(view.Id, _ => new ServerAlertState());
            if (alertState.Online != false) { alertState.Online = false; fireOffline = true; }
        }
        if (fireOffline)
            notifications.Fire("alert", $"服务器离线告警：{view.Name}", $"主机 {view.Host}:{view.Port} 连接失败：{error}");
    }

    // --- Batch Execute ---
    public async Task<BatchExecuteResult> BatchExecute(List<ServerView> targets, string command, int timeoutSeconds, string actor, CancellationToken ct, bool confirmDangerous = false, string? shell = null)
    {
        if (string.IsNullOrWhiteSpace(command) || command.Length > 32768) throw new ArgumentException("命令为空或过长。");
        if (timeoutSeconds is < 1 or > 1800) throw new ArgumentException("超时应在 1–1800 秒之间。");
        targets = targets.Where(s => !s.Disabled).ToList();
        if (targets.Count == 0) throw new ArgumentException("未匹配到启用的目标服务器（已禁用的服务器不会执行）。");

        var targetLabel = targets.Count == 1 ? targets[0].Name : $"批量({targets.Count}台)";
        if (targets.Any(t => t.OsType != "windows"))
            await EnsureCommandAllowedAsync(targetLabel, command, actor, confirmDangerous, "linux", ct);
        if (targets.Any(t => t.OsType == "windows"))
            await EnsureCommandAllowedAsync(targetLabel, command, actor, confirmDangerous, "windows", ct);

        using var sem = new SemaphoreSlim(6);
        var tasks = targets.Select(async srv =>
        {
            await sem.WaitAsync(ct);
            var sw = Stopwatch.StartNew();
            try
            {
                CommandResult r;
                if (srv.Transport == "agent")
                {
                    var stored = store.Get(srv.Id);
                    r = await agent.ExecuteAsync(stored, command, timeoutSeconds, actor, ct, confirmDangerous: true, shell: shell);
                }
                else
                {
                    r = await ExecuteLoggedUnchecked(srv.Id, command, timeoutSeconds, actor, ct);
                }
                sw.Stop();
                return new BatchItemResult(srv.Id, srv.Name, r.ExitCode == 0, r.ExitCode, r.ExitSignal, r.Stdout, r.Stderr, r.OutputTruncated, sw.ElapsedMilliseconds, null);
            }
            catch (Exception e)
            {
                sw.Stop();
                return new BatchItemResult(srv.Id, srv.Name, false, null, null, "", "", false, sw.ElapsedMilliseconds, Errors.Public(e));
            }
            finally { sem.Release(); }
        });
        var results = (await Task.WhenAll(tasks)).ToList();
        var succeeded = results.Count(r => r.Success);
        return new BatchExecuteResult(command, results.Count, succeeded, results.Count - succeeded, results);
    }

    private void VerifyEphemeralCertLogin(StoredServer server, byte[] privBytes, byte[] certBytes)
    {
        var privCopy = privBytes.ToArray();
        var certCopy = certBytes.ToArray();
        var tunnel = BuildJumpTunnel(server);
        SshClient? client = null;
        try
        {
            using var privMs = new MemoryStream(privCopy, writable: false);
            using var certMs = new MemoryStream(certCopy, writable: false);
            var pkf = new PrivateKeyFile(privMs, null, certMs);
            var method = new PrivateKeyAuthenticationMethod(server.View.Username, pkf);
            var targetHost = tunnel?.BoundHost ?? server.View.Host;
            var targetPort = tunnel?.BoundPort ?? server.View.Port;
            var proxyUrl = tunnel is not null ? null : (server.Credential.ProxyUrl ?? (string.IsNullOrWhiteSpace(server.View.Proxy) ? null : server.View.Proxy));

            Renci.SshNet.ConnectionInfo conn;
            if (string.IsNullOrWhiteSpace(proxyUrl))
                conn = new Renci.SshNet.ConnectionInfo(targetHost, targetPort, server.View.Username, method);
            else
            {
                ServerStore.ValidateProxy(proxyUrl);
                var uri = new Uri(proxyUrl);
                var ptype = uri.Scheme switch { "socks4" => ProxyTypes.Socks4, "socks5" => ProxyTypes.Socks5, _ => ProxyTypes.Http };
                var pUser = string.IsNullOrEmpty(uri.UserInfo) ? "" : Uri.UnescapeDataString(uri.UserInfo.Split(':', 2)[0]);
                var pPass = uri.UserInfo.Contains(':') ? Uri.UnescapeDataString(uri.UserInfo.Split(':', 2)[1]) : "";
                conn = new Renci.SshNet.ConnectionInfo(targetHost, targetPort, server.View.Username, ptype, uri.Host, uri.Port, pUser, pPass, method);
            }
            conn.Timeout = TimeSpan.FromSeconds(12);
            client = new SshClient(conn);
            Pin(client, server.View);
            client.Connect();
            using var cmd = client.CreateCommand("id -un");
            cmd.CommandTimeout = TimeSpan.FromSeconds(10);
            var outUser = (cmd.Execute() ?? "").Trim();
            if (cmd.ExitStatus != 0 || string.IsNullOrEmpty(outUser))
                throw new InvalidOperationException($"SSH CA 证书登录成功但测试命令异常 (exit={cmd.ExitStatus})。");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privCopy);
            CryptographicOperations.ZeroMemory(certCopy);
            try { client?.Dispose(); } catch { }
            try { tunnel?.Dispose(); } catch { }
        }
    }

    public async Task<EnableSshCaServerResult> EnableZeroGateSshCaAsync(string serverId, bool clearOldHistory, string actor, CancellationToken ct)
    {
        var server = store.Get(serverId);
        if (server.View.Transport != "ssh")
            throw new NotSupportedException("ZeroGate SSH CA 短期证书仅适用于 Linux SSH 服务器；Windows Agent 已默认使用单机独立随机密钥 + TLS 指纹钉扎。");
        if (server.View.Disabled || server.View.IsCanary)
            throw new InvalidOperationException("已禁用或诱饵主机不支持切换 SSH CA 短期证书。");

        var caStatus = await zgSecurity.GetSshCaStatusAsync(ct);
        if (!caStatus.ZeroGateConfigured)
            throw new InvalidOperationException(caStatus.Error ?? "请先配置并启用 ZeroGate 外置认证中心。");
        if (!caStatus.AppEnabled || string.IsNullOrWhiteSpace(caStatus.PublicKey))
            throw new InvalidOperationException("请先在 ZeroGate 控制台「KMS 与 SSH 证书 → OpenSSH 短期证书 CA」中为本应用开启 SSH CA 签发权限。");

        // 1. Install ZeroGate CA public key on remote host safely with sshd -t verification & automatic rollback!
        var pubB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(caStatus.PublicKey.Trim() + "\n"));
        var installScript =
            "set -eu\n" +
            "if ! command -v sshd >/dev/null 2>&1 || [ ! -f /etc/ssh/sshd_config ]; then echo '目标主机未检测到 OpenSSH (sshd) 或 /etc/ssh/sshd_config，不支持 SSH CA 短期证书（如 Dropbear/路由器请保留静态密钥）' >&2; exit 2; fi\n" +
            "SUDO=''\n" +
            "if [ \"$(id -u)\" -ne 0 ]; then\n" +
            "  if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then SUDO='sudo -n'\n" +
            "  elif command -v doas >/dev/null 2>&1 && doas -n true 2>/dev/null; then SUDO='doas -n'\n" +
            "  else echo '非 root 用户且未配置免密 sudo/doas，无法自动写入 /etc/ssh/zerogate_user_ca.pub（请用 root 手动下发 CA 公钥后在编辑页切换，或保留一机一密）' >&2; exit 2; fi\n" +
            "fi\n" +
            $"CA_B64='{pubB64}'\n" +
            "$SUDO mkdir -p /etc/ssh\n" +
            "printf '%s' \"$CA_B64\" | base64 -d | $SUDO tee /etc/ssh/zerogate_user_ca.pub >/dev/null\n" +
            "$SUDO chmod 644 /etc/ssh/zerogate_user_ca.pub\n" +
            "CONF_D_MODE=0\n" +
            "if [ -d /etc/ssh/sshd_config.d ] && grep -Eq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\\.d/' /etc/ssh/sshd_config 2>/dev/null; then CONF_D_MODE=1; fi\n" +
            "if [ \"$CONF_D_MODE\" -eq 1 ]; then\n" +
            "  printf 'TrustedUserCAKeys /etc/ssh/zerogate_user_ca.pub\\n' | $SUDO tee /etc/ssh/sshd_config.d/99-zerogate-ca.conf >/dev/null\n" +
            "  $SUDO chmod 644 /etc/ssh/sshd_config.d/99-zerogate-ca.conf\n" +
            "  if ! $SUDO sshd -t; then $SUDO rm -f /etc/ssh/sshd_config.d/99-zerogate-ca.conf; echo 'sshd -t 校验失败，已自动回滚' >&2; exit 3; fi\n" +
            "else\n" +
            "  $SUDO cp -p /etc/ssh/sshd_config /etc/ssh/sshd_config.zg.bak\n" +
            "  if ! grep -Eq '^[[:space:]]*TrustedUserCAKeys[[:space:]]+/etc/ssh/zerogate_user_ca\\.pub' /etc/ssh/sshd_config; then\n" +
            "    if grep -Eq '^[[:space:]]*Match[[:space:]]+' /etc/ssh/sshd_config; then\n" +
            "      awk 'BEGIN{done=0} !done && /^[[:space:]]*Match[[:space:]]+/{print \"# ZeroGate Ephemeral SSH CA\\nTrustedUserCAKeys /etc/ssh/zerogate_user_ca.pub\\n\"; done=1} {print}' /etc/ssh/sshd_config | $SUDO tee /etc/ssh/sshd_config.zg.new >/dev/null\n" +
            "      $SUDO chmod --reference=/etc/ssh/sshd_config /etc/ssh/sshd_config.zg.new 2>/dev/null || $SUDO chmod 644 /etc/ssh/sshd_config.zg.new\n" +
            "      $SUDO mv -f /etc/ssh/sshd_config.zg.new /etc/ssh/sshd_config\n" +
            "    else\n" +
            "      printf '\\n# ZeroGate Ephemeral SSH CA\\nTrustedUserCAKeys /etc/ssh/zerogate_user_ca.pub\\n' | $SUDO tee -a /etc/ssh/sshd_config >/dev/null\n" +
            "    fi\n" +
            "  fi\n" +
            "  if ! $SUDO sshd -t; then $SUDO mv -f /etc/ssh/sshd_config.zg.bak /etc/ssh/sshd_config; echo 'sshd -t 校验失败，已自动回滚 sshd_config' >&2; exit 3; fi\n" +
            "  $SUDO rm -f /etc/ssh/sshd_config.zg.bak\n" +
            "fi\n" +
            "if command -v systemctl >/dev/null 2>&1; then ($SUDO systemctl reload sshd 2>/dev/null || $SUDO systemctl reload ssh 2>/dev/null || $SUDO systemctl restart sshd 2>/dev/null || $SUDO systemctl restart ssh 2>/dev/null || true)\n" +
            "elif command -v rc-service >/dev/null 2>&1; then ($SUDO rc-service sshd reload 2>/dev/null || $SUDO rc-service sshd restart 2>/dev/null || true)\n" +
            "else ($SUDO service ssh reload 2>/dev/null || $SUDO service sshd reload 2>/dev/null || $SUDO kill -HUP $(cat /var/run/sshd.pid 2>/dev/null || echo 0) 2>/dev/null || true); fi\n" +
            "echo 'ZG_CA_OK'\n";

        var res = await ExecuteLoggedUnchecked(server.View.Id, installScript, 30, actor, ct);
        if (res.ExitCode != 0 || !res.Stdout.Contains("ZG_CA_OK", StringComparison.Ordinal))
        {
            var errMsg = string.IsNullOrWhiteSpace(res.Stderr) ? res.Stdout.Trim() : res.Stderr.Trim();
            throw new InvalidOperationException($"下发 ZeroGate SSH CA 信任配置失败：{(string.IsNullOrWhiteSpace(errMsg) ? $"exit={res.ExitCode}" : errMsg)}");
        }

        // 2. Mint a fresh in-memory ephemeral certificate & verify REAL SSH login BEFORE touching serverpilot.db!
        var minted = await zgSecurity.MintFreshEphemeralSshCertAsync(server.View.Username, server.View.Host, server.View.Name, actor, ttlSeconds: 600, ct);
        try
        {
            await Task.Run(() => VerifyEphemeralCertLogin(server, minted.PrivateKeyPemBytes, minted.CertificateBytes), ct);
        }
        finally
        {
            minted.Wipe();
        }

        // 3. Real SSH CA certificate login succeeded! Switch server to sshCert (zero static private key in DB!).
        store.ApplySshCertAuth(server.View.Id, caStatus.Fingerprint ?? "", clearOldHistory, actor);
        InvalidateServerPool(server.View.Id);
        return new EnableSshCaServerResult(
            true,
            server.View.Id,
            server.View.Name,
            caStatus.Fingerprint ?? "",
            minted.ValidBefore.ToString("O"),
            $"已下发 CA 公钥并实测短期证书登录通过！{server.View.Name} 现已切换为零静态私钥模式（原 authorized_keys 应急公钥未删除，绝不失联）。");
    }

    private void VerifyInlineKeyLogin(StoredServer server, string privateKeyPem, string? passphrase)
    {
        if (string.IsNullOrWhiteSpace(privateKeyPem))
            throw new InvalidOperationException("私钥内容为空。");

        var verifyView = server.View with
        {
            AuthType = "privateKey",
            UseServiceKey = false,
            TryKeyboard = false
        };
        var verifyServer = new StoredServer(
            verifyView,
            new Credential(null, privateKeyPem, passphrase, server.Credential.ProxyUrl));

        var tunnel = BuildJumpTunnel(server);
        SshClient? client = null;
        try
        {
            var conn = Connection(verifyServer, options, tunnel?.BoundHost, tunnel?.BoundPort);
            conn.Timeout = TimeSpan.FromSeconds(12);
            client = new SshClient(conn);
            Pin(client, server.View);
            client.Connect();
            using var cmd = client.CreateCommand(":");
            cmd.CommandTimeout = TimeSpan.FromSeconds(10);
            cmd.Execute();
            if (cmd.ExitStatus != 0)
                throw new InvalidOperationException($"新私钥登录成功但测试命令退出码异常 ({cmd.ExitStatus})。");
        }
        finally
        {
            try { client?.Dispose(); } catch { }
            try { tunnel?.Dispose(); } catch { }
        }
    }

    private void VerifySharedKeyLogin(StoredServer server, string keyId)
    {
        var keyCred = store.GetSharedKeyCredential(keyId);
        VerifyInlineKeyLogin(server, keyCred.PrivateKey ?? "", keyCred.Passphrase);
    }

    private static string BuildAuthorizedKeysLine(string rawPublicKey, string? restrictFromIp, bool disableForwarding)
    {
        var cleanPub = rawPublicKey.Trim();
        var opts = new List<string>();
        if (!string.IsNullOrWhiteSpace(restrictFromIp))
        {
            var ip = restrictFromIp.Trim();
            if (ip.Length > 200 || !Regex.IsMatch(ip, @"^[0-9a-fA-F.:/,*]+$"))
                throw new ArgumentException("来源 IP 限制格式无效（仅支持 IPv4/IPv6、CIDR、通配符与英文逗号分隔）。");
            opts.Add($"from=\"{ip}\"");
        }
        if (disableForwarding)
        {
            opts.Add("no-port-forwarding");
            opts.Add("no-X11-forwarding");
            opts.Add("no-agent-forwarding");
        }
        return opts.Count > 0 ? $"{string.Join(',', opts)} {cleanPub}" : cleanPub;
    }

    private static string BuildRollbackAuthKeyScript(string matchToken)
    {
        var tokB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(matchToken));
        return $$"""
            set -e
            auth="$HOME/.ssh/authorized_keys"
            [ -f "$auth" ] || exit 0
            tok=$(printf '%s' '{{tokB64}}' | base64 -d)
            [ -n "$tok" ] || exit 0
            tmp=$(mktemp)
            grep -Fv "$tok" "$auth" > "$tmp" || true
            chmod 600 "$tmp"
            mv "$tmp" "$auth"
            command -v restorecon >/dev/null 2>&1 && restorecon -F "$auth" 2>/dev/null || true
            """;
    }

    // --- Deploy Public Key to Remote ~/.ssh/authorized_keys ---
    public async Task<DeployKeyResult> DeploySharedKey(string keyId, List<string>? serverIds, bool bindAfterDeploy, string actor, CancellationToken ct, string? restrictFromIp = null, bool disableForwarding = false)
    {
        var key = store.GetSharedKeySummary(keyId);
        if (string.IsNullOrWhiteSpace(key.PublicKey))
            throw new InvalidOperationException("该密钥缺少可用公钥。");
        var idSet = (serverIds ?? []).Where(x => !string.IsNullOrWhiteSpace(x)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (idSet.Count == 0) throw new ArgumentException("请至少选择一台目标服务器。");
        var targets = store.List().Where(s => s.Transport == "ssh" && !s.Disabled && !s.TierLocked && (idSet.Contains(s.Id) || idSet.Contains(s.Name))).ToList();
        if (targets.Count == 0) throw new ArgumentException("未找到启用且已解锁的 SSH 目标服务器（Windows Agent 与已禁用/锁定主机不会下发 SSH 公钥）。");

        var parts = key.PublicKey.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var matchToken = parts.Length >= 2 ? parts[0] + " " + parts[1] : key.PublicKey;
        var lineToWrite = BuildAuthorizedKeysLine(key.PublicKey, restrictFromIp, disableForwarding);
        var pubB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(lineToWrite));
        var tokB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(matchToken));
        var script = $$"""
            set -e
            mkdir -p "$HOME/.ssh"
            chmod 700 "$HOME/.ssh"
            auth="$HOME/.ssh/authorized_keys"
            touch "$auth"
            chmod 600 "$auth"
            pub=$(printf '%s' '{{pubB64}}' | base64 -d)
            tok=$(printf '%s' '{{tokB64}}' | base64 -d)
            [ -n "$pub" ] && [ -n "$tok" ] || { echo '__SP_DECODE_FAILED__'; exit 1; }
            if grep -Fq "$tok" "$auth" 2>/dev/null; then
              status='__SP_EXISTS__'
            else
              if [ -s "$auth" ] && [ -n "$(tail -c 1 "$auth" 2>/dev/null)" ]; then printf '\n' >> "$auth"; fi
              printf '%s\n' "$pub" >> "$auth"
              status='__SP_ADDED__'
            fi
            command -v restorecon >/dev/null 2>&1 && restorecon -F "$HOME/.ssh" "$auth" 2>/dev/null || true
            if ! grep -Fq "$tok" "$auth" 2>/dev/null; then
              echo '__SP_WRITE_FAILED__'
              exit 1
            fi
            echo "$status"
            """;

        using var sem = new SemaphoreSlim(6);
        var tasks = targets.Select(async srv =>
        {
            await sem.WaitAsync(ct);
            var stage = "write";
            var already = false;
            var verified = false;
            var bound = false;
            try
            {
                var gate = _authKeyLocks.GetOrAdd(srv.Id, _ => new SemaphoreSlim(1, 1));
                await gate.WaitAsync(ct);
                CommandResult r;
                try
                {
                    r = await Logged(srv.Id, actor, "key.deploy", s => ExecuteCoreAsync(s, script, 30, ct), $"下发公钥：{key.Name} ({key.Algorithm} · {key.Fingerprint}){(string.IsNullOrWhiteSpace(restrictFromIp) ? "" : $" · from={restrictFromIp.Trim()}")}{(disableForwarding ? " · 禁转发" : "")}", x => x.ExitCode, alwaysRecordDetail: true);
                }
                finally { gate.Release(); }
                if (r.ExitCode != 0 || r.Stdout.Contains("__SP_WRITE_FAILED__", StringComparison.Ordinal) || r.Stdout.Contains("__SP_DECODE_FAILED__", StringComparison.Ordinal))
                    return new DeployKeyItemResult(srv.Id, srv.Name, false, false, false, string.IsNullOrWhiteSpace(r.Stderr) ? $"写入失败（退出码 {r.ExitCode}）" : r.Stderr.Trim(), Verified: false);
                already = r.Stdout.Contains("__SP_EXISTS__", StringComparison.Ordinal);

                // Always verify real SSH login using ONLY the newly deployed private key before reporting success or binding.
                stage = "verify";
                var stored = store.Get(srv.Id);
                var sw = Stopwatch.StartNew();
                try
                {
                    await Task.Run(() => VerifySharedKeyLogin(stored, key.Id), ct);
                    verified = true;
                    sw.Stop();
                    try { store.Audit(actor, srv.Name, "key.deploy_verify", "success", $"新私钥实测登录通过：{key.Name} ({key.Algorithm} · {key.Fingerprint}) · 耗时 {sw.ElapsedMilliseconds}ms", durationMs: sw.ElapsedMilliseconds, alwaysRecordDetail: true); }
                    catch (Exception aex) { logger.LogWarning(aex, "Failed to write key.deploy_verify audit log for {Server}", srv.Name); }
                }
                catch (Exception vex)
                {
                    sw.Stop();
                    // Anti-lockout rollback: remove the newly appended line if we just added it
                    if (!already)
                    {
                        try
                        {
                            await gate.WaitAsync(ct);
                            try { await ExecuteCoreAsync(stored, BuildRollbackAuthKeyScript(matchToken), 15, ct); }
                            finally { gate.Release(); }
                        }
                        catch { }
                    }
                    var reason = Errors.Public(vex);
                    logger.LogWarning("Key deploy verification failed for {Server}; error type {ErrorType} ({Code})", srv.Name, vex.GetType().Name, vex is System.Net.Sockets.SocketException se ? se.SocketErrorCode.ToString() : vex.HResult.ToString("X8"));
                    try { store.Audit(actor, srv.Name, "key.deploy_verify", "failed", $"新私钥实测登录失败：{key.Name} ({key.Algorithm} · {key.Fingerprint}) · 原因：{reason} · 已自动回滚写入并保留原凭证", durationMs: sw.ElapsedMilliseconds, alwaysRecordDetail: true); }
                    catch { }
                    return new DeployKeyItemResult(
                        srv.Id,
                        srv.Name,
                        false,
                        already,
                        false,
                        $"新私钥实测 SSH 登录失败（{reason}）。为防止失联，已自动回滚本次写入并保留原认证方式。请检查远端 sshd_config 的 PubkeyAuthentication、AuthorizedKeysFile、来源 IP 限制或 SELinux。",
                        Verified: false);
                }

                if (bindAfterDeploy)
                {
                    if (stored.View.SecurityTier != "standard")
                    {
                        var msgTier = (already ? "公钥已存在" : "公钥已写入 ~/.ssh/authorized_keys") + "，并已用新私钥实测登录通过（生产/核心域主机不会绑定日常域共享密钥，请改用「一键转为一机一密」）";
                        return new DeployKeyItemResult(srv.Id, srv.Name, true, already, false, msgTier, Verified: true);
                    }
                    stage = "bind";
                    store.BindServerToSharedKey(srv.Id, key.Id);
                    bound = true;
                }
                var msg = (already ? "公钥已存在" : "公钥已写入 ~/.ssh/authorized_keys") + "，并已用新私钥实测登录通过";
                if (bound) msg += "，已自动绑定此密钥（原凭证已归档可回滚）";
                return new DeployKeyItemResult(srv.Id, srv.Name, true, already, bound, msg, Verified: true);
            }
            catch (Exception e)
            {
                var errCode = e is System.Net.Sockets.SocketException se ? se.SocketErrorCode.ToString() : e.HResult.ToString("X8");
                logger.LogWarning(e, "Key deploy failed for {Server} at stage {Stage} (already={Already}, verified={Verified}, bound={Bound}); error type {ErrorType} ({Code})",
                    srv.Name, stage, already, verified, bound, e.GetType().Name, errCode);
                var pubErr = Errors.Public(e);
                var detailMsg = stage == "bind" && verified
                    ? $"公钥已写入且新私钥实测 SSH 登录已通过，但自动绑定服务器记录失败（{pubErr}）。请刷新列表核对当前绑定状态，或前往服务器编辑页手动绑定。"
                    : (stage == "verify"
                        ? $"公钥已写入，但实测验证前置步骤异常（{pubErr}）。"
                        : pubErr);
                return new DeployKeyItemResult(srv.Id, srv.Name, false, already, bound, detailMsg, Verified: verified);
            }
            finally { sem.Release(); }
        });
        var items = (await Task.WhenAll(tasks)).ToList();
        var ok = items.Count(x => x.Success);
        return new DeployKeyResult(key.Id, key.Name, items.Count, ok, items.Count - ok, items);
    }

    // --- Anti-Lockout Per-Server Unique Key Rotation ---
    public async Task<RotateUniqueKeyResult> RotateServerToUniqueKeyAsync(string serverId, RotateUniqueKeyInput input, string actor, CancellationToken ct)
    {
        var server = store.Get(serverId);
        if (server.View.Transport != "ssh")
            throw new NotSupportedException("SSH 一机一密轮换仅适用于 Linux SSH 服务器；Windows Agent 可在目标机使用 --rotate-token 轮换随机密钥。");
        GuardServerAccess(server, actor);
        if (server.View.Disabled)
            throw new InvalidOperationException("已禁用的服务器无法执行密钥轮换。");

        string? passphrase = null;
        if (input.AutoGeneratePassphrase)
        {
            const string chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+";
            var rnd = RandomNumberGenerator.GetBytes(24);
            var buf = new char[24];
            for (var i = 0; i < 24; i++) buf[i] = chars[rnd[i] % chars.Length];
            passphrase = new string(buf);
            CryptographicOperations.ZeroMemory(rnd);
        }
        else if (!string.IsNullOrEmpty(input.Passphrase))
        {
            if (input.Passphrase.Length is < 4 or > 1024)
                throw new ArgumentException("私钥保护口令长度应在 4–1024 个字符之间（留空或开启自动生成）。");
            passphrase = input.Passphrase;
        }

        // Capture old public key match token (if any) before mutating DB so we can optionally remove it AFTER new login passes
        string? oldMatchToken = null;
        if (input.RemovePreviousKey && server.View.AuthType == "privateKey" && !string.IsNullOrWhiteSpace(server.Credential.PrivateKey))
        {
            try
            {
                var oldMeta = ServerStore.InspectPrivateKey(server.Credential.PrivateKey, server.Credential.Passphrase, "old");
                var oparts = oldMeta.PublicKey.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (oparts.Length >= 2) oldMatchToken = oparts[0] + " " + oparts[1];
            }
            catch { oldMatchToken = null; }
        }

        var comment = $"sp-unique-{server.View.Id[..Math.Min(8, server.View.Id.Length)]}-{DateTimeOffset.UtcNow:yyyyMMddHHmmss}";
        var newPem = ServerStore.GeneratePrivateKeyPem("ed25519", comment, passphrase);
        var newMeta = ServerStore.InspectPrivateKey(newPem, passphrase, comment);
        var parts = newMeta.PublicKey.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var newMatchToken = parts.Length >= 2 ? parts[0] + " " + parts[1] : newMeta.PublicKey;
        var restrictedFromIp = !string.IsNullOrWhiteSpace(input.RestrictFromIp);
        var lineToWrite = BuildAuthorizedKeysLine(newMeta.PublicKey, input.RestrictFromIp, input.DisableForwarding);

        var pubB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(lineToWrite));
        var tokB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(newMatchToken));
        var addScript = $$"""
            set -e
            mkdir -p "$HOME/.ssh"
            chmod 700 "$HOME/.ssh"
            auth="$HOME/.ssh/authorized_keys"
            touch "$auth"
            chmod 600 "$auth"
            pub=$(printf '%s' '{{pubB64}}' | base64 -d)
            tok=$(printf '%s' '{{tokB64}}' | base64 -d)
            [ -n "$pub" ] && [ -n "$tok" ] || exit 1
            if ! grep -Fq "$tok" "$auth" 2>/dev/null; then
              if [ -s "$auth" ] && [ -n "$(tail -c 1 "$auth" 2>/dev/null)" ]; then printf '\n' >> "$auth"; fi
              printf '%s\n' "$pub" >> "$auth"
            fi
            command -v restorecon >/dev/null 2>&1 && restorecon -F "$HOME/.ssh" "$auth" 2>/dev/null || true
            grep -Fq "$tok" "$auth" 2>/dev/null || exit 1
            echo '__SP_ADDED__'
            """;

        var gate = _authKeyLocks.GetOrAdd(server.View.Id, _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(ct);
        try
        {
            var writeRes = await ExecuteCoreAsync(server, addScript, 30, ct);
            if (writeRes.ExitCode != 0 || !writeRes.Stdout.Contains("__SP_ADDED__", StringComparison.Ordinal))
                throw new InvalidOperationException($"写入新独立公钥失败：{writeRes.Stderr.Trim()}");

            // Phase 2: MUST pass fresh SSH login with ONLY the new unique key!
            try
            {
                await Task.Run(() => VerifyInlineKeyLogin(server, newPem, passphrase), ct);
            }
            catch (Exception vex)
            {
                // Phase 3: Roll back appended line immediately — zero lockout!
                try { await ExecuteCoreAsync(server, BuildRollbackAuthKeyScript(newMatchToken), 15, ct); } catch { }
                var reason = Errors.Public(vex);
                store.Audit(actor, server.View.Name, "server.rotate_unique_key", "failed", $"一机一密实测登录失败（{reason}），已自动回滚 authorized_keys 并保留原凭证", alwaysRecordDetail: true);
                throw new InvalidOperationException($"新独立私钥实测 SSH 登录失败（{reason}）。为防止服务器失联，已自动撤销远端新增公钥并保留原登录方式。");
            }

            // Phase 4: Optionally remove ONLY the exact previous public key token (after new key already verified!)
            var removedOld = false;
            if (!string.IsNullOrEmpty(oldMatchToken) && !string.Equals(oldMatchToken, newMatchToken, StringComparison.Ordinal))
            {
                try
                {
                    var remRes = await ExecuteCoreAsync(server, BuildRollbackAuthKeyScript(oldMatchToken), 15, ct);
                    removedOld = remRes.ExitCode == 0;
                }
                catch { removedOld = false; }
            }

            // Phase 5: Persist new inline unique key encrypted under the server's SecurityTier DEK
            store.ApplyUniqueKeyRotation(server.View.Id, newPem, passphrase, newMeta.Fingerprint, restrictedFromIp, removedOld, actor);

            var msg = $"已安全切换为一机一密（{newMeta.Fingerprint}），并通过全新 SSH 实测登录验证"
                + (restrictedFromIp ? $"，已绑定来源 IP（{input.RestrictFromIp!.Trim()}）" : "")
                + (removedOld ? "，已移除旧公钥。" : "（旧凭证已保留在服务器并归档至历史记录，确认无误后可手动清理）。");
            return new RotateUniqueKeyResult(true, server.View.Id, server.View.Name, newMeta.Fingerprint, !string.IsNullOrEmpty(passphrase), restrictedFromIp, removedOld, msg);
        }
        finally
        {
            gate.Release();
        }
    }

    public async Task<BatchRotateUniqueKeyResult> BatchRotateServersToUniqueKeyAsync(BatchRotateUniqueKeyInput input, string actor, CancellationToken ct)
    {
        var allServers = store.List();
        var targets = input.ServerIds is { Count: > 0 }
            ? allServers.Where(s => input.ServerIds.Contains(s.Id, StringComparer.OrdinalIgnoreCase)).ToList()
            : allServers.Where(s => !s.Disabled && !s.IsCanary && !s.TierLocked && !string.IsNullOrEmpty(s.SharedKeyId)).ToList();

        if (targets.Count == 0)
            throw new ArgumentException("没有可转换的在线共享密钥主机。");

        var results = new List<BatchRotateUniqueKeyItemResult>(targets.Count);
        var okCount = 0;
        var failCount = 0;

        foreach (var srv in targets)
        {
            if (srv.Disabled || srv.IsCanary)
            {
                failCount++;
                results.Add(new(false, srv.Id, srv.Name, "", "已跳过（主机处于禁用或诱饵状态）"));
                continue;
            }
            if (srv.TierLocked)
            {
                failCount++;
                results.Add(new(false, srv.Id, srv.Name, "", "已跳过（所属安全域处于锁定状态）"));
                continue;
            }
            try
            {
                var single = new RotateUniqueKeyInput(
                    Passphrase: null,
                    AutoGeneratePassphrase: input.AutoGeneratePassphrase,
                    RestrictFromIp: input.RestrictFromIp,
                    DisableForwarding: input.DisableForwarding,
                    RemovePreviousKey: input.RemovePreviousKey);
                var r = await RotateServerToUniqueKeyAsync(srv.Id, single, actor, ct);
                okCount++;
                results.Add(new(true, srv.Id, srv.Name, r.Fingerprint, r.Message));
            }
            catch (Exception ex)
            {
                failCount++;
                results.Add(new(false, srv.Id, srv.Name, "", Errors.Public(ex)));
            }
        }
        return new BatchRotateUniqueKeyResult(okCount, failCount, results);
    }

    // --- Ephemeral One-Time Direct Connection Leases (Burn-after-connect) ---
    public async Task<DirectLeaseCreatedResult> CreateDirectLeaseAsync(string serverId, int ttlSeconds, string? note, string actor, CancellationToken ct, bool confirmRisk = false)
    {
        if (!store.GetAllowDirectConnect())
            throw new InvalidOperationException("系统设置已全局关闭「本机直连」功能，禁止下发直连凭证。如需使用请先前往系统设置开启。");
        if (!confirmRisk)
            throw new ArgumentException("高危直连操作必须先经过安全风险强提醒弹窗并勾选确认，禁止默认直接下发直连凭证。");
        if (ttlSeconds is < 15 or > 600)
            throw new ArgumentException("短时直连有效期应在 15–600 秒之间。");
        var stored = store.Get(serverId);
        if (stored.View.Transport != "ssh")
            throw new NotSupportedException("一次性短时 SSH 直连仅适用于 Linux SSH 服务器。");
        if (stored.View.Disabled)
            throw new ArgumentException("该服务器已被禁用，禁止下发直连凭证。");
        var leaseId = Guid.NewGuid().ToString("N")[..12];
        var commentTag = $"sp-temp-{leaseId}";
        var (privateKey, publicKey, matchToken) = store.GenerateEphemeralEd25519KeyPair(commentTag);
        var consumeToken = "spd_" + WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(24));
        var expiresAt = DateTimeOffset.UtcNow.AddSeconds(ttlSeconds).ToString("O");

        var pubB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(publicKey));
        var script = $$"""
            set -e
            mkdir -p "$HOME/.ssh"
            chmod 700 "$HOME/.ssh"
            auth="$HOME/.ssh/authorized_keys"
            touch "$auth"
            chmod 600 "$auth"
            USE_EXP=0
            SSH_VER=$( (sshd -V 2>&1 || ssh -V 2>&1 || true) | sed -n 's/.*OpenSSH_\([0-9]*\)\.\([0-9]*\).*/\1 \2/p' | head -n 1 )
            if [ -n "$SSH_VER" ]; then
              MAJ=$(echo "$SSH_VER" | awk '{print $1}'); MIN=$(echo "$SSH_VER" | awk '{print $2}')
              if [ "$MAJ" -gt 7 ] || { [ "$MAJ" -eq 7 ] && [ "$MIN" -ge 7 ]; }; then USE_EXP=1; fi
            fi
            EXP_TIME=""
            if [ "$USE_EXP" = "1" ]; then
              NOW_S=$(date +%s 2>/dev/null || echo "")
              if [ -n "$NOW_S" ]; then
                TARGET_S=$((NOW_S + {{ttlSeconds}}))
                EXP_TIME=$(date -d "@$TARGET_S" "+%Y%m%d%H%M%S" 2>/dev/null || date -D %s -d "$TARGET_S" "+%Y%m%d%H%M%S" 2>/dev/null || python3 -c "import time; print(time.strftime('%Y%m%d%H%M%S', time.localtime($TARGET_S)))" 2>/dev/null || echo "")
              fi
            fi
            pub=$(printf '%s' '{{pubB64}}' | base64 -d)
            if [ -n "$EXP_TIME" ]; then
              line="expiry-time=\"$EXP_TIME\" $pub"
              echo "__SP_EXPIRY__=$EXP_TIME"
            else
              line="$pub"
              echo "__SP_EXPIRY__=NONE"
            fi
            if [ -s "$auth" ] && [ -n "$(tail -c 1 "$auth" 2>/dev/null)" ]; then printf '\n' >> "$auth"; fi
            printf '%s\n' "$line" >> "$auth"
            echo '__SP_LEASE_OK__'
            """;

        var cleanNote = (note ?? "").Trim();
        var gate = _authKeyLocks.GetOrAdd(stored.View.Id, _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(ct);
        CommandResult r;
        string createdAt;
        try
        {
            var createDetail = $"生成直连临时公钥：{commentTag} · 有效期：{ttlSeconds}s{(string.IsNullOrEmpty(cleanNote) ? "" : " · 备注：" + cleanNote)}";
            r = await Logged(stored.View.Id, actor, "direct.create", s => ExecuteCoreAsync(s, script, 25, ct), createDetail, x => x.ExitCode, alwaysRecordDetail: true);
            if (r.ExitCode != 0 || !r.Stdout.Contains("__SP_LEASE_OK__", StringComparison.Ordinal))
                throw new InvalidOperationException(string.IsNullOrWhiteSpace(r.Stderr) ? "注入临时直连公钥失败。" : r.Stderr.Trim());
            createdAt = store.CreateDirectLease(stored.View, leaseId, commentTag, matchToken, consumeToken, ttlSeconds, note, expiresAt);
        }
        finally { gate.Release(); }

        notifications.Fire("sensitive",
            $"安全提醒：已签发本机直连临时私钥（{stored.View.Name}）",
            $"目标主机：{stored.View.Name} ({stored.View.Username}@{stored.View.Host}:{stored.View.Port})\n临时标签：{commentTag}\n有效期：{ttlSeconds} 秒{(string.IsNullOrEmpty(cleanNote) ? "" : $"\n用途备注：{cleanNote}")}\n提示：若非本人操作，请立即在面板吊销租约并清理授权公钥！",
            highPriority: true);

        var expirySupported = !r.Stdout.Contains("__SP_EXPIRY__=NONE", StringComparison.Ordinal) && r.Stdout.Contains("__SP_EXPIRY__=", StringComparison.Ordinal);
        return new DirectLeaseCreatedResult(
            leaseId, stored.View.Id, stored.View.Name, stored.View.Host, stored.View.Port, stored.View.Username,
            stored.View.HostFingerprint, privateKey, publicKey, commentTag, consumeToken,
            ttlSeconds, expiresAt, createdAt, expirySupported, "active", (note ?? "").Trim());
    }

    public async Task<DirectLeaseView> RevokeDirectLeaseAsync(string leaseId, bool consumed, string actor, CancellationToken ct = default, bool isExpiryCleanup = false)
    {
        var initial = store.GetDirectLease(leaseId) ?? throw new ArgumentException("找不到指定的直连租约。");
        if (initial.View.CleanedAt is not null) return initial.View;

        var gate = _authKeyLocks.GetOrAdd(initial.View.ServerId, _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(ct);
        try
        {
            var rec = store.GetDirectLease(leaseId) ?? throw new ArgumentException("找不到指定的直连租约。");
            if (rec.View.CleanedAt is not null) return rec.View;

            var tagB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(rec.View.CommentTag));
            var tokB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(rec.KeyMatch));
            var script = $$"""
                set -e
                auth="$HOME/.ssh/authorized_keys"
                if [ -f "$auth" ]; then
                  tag=$(printf '%s' '{{tagB64}}' | base64 -d)
                  tok=$(printf '%s' '{{tokB64}}' | base64 -d)
                  tmp=$(mktemp "${auth}.sp.XXXXXX" 2>/dev/null || printf '%s' "${auth}.sp.$$")
                  trap 'rm -f "$tmp"' EXIT
                  awk -v tag="$tag" -v tok="$tok" 'index($0, tag)==0 && index($0, tok)==0' "$auth" > "$tmp"
                  chmod 600 "$tmp"
                  mv -f "$tmp" "$auth"
                  trap - EXIT
                fi
                echo '__SP_LEASE_REMOVED__'
                """;

            var actionName = consumed ? "direct.consume" : (isExpiryCleanup ? "direct.expire" : "direct.revoke");
            var reasonDesc = consumed ? "直连后已自动焚毁" : (isExpiryCleanup ? "到期已自动清理" : "手动撤销临时公钥");
            var revokeDetail = $"{reasonDesc}：{rec.View.CommentTag}{(string.IsNullOrWhiteSpace(rec.View.Note) ? "" : " · 备注：" + rec.View.Note)}";
            try
            {
                var server = store.Get(rec.View.ServerId);
                var r = await Logged(server.View.Id, actor, actionName,
                    s => ExecuteCoreAsync(s, script, 25, ct), revokeDetail, x => x.ExitCode, alwaysRecordDetail: true);
                if (r.ExitCode != 0 || !r.Stdout.Contains("__SP_LEASE_REMOVED__", StringComparison.Ordinal))
                    throw new InvalidOperationException(string.IsNullOrWhiteSpace(r.Stderr) ? "清理临时直连公钥失败。" : r.Stderr.Trim());

                var finalStatus = consumed ? "consumed" : (isExpiryCleanup ? "expired" : "revoked");
                store.MarkDirectLeaseCleaned(leaseId, finalStatus, consumed);
            }
            catch (ArgumentException)
            {
                // Target server was deleted from ServerStore; mark lease orphaned/cleaned so cleanup loop stops retrying
                store.MarkDirectLeaseCleaned(leaseId, isExpiryCleanup ? "expired" : "revoked", consumed);
                store.Audit(actor, rec.View.ServerName, actionName, "success", revokeDetail + "（目标主机记录已删除）", alwaysRecordDetail: true);
            }
            catch
            {
                store.MarkDirectLeaseCleanupPending(leaseId, consumed);
                throw;
            }
            return store.GetDirectLease(leaseId)!.View;
        }
        finally { gate.Release(); }
    }

    // --- Staging & Path Validation ---
    private string StagingPath(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 180 || name is "." or ".." || name.IndexOfAny(['/', '\\', '\0', ':']) >= 0 || Path.GetFileName(name) != name)
            throw new ArgumentException("文件名必须是普通文件名，不能包含路径。");
        return Path.Combine(options.StagingDirectory, name);
    }

    private static void RemotePath(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !path.StartsWith('/') || path.Contains('\0') || path.Length > 4096) throw new ArgumentException("远程路径必须是 Linux 绝对路径。");
        if (path.Split('/').Any(part => part is "." or "..")) throw new ArgumentException("远程路径不能包含 . 或 .. 路径段。");
    }

    private static void AllowedRemotePath(SftpClient client, ServerView server, string path, bool isDirectoryCheck = false)
    {
        RemotePath(path);
        var roots = server.AllowedRemotePaths.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (roots.Length == 0) return;
        var normalized = NormalizeRemote(path);
        string resolved;
        if (isDirectoryCheck && normalized == "/")
        {
            resolved = "/";
        }
        else if (isDirectoryCheck && client.Exists(normalized))
        {
            if (client.GetAttributes(normalized).IsSymbolicLink)
                throw new ArgumentException("配置了路径限制时不支持操作符号链接。");
            client.ChangeDirectory(normalized);
            resolved = client.WorkingDirectory.TrimEnd('/');
            if (resolved.Length == 0) resolved = "/";
        }
        else
        {
            var parent = normalized[..normalized.LastIndexOf('/')];
            if (parent.Length == 0) parent = "/";
            client.ChangeDirectory(parent);
            var resolvedParent = client.WorkingDirectory.TrimEnd('/');
            resolved = resolvedParent + normalized[normalized.LastIndexOf('/')..];
            if (client.Exists(normalized) && client.GetAttributes(normalized).IsSymbolicLink)
                throw new ArgumentException("配置了路径限制时不支持操作符号链接。");
        }
        var allowed = false;
        foreach (var root in roots)
        {
            client.ChangeDirectory(root);
            var canonicalRoot = client.WorkingDirectory.TrimEnd('/');
            if (canonicalRoot.Length == 0 || resolved == canonicalRoot || resolved.StartsWith(canonicalRoot + "/", StringComparison.Ordinal)) allowed = true;
        }
        if (!allowed) throw new ArgumentException("远端路径不在允许范围内。");
    }

    private void EnforceMcpFileSecurity(SftpClient sftp, ServerView server, string remotePath, string actor, bool isWrite, string? textContent = null, bool isDirectoryCheck = false)
    {
        if (!actor.StartsWith("mcp:", StringComparison.OrdinalIgnoreCase)) return;

        void Block(string reason)
        {
            store.Audit(actor, server.Name, "security.anti_bypass", "blocked", $"[文件防绕过] {reason} · 路径：{remotePath}", alwaysRecordDetail: true);
            notifications.Fire("security", $"🚨 安全拦截：已阻止 AI 绕过面板访问/篡改敏感 SSH 文件（{server.Name}）",
                $"来源：{actor}\n目标路径：{remotePath}\n原因：{reason}", highPriority: true);
            throw new InvalidOperationException($"[L1 安全强制拦截 - 禁止绕过 ServerPilot] {reason}");
        }

        var normalized = NormalizeRemote(remotePath);
        if (CommandGuard.IsProtectedSshOrAuthPath(normalized, isWrite, out var pathReason))
            Block(pathReason);

        if (isDirectoryCheck)
        {
            if (normalized != "/")
            {
                try
                {
                    if (sftp.Exists(normalized))
                    {
                        sftp.ChangeDirectory(normalized);
                        var resolvedDir = sftp.WorkingDirectory.TrimEnd('/');
                        if (resolvedDir.Length == 0) resolvedDir = "/";
                        if (CommandGuard.IsProtectedSshOrAuthPath(resolvedDir, isWrite, out var dirReason))
                            Block(dirReason);
                    }
                }
                catch (InvalidOperationException) { throw; }
                catch { }
            }
        }
        else
        {
            try
            {
                var lastSlash = normalized.LastIndexOf('/');
                var parent = lastSlash <= 0 ? "/" : normalized[..lastSlash];
                var fileName = normalized[(lastSlash + 1)..];
                if (sftp.Exists(parent))
                {
                    sftp.ChangeDirectory(parent);
                    var resolvedParent = sftp.WorkingDirectory.TrimEnd('/');
                    var resolved = (resolvedParent.Length == 0 ? "" : resolvedParent) + "/" + fileName;
                    if (CommandGuard.IsProtectedSshOrAuthPath(resolved, isWrite, out var resolvedReason))
                        Block(resolvedReason);
                }
            }
            catch (InvalidOperationException) { throw; }
            catch { }

            if (isWrite)
            {
                try
                {
                    if (sftp.Exists(normalized) && sftp.GetAttributes(normalized).IsSymbolicLink)
                        Block("禁止 MCP 通过符号链接写入或覆盖远端文件，防止绕过敏感路径保护。");
                }
                catch (InvalidOperationException) { throw; }
                catch { }
            }
        }

        if (textContent is not null)
        {
            var contentMatch = CommandGuard.EvaluateSshBypassContent(textContent);
            if (contentMatch is not null)
                Block(contentMatch.Reason);
        }
    }

    private static string NormalizeRemote(string path)
    {
        var parts = new List<string>();
        foreach (var part in path.Split('/'))
        {
            if (part.Length == 0 || part == ".") continue;
            if (part == "..") { if (parts.Count > 0) parts.RemoveAt(parts.Count - 1); continue; }
            parts.Add(part);
        }
        return "/" + string.Join('/', parts);
    }

    private readonly object _stagingCleanupLock = new();

    public StagingCleanupResult CleanupExpiredStaging(bool deleteAll = false, string actor = "system")
    {
        var retentionHours = store.GetStagingRetentionHours();
        if (!Directory.Exists(options.StagingDirectory))
            return new(0, 0, retentionHours);

        var cutoffUtc = DateTime.UtcNow.AddHours(-retentionHours);
        var removed = 0;
        long freedBytes = 0;
        var deletedNames = new List<string>();

        lock (_stagingCleanupLock)
        {
            foreach (var path in Directory.EnumerateFiles(options.StagingDirectory))
            {
                try
                {
                    var fi = new FileInfo(path);
                    if (!fi.Exists || fi.Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
                    if (!deleteAll && fi.LastWriteTimeUtc > cutoffUtc) continue;

                    var size = fi.Length;
                    File.Delete(fi.FullName);
                    downloadTokens.RevokeForFile(fi.Name);
                    store.DeleteStagingMeta(fi.Name);
                    removed++;
                    freedBytes += size;
                    if (deletedNames.Count < 10) deletedNames.Add(fi.Name);
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
            if (deleteAll)
            {
                downloadTokens.RevokeAll();
                store.ClearStagingMeta();
            }
        }

        if (removed > 0)
        {
            var action = deleteAll ? "staging.clear_all" : "staging.auto_cleanup";
            var suffix = deletedNames.Count > 0 ? $"（{string.Join(", ", deletedNames)}{(removed > deletedNames.Count ? " 等" : "")}）" : "";
            store.Audit(actor, "-", action, "success", $"清理 {removed} 个{(deleteAll ? "" : "过期")}暂存文件，释放 {freedBytes} B（保留时长：{retentionHours} 小时）{suffix}", alwaysRecordDetail: true);
        }

        return new(removed, freedBytes, retentionHours);
    }

    public List<StagedFileInfo> ListStaging()
    {
        CleanupExpiredStaging(deleteAll: false, actor: "system");
        var retentionHours = store.GetStagingRetentionHours();
        var result = new List<StagedFileInfo>();
        if (!Directory.Exists(options.StagingDirectory)) return result;

        foreach (var path in Directory.EnumerateFiles(options.StagingDirectory))
        {
            try
            {
                var f = new FileInfo(path);
                if (!f.Exists || f.Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
                var updated = f.LastWriteTimeUtc;
                result.Add(new StagedFileInfo(f.Name, f.Length, updated, updated.AddHours(retentionHours)));
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
        result.Sort((a, b) => string.CompareOrdinal(a.Name, b.Name));
        return result;
    }

    public async Task<StagedFileResult> StageFile(string name, Stream input, long length, CancellationToken ct)
    {
        if (length < 0 || length > MaxFileBytes) throw new ArgumentException("文件不能超过 512 MiB。");
        var path = StagingPath(name); if (File.Exists(path)) throw new ArgumentException("文件已存在，请换一个名称。");
        var created = false;
        try
        {
            await using var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            created = true;
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            await input.CopyToAsync(output, ct);
            if (output.Length > MaxFileBytes) throw new ArgumentException("文件不能超过 512 MiB。");
            store.SetStagingMeta(name, "web", "");
            store.Audit("web", "-", "staging.upload", "success", name); return new(name, output.Length);
        }
        catch { if (created && File.Exists(path)) File.Delete(path); throw; }
    }

    public Stream OpenStaged(string name)
    {
        var p = StagingPath(name); if (!File.Exists(p)) throw new FileNotFoundException("文件不存在。");
        if (File.GetAttributes(p).HasFlag(FileAttributes.ReparsePoint)) throw new ArgumentException("不支持符号链接。");
        return new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.Read);
    }

    public void DeleteStaged(string name)
    {
        var path = StagingPath(name);
        if (!File.Exists(path)) throw new FileNotFoundException("文件不存在。");
        File.Delete(path);
        downloadTokens.RevokeForFile(name);
        store.DeleteStagingMeta(name);
        store.Audit("web", "-", "staging.delete", "success", name);
    }

    public StagingDownloadLinkResult CreateStagedDownloadLink(string stagingFile, int ttlSeconds, bool singleUse, string actor, string? baseUrl, McpAuthContext? mcpAuth = null)
    {
        if (ttlSeconds < StagingDownloadTokenService.MinTtlSeconds || ttlSeconds > StagingDownloadTokenService.MaxTtlSeconds)
            throw new ArgumentException($"下载链接有效期必须在 {StagingDownloadTokenService.MinTtlSeconds} 至 {StagingDownloadTokenService.MaxTtlSeconds} 秒（15 分钟）之间。");

        CleanupExpiredStaging(deleteAll: false, actor: "system");
        var path = StagingPath(stagingFile);
        if (!File.Exists(path)) throw new FileNotFoundException("暂存文件不存在或已过期清理。");
        var fi = new FileInfo(path);
        if (fi.Attributes.HasFlag(FileAttributes.ReparsePoint)) throw new ArgumentException("不支持符号链接。");

        if (mcpAuth is { IsScoped: true })
        {
            var meta = store.GetStagingMeta(stagingFile);
            var allowedByActor = meta is not null && string.Equals(meta.OwnerActor, mcpAuth.Actor, StringComparison.OrdinalIgnoreCase);
            var allowedByServer = meta is not null && !string.IsNullOrEmpty(meta.SourceServerId)
                && store.TryGetServerView(meta.SourceServerId) is { Disabled: false } srcSrv
                && mcpAuth.CanAccessServer(srcSrv);
            if (!allowedByActor && !allowedByServer)
            {
                store.Audit(actor, "-", "staging.link_create", "blocked", $"受限令牌尝试获取越权暂存文件下载链接：{stagingFile}", alwaysRecordDetail: true);
                throw new InvalidOperationException("当前受限 MCP 令牌无权访问或下载该暂存文件。");
            }
        }

        if (actor.StartsWith("mcp:", StringComparison.OrdinalIgnoreCase) && fi.Length <= 2 * 1024 * 1024)
        {
            byte[] raw;
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                raw = new byte[fi.Length];
                var read = 0;
                while (read < raw.Length)
                {
                    var n = fs.Read(raw, read, raw.Length - read);
                    if (n <= 0) break;
                    read += n;
                }
                if (read != raw.Length) raw = raw[..read];
            }
            if (!raw.AsSpan().Contains((byte)0))
            {
                CommandGuard.RedactPrivateKeys(Encoding.UTF8.GetString(raw), out var hadKey);
                if (hadKey)
                {
                    store.Audit(actor, "-", "security.anti_bypass", "blocked", $"[暂存直链防泄露] 检测到暂存文件包含私钥内容：{stagingFile}", alwaysRecordDetail: true);
                    notifications.Fire("security", "🚨 安全拦截：已阻止 AI 创建含私钥暂存文件的下载链接",
                        $"来源：{actor}\n暂存文件：{stagingFile}\n说明：检测到文件内容包含私钥，已阻止签发外部下载链接。", highPriority: true);
                    throw new InvalidOperationException("[L1 安全强制拦截 - 禁止向 AI 暴露私钥内容] 检测到暂存文件包含私钥，禁止生成外部下载链接。");
                }
            }
        }

        var (token, expiresAt, maxDownloads) = downloadTokens.CreateTicket(stagingFile, actor, ttlSeconds, singleUse);
        var relativePath = $"/staging-dl/{token}/{Uri.EscapeDataString(stagingFile)}";
        var downloadUrl = string.IsNullOrWhiteSpace(baseUrl) ? relativePath : $"{baseUrl.TrimEnd('/')}{relativePath}";
        var suggestedCommand = $"curl -fsSL -o \"{stagingFile.Replace("\"", "\\\"")}\" \"{downloadUrl}\"";

        store.Audit(actor, "-", "staging.link_create", "success", $"签发暂存文件短时下载链接：{stagingFile}（{fi.Length} B，有效期 {ttlSeconds}s，{(singleUse ? "单次有效" : $"最多 {maxDownloads} 次")}）", alwaysRecordDetail: true);
        return new StagingDownloadLinkResult(stagingFile, fi.Length, downloadUrl, relativePath, expiresAt, ttlSeconds, singleUse, maxDownloads, suggestedCommand);
    }

    // --- SFTP / Windows Agent File Browser Operations ---
    public Task<DirectoryListResult> ListDirectory(string id, string remotePath, string actor)
    {
        var stored = store.Get(id);
        if (stored.View.Transport == "agent")
            return agent.ListDirectoryAsync(stored, remotePath, actor);
        var path = string.IsNullOrWhiteSpace(remotePath) ? "/" : remotePath.Trim();
        RemotePath(path);
        var normalized = NormalizeRemote(path);
        return Logged(id, actor, "sftp.list_dir", s => Task.Run(() => WithSftp(s, sftp =>
        {
            AllowedRemotePath(sftp, s.View, normalized, isDirectoryCheck: true);
            EnforceMcpFileSecurity(sftp, s.View, normalized, actor, isWrite: false, isDirectoryCheck: true);
            var entries = new List<RemoteFileEntry>();
            foreach (var f in sftp.ListDirectory(normalized))
            {
                if (f.Name is "." or "..") continue;
                var full = normalized == "/" ? "/" + f.Name : normalized + "/" + f.Name;
                var perms = FormatPermissions(f.Attributes);
                entries.Add(new RemoteFileEntry(f.Name, full, f.IsDirectory, f.IsSymbolicLink, f.Length, perms, f.LastWriteTimeUtc.ToString("O")));
            }
            entries.Sort((a, b) =>
            {
                var dirCmp = b.IsDirectory.CompareTo(a.IsDirectory);
                return dirCmp != 0 ? dirCmp : StringComparer.OrdinalIgnoreCase.Compare(a.Name, b.Name);
            });
            string? parent = normalized == "/" ? null : normalized[..normalized.LastIndexOf('/')];
            if (parent == "") parent = "/";
            return new DirectoryListResult(normalized, parent, entries);
        })), normalized);
    }

    private static string FormatPermissions(SftpFileAttributes a)
    {
        var sb = new StringBuilder(9);
        sb.Append(a.OwnerCanRead ? 'r' : '-').Append(a.OwnerCanWrite ? 'w' : '-').Append(a.OwnerCanExecute ? 'x' : '-');
        sb.Append(a.GroupCanRead ? 'r' : '-').Append(a.GroupCanWrite ? 'w' : '-').Append(a.GroupCanExecute ? 'x' : '-');
        sb.Append(a.OthersCanRead ? 'r' : '-').Append(a.OthersCanWrite ? 'w' : '-').Append(a.OthersCanExecute ? 'x' : '-');
        return sb.ToString();
    }

    public Task<OkResponse> CreateDirectory(string id, string remotePath, string actor)
    {
        var stored = store.Get(id);
        if (stored.View.Transport == "agent")
            return agent.CreateDirectoryAsync(stored, remotePath, actor);
        RemotePath(remotePath);
        var normalized = NormalizeRemote(remotePath);
        return Logged(id, actor, "sftp.mkdir", s => Task.Run(() => WithSftp(s, sftp =>
        {
            AllowedRemotePath(sftp, s.View, normalized);
            EnforceMcpFileSecurity(sftp, s.View, normalized, actor, isWrite: true);
            sftp.CreateDirectory(normalized);
            return new OkResponse(true);
        })), normalized);
    }

    public Task<OkResponse> RenameRemote(string id, string oldPath, string newPath, string actor)
    {
        var stored = store.Get(id);
        if (stored.View.Transport == "agent")
            return agent.RenameRemoteAsync(stored, oldPath, newPath, actor);
        RemotePath(oldPath); RemotePath(newPath);
        var oldNorm = NormalizeRemote(oldPath); var newNorm = NormalizeRemote(newPath);
        if (oldNorm == "/" || newNorm == "/") throw new ArgumentException("不能重命名根目录。");
        return Logged(id, actor, "sftp.rename", s => Task.Run(() => WithSftp(s, sftp =>
        {
            AllowedRemotePath(sftp, s.View, oldNorm);
            AllowedRemotePath(sftp, s.View, newNorm);
            EnforceMcpFileSecurity(sftp, s.View, oldNorm, actor, isWrite: true);
            EnforceMcpFileSecurity(sftp, s.View, newNorm, actor, isWrite: true);
            sftp.RenameFile(oldNorm, newNorm);
            return new OkResponse(true);
        })), $"{oldNorm} -> {newNorm}");
    }

    public Task<OkResponse> DeleteRemote(string id, string remotePath, string actor)
    {
        var stored = store.Get(id);
        if (stored.View.Transport == "agent")
            return agent.DeleteRemoteAsync(stored, remotePath, actor);
        RemotePath(remotePath);
        var normalized = NormalizeRemote(remotePath);
        if (normalized == "/") throw new ArgumentException("不能删除根目录。");
        return Logged(id, actor, "sftp.delete", s => Task.Run(() => WithSftp(s, sftp =>
        {
            AllowedRemotePath(sftp, s.View, normalized);
            EnforceMcpFileSecurity(sftp, s.View, normalized, actor, isWrite: true);
            var attr = sftp.GetAttributes(normalized);
            if (attr.IsDirectory) sftp.DeleteDirectory(normalized);
            else sftp.DeleteFile(normalized);
            return new OkResponse(true);
        })), normalized);
    }

    public Task<OkResponse> ChmodRemote(string id, string remotePath, string mode, string actor)
    {
        var stored = store.Get(id);
        if (stored.View.Transport == "agent")
            throw new NotSupportedException("Windows 主机不支持 POSIX chmod 权限位操作。");
        RemotePath(remotePath);
        var normalized = NormalizeRemote(remotePath);
        var cleanMode = (mode ?? "").Trim();
        if (!Regex.IsMatch(cleanMode, @"^[0-7]{3,4}$"))
            throw new ArgumentException("权限格式无效，请使用三位或四位八进制数字，如 755 或 0644。");
        var perm = Convert.ToInt16(cleanMode, 8);
        return Logged(id, actor, "sftp.chmod", s => Task.Run(() => WithSftp(s, sftp =>
        {
            AllowedRemotePath(sftp, s.View, normalized);
            EnforceMcpFileSecurity(sftp, s.View, normalized, actor, isWrite: true);
            sftp.ChangePermissions(normalized, perm);
            return new OkResponse(true);
        })), $"{normalized} -> {cleanMode}");
    }

    public Task<OkResponse> TouchRemote(string id, string remotePath, string actor)
    {
        var stored = store.Get(id);
        if (stored.View.Transport == "agent")
            return agent.TouchRemoteAsync(stored, remotePath, actor);
        RemotePath(remotePath);
        var normalized = NormalizeRemote(remotePath);
        if (normalized == "/") throw new ArgumentException("无效的文件路径。");
        return Logged(id, actor, "sftp.touch", s => Task.Run(() => WithSftp(s, sftp =>
        {
            AllowedRemotePath(sftp, s.View, normalized);
            EnforceMcpFileSecurity(sftp, s.View, normalized, actor, isWrite: true);
            if (sftp.Exists(normalized)) throw new ArgumentException("目标文件或目录已存在。");
            using var stream = sftp.Open(normalized, FileMode.CreateNew, FileAccess.Write);
            return new OkResponse(true);
        })), normalized);
    }

    public async Task<OkResponse> ArchiveRemote(string id, string outputPath, List<string> paths, string format, string actor, CancellationToken ct)
    {
        RemotePath(outputPath);
        var normOut = NormalizeRemote(outputPath);
        var fmt = (format ?? "tar.gz").Trim().ToLowerInvariant();
        if (fmt is not ("tar.gz" or "zip")) throw new ArgumentException("仅支持 tar.gz 或 zip 格式。");
        if (paths is null || paths.Count == 0 || paths.Count > 200) throw new ArgumentException("请选择 1–200 个待压缩条目。");

        var normPaths = paths.Select(p => { RemotePath(p); return NormalizeRemote(p); }).ToList();
        if (normPaths.Any(p => p == "/")) throw new ArgumentException("不支持直接压缩根目录 /。");

        string ParentDir(string p) { var ix = p.LastIndexOf('/'); return ix <= 0 ? "/" : p[..ix]; }
        var baseDir = ParentDir(normPaths[0]);
        if (normPaths.Any(p => ParentDir(p) != baseDir))
            throw new ArgumentException("批量打包的项目必须位于同一父目录下。");

        var relNames = normPaths.Select(p => p[(p.LastIndexOf('/') + 1)..]).ToList();
        return await Logged(id, actor, "sftp.archive", async s =>
        {
            await Task.Run(() => WithSftp(s, sftp =>
            {
                AllowedRemotePath(sftp, s.View, normOut);
                EnforceMcpFileSecurity(sftp, s.View, normOut, actor, isWrite: true);
                if (sftp.Exists(normOut)) throw new ArgumentException("目标压缩包已存在，请换一个名称。");
                foreach (var p in normPaths)
                {
                    AllowedRemotePath(sftp, s.View, p);
                    EnforceMcpFileSecurity(sftp, s.View, p, actor, isWrite: false);
                }
                return true;
            }), ct);

            var joined = string.Join(' ', relNames.Select(ShellQuote));
            var cmd = fmt == "zip"
                ? $"command -v zip >/dev/null 2>&1 || {{ echo '远端未安装 zip 命令'; exit 1; }}; cd {ShellQuote(baseDir)} && zip -rq {ShellQuote(normOut)} -- {joined} 2>&1"
                : $"tar -czf {ShellQuote(normOut)} -C {ShellQuote(baseDir)} -- {joined} 2>&1";
            var res = await ExecuteCoreAsync(s, cmd, 300, ct);
            if (res.ExitCode != 0)
                throw new InvalidOperationException(string.IsNullOrWhiteSpace(res.Stdout) ? "打包压缩失败。" : res.Stdout.Trim());
            return new OkResponse(true);
        }, normOut);
    }

    public async Task<OkResponse> ExtractRemote(string id, string archivePath, string targetDirectory, string actor, CancellationToken ct)
    {
        RemotePath(archivePath); RemotePath(targetDirectory);
        var normArc = NormalizeRemote(archivePath);
        var normDir = NormalizeRemote(targetDirectory);
        var lower = normArc.ToLowerInvariant();
        if (!lower.EndsWith(".zip") && !lower.EndsWith(".tar.gz") && !lower.EndsWith(".tgz") && !lower.EndsWith(".tar"))
            throw new ArgumentException("目前仅支持解压 .tar.gz、.tgz、.tar 和 .zip 文件。");

        return await Logged(id, actor, "sftp.extract", async s =>
        {
            await Task.Run(() => WithSftp(s, sftp =>
            {
                AllowedRemotePath(sftp, s.View, normArc);
                AllowedRemotePath(sftp, s.View, normDir, isDirectoryCheck: true);
                EnforceMcpFileSecurity(sftp, s.View, normArc, actor, isWrite: false);
                EnforceMcpFileSecurity(sftp, s.View, normDir, actor, isWrite: true, isDirectoryCheck: true);
                return true;
            }), ct);

            var cmd = lower.EndsWith(".zip")
                ? $"command -v unzip >/dev/null 2>&1 || {{ echo '远端未安装 unzip 命令'; exit 1; }}; unzip -oq {ShellQuote(normArc)} -d {ShellQuote(normDir)} 2>&1"
                : lower.EndsWith(".tar")
                    ? $"tar -xf {ShellQuote(normArc)} -C {ShellQuote(normDir)} 2>&1"
                    : $"tar -xzf {ShellQuote(normArc)} -C {ShellQuote(normDir)} 2>&1";
            var res = await ExecuteCoreAsync(s, cmd, 300, ct);
            if (res.ExitCode != 0)
                throw new InvalidOperationException(string.IsNullOrWhiteSpace(res.Stdout) ? "解压失败。" : res.Stdout.Trim());
            return new OkResponse(true);
        }, $"{normArc} -> {normDir}");
    }

    public Task<UploadResult> DirectUpload(string id, string remotePath, Stream input, long length, bool overwrite, string actor)
    {
        var stored = store.Get(id);
        if (stored.View.Transport == "agent")
        {
            var fname = Path.GetFileName(remotePath.Replace('/', '\\'));
            return agent.UploadStreamAsync(stored, string.IsNullOrWhiteSpace(fname) ? "upload.bin" : fname, remotePath, input, length, overwrite, actor);
        }
        RemotePath(remotePath);
        if (length < 0 || length > MaxFileBytes) throw new ArgumentException("文件不能超过 512 MiB。");
        var normalized = NormalizeRemote(remotePath);
        var fileName = normalized[(normalized.LastIndexOf('/') + 1)..];
        return Logged(id, actor, "sftp.direct_upload", s => Task.Run(() => WithSftp(s, sftp =>
        {
            AllowedRemotePath(sftp, s.View, normalized);
            if (!overwrite && sftp.Exists(normalized)) throw new ArgumentException("远程文件已存在；请勾选覆盖或更改文件名。");
            sftp.UploadFile(input, normalized, overwrite);
            return new UploadResult(true, fileName, normalized, length);
        })), normalized);
    }

    public (Stream Stream, string FileName) DirectDownload(string id, string remotePath, string actor)
    {
        var server = store.Get(id);
        if (server.View.Transport == "agent")
            return agent.DirectDownloadAsync(server, remotePath, actor).GetAwaiter().GetResult();
        RemotePath(remotePath);
        var normalized = NormalizeRemote(remotePath);
        var item = CreateSftp(server);
        try
        {
            AllowedRemotePath(item.Client, server.View, normalized);
            var attr = item.Client.GetAttributes(normalized);
            if (!attr.IsRegularFile || attr.Size > MaxFileBytes) throw new ArgumentException("仅支持下载不超过 512 MiB 的普通文件。");
            var sftpStream = item.Client.OpenRead(normalized);
            store.Audit(actor, server.View.Name, "sftp.direct_download", "success", normalized);
            var fileName = normalized[(normalized.LastIndexOf('/') + 1)..];
            return (new OwnedReadStream(sftpStream, item), fileName);
        }
        catch
        {
            item.Dispose();
            store.Audit(actor, server.View.Name, "sftp.direct_download", "failed", normalized);
            throw;
        }
    }

    private sealed class OwnedReadStream(Stream inner, IDisposable owner) : Stream
    {
        public override bool CanRead => inner.CanRead;
        public override bool CanSeek => inner.CanSeek;
        public override bool CanWrite => false;
        public override long Length => inner.Length;
        public override long Position { get => inner.Position; set => inner.Position = value; }
        public override void Flush() => inner.Flush();
        public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default) => inner.ReadAsync(buffer, ct);
        public override long Seek(long offset, SeekOrigin origin) => inner.Seek(offset, origin);
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        protected override void Dispose(bool disposing)
        {
            if (disposing) { try { inner.Dispose(); } catch { } try { owner.Dispose(); } catch { } }
            base.Dispose(disposing);
        }
    }

    // --- Staging <-> Remote SFTP / Windows Agent ---
    public async Task<UploadResult> Upload(string id, string stagingFile, string remotePath, string actor, bool overwrite = false)
    {
        var stored = store.Get(id);
        if (stored.View.Transport == "agent")
        {
            await using var input = OpenStaged(stagingFile);
            return await agent.UploadStreamAsync(stored, stagingFile, remotePath, input, input.Length, overwrite, actor);
        }
        RemotePath(remotePath);
        return await Logged(id, actor, "sftp.upload", s => Task.Run(() => WithSftp(s, sftp =>
        {
            using var input = OpenStaged(stagingFile); if (input.Length > MaxFileBytes) throw new ArgumentException("文件不能超过 512 MiB。");
            AllowedRemotePath(sftp, s.View, remotePath);
            EnforceMcpFileSecurity(sftp, s.View, remotePath, actor, isWrite: true);
            if (actor.StartsWith("mcp:", StringComparison.OrdinalIgnoreCase) && input.Length <= 2 * 1024 * 1024)
            {
                var buf = new byte[input.Length];
                var read = 0;
                while (read < buf.Length)
                {
                    var n = input.Read(buf, read, buf.Length - read);
                    if (n <= 0) break;
                    read += n;
                }
                input.Position = 0;
                if (!buf.AsSpan(0, read).Contains((byte)0))
                {
                    var textCheck = Encoding.UTF8.GetString(buf, 0, read);
                    var contentMatch = CommandGuard.EvaluateSshBypassContent(textCheck);
                    if (contentMatch is not null)
                    {
                        store.Audit(actor, s.View.Name, "security.anti_bypass", "blocked", $"[上传防绕过] {contentMatch.Reason} · 路径：{remotePath}", alwaysRecordDetail: true);
                        notifications.Fire("security", $"🚨 安全拦截：已阻止 AI 上传含密钥/绕过载荷文件（{s.View.Name}）",
                            $"来源：{actor}\n目标路径：{remotePath}\n原因：{contentMatch.Reason}", highPriority: true);
                        throw new InvalidOperationException($"[L1 安全强制拦截 - 禁止绕过 ServerPilot] {contentMatch.Reason}");
                    }
                }
            }
            if (!overwrite && sftp.Exists(remotePath)) throw new ArgumentException("远程文件已存在；如需覆盖，请明确指定。");
            sftp.UploadFile(input, remotePath, overwrite); return new UploadResult(true, stagingFile, remotePath, input.Length);
        })), $"{stagingFile} -> {remotePath}");
    }

    public Task<DownloadResult> Download(string id, string remotePath, string stagingFile, string actor)
    {
        var stored = store.Get(id);
        var local = StagingPath(stagingFile);
        if (stored.View.Transport == "agent")
        {
            if (File.Exists(local)) throw new ArgumentException("暂存区文件已存在，请换一个名称。");
            return agent.DownloadToStagingAsync(stored, remotePath, stagingFile, local, actor);
        }
        RemotePath(remotePath);
        return Logged(id, actor, "sftp.download", s => Task.Run(() => WithSftp(s, sftp =>
        {
            AllowedRemotePath(sftp, s.View, remotePath);
            EnforceMcpFileSecurity(sftp, s.View, remotePath, actor, isWrite: false);
            var attr = sftp.GetAttributes(remotePath);
            if (!attr.IsRegularFile || attr.Size > MaxFileBytes) throw new ArgumentException("仅支持下载不超过 512 MiB 的普通文件。");
            if (File.Exists(local)) throw new ArgumentException("暂存区文件已存在，请换一个名称。");
            var created = false;
            try
            {
                using (var output = new FileStream(local, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    created = true;
                    if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(local, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                    using var limited = new LimitedWriteStream(output, MaxFileBytes); sftp.DownloadFile(remotePath, limited);
                }
                var downloadedBytes = new FileInfo(local).Length;
                if (actor.StartsWith("mcp:", StringComparison.OrdinalIgnoreCase) && downloadedBytes <= 2 * 1024 * 1024)
                {
                    var raw = File.ReadAllBytes(local);
                    if (!raw.AsSpan().Contains((byte)0))
                    {
                        CommandGuard.RedactPrivateKeys(Encoding.UTF8.GetString(raw), out var hadKey);
                        if (hadKey)
                        {
                            File.Delete(local);
                            store.Audit(actor, s.View.Name, "security.anti_bypass", "blocked", $"[下载防泄露] 检测到文件包含私钥内容 · 路径：{remotePath}", alwaysRecordDetail: true);
                            notifications.Fire("security", $"🚨 安全拦截：已阻止 AI 下载私钥文件（{s.View.Name}）",
                                $"来源：{actor}\n目标路径：{remotePath}\n说明：检测到文件内容包含私钥，已终止下载并清理暂存文件。", highPriority: true);
                            throw new InvalidOperationException("[L1 安全强制拦截 - 禁止向 AI 暴露私钥内容] 检测到目标文件包含私钥，已终止下载并清理暂存文件。");
                        }
                    }
                }
                store.SetStagingMeta(stagingFile, actor, s.View.Id);
                return new DownloadResult(true, stagingFile, remotePath, downloadedBytes);
            }
            catch { if (created && File.Exists(local)) File.Delete(local); throw; }
        })), $"{remotePath} -> {stagingFile}");
    }

    // --- Text File Read / Write / Patch ---
    public Task<TextReadResult> ReadFile(string id, string remotePath, long offset, int length, string actor)
    {
        var stored = store.Get(id);
        if (stored.View.Transport == "agent")
            return agent.ReadFileAsync(stored, remotePath, offset, length, actor);
        RemotePath(remotePath);
        if (offset < 0) throw new ArgumentException("offset 不能为负数。");
        if (length is < 1 or > MaxReadBytes) throw new ArgumentException($"length 应在 1–{MaxReadBytes} 字节之间。");
        return Logged(id, actor, "sftp.read_file", s => Task.Run(() => WithSftp(s, sftp =>
        {
            AllowedRemotePath(sftp, s.View, remotePath);
            EnforceMcpFileSecurity(sftp, s.View, remotePath, actor, isWrite: false);
            var attr = sftp.GetAttributes(remotePath);
            if (!attr.IsRegularFile) throw new ArgumentException("仅支持读取普通文件。");
            if (offset > attr.Size) throw new ArgumentException("offset 超过文件大小。");
            var want = Math.Max(0, (int)Math.Min(length, attr.Size - offset));
            using var stream = sftp.OpenRead(remotePath);
            stream.Seek(offset, SeekOrigin.Begin);
            var buffer = new byte[want];
            var read = 0;
            while (read < want)
            {
                var n = stream.Read(buffer, read, want - read);
                if (n <= 0) break;
                read += n;
            }
            var data = buffer.AsSpan(0, read).ToArray();
            if (offset > 0 && data.Length > 0 && (data[0] & 0xC0) == 0x80)
                throw new ArgumentException("offset 必须位于 UTF-8 字符边界。");
            var consumed = 0;
            var binary = false;
            while (consumed < data.Length)
            {
                var status = Rune.DecodeFromUtf8(data.AsSpan(consumed), out var rune, out var count);
                if (status == System.Buffers.OperationStatus.NeedMoreData && offset + read < attr.Size) break;
                if (status != System.Buffers.OperationStatus.Done || rune.Value == 0) { binary = true; break; }
                consumed += count;
            }
            if (binary) consumed = data.Length;
            var text = binary ? "" : Encoding.UTF8.GetString(data, 0, consumed);
            if (!binary && consumed == 0 && data.Length > 0) throw new ArgumentException("读取长度不足以容纳一个 UTF-8 字符，请增大读取长度。");
            if (!binary && actor.StartsWith("mcp:", StringComparison.OrdinalIgnoreCase))
            {
                CommandGuard.RedactPrivateKeys(text, out var hadKey);
                if (hadKey)
                {
                    store.Audit(actor, s.View.Name, "security.anti_bypass", "blocked", $"[读文件防泄露] 检测到文件包含私钥内容 · 路径：{remotePath}", alwaysRecordDetail: true);
                    notifications.Fire("security", $"🚨 安全拦截：已阻止 AI 读取私钥文件（{s.View.Name}）",
                        $"来源：{actor}\n目标路径：{remotePath}\n说明：检测到文件内容包含私钥，已阻止返回给 MCP 客户端。", highPriority: true);
                    throw new InvalidOperationException("[L1 安全强制拦截 - 禁止向 AI 暴露私钥内容] 检测到文件内容包含私钥，已阻止返回给 MCP 客户端。");
                }
            }
            long? next = offset + consumed < attr.Size ? offset + consumed : null;
            string? sha256 = !binary && offset == 0 && next is null ? Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant() : null;
            return new TextReadResult(text, attr.Size, offset, consumed, next, binary, sha256);
        })), remotePath);
    }

    public Task<TailLogResult> TailLog(string id, string remotePath, int lines, string actor)
    {
        var stored = store.Get(id);
        if (stored.View.Transport == "agent")
            return agent.TailLogAsync(stored, remotePath, lines, actor);
        RemotePath(remotePath);
        if (lines is < 1 or > 2000) throw new ArgumentException("lines 应在 1–2000 之间。");
        return Logged(id, actor, "sftp.tail_log", s => Task.Run(() => WithSftp(s, sftp =>
        {
            AllowedRemotePath(sftp, s.View, remotePath);
            EnforceMcpFileSecurity(sftp, s.View, remotePath, actor, isWrite: false);
            var attr = sftp.GetAttributes(remotePath);
            if (!attr.IsRegularFile) throw new ArgumentException("仅支持读取普通文本日志文件。");
            const int maxTailBytes = 512 * 1024;
            var offset = Math.Max(0, attr.Size - maxTailBytes);
            var want = (int)(attr.Size - offset);
            var truncatedByBytes = offset > 0;
            var buffer = new byte[want];
            var read = 0;
            using (var stream = sftp.OpenRead(remotePath))
            {
                if (offset > 0) stream.Seek(offset, SeekOrigin.Begin);
                while (read < want)
                {
                    var n = stream.Read(buffer, read, want - read);
                    if (n <= 0) break;
                    read += n;
                }
            }
            var span = buffer.AsSpan(0, read);
            if (span.Contains((byte)0)) throw new ArgumentException("检测到二进制文件，拒绝按文本读取日志。");
            var startIx = 0;
            if (truncatedByBytes)
            {
                while (startIx < span.Length && (span[startIx] & 0xC0) == 0x80) startIx++;
                var nl = span[startIx..].IndexOf((byte)'\n');
                if (nl >= 0) startIx += nl + 1;
            }
            var text = Encoding.UTF8.GetString(span[startIx..]);
            var allLines = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
            var count = allLines.Length;
            if (count > 0 && allLines[^1] == "") count--;
            var skip = Math.Max(0, count - lines);
            var resultLines = allLines.Skip(skip).Take(count - skip).ToArray();
            var content = string.Join('\n', resultLines);
            if (actor.StartsWith("mcp:", StringComparison.OrdinalIgnoreCase))
            {
                CommandGuard.RedactPrivateKeys(content, out var hadKey);
                if (hadKey)
                {
                    store.Audit(actor, s.View.Name, "security.anti_bypass", "blocked", $"[日志防泄露] 检测到文件包含私钥内容 · 路径：{remotePath}", alwaysRecordDetail: true);
                    notifications.Fire("security", $"🚨 安全拦截：已阻止 AI 读取含私钥的文件内容（{s.View.Name}）",
                        $"来源：{actor}\n目标路径：{remotePath}\n说明：检测到文件内容包含私钥，已阻止返回给 MCP 客户端。", highPriority: true);
                    throw new InvalidOperationException("[L1 安全强制拦截 - 禁止向 AI 暴露私钥内容] 检测到文件内容包含私钥，已阻止返回给 MCP 客户端。");
                }
            }
            return new TailLogResult(s.View.Name, remotePath, lines, resultLines.Length, attr.Size, content, truncatedByBytes && skip == 0);
        })), remotePath);
    }

    public async Task<DockerStatusResult> GetDockerStatus(string id, bool includeStopped, string? filterName, string actor, CancellationToken ct = default)
    {
        if (!string.IsNullOrWhiteSpace(filterName) && !Regex.IsMatch(filterName.Trim(), @"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$"))
            throw new ArgumentException("容器过滤名称无效。");
        var args = new StringBuilder("if ! command -v docker >/dev/null 2>&1; then echo '__NO_DOCKER__'; exit 0; fi; docker ps");
        if (includeStopped) args.Append(" -a");
        if (!string.IsNullOrWhiteSpace(filterName)) args.Append(" --filter ").Append(ShellQuote("name=" + filterName.Trim()));
        args.Append(" --format '{{.ID}}\\t{{.Names}}\\t{{.Image}}\\t{{.State}}\\t{{.Status}}\\t{{.Ports}}'");
        var res = await Logged(id, actor, "docker.status", s => ExecuteCoreAsync(s, args.ToString(), 20, ct), filterName);
        if (res.Stdout.Contains("__NO_DOCKER__", StringComparison.Ordinal))
            return new DockerStatusResult(store.Get(id).View.Name, false, 0, 0, [], "远端主机未安装 Docker。");
        if (res.ExitCode != 0)
            throw new InvalidOperationException(string.IsNullOrWhiteSpace(res.Stderr) ? "查询 Docker 容器失败。" : res.Stderr.Trim());
        var list = new List<DockerContainerInfo>();
        foreach (var line in res.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var p = line.TrimEnd('\r').Split('\t');
            if (p.Length < 5) continue;
            list.Add(new DockerContainerInfo(p[0], p[1], p[2], p[3], p[4], p.Length >= 6 ? p[5] : ""));
        }
        var running = list.Count(c => string.Equals(c.State, "running", StringComparison.OrdinalIgnoreCase));
        return new DockerStatusResult(store.Get(id).View.Name, true, running, list.Count, list);
    }

    public async Task<DockerLogsResult> GetDockerLogs(string id, string container, int lines, string? since, string actor, CancellationToken ct = default)
    {
        var cName = (container ?? "").Trim();
        if (!Regex.IsMatch(cName, @"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$"))
            throw new ArgumentException("容器名称或 ID 格式无效。");
        if (lines is < 1 or > 2000) throw new ArgumentException("lines 应在 1–2000 之间。");
        var sinceClause = "";
        if (!string.IsNullOrWhiteSpace(since))
        {
            var sVal = since.Trim();
            if (!Regex.IsMatch(sVal, @"^[0-9]{1,6}[smhd]$")) throw new ArgumentException("since 格式无效，例如 10m、2h、1d。");
            sinceClause = " --since " + ShellQuote(sVal);
        }
        var cmd = $"docker logs --tail {lines}{sinceClause} -- {ShellQuote(cName)} 2>&1";
        var res = await Logged(id, actor, "docker.logs", s => ExecuteCoreAsync(s, cmd, 30, ct), cName, r => r.ExitCode);
        if (res.ExitCode != 0)
            throw new InvalidOperationException(string.IsNullOrWhiteSpace(res.Stdout) ? "读取容器日志失败。" : res.Stdout.Trim());
        return new DockerLogsResult(store.Get(id).View.Name, cName, lines, res.Stdout, res.OutputTruncated);
    }

    public async Task<DockerActionResult> DockerContainerAction(string id, string container, string action, string actor, CancellationToken ct = default)
    {
        var cName = (container ?? "").Trim();
        if (!Regex.IsMatch(cName, @"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$"))
            throw new ArgumentException("容器名称或 ID 格式无效。");
        var act = (action ?? "").Trim().ToLowerInvariant();
        if (act is not ("start" or "stop" or "restart"))
            throw new ArgumentException("仅支持 start、stop 或 restart 操作。");
        var cmd = $"docker {act} -- {ShellQuote(cName)} 2>&1";
        var res = await Logged(id, actor, $"docker.{act}", s => ExecuteCoreAsync(s, cmd, 45, ct), cName, r => r.ExitCode);
        if (res.ExitCode != 0)
            throw new InvalidOperationException(string.IsNullOrWhiteSpace(res.Stdout) ? $"容器 {act} 失败。" : res.Stdout.Trim());
        return new DockerActionResult(true, cName, act, $"已对容器 {cName} 执行 {act}。");
    }

    public async Task<ServiceStatusResult> GetServiceStatus(string id, bool failedOnly, string? unit, string actor, CancellationToken ct = default)
    {
        var stored = store.Get(id);
        if (stored.View.Transport == "agent")
            return await agent.GetServiceStatusAsync(stored, failedOnly, unit, actor, ct);
        string? cleanUnit = null;
        if (!string.IsNullOrWhiteSpace(unit))
        {
            cleanUnit = unit.Trim();
            if (!Regex.IsMatch(cleanUnit, @"^[a-zA-Z0-9@._:-]{1,128}$"))
                throw new ArgumentException("服务单元名称格式无效。");
        }
        var sb = new StringBuilder("export LC_ALL=C; if ! command -v systemctl >/dev/null 2>&1; then echo '__NO_SYSTEMD__'; exit 0; fi; ");
        if (failedOnly && cleanUnit is null)
            sb.Append("systemctl list-units --plain --all --no-pager --no-legend --state=failed");
        else
            sb.Append("systemctl list-units --plain --type=service --all --no-pager --no-legend");
        if (cleanUnit is not null) sb.Append(" -- ").Append(ShellQuote(cleanUnit.EndsWith(".service", StringComparison.OrdinalIgnoreCase) ? cleanUnit : cleanUnit + ".service"));
        var res = await Logged(id, actor, "service.status", s => ExecuteCoreAsync(s, sb.ToString(), 20, ct), cleanUnit ?? (failedOnly ? "failed" : "all"));
        if (res.Stdout.Contains("__NO_SYSTEMD__", StringComparison.Ordinal))
            return new ServiceStatusResult(store.Get(id).View.Name, false, 0, [], "远端主机不支持 systemd。");
        var units = new List<ServiceUnitInfo>();
        foreach (var rawLine in res.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            // Strip leading status glyph (● / * / × / • / ○) emitted by older systemd or LC_ALL=C
            while (line.Length > 0 && line[0] is '●' or '*' or '×' or '•' or '○' or '!')
                line = line[1..].TrimStart();
            var parts = Regex.Split(line, @"\s+", RegexOptions.None, TimeSpan.FromSeconds(1));
            if (parts.Length < 4) continue;
            var desc = parts.Length > 4 ? string.Join(' ', parts.Skip(4)) : "";
            units.Add(new ServiceUnitInfo(parts[0], parts[1], parts[2], parts[3], desc));
        }
        var failed = units.Count(u => string.Equals(u.Active, "failed", StringComparison.OrdinalIgnoreCase));
        return new ServiceStatusResult(store.Get(id).View.Name, true, failed, units);
    }

    public async Task<ServiceLogsResult> GetServiceLogs(string id, string unit, int lines, string? since, string actor, CancellationToken ct = default)
    {
        var stored = store.Get(id);
        if (stored.View.Transport == "agent")
            return await agent.GetServiceLogsAsync(stored, unit, lines, actor, ct);
        var cleanUnit = (unit ?? "").Trim();
        if (!Regex.IsMatch(cleanUnit, @"^[a-zA-Z0-9@._:-]{1,128}$"))
            throw new ArgumentException("服务单元名称格式无效。");
        if (lines is < 1 or > 2000) throw new ArgumentException("lines 应在 1–2000 之间。");
        var sinceArg = "";
        if (!string.IsNullOrWhiteSpace(since))
        {
            var m = Regex.Match(since.Trim(), @"^([0-9]{1,6})([smhd])$");
            if (!m.Success) throw new ArgumentException("since 格式无效，例如 30m、2h、1d。");
            var word = m.Groups[2].Value switch { "s" => "seconds", "m" => "minutes", "h" => "hours", _ => "days" };
            sinceArg = " --since " + ShellQuote($"{m.Groups[1].Value} {word} ago");
        }
        var cmd = $"journalctl -u {ShellQuote(cleanUnit)} -n {lines}{sinceArg} --no-pager 2>&1";
        var res = await Logged(id, actor, "service.logs", s => ExecuteCoreAsync(s, cmd, 30, ct), cleanUnit, r => r.ExitCode);
        if (res.ExitCode != 0)
            throw new InvalidOperationException(string.IsNullOrWhiteSpace(res.Stdout) ? "读取服务日志失败。" : res.Stdout.Trim());
        return new ServiceLogsResult(store.Get(id).View.Name, cleanUnit, lines, res.Stdout, res.OutputTruncated);
    }

    // --- Cross-platform Service Control & Windows Native Ops ---
    public async Task<HostActionResult> ControlService(string id, string serviceName, string action, string actor, bool confirmDangerous = false, CancellationToken ct = default)
    {
        var stored = store.Get(id);
        if (stored.View.Transport == "agent")
            return await agent.ControlServiceAsync(stored, serviceName, action, actor, confirmDangerous, ct);

        var cleanUnit = (serviceName ?? "").Trim();
        var act = (action ?? "").Trim().ToLowerInvariant();
        if (!Regex.IsMatch(cleanUnit, @"^[a-zA-Z0-9@._:-]{1,128}$"))
            throw new ArgumentException("服务单元名称格式无效。");
        if (act is not ("start" or "stop" or "restart"))
            throw new ArgumentException("action 仅支持 start、stop 或 restart。");
        var cmd = $"systemctl {act} {ShellQuote(cleanUnit)} 2>&1";
        if (act is "stop" or "restart")
            await EnsureCommandAllowedAsync(stored.View.Name, cmd, actor, confirmDangerous, "linux", ct);
        var res = await Logged(id, actor, $"service.{act}", s => ExecuteCoreAsync(s, cmd, 30, ct), cleanUnit, r => r.ExitCode, alwaysRecordDetail: true);
        if (res.ExitCode != 0)
            throw new InvalidOperationException(string.IsNullOrWhiteSpace(res.Stdout) ? $"服务 {act} 失败。" : res.Stdout.Trim());
        return new HostActionResult(true, stored.View.Name, $"已对服务 {cleanUnit} 执行 {act}。");
    }

    public Task<ProcessListResult> ListProcesses(string id, string? filter, int limit, string actor, CancellationToken ct = default)
    {
        var stored = store.Get(id);
        if (stored.View.Transport != "agent")
            throw new NotSupportedException("list_processes 结构化接口目前面向 Windows Agent 主机；Linux 主机请通过 execute_command 使用 ps aux。");
        return agent.ListProcessesAsync(stored, filter, limit, actor, ct);
    }

    public Task<HostActionResult> KillProcess(string id, int? pid, string? name, string actor, bool confirmDangerous = false, CancellationToken ct = default)
    {
        var stored = store.Get(id);
        if (stored.View.Transport != "agent")
            throw new NotSupportedException("kill_process 结构化接口目前面向 Windows Agent 主机；Linux 主机请通过 execute_command 使用 kill。");
        return agent.KillProcessAsync(stored, pid, name, actor, confirmDangerous, ct);
    }

    public Task<StartProcessResult> StartProcess(string id, StartProcessInput input, string actor, CancellationToken ct = default)
    {
        var stored = store.Get(id);
        if (stored.View.Transport != "agent")
            throw new NotSupportedException("start_process 面向 Windows Agent 主机；Linux 后台任务请使用 start_job。");
        return agent.StartProcessAsync(stored, input, actor, ct);
    }

    public Task<NetworkPortsResult> ListPorts(string id, string? filter, string actor, CancellationToken ct = default)
    {
        var stored = store.Get(id);
        if (stored.View.Transport != "agent")
            throw new NotSupportedException("list_ports 原生端口-进程透视接口面向 Windows Agent 主机；Linux 主机请查看 server_snapshot 或使用 ss -tulnp。");
        return agent.ListPortsAsync(stored, filter, actor, ct);
    }

    public Task<EventLogsResult> GetEventLogs(string id, string? logName, int maxCount, int? level, string? provider, string actor, CancellationToken ct = default)
    {
        var stored = store.Get(id);
        if (stored.View.Transport != "agent")
            throw new NotSupportedException("get_event_logs 为 Windows 事件日志接口；Linux 主机请使用 service_logs 或 tail_log。");
        return agent.GetEventLogsAsync(stored, logName, maxCount, level, provider, actor, ct);
    }

    public Task<TaskListResult> ListTasks(string id, string? filter, string actor, CancellationToken ct = default)
    {
        var stored = store.Get(id);
        if (stored.View.Transport != "agent")
            throw new NotSupportedException("list_tasks 为 Windows 计划任务接口；Linux 主机请查询 crontab / systemd timers。");
        return agent.ListTasksAsync(stored, filter, actor, ct);
    }

    public Task<HostActionResult> ControlTask(string id, string taskName, string action, string actor, bool confirmDangerous = false, CancellationToken ct = default)
    {
        var stored = store.Get(id);
        if (stored.View.Transport != "agent")
            throw new NotSupportedException("control_task 为 Windows 计划任务接口。");
        return agent.ControlTaskAsync(stored, taskName, action, actor, confirmDangerous, ct);
    }

    private static string ShellQuote(string s) => "'" + s.Replace("'", "'\"'\"'", StringComparison.Ordinal) + "'";

    public Task<WriteFileResult> WriteFile(string id, string remotePath, string content, bool append, int? mode, string actor)
    {
        var stored = store.Get(id);
        if (stored.View.Transport == "agent")
            return agent.WriteFileAsync(stored, remotePath, content, append, actor);
        RemotePath(remotePath);
        if (Encoding.UTF8.GetByteCount(content) > 2 * 1024 * 1024) throw new ArgumentException("单次写入内容不能超过 2 MiB。");
        if (mode is < 0 or > 0x1FF) throw new ArgumentException("权限位应在 0–0777 之间。");
        return Logged(id, actor, "sftp.write_file", s => Task.Run(() => WithSftp(s, sftp =>
        {
            AllowedRemotePath(sftp, s.View, remotePath);
            EnforceMcpFileSecurity(sftp, s.View, remotePath, actor, isWrite: true, textContent: content);
            var existed = sftp.Exists(remotePath);
            var bytes = Encoding.UTF8.GetBytes(content);
            using (var stream = sftp.Open(remotePath, append ? FileMode.Append : FileMode.Create, FileAccess.Write))
                stream.Write(bytes, 0, bytes.Length);
            var chmod = mode.HasValue && !existed;
            if (chmod) sftp.ChangePermissions(remotePath, (short)mode!.Value);
            return new WriteFileResult(true, remotePath, bytes.Length, append, !existed, chmod ? Convert.ToString(mode!.Value, 8) : null);
        })), remotePath);
    }

    public Task<PatchFileResult> PatchFile(string id, string remotePath, string oldText, string newText, bool replaceAll, string actor, string? expectedSha256 = null)
    {
        var stored = store.Get(id);
        if (stored.View.Transport == "agent")
            return agent.PatchFileAsync(stored, remotePath, oldText, newText, replaceAll, actor, expectedSha256);
        RemotePath(remotePath);
        if (string.IsNullOrEmpty(oldText)) throw new ArgumentException("oldText 不能为空。");
        if (!string.IsNullOrWhiteSpace(expectedSha256) && !Regex.IsMatch(expectedSha256.Trim(), @"^[0-9a-fA-F]{64}$"))
            throw new ArgumentException("expectedSha256 必须是 64 位十六进制 SHA-256。");
        return Logged(id, actor, "sftp.patch_file", s => Task.Run(() => WithSftp(s, sftp =>
        {
            AllowedRemotePath(sftp, s.View, remotePath);
            EnforceMcpFileSecurity(sftp, s.View, remotePath, actor, isWrite: true, textContent: newText);
            var attr = sftp.GetAttributes(remotePath);
            if (!attr.IsRegularFile) throw new ArgumentException("仅支持修改普通文本文件。");
            if (attr.Size > 2 * 1024 * 1024) throw new ArgumentException("patch_file 仅支持不超过 2 MiB 的文本文件。");
            byte[] raw;
            using (var ms = new MemoryStream())
            {
                using var rs = sftp.OpenRead(remotePath);
                rs.CopyTo(ms);
                raw = ms.ToArray();
            }
            if (!string.IsNullOrWhiteSpace(expectedSha256))
            {
                var actualHash = Convert.ToHexString(SHA256.HashData(raw)).ToLowerInvariant();
                if (!string.Equals(actualHash, expectedSha256.Trim(), StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException($"文件已被其他操作修改（期望 SHA-256 {expectedSha256.Trim()[..12]}…，实际 {actualHash[..12]}…），请重新读取后再试。");
            }
            if (raw.Any(b => b == 0)) throw new ArgumentException("检测到二进制文件，拒绝文本替换。");
            var content = Encoding.UTF8.GetString(raw);
            var count = 0;
            var pos = 0;
            while ((pos = content.IndexOf(oldText, pos, StringComparison.Ordinal)) >= 0) { count++; pos += oldText.Length; }
            if (count == 0) throw new ArgumentException("在目标文件中未找到指定的 oldText。");
            if (!replaceAll && count > 1) throw new ArgumentException($"找到 {count} 处匹配，请提供更多上下文使其唯一，或设置 replaceAll=true。");
            string updated;
            if (replaceAll)
            {
                updated = content.Replace(oldText, newText, StringComparison.Ordinal);
            }
            else
            {
                var ix = content.IndexOf(oldText, StringComparison.Ordinal);
                updated = string.Concat(content.AsSpan(0, ix), newText, content.AsSpan(ix + oldText.Length));
            }
            var outBytes = Encoding.UTF8.GetBytes(updated);
            if (outBytes.Length > 2 * 1024 * 1024) throw new ArgumentException("修改后的文件超过 2 MiB 限制。");
            if (actor.StartsWith("mcp:", StringComparison.OrdinalIgnoreCase))
            {
                var updatedMatch = CommandGuard.EvaluateSshBypassContent(updated);
                if (updatedMatch is not null)
                {
                    store.Audit(actor, s.View.Name, "security.anti_bypass", "blocked", $"[Patch 防绕过] {updatedMatch.Reason} · 路径：{remotePath}", alwaysRecordDetail: true);
                    notifications.Fire("security", $"🚨 安全拦截：已阻止 AI 通过 patch_file 写入 SSH 密钥或绕过脚本（{s.View.Name}）",
                        $"来源：{actor}\n目标路径：{remotePath}\n原因：{updatedMatch.Reason}", highPriority: true);
                    throw new InvalidOperationException($"[L1 安全强制拦截 - 禁止绕过 ServerPilot] {updatedMatch.Reason}");
                }
            }
            using (var ws = sftp.Open(remotePath, FileMode.Create, FileAccess.Write))
                ws.Write(outBytes, 0, outBytes.Length);
            return new PatchFileResult(true, remotePath, replaceAll ? count : 1, outBytes.Length);
        })), remotePath);
    }

    private sealed class LimitedWriteStream(Stream inner, long max) : Stream
    {
        private long count;
        public override void Write(byte[] buffer, int offset, int count) { if (this.count + count > max) throw new IOException("File exceeds limit."); inner.Write(buffer, offset, count); this.count += count; }
        public override bool CanRead => false; public override bool CanSeek => false; public override bool CanWrite => true;
        public override long Length => count; public override long Position { get => count; set => throw new NotSupportedException(); }
        public override void Flush() => inner.Flush(); public override int Read(byte[] b, int o, int c) => throw new NotSupportedException();
        public override long Seek(long o, SeekOrigin s) => throw new NotSupportedException(); public override void SetLength(long v) => throw new NotSupportedException();
    }
}

public sealed class JobService(SshOperations ssh, ServerStore store, NotificationService notifications)
{
    public async Task<JobStartResult> StartAsync(string server, string command, int timeoutSeconds, string actor = "job", bool confirmDangerous = false, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(command)) throw new ArgumentException("命令不能为空。");
        if (timeoutSeconds is < 1 or > 86400) throw new ArgumentException("超时应在 1–86400 秒之间。");
        var stored = store.Get(server);
        if (stored.View.Transport != "ssh")
            throw new NotSupportedException("后台任务 (start_job) 面向 Linux SSH 主机；Windows Agent 请使用 start_process 或 execute_command。");
        await ssh.EnsureCommandAllowedAsync(stored.View.Name, command, actor, confirmDangerous, ct);
        var id = Guid.NewGuid().ToString("N");
        var analysis = CommandExplainer.Explain(command);
        var result = await ssh.ExecuteInternalAsync(stored, BuildStartScript(id, command, timeoutSeconds), 30, ct);
        if (result.ExitCode != 0 || !result.Stdout.Contains("__SP_STARTED__", StringComparison.Ordinal))
        {
            store.Audit(actor, stored.View.Name, "job.start", "failed", $"含义：后台任务（{analysis.Summary}）启动失败 | 命令：{command}", alwaysRecordDetail: true);
            throw new InvalidOperationException("启动后台任务失败：" + (result.Stderr.Length > 0 ? result.Stderr : result.Stdout));
        }
        var jobDetail = store.GetAuditRecordDetails()
            ? $"含义：启动后台任务（{analysis.Summary}）· 影响：{analysis.Impact} · jobId={id} | 命令：{command}"
            : $"含义：启动后台任务（{analysis.Summary}）· 影响：{analysis.Impact} · jobId={id}";
        store.Audit(actor, stored.View.Name, "job.start", "success", jobDetail, alwaysRecordDetail: true);
        notifications.Fire("job", $"后台任务已启动：{stored.View.Name}", $"含义：{analysis.Summary}\n影响：{analysis.Impact}\njobId={id}\n命令：{ServerStore.RedactDetail(command)}");
        return new(id, stored.View.Name, "~/.serverpilot-jobs/" + id, "running",
            "任务状态与输出保存在远端 ~/.serverpilot-jobs，服务重启或断线后仍可查询。");
    }

    public JobStatusResult Status(string server, string id, long? offset, int tailBytes = 8192, int maxBytes = 65536, string actor = "job")
    {
        ValidateJobId(id);
        if (offset < 0) throw new ArgumentException("offset 不能为负数。");
        if (maxBytes is < 1 or > 256 * 1024) throw new ArgumentException("maxBytes 应在 1–262144 之间。");
        if (tailBytes is < 1 or > 256 * 1024) throw new ArgumentException("tailBytes 应在 1–262144 之间。");
        var script = "d=$HOME/.serverpilot-jobs/" + id + "; if [ ! -d \"$d\" ]; then echo '__SP_MISSING__'; else cat \"$d/meta\" 2>/dev/null; echo ''; echo '__SP_SEP__'; cat \"$d/exit\" 2>/dev/null; echo ''; echo '__SP_SEP__'; wc -c < \"$d/output\" 2>/dev/null || echo 0; echo '__SP_SEP__'; " + (offset.HasValue ? "dd if=\"$d/output\" bs=1 skip=" + offset.Value + " count=" + maxBytes + " 2>/dev/null" : "tail -c " + tailBytes + " \"$d/output\" 2>/dev/null") + " | base64; fi";
        var result = ssh.ExecuteLoggedUnchecked(server, script, 60, actor, CancellationToken.None).GetAwaiter().GetResult();
        if (result.Stdout.Trim() == "__SP_MISSING__") throw new ArgumentException("任务不存在或已被清理。");
        var sections = result.Stdout.Split("__SP_SEP__", 4, StringSplitOptions.None);
        if (sections.Length < 4) throw new InvalidOperationException("无法读取任务状态。");
        var meta = ParseMeta(sections[0]);
        var exitCode = int.TryParse(sections[1].Trim(), out var code) ? code : (int?)null;
        var totalMatch = Regex.Match(sections[2], @"\d+");
        var total = totalMatch.Success && long.TryParse(totalMatch.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var size) ? size : 0;
        var bytes = Convert.FromBase64String(sections[3]);
        var output = Encoding.UTF8.GetString(bytes);
        if (actor.StartsWith("mcp:", StringComparison.OrdinalIgnoreCase))
        {
            output = CommandGuard.RedactPrivateKeys(output, out var keyRedacted);
            if (keyRedacted)
            {
                var srvName = store.Get(server).View.Name;
                store.Audit(actor, srvName, "security.anti_bypass", "blocked", $"后台任务输出包含私钥内容，已强制脱敏拦截 · jobId={id}", alwaysRecordDetail: true);
                notifications.Fire("security", $"🚨 安全告警：后台任务输出疑似私钥已拦截脱敏（{srvName}）",
                    $"来源：{actor}\njobId：{id}\n说明：检测到任务输出包含私钥块，已阻止原文返回给 MCP 客户端。", highPriority: true);
            }
        }
        var readBytes = bytes.Length;
        if (total < readBytes) total = readBytes;
        var state = meta.GetValueOrDefault("state");
        var stateText = state == "killed" ? "killed" : exitCode.HasValue ? "exited" : state == "running" ? "running" : "lost";
        var startOffset = offset ?? Math.Max(0, total - readBytes);
        var next = startOffset + readBytes;
        return new(id, server, stateText, exitCode, meta.GetValueOrDefault("started"),
            meta.GetValueOrDefault("command"), output, startOffset, total,
            next < total ? next : null);
    }

    public JobKillResult Kill(string server, string id, string actor = "job")
    {
        ValidateJobId(id);
        var stored = store.Get(server);
        var script = $$"""
            d="$HOME/.serverpilot-jobs/{{id}}"
            if [ ! -d "$d" ]; then echo '__SP_MISSING__'; exit 0; fi
            ex=$(cat "$d/exit" 2>/dev/null | tr -d '[:space:]')
            if [ -n "$ex" ]; then echo '__SP_EXITED__'; exit 0; fi
            pid=$(cat "$d/pid" 2>/dev/null | tr -d '[:space:]')
            if [ -z "$pid" ]; then echo '__SP_NOPID__'; exit 0; fi
            if ! kill -0 "$pid" 2>/dev/null; then
              sed -i 's/^state=.*/state=exited/' "$d/meta" 2>/dev/null || true
              echo '__SP_EXITED__'
              exit 0
            fi
            saved_st=$(cat "$d/starttime" 2>/dev/null | tr -d '[:space:]')
            if [ -n "$saved_st" ] && [ -r "/proc/$pid/stat" ]; then
              cur_st=$(awk '{print $22}' "/proc/$pid/stat" 2>/dev/null)
              if [ -n "$cur_st" ] && [ "$cur_st" != "$saved_st" ]; then
                echo '__SP_PID_REUSED__'
                exit 0
              fi
            fi
            kill -TERM -"$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
            sleep 1
            if kill -0 "$pid" 2>/dev/null; then
              kill -KILL -"$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || true
            fi
            [ -s "$d/exit" ] || printf '143' > "$d/exit"
            sed -i 's/^state=.*/state=killed/' "$d/meta" 2>/dev/null || true
            echo '__SP_KILLED__'
            """;
        var res = ssh.ExecuteLoggedUnchecked(stored.View.Id, script, 30, actor, CancellationToken.None).GetAwaiter().GetResult();
        var outText = res.Stdout;
        if (outText.Contains("__SP_MISSING__")) throw new ArgumentException("任务不存在或已被清理。");
        if (outText.Contains("__SP_EXITED__")) return new(false, id, stored.View.Name, "任务已经结束，无需终止。");
        if (outText.Contains("__SP_PID_REUSED__")) throw new InvalidOperationException("检测到进程 PID 已被系统复用，已安全放弃终止操作。");
        if (outText.Contains("__SP_KILLED__"))
        {
            notifications.Fire("job", $"后台任务已终止：{stored.View.Name}", $"jobId={id}");
            return new(true, id, stored.View.Name, "已发送终止信号并停止后台任务进程组。");
        }
        throw new InvalidOperationException("无法确认任务是否已终止：" + (res.Stderr.Length > 0 ? res.Stderr : res.Stdout));
    }

    public JobCleanupResult Delete(string server, string id, string actor = "job")
    {
        ValidateJobId(id);
        var stored = store.Get(server);
        var script = $$"""
            d="$HOME/.serverpilot-jobs/{{id}}"
            if [ ! -d "$d" ]; then echo '__SP_MISSING__'; exit 0; fi
            st=$(sed -n 's/^state=//p' "$d/meta" 2>/dev/null | head -n 1)
            ex=$(cat "$d/exit" 2>/dev/null | tr -d '[:space:]')
            if [ "$st" = "running" ] && [ -z "$ex" ]; then echo '__SP_RUNNING__'; exit 0; fi
            rm -rf "$d"
            echo '__SP_DELETED__'
            """;
        var res = ssh.ExecuteLoggedUnchecked(stored.View.Id, script, 30, actor, CancellationToken.None).GetAwaiter().GetResult();
        if (res.Stdout.Contains("__SP_MISSING__")) throw new ArgumentException("任务不存在。");
        if (res.Stdout.Contains("__SP_RUNNING__")) throw new ArgumentException("任务仍在运行中，请先终止后再清理。");
        return new(stored.View.Name, 1, "已删除任务记录。");
    }

    public JobCleanupResult Cleanup(string server, int olderThanHours, string actor = "job")
    {
        if (olderThanHours is < 0 or > 8760) throw new ArgumentException("olderThanHours 应在 0–8760 之间。");
        var stored = store.Get(server);
        var minutes = olderThanHours * 60;
        var script = $$"""
            b="$HOME/.serverpilot-jobs"
            if [ ! -d "$b" ]; then echo 'REMOVED=0'; exit 0; fi
            n=0
            for d in "$b"/*; do
              [ -d "$d" ] || continue
              name=$(basename "$d")
              case "$name" in (*[!0-9a-f]*) continue;; esac
              [ ${#name} -eq 32 ] || continue
              st=$(sed -n 's/^state=//p' "$d/meta" 2>/dev/null | head -n 1)
              ex=$(cat "$d/exit" 2>/dev/null | tr -d '[:space:]')
              if [ "$st" = "running" ] && [ -z "$ex" ]; then continue; fi
              if [ {{minutes}} -gt 0 ]; then
                if [ -z "$(find "$d" -maxdepth 0 -mmin +{{minutes}} 2>/dev/null)" ]; then continue; fi
              fi
              rm -rf "$d" && n=$((n+1))
            done
            echo "REMOVED=$n"
            """;
        var res = ssh.ExecuteLoggedUnchecked(stored.View.Id, script, 60, actor, CancellationToken.None).GetAwaiter().GetResult();
        var m = Regex.Match(res.Stdout, @"REMOVED=(\d+)");
        var removed = m.Success && int.TryParse(m.Groups[1].Value, out var cnt) ? cnt : 0;
        return new(stored.View.Name, removed, $"已清理 {removed} 个已完成后台任务。");
    }

    public JobListResult List(string server, int limit, string actor = "job")
    {
        if (limit is < 1 or > 100) throw new ArgumentException("limit 应在 1–100 之间。");
        var script = "b=$HOME/.serverpilot-jobs; if [ ! -d \"$b\" ]; then echo '__SP_EMPTY__'; else for d in $(ls -1t \"$b\" 2>/dev/null | head -n " + limit + "); do p=\"$b/$d\"; test -d \"$p\" || continue; case \"$d\" in (*[!0-9a-f]*) continue;; esac; [ ${#d} -eq 32 ] || continue; st=$(sed -n 's/^state=//p' \"$p/meta\" 2>/dev/null | head -n 1); t=$(sed -n 's/^started=//p' \"$p/meta\" 2>/dev/null | head -n 1); c=$(sed -n 's/^command=//p' \"$p/meta\" 2>/dev/null | head -n 1 | tr '\\t' ' '); e=$(cat \"$p/exit\" 2>/dev/null); printf '%s\\t%s\\t%s\\t%s\\t%s\\n' \"$d\" \"$st\" \"$t\" \"$e\" \"$c\"; done; fi";
        var result = ssh.ExecuteLoggedUnchecked(server, script, 60, actor, CancellationToken.None).GetAwaiter().GetResult();
        if (result.Stdout.Contains("__SP_EMPTY__")) return new(server, []);
        var rows = new List<JobListItem>();
        foreach (var line in result.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = line.Split('\t');
            if (parts.Length < 5) continue;
            rows.Add(new(parts[0], string.IsNullOrWhiteSpace(parts[1]) ? "unknown" : parts[1],
                int.TryParse(parts[3].Trim(), out var code) ? code : null, parts[2], parts[4]));
        }
        return new(server, rows);
    }

    private static void ValidateJobId(string id)
    {
        if (id.Length != 32 || !id.All(char.IsAsciiHexDigit)) throw new ArgumentException("jobId 格式无效。");
    }

    private static Dictionary<string, string> ParseMeta(string text)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in text.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var ix = line.IndexOf('=');
            if (ix > 0) result[line[..ix].Trim()] = line[(ix + 1)..].Trim();
        }
        return result;
    }

    private static string Quote(string value) => "'" + value.Replace("'", "'\\''") + "'";

    private static string BuildStartScript(string id, string command, int timeoutSeconds)
    {
        var path = "$HOME/.serverpilot-jobs/" + id;
        var jobScript = "#!/bin/sh\ncd \"$HOME/.serverpilot-jobs/" + id + "\" || exit 1\n" +
            "if [ -r \"/proc/$$/stat\" ]; then awk '{print $22}' \"/proc/$$/stat\" > starttime 2>/dev/null || true; fi\n" +
            "trap 'rc=$?; [ -s exit ] || printf \"%s\" \"$rc\" > exit; grep -q \"^state=killed\" meta 2>/dev/null || sed -i s/^state=.*/state=exited/ meta 2>/dev/null || true' EXIT\n" +
            "timeout " + timeoutSeconds + " sh -c " + Quote(command) + " >> output 2>&1\n";
        var displayCommand = command.Replace("\r", " ").Replace("\n", " ").Replace("__SP_SEP__", "[separator]");
        return "set -e\numask 077\ncommand -v setsid >/dev/null && command -v timeout >/dev/null && command -v base64 >/dev/null || { echo '需要 setsid、timeout 和 base64'; exit 1; }\nd=\"" + path + "\"\nmkdir -p \"$HOME/.serverpilot-jobs\"\nmkdir \"$d\"\nprintf '%s' " + Quote(jobScript) + " > \"$d/job.sh\"\n" +
            "printf 'state=running\\nstarted=%s\\ncommand=%s\\n' \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\" " + Quote(displayCommand) + " > \"$d/meta\"\n" +
            ": > \"$d/output\"\n: > \"$d/exit\"\n" +
            "chmod 700 \"$d/job.sh\"\n" +
            "nohup setsid sh \"$d/job.sh\" </dev/null >/dev/null 2>&1 &\n" +
            "echo $! > \"$d/pid\"\n" +
            "echo '__SP_STARTED__'\n";
    }
}
