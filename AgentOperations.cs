using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using ServerPilot.AgentProtocol;

namespace ServerPilot;

public sealed class AgentOperations : IDisposable
{
    private const long MaxFileBytes = 512L * 1024 * 1024;
    private static readonly TimeSpan IdleTimeout = TimeSpan.FromHours(1);

    private readonly ServerStore _store;
    private readonly AppOptions _options;
    private readonly NotificationService _notifications;
    private readonly ILogger<AgentOperations> _logger;
    private readonly ConcurrentDictionary<string, AgentSlot> _slots = new(StringComparer.Ordinal);
    private readonly Timer _evictionTimer;

    private Func<StoredServer, (string Host, int Port, IDisposable? Tunnel)>? _jumpTunnelProvider;
    private Action<StoredServer, string, bool>? _accessGuard;
    private Func<string, string, string, bool, string, CancellationToken, Task>? _commandGuard;

    public AgentOperations(
        ServerStore store,
        AppOptions options,
        NotificationService notifications,
        ILogger<AgentOperations> logger)
    {
        _store = store;
        _options = options;
        _notifications = notifications;
        _logger = logger;
        _store.ServerChanged += InvalidateServer;
        _evictionTimer = new Timer(_ => EvictIdle(), null, TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(5));
    }

    internal void ConfigureHostBridge(
        Func<StoredServer, (string Host, int Port, IDisposable? Tunnel)> jumpTunnelProvider,
        Action<StoredServer, string, bool> accessGuard,
        Func<string, string, string, bool, string, CancellationToken, Task> commandGuard)
    {
        _jumpTunnelProvider = jumpTunnelProvider;
        _accessGuard = accessGuard;
        _commandGuard = commandGuard;
    }

    private sealed class AgentSlot : IDisposable
    {
        public SemaphoreSlim ConnectLock { get; } = new(1, 1);
        public SemaphoreSlim SendLock { get; } = new(1, 1);
        public ConcurrentDictionary<string, TaskCompletionSource<AgentMessage>> Pending { get; } = new(StringComparer.Ordinal);
        public TcpClient? Tcp { get; set; }
        public SslStream? Stream { get; set; }
        public IDisposable? Tunnel { get; set; }
        public CancellationTokenSource? SessionCts { get; set; }
        public AgentSystemInfo? SystemInfo { get; set; }
        public DateTime LastUsedUtc { get; set; } = DateTime.UtcNow;
        public string PoolKey { get; set; } = "";

        public bool IsConnected => Tcp is { Connected: true } && Stream is not null;

        public void Disconnect(string? reason = null)
        {
            var cts = SessionCts; SessionCts = null;
            try { cts?.Cancel(); } catch { }
            try { cts?.Dispose(); } catch { }
            try { Stream?.Dispose(); } catch { }
            try { Tcp?.Dispose(); } catch { }
            try { Tunnel?.Dispose(); } catch { }
            Stream = null;
            Tcp = null;
            Tunnel = null;
            foreach (var kv in Pending)
            {
                if (Pending.TryRemove(kv.Key, out var tcs))
                    tcs.TrySetException(new IOException(reason ?? "Agent connection closed."));
            }
        }

        public void Dispose()
        {
            Disconnect("Disposed");
            ConnectLock.Dispose();
            SendLock.Dispose();
        }
    }

    public void InvalidateServer(string serverId)
    {
        if (_slots.TryRemove(serverId, out var slot))
            try { slot.Dispose(); } catch { }
    }

    public void CloseConnectionsForServers(HashSet<string> serverIds)
    {
        foreach (var sid in serverIds) InvalidateServer(sid);
    }

    public void CloseAllConnectionsForSeal()
    {
        foreach (var k in _slots.Keys.ToList())
            if (_slots.TryRemove(k, out var slot))
                try { slot.Dispose(); } catch { }
    }

    private void EvictIdle()
    {
        var cutoff = DateTime.UtcNow - IdleTimeout;
        foreach (var kv in _slots)
        {
            if (kv.Value.IsConnected && kv.Value.LastUsedUtc < cutoff && kv.Value.Pending.IsEmpty)
                kv.Value.Disconnect("Idle timeout");
        }
    }

    public void Dispose()
    {
        _evictionTimer.Dispose();
        CloseAllConnectionsForSeal();
    }

    private static string ComputePoolKey(StoredServer server) =>
        $"{server.View.Id}|{server.View.Host}|{server.View.Port}|{server.View.HostFingerprint}|{server.View.JumpServerId}|{server.View.Proxy}|{server.View.UpdatedAt}";

    private void GuardAccess(StoredServer server, string actor, bool countBurst = true)
    {
        _accessGuard?.Invoke(server, actor, countBurst);
    }

    private Task EnforceCommandAsync(string serverLabel, string command, string actor, bool confirmDangerous, CancellationToken ct)
    {
        if (_commandGuard is null) return Task.CompletedTask;
        return _commandGuard(serverLabel, command, actor, confirmDangerous, "windows", ct);
    }

    private async Task<T> LoggedAsync<T>(
        StoredServer server,
        string actor,
        string action,
        Func<Task<T>> perform,
        string? detail = null,
        Func<T, int?>? exitCodeSelector = null,
        bool alwaysRecordDetail = false,
        bool countBurst = true)
    {
        GuardAccess(server, actor, countBurst);
        var sw = Stopwatch.StartNew();
        try
        {
            var result = await perform().ConfigureAwait(false);
            sw.Stop();
            _store.Audit(actor, server.View.Name, action, "success", detail, exitCodeSelector?.Invoke(result), sw.ElapsedMilliseconds, alwaysRecordDetail: alwaysRecordDetail);
            return result;
        }
        catch (Exception e)
        {
            sw.Stop();
            _logger.LogWarning("Agent operation {Action} failed for {Server}: {Type} ({Msg})", action, server.View.Name, e.GetType().Name, e.Message);
            _store.Audit(actor, server.View.Name, action, "failed", detail, null, sw.ElapsedMilliseconds, alwaysRecordDetail: alwaysRecordDetail);
            throw;
        }
    }

    // --- TLS Transport & Proxy / Jump Tunnel Support ---

    public async Task<ProbeResult> ProbeAsync(string host, int port, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(host) || host.Length > 255 || host.Any(char.IsWhiteSpace) || host.Contains('/') || host.Contains('@') || port is < 1 or > 65535)
            throw new ArgumentException("服务器地址或端口无效。");

        using var tcp = new TcpClient { NoDelay = true };
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(15));
        await tcp.ConnectAsync(host, port, cts.Token).ConfigureAwait(false);

        string? fingerprint = null;
        string? algorithm = null;
        await using var ssl = new SslStream(tcp.GetStream(), false, (_, cert, _, _) =>
        {
            if (cert is not null)
            {
                fingerprint = AgentFraming.ComputeCertificateFingerprint(cert);
                algorithm = cert is X509Certificate2 c2
                    ? (c2.GetECDsaPublicKey() is not null ? "TLS-ECDSA" : c2.GetRSAPublicKey() is not null ? "TLS-RSA" : "TLS-X509")
                    : "TLS-X509";
            }
            return false; // Stop immediately after capturing certificate; never trust blindly
        });

        try
        {
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = host,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            }, cts.Token).ConfigureAwait(false);
        }
        catch when (fingerprint is not null)
        {
            // Expected because validation callback returned false intentionally
        }

        if (fingerprint is null)
            throw new InvalidOperationException("未能获取 Windows Agent TLS 证书指纹，请检查地址、端口及 Agent 服务状态。");

        return new ProbeResult(fingerprint, algorithm ?? "TLS-ECDSA", "此 TLS 证书指纹来自当前网络连接，请与目标 Windows 运行 ServerPilot.Agent --info 输出的指纹核对无误后再填入。");
    }

    private async Task<(TcpClient Tcp, SslStream Stream, IDisposable? Tunnel, AgentSystemInfo? Info)> OpenAuthenticatedConnectionAsync(
        StoredServer server,
        SemaphoreSlim sendLock,
        CancellationToken ct)
    {
        var targetHost = server.View.Host;
        var targetPort = server.View.Port;
        IDisposable? tunnel = null;
        TcpClient? tcp = null;
        SslStream? ssl = null;

        try
        {
            if (!string.IsNullOrEmpty(server.View.JumpServerId) && _jumpTunnelProvider is not null)
            {
                var (bh, bp, tun) = _jumpTunnelProvider(server);
                targetHost = bh;
                targetPort = bp;
                tunnel = tun;
            }

            var proxyUrl = tunnel is not null ? null : (server.Credential.ProxyUrl ?? (string.IsNullOrWhiteSpace(server.View.Proxy) ? null : server.View.Proxy));

            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            connectCts.CancelAfter(TimeSpan.FromSeconds(15));

            tcp = string.IsNullOrWhiteSpace(proxyUrl)
                ? await ConnectDirectTcpAsync(targetHost, targetPort, connectCts.Token).ConfigureAwait(false)
                : await ConnectViaProxyTcpAsync(targetHost, targetPort, proxyUrl, connectCts.Token).ConfigureAwait(false);

            var expectedFp = server.View.HostFingerprint;
            string? actualFp = null;

            ssl = new SslStream(tcp.GetStream(), false, (_, cert, _, _) =>
            {
                if (cert is null) return false;
                actualFp = AgentFraming.ComputeCertificateFingerprint(cert);
                return Secrets.Equal(actualFp, expectedFp);
            });

            try
            {
                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = server.View.Host,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                }, connectCts.Token).ConfigureAwait(false);
            }
            catch (AuthenticationException) when (actualFp is not null && !Secrets.Equal(actualFp, expectedFp))
            {
                throw new InvalidOperationException($"Agent TLS 证书指纹不匹配（远端：{actualFp}），已拒绝连接以防中间人攻击。");
            }

            await AgentFraming.SendAsync(ssl, new AgentMessage
            {
                Type = AgentMessageTypes.Auth,
                Token = server.Credential.Password ?? ""
            }, sendLock, connectCts.Token).ConfigureAwait(false);

            var reply = await AgentFraming.ReceiveAsync(ssl, connectCts.Token).ConfigureAwait(false);
            if (reply is null || reply.Type != AgentMessageTypes.AuthOk)
                throw new UnauthorizedAccessException(reply?.Message ?? "Windows Agent 认证失败，请检查节点密钥。");

            return (tcp, ssl, tunnel, reply.SystemInfo);
        }
        catch
        {
            try { ssl?.Dispose(); } catch { }
            try { tcp?.Dispose(); } catch { }
            try { tunnel?.Dispose(); } catch { }
            throw;
        }
    }

    private static async Task<TcpClient> ConnectDirectTcpAsync(string host, int port, CancellationToken ct)
    {
        var tcp = new TcpClient { NoDelay = true };
        try
        {
            await tcp.ConnectAsync(host, port, ct).ConfigureAwait(false);
            return tcp;
        }
        catch
        {
            tcp.Dispose();
            throw;
        }
    }

    private static async Task<TcpClient> ConnectViaProxyTcpAsync(string destHost, int destPort, string proxyUrl, CancellationToken ct)
    {
        ServerStore.ValidateProxy(proxyUrl);
        var uri = new Uri(proxyUrl);
        var user = string.IsNullOrEmpty(uri.UserInfo) ? "" : Uri.UnescapeDataString(uri.UserInfo.Split(':', 2)[0]);
        var pass = uri.UserInfo.Contains(':') ? Uri.UnescapeDataString(uri.UserInfo.Split(':', 2)[1]) : "";

        var tcp = new TcpClient { NoDelay = true };
        try
        {
            await tcp.ConnectAsync(uri.Host, uri.Port, ct).ConfigureAwait(false);
            var stream = tcp.GetStream();

            if (uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase))
            {
                var sb = new StringBuilder();
                sb.Append($"CONNECT {destHost}:{destPort} HTTP/1.1\r\nHost: {destHost}:{destPort}\r\n");
                if (!string.IsNullOrEmpty(user) || !string.IsNullOrEmpty(pass))
                {
                    var cred = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{user}:{pass}"));
                    sb.Append($"Proxy-Authorization: Basic {cred}\r\n");
                }
                sb.Append("\r\n");
                await stream.WriteAsync(Encoding.ASCII.GetBytes(sb.ToString()), ct).ConfigureAwait(false);
                var respBuf = new byte[4096];
                var total = 0;
                while (total < respBuf.Length)
                {
                    var n = await stream.ReadAsync(respBuf.AsMemory(total, respBuf.Length - total), ct).ConfigureAwait(false);
                    if (n <= 0) throw new IOException("HTTP proxy closed connection.");
                    total += n;
                    var text = Encoding.ASCII.GetString(respBuf, 0, total);
                    if (text.Contains("\r\n\r\n", StringComparison.Ordinal))
                    {
                        var firstLine = text.Split("\r\n", 2)[0];
                        if (!firstLine.Contains(" 200", StringComparison.Ordinal))
                            throw new IOException($"HTTP proxy CONNECT failed: {firstLine}");
                        return tcp;
                    }
                }
                throw new IOException("HTTP proxy response header too large.");
            }
            else if (uri.Scheme.Equals("socks5", StringComparison.OrdinalIgnoreCase))
            {
                var hasAuth = !string.IsNullOrEmpty(user) || !string.IsNullOrEmpty(pass);
                byte[] greeting = hasAuth ? [0x05, 0x02, 0x00, 0x02] : [0x05, 0x01, 0x00];
                await stream.WriteAsync(greeting, ct).ConfigureAwait(false);
                var gResp = new byte[2];
                await stream.ReadExactlyAsync(gResp, ct).ConfigureAwait(false);
                if (gResp[0] != 0x05 || gResp[1] == 0xFF)
                    throw new IOException("SOCKS5 proxy rejected authentication methods.");
                if (gResp[1] == 0x02)
                {
                    var ub = Encoding.UTF8.GetBytes(user);
                    var pb = Encoding.UTF8.GetBytes(pass);
                    var authReq = new byte[3 + ub.Length + pb.Length];
                    authReq[0] = 0x01;
                    authReq[1] = (byte)ub.Length;
                    ub.CopyTo(authReq, 2);
                    authReq[2 + ub.Length] = (byte)pb.Length;
                    pb.CopyTo(authReq, 3 + ub.Length);
                    await stream.WriteAsync(authReq, ct).ConfigureAwait(false);
                    var aResp = new byte[2];
                    await stream.ReadExactlyAsync(aResp, ct).ConfigureAwait(false);
                    if (aResp[1] != 0x00) throw new UnauthorizedAccessException("SOCKS5 proxy authentication failed.");
                }

                var hostBytes = Encoding.ASCII.GetBytes(destHost);
                var req = new byte[4 + 1 + hostBytes.Length + 2];
                req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x03;
                req[4] = (byte)hostBytes.Length;
                hostBytes.CopyTo(req, 5);
                req[^2] = (byte)(destPort >> 8);
                req[^1] = (byte)(destPort & 0xFF);
                await stream.WriteAsync(req, ct).ConfigureAwait(false);

                var rHead = new byte[4];
                await stream.ReadExactlyAsync(rHead, ct).ConfigureAwait(false);
                if (rHead[0] != 0x05 || rHead[1] != 0x00)
                    throw new IOException($"SOCKS5 CONNECT failed (code 0x{rHead[1]:X2}).");
                var addrLen = rHead[3] switch
                {
                    0x01 => 4,
                    0x04 => 16,
                    0x03 => (await ReadOneByteAsync(stream, ct).ConfigureAwait(false)),
                    _ => throw new IOException("Invalid SOCKS5 address type.")
                };
                var skip = new byte[addrLen + 2];
                await stream.ReadExactlyAsync(skip, ct).ConfigureAwait(false);
                return tcp;
            }
            else
            {
                throw new NotSupportedException("Windows Agent 代理连接支持 socks5:// 与 http:// 协议。");
            }
        }
        catch
        {
            tcp.Dispose();
            throw;
        }
    }

    private static async Task<int> ReadOneByteAsync(Stream s, CancellationToken ct)
    {
        var b = new byte[1];
        await s.ReadExactlyAsync(b, ct).ConfigureAwait(false);
        return b[0];
    }

    private async Task<AgentSlot> EnsureConnectedSlotAsync(StoredServer server, CancellationToken ct)
    {
        var key = ComputePoolKey(server);
        var slot = _slots.GetOrAdd(server.View.Id, _ => new AgentSlot());

        if (slot.IsConnected && slot.PoolKey == key)
        {
            slot.LastUsedUtc = DateTime.UtcNow;
            return slot;
        }

        await slot.ConnectLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (slot.IsConnected && slot.PoolKey == key)
            {
                slot.LastUsedUtc = DateTime.UtcNow;
                return slot;
            }

            slot.Disconnect("Reconnecting");
            var (tcp, ssl, tunnel, info) = await OpenAuthenticatedConnectionAsync(server, slot.SendLock, ct).ConfigureAwait(false);
            slot.Tcp = tcp;
            slot.Stream = ssl;
            slot.Tunnel = tunnel;
            slot.SystemInfo = info;
            slot.PoolKey = key;
            slot.LastUsedUtc = DateTime.UtcNow;
            slot.SessionCts = new CancellationTokenSource();

            var localStream = ssl;
            var localToken = slot.SessionCts.Token;
            _ = Task.Run(() => ReceiveLoopAsync(slot, localStream, localToken));
            return slot;
        }
        finally
        {
            slot.ConnectLock.Release();
        }
    }

    private static async Task ReceiveLoopAsync(AgentSlot slot, SslStream stream, CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                var msg = await AgentFraming.ReceiveAsync(stream, ct).ConfigureAwait(false);
                if (msg is null)
                {
                    if (ReferenceEquals(slot.Stream, stream))
                        slot.Disconnect("Agent closed connection.");
                    break;
                }
                if (!string.IsNullOrEmpty(msg.RequestId) && slot.Pending.TryRemove(msg.RequestId, out var tcs))
                    tcs.TrySetResult(msg);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception ex)
        {
            if (ReferenceEquals(slot.Stream, stream))
                slot.Disconnect(ex.Message);
        }
    }

    private async Task<AgentMessage> SendRequestAsync(
        StoredServer server,
        AgentMessage message,
        int timeoutSeconds,
        CancellationToken ct)
    {
        for (var attempt = 0; attempt < 2; attempt++)
        {
            var slot = await EnsureConnectedSlotAsync(server, ct).ConfigureAwait(false);
            var stream = slot.Stream ?? throw new IOException("Agent TLS 流不可用。");
            var reqId = Guid.NewGuid().ToString("N");
            message.RequestId = reqId;

            var tcs = new TaskCompletionSource<AgentMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
            slot.Pending[reqId] = tcs;

            try
            {
                await AgentFraming.SendAsync(stream, message, slot.SendLock, ct).ConfigureAwait(false);
                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeoutCts.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));
                var reply = await tcs.Task.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
                slot.LastUsedUtc = DateTime.UtcNow;
                return reply;
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                throw new TimeoutException($"等待 Windows Agent ({server.View.Name}) 响应超时（{timeoutSeconds}s）。");
            }
            catch (Exception ex) when (attempt == 0 && ex is IOException or SocketException or ObjectDisposedException)
            {
                slot.Disconnect(ex.Message);
            }
            catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException)
            {
                slot.Disconnect(ex.Message);
                throw;
            }
            finally
            {
                slot.Pending.TryRemove(reqId, out _);
            }
        }
        throw new InvalidOperationException("Agent 请求重试失败。");
    }

    // --- Windows Path Normalization & Access Policy ---

    public static string NormalizeWindowsPath(string? raw, bool allowEmptyDriveRoot = false)
    {
        var p = (raw ?? "").Trim();
        if (string.IsNullOrEmpty(p) || p is "/" or "\\")
        {
            if (allowEmptyDriveRoot) return "";
            throw new ArgumentException("请提供完整的 Windows 绝对路径（例如 C:\\App\\config.json）。");
        }
        if (p.Contains('\0') || p.Length > 4096)
            throw new ArgumentException("路径格式无效。");
        p = p.Replace('/', '\\');
        if (!Regex.IsMatch(p, @"^[A-Za-z]:\\"))
            throw new ArgumentException("Windows 路径必须是带盘符的绝对路径（例如 C:\\Windows）。");
        if (p.Split('\\').Any(seg => seg == ".."))
            throw new ArgumentException("路径不能包含 .. 穿越段。");
        // Collapse duplicate backslashes after drive prefix
        var drive = char.ToUpperInvariant(p[0]) + ":\\";
        var rest = Regex.Replace(p[3..], @"\\{2,}", "\\").TrimEnd('\\');
        return string.IsNullOrEmpty(rest) ? drive : drive + rest;
    }

    private void EnforceWindowsPathPolicy(ServerView view, string normalizedPath, string actor, bool isWrite, bool isDirectoryCheck = false, string? textContent = null)
    {
        var isMcp = actor.StartsWith("mcp:", StringComparison.OrdinalIgnoreCase);

        if (!string.IsNullOrWhiteSpace(normalizedPath))
        {
            if (CommandGuard.IsProtectedWindowsPath(normalizedPath, isWrite, out var protReason) &&
                (isMcp
                 || normalizedPath.EndsWith("agent.json", StringComparison.OrdinalIgnoreCase)
                 || normalizedPath.EndsWith("pending-enroll.json", StringComparison.OrdinalIgnoreCase)
                 || normalizedPath.EndsWith("agent-cert.pfx", StringComparison.OrdinalIgnoreCase)))
            {
                _store.Audit(actor, view.Name, "security.anti_bypass", "blocked", $"[Windows 文件保护] {protReason} · 路径：{normalizedPath}", alwaysRecordDetail: true);
                if (isMcp)
                {
                    _notifications.Fire("security", $"🚨 安全拦截：已阻止 AI 访问 Windows 敏感路径（{view.Name}）",
                        $"来源：{actor}\n路径：{normalizedPath}\n规则：{protReason}", highPriority: true);
                }
                throw new InvalidOperationException($"[L1 安全强制拦截] {protReason}");
            }
        }

        if (!string.IsNullOrWhiteSpace(view.AllowedRemotePaths))
        {
            var roots = view.AllowedRemotePaths
                .Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
                .Select(r => NormalizeWindowsPath(r, allowEmptyDriveRoot: false))
                .ToList();

            if (roots.Count > 0)
            {
                if (string.IsNullOrEmpty(normalizedPath))
                {
                    if (!isDirectoryCheck)
                        throw new UnauthorizedAccessException("当前主机配置了允许路径限制，请直接访问允许目录内的路径。");
                }
                else
                {
                    var allowed = roots.Any(root =>
                    {
                        var rNorm = root.EndsWith('\\') ? root : root + "\\";
                        return normalizedPath.Equals(root, StringComparison.OrdinalIgnoreCase)
                            || normalizedPath.StartsWith(rNorm, StringComparison.OrdinalIgnoreCase);
                    });
                    if (!allowed)
                        throw new UnauthorizedAccessException($"路径 '{normalizedPath}' 不在服务器允许访问的远端目录范围内。");
                }
            }
        }

        if (isMcp && isWrite && !string.IsNullOrEmpty(textContent))
        {
            var bypass = CommandGuard.EvaluateWindowsBypass(textContent);
            if (bypass is not null)
            {
                _store.Audit(actor, view.Name, "security.anti_bypass", "blocked", $"[Windows 文件写入防绕过] {bypass.Rule} · 路径：{normalizedPath}", alwaysRecordDetail: true);
                throw new InvalidOperationException($"[L1 安全强制拦截 - {bypass.Rule}] {bypass.Reason}");
            }
        }
    }

    // --- Core Unified Operations ---

    public Task<ConnectionTestResult> TestAsync(StoredServer server, string actor, CancellationToken ct = default) =>
        LoggedAsync(server, actor, "agent.test", async () =>
        {
            var sw = Stopwatch.StartNew();
            var reply = await SendRequestAsync(server, new AgentMessage { Type = AgentMessageTypes.Ping }, 15, ct).ConfigureAwait(false);
            sw.Stop();
            if (reply.Type != AgentMessageTypes.Pong)
                throw new InvalidOperationException("Windows Agent Ping 响应异常。");
            return new ConnectionTestResult(true, server.View.Name, sw.ElapsedMilliseconds);
        });

    public async Task<ServerSnapshot> CollectSnapshotDataAsync(StoredServer server, string actor, bool lite, CancellationToken ct)
    {
        GuardAccess(server, actor, countBurst: false);
        var sw = Stopwatch.StartNew();
        var metricsReply = await SendRequestAsync(server, new AgentMessage { Type = AgentMessageTypes.GetMetrics }, 20, ct).ConfigureAwait(false);
        sw.Stop();
        var m = metricsReply.Metrics ?? throw new InvalidOperationException("Windows Agent 未返回系统指标。");
        if (!string.IsNullOrEmpty(m.Error))
            throw new InvalidOperationException(m.Error);

        int? listeningCount = null;
        string? listeningPorts = null;
        int? failedServices = null;

        if (!lite)
        {
            try
            {
                var portsReply = await SendRequestAsync(server, new AgentMessage
                {
                    Type = AgentMessageTypes.GetNetworkPorts,
                    NetworkPorts = new AgentNetworkPortsRequest()
                }, 15, ct).ConfigureAwait(false);
                var listenPorts = (portsReply.NetworkPortsResult?.Ports ?? [])
                    .Where(p => string.Equals(p.State, "Listen", StringComparison.OrdinalIgnoreCase))
                    .Select(p => p.LocalPort)
                    .Distinct()
                    .OrderBy(p => p)
                    .ToList();
                listeningCount = listenPorts.Count;
                listeningPorts = string.Join(", ", listenPorts.Take(20));
            }
            catch { }

            try
            {
                var svcReply = await SendRequestAsync(server, new AgentMessage
                {
                    Type = AgentMessageTypes.ListServices,
                    ListServices = new AgentListServicesRequest()
                }, 15, ct).ConfigureAwait(false);
                // Count Automatic services currently stopped as a useful Windows health indicator (excluding delayed/trigger-start noise by keeping informational)
                var svcs = svcReply.ServicesResult?.Services ?? [];
                failedServices = 0; // Windows has many trigger-start auto services that are normally stopped; don't false-alarm!
                _ = svcs;
            }
            catch { }
        }

        var diskMounts = m.Disks.Select(d => new DiskMountInfo(
            d.Name,
            string.IsNullOrWhiteSpace(d.Label) ? d.FileSystem : $"{d.FileSystem} ({d.Label})",
            d.TotalMb,
            d.UsedMb,
            d.AvailMb,
            d.UsedPercent)).ToList();

        var primaryDisk = diskMounts.FirstOrDefault(d => d.MountPoint.StartsWith("C:", StringComparison.OrdinalIgnoreCase))
            ?? diskMounts.FirstOrDefault();
        long? diskTotalMb = primaryDisk?.TotalMb;
        long? diskUsedMb = primaryDisk?.UsedMb;
        long? diskTotalGb = primaryDisk is not null ? (long)Math.Round(primaryDisk.TotalMb / 1024.0) : null;
        long? diskUsedGb = primaryDisk is not null ? (long)Math.Round(primaryDisk.UsedMb / 1024.0) : null;
        double? diskPct = primaryDisk?.Percent;

        var memTotal = (long)Math.Round(m.TotalMemoryMb);
        var memUsed = (long)Math.Round(Math.Max(0, m.TotalMemoryMb - m.AvailableMemoryMb));
        var swapTotal = (long)Math.Round(m.SwapTotalMb);
        var swapUsed = (long)Math.Round(m.SwapUsedMb);
        double? swapPct = swapTotal > 0 ? Math.Round(swapUsed * 100.0 / swapTotal, 1) : null;

        var up = TimeSpan.FromSeconds(Math.Max(0, m.UptimeSeconds));
        var uptimeStr = up.Days > 0
            ? $"{up.Days}d {up.Hours}h {up.Minutes}m"
            : up.Hours > 0 ? $"{up.Hours}h {up.Minutes}m" : $"{up.Minutes}m";

        var nowIso = DateTimeOffset.UtcNow.ToString("O");
        return new ServerSnapshot(
            server.View.Id,
            server.View.Name,
            Online: true,
            LatencyMs: Math.Max(1, sw.ElapsedMilliseconds),
            CheckedAt: nowIso,
            Hostname: m.MachineName,
            OsName: m.OsName,
            Kernel: "NT " + m.KernelVersion,
            Uptime: uptimeStr,
            CpuCores: m.LogicalCpuCount,
            CpuPercent: m.CpuUsagePercent,
            MemTotalMb: memTotal,
            MemUsedMb: memUsed,
            MemPercent: m.UsedMemoryPercent,
            DiskTotalGb: diskTotalGb,
            DiskUsedGb: diskUsedGb,
            DiskPercent: diskPct,
            LoadAverage: null,
            ListeningPortsCount: listeningCount,
            ListeningPorts: listeningPorts,
            DockerRunning: null,
            DockerTotal: null,
            FailedServices: failedServices,
            Error: null,
            DiskTotalMb: diskTotalMb,
            DiskUsedMb: diskUsedMb,
            SwapTotalMb: swapTotal,
            SwapUsedMb: swapUsed,
            SwapPercent: swapPct,
            Disks: diskMounts.Count > 0 ? diskMounts : null,
            NetRxBytesPerSec: (long)Math.Round(m.NetRxBytesPerSec),
            NetTxBytesPerSec: (long)Math.Round(m.NetTxBytesPerSec),
            NetRxTotalBytes: m.NetRxTotalBytes,
            NetTxTotalBytes: m.NetTxTotalBytes,
            NetTrafficSource: "boot");
    }

    public async Task<CommandResult> ExecuteAsync(
        StoredServer server,
        string command,
        int seconds,
        string actor,
        CancellationToken ct,
        bool confirmDangerous = false,
        string? shell = null,
        string? workingDirectory = null)
    {
        if (string.IsNullOrWhiteSpace(command) || command.Length > 32768)
            throw new ArgumentException("命令为空或过长。");
        if (seconds is < 1 or > 1800)
            throw new ArgumentException("超时应在 1–1800 秒之间。");

        await EnforceCommandAsync(server.View.Name, command, actor, confirmDangerous, ct).ConfigureAwait(false);

        var effShell = NormalizeWindowsShell(shell);
        var guardMatch = CommandGuard.Evaluate(command, _store.GetCommandGuardEnabled(), _store.GetCommandGuardCustomRules(), "windows");
        var analysis = CommandExplainer.Explain(command, guardMatch);
        var detail = _store.GetAuditRecordDetails()
            ? $"[{effShell}] 含义：{analysis.Summary} · 影响：{analysis.Impact} · 风险：{analysis.RiskLevel} | 命令：{command}"
            : $"[{effShell}] 含义：{analysis.Summary} · 影响：{analysis.Impact} · 风险：{analysis.RiskLevel}";

        var res = await LoggedAsync(server, actor, "agent.execute", async () =>
        {
            var reply = await SendRequestAsync(server, new AgentMessage
            {
                Type = AgentMessageTypes.Exec,
                Exec = new AgentExecRequest
                {
                    Command = command,
                    Shell = effShell,
                    WorkingDirectory = workingDirectory,
                    TimeoutSeconds = seconds
                }
            }, seconds + 15, ct).ConfigureAwait(false);

            var r = reply.ExecResult ?? throw new InvalidOperationException("Windows Agent 未返回执行结果。");
            if (r.TimedOut) throw new TimeoutException(r.Error ?? $"命令执行超时（{seconds}s）。");
            if (!string.IsNullOrEmpty(r.Error) && string.IsNullOrEmpty(r.Stdout) && string.IsNullOrEmpty(r.Stderr))
                throw new InvalidOperationException(r.Error);
            return new CommandResult(r.ExitCode, null, r.Stdout, r.Stderr, r.OutputTruncated);
        }, detail, r => r.ExitCode, alwaysRecordDetail: true).ConfigureAwait(false);

        if (actor.StartsWith("mcp:", StringComparison.OrdinalIgnoreCase))
        {
            var outText = CommandGuard.RedactPrivateKeys(res.Stdout, out var r1);
            var errText = CommandGuard.RedactPrivateKeys(res.Stderr, out var r2);
            if (r1 || r2)
            {
                _store.Audit(actor, server.View.Name, "security.anti_bypass", "blocked", "Windows 命令输出包含私钥内容，已强制脱敏拦截", alwaysRecordDetail: true);
                return res with { Stdout = outText, Stderr = errText };
            }
        }
        return res;
    }

    private static string NormalizeWindowsShell(string? shell)
    {
        var s = (shell ?? "").Trim().ToLowerInvariant();
        return s is "powershell" or "pwsh" or "ps" ? "powershell" : "cmd";
    }

    // --- Interactive ConPTY Terminal ---

    public async Task<TerminalSession> OpenTerminalAsync(StoredServer server, int cols, int rows, string actor, string? shell = null, CancellationToken ct = default)
    {
        GuardAccess(server, actor);
        var sendLock = new SemaphoreSlim(1, 1);
        var (tcp, ssl, tunnel, _) = await OpenAuthenticatedConnectionAsync(server, sendLock, ct).ConfigureAwait(false);
        try
        {
            await AgentFraming.SendAsync(ssl, new AgentMessage
            {
                Type = AgentMessageTypes.PtyStart,
                PtyStart = new AgentPtyStartRequest
                {
                    Shell = string.IsNullOrWhiteSpace(shell) ? "powershell" : shell,
                    Cols = Math.Clamp(cols, 20, 400),
                    Rows = Math.Clamp(rows, 5, 200)
                }
            }, sendLock, ct).ConfigureAwait(false);

            var ready = await AgentFraming.ReceiveAsync(ssl, ct).ConfigureAwait(false);
            if (ready is null || ready.Type != AgentMessageTypes.PtyReady)
                throw new InvalidOperationException(ready?.Message ?? "Windows Agent 拒绝启动 ConPTY 交互终端。");

            _store.Audit(actor, server.View.Name, "agent.terminal", "success");
            return new AgentPtyTerminalSession(tcp, ssl, tunnel, sendLock);
        }
        catch
        {
            try { ssl.Dispose(); } catch { }
            try { tcp.Dispose(); } catch { }
            try { tunnel?.Dispose(); } catch { }
            sendLock.Dispose();
            throw;
        }
    }

    // --- File Operations ---

    public Task<DirectoryListResult> ListDirectoryAsync(StoredServer server, string? remotePath, string actor, CancellationToken ct = default)
    {
        var norm = NormalizeWindowsPath(remotePath, allowEmptyDriveRoot: true);
        EnforceWindowsPathPolicy(server.View, norm, actor, isWrite: false, isDirectoryCheck: true);
        return LoggedAsync(server, actor, "agent.list_dir", async () =>
        {
            var reply = await SendRequestAsync(server, new AgentMessage
            {
                Type = AgentMessageTypes.ListFiles,
                ListFiles = new AgentListFilesRequest { Path = norm }
            }, 30, ct).ConfigureAwait(false);
            var r = reply.FilesResult ?? throw new InvalidOperationException("Agent 未返回目录列表。");
            if (!string.IsNullOrEmpty(r.Error)) throw new InvalidOperationException(r.Error);

            var entries = r.Entries.Select(e => new RemoteFileEntry(
                e.Name, e.FullPath, e.IsDirectory, e.IsSymlink, e.SizeBytes, e.Attributes, e.LastModified.ToString("O"))).ToList();
            return new DirectoryListResult(r.CurrentPath, r.ParentPath, entries);
        }, string.IsNullOrEmpty(norm) ? "(Drives)" : norm);
    }

    public Task<OkResponse> CreateDirectoryAsync(StoredServer server, string remotePath, string actor, CancellationToken ct = default)
    {
        var norm = NormalizeWindowsPath(remotePath);
        EnforceWindowsPathPolicy(server.View, norm, actor, isWrite: true);
        return LoggedAsync(server, actor, "agent.mkdir", async () =>
        {
            var reply = await SendRequestAsync(server, new AgentMessage
            {
                Type = AgentMessageTypes.CreateDirectory,
                PathOp = new AgentPathRequest { Path = norm }
            }, 20, ct).ConfigureAwait(false);
            EnsureActionSuccess(reply.ActionResult, "创建目录失败。");
            return new OkResponse(true);
        }, norm);
    }

    public Task<OkResponse> RenameRemoteAsync(StoredServer server, string oldPath, string newPath, string actor, CancellationToken ct = default)
    {
        var oldNorm = NormalizeWindowsPath(oldPath);
        var newNorm = NormalizeWindowsPath(newPath);
        EnforceWindowsPathPolicy(server.View, oldNorm, actor, isWrite: true);
        EnforceWindowsPathPolicy(server.View, newNorm, actor, isWrite: true);
        return LoggedAsync(server, actor, "agent.rename", async () =>
        {
            var reply = await SendRequestAsync(server, new AgentMessage
            {
                Type = AgentMessageTypes.RenamePath,
                RenameOp = new AgentRenamePathRequest { OldPath = oldNorm, NewPath = newNorm }
            }, 20, ct).ConfigureAwait(false);
            EnsureActionSuccess(reply.ActionResult, "重命名失败。");
            return new OkResponse(true);
        }, $"{oldNorm} -> {newNorm}");
    }

    public Task<OkResponse> DeleteRemoteAsync(StoredServer server, string remotePath, string actor, CancellationToken ct = default)
    {
        var norm = NormalizeWindowsPath(remotePath);
        EnforceWindowsPathPolicy(server.View, norm, actor, isWrite: true);
        return LoggedAsync(server, actor, "agent.delete", async () =>
        {
            var reply = await SendRequestAsync(server, new AgentMessage
            {
                Type = AgentMessageTypes.DeletePath,
                PathOp = new AgentPathRequest { Path = norm }
            }, 20, ct).ConfigureAwait(false);
            EnsureActionSuccess(reply.ActionResult, "删除失败。");
            return new OkResponse(true);
        }, norm);
    }

    public Task<OkResponse> TouchRemoteAsync(StoredServer server, string remotePath, string actor, CancellationToken ct = default)
    {
        var norm = NormalizeWindowsPath(remotePath);
        EnforceWindowsPathPolicy(server.View, norm, actor, isWrite: true);
        return LoggedAsync(server, actor, "agent.touch", async () =>
        {
            var reply = await SendRequestAsync(server, new AgentMessage
            {
                Type = AgentMessageTypes.TouchFile,
                PathOp = new AgentPathRequest { Path = norm }
            }, 20, ct).ConfigureAwait(false);
            EnsureActionSuccess(reply.ActionResult, "创建空文件失败。");
            return new OkResponse(true);
        }, norm);
    }

    public Task<TextReadResult> ReadFileAsync(StoredServer server, string remotePath, long offset, int length, string actor, CancellationToken ct = default)
    {
        var norm = NormalizeWindowsPath(remotePath);
        if (offset < 0) throw new ArgumentException("offset 不能为负数。");
        if (length is < 1 or > 1024 * 1024) throw new ArgumentException("length 应在 1–1048576 字节之间。");
        EnforceWindowsPathPolicy(server.View, norm, actor, isWrite: false);
        return LoggedAsync(server, actor, "agent.read_file", async () =>
        {
            var reply = await SendRequestAsync(server, new AgentMessage
            {
                Type = AgentMessageTypes.ReadFile,
                ReadFile = new AgentReadFileRequest { Path = norm, Offset = offset, Length = length }
            }, 30, ct).ConfigureAwait(false);
            var r = reply.ReadFileResult ?? throw new InvalidOperationException("Agent 未返回文件内容。");
            if (!string.IsNullOrEmpty(r.Error)) throw new InvalidOperationException(r.Error);
            if (!r.IsBinary && actor.StartsWith("mcp:", StringComparison.OrdinalIgnoreCase))
            {
                CommandGuard.RedactPrivateKeys(r.Content, out var hadKey);
                if (hadKey)
                {
                    _store.Audit(actor, server.View.Name, "security.anti_bypass", "blocked", $"[文件防泄露] 检测到私钥内容 · 路径：{norm}", alwaysRecordDetail: true);
                    throw new InvalidOperationException("[L1 安全强制拦截] 检测到文件内容包含私钥，已阻止返回给 MCP 客户端。");
                }
            }
            return new TextReadResult(r.Content, r.SizeBytes, r.Offset, r.BytesRead, r.NextOffset, r.IsBinary, r.Sha256);
        }, norm);
    }

    public Task<WriteFileResult> WriteFileAsync(StoredServer server, string remotePath, string content, bool append, string actor, CancellationToken ct = default)
    {
        var norm = NormalizeWindowsPath(remotePath);
        if (Encoding.UTF8.GetByteCount(content) > 2 * 1024 * 1024)
            throw new ArgumentException("单次写入内容不能超过 2 MiB。");
        EnforceWindowsPathPolicy(server.View, norm, actor, isWrite: true, textContent: content);
        return LoggedAsync(server, actor, "agent.write_file", async () =>
        {
            var reply = await SendRequestAsync(server, new AgentMessage
            {
                Type = AgentMessageTypes.WriteFile,
                WriteFile = new AgentWriteFileRequest { Path = norm, Content = content, Append = append }
            }, 30, ct).ConfigureAwait(false);
            var r = reply.WriteFileResult ?? throw new InvalidOperationException("Agent 未返回写入结果。");
            if (!r.Written) throw new InvalidOperationException(r.Error ?? "写入文件失败。");
            return new WriteFileResult(true, r.Path, r.Bytes, r.Appended, r.Created, null);
        }, norm);
    }

    public Task<PatchFileResult> PatchFileAsync(StoredServer server, string remotePath, string oldText, string newText, bool replaceAll, string actor, string? expectedSha256, CancellationToken ct = default)
    {
        var norm = NormalizeWindowsPath(remotePath);
        if (string.IsNullOrEmpty(oldText)) throw new ArgumentException("oldText 不能为空。");
        if (!string.IsNullOrWhiteSpace(expectedSha256) && !Regex.IsMatch(expectedSha256.Trim(), @"^[0-9a-fA-F]{64}$"))
            throw new ArgumentException("expectedSha256 必须是 64 位十六进制 SHA-256。");
        EnforceWindowsPathPolicy(server.View, norm, actor, isWrite: true, textContent: newText);
        return LoggedAsync(server, actor, "agent.patch_file", async () =>
        {
            var reply = await SendRequestAsync(server, new AgentMessage
            {
                Type = AgentMessageTypes.PatchFile,
                PatchFile = new AgentPatchFileRequest
                {
                    Path = norm,
                    OldText = oldText,
                    NewText = newText,
                    ReplaceAll = replaceAll,
                    ExpectedSha256 = expectedSha256
                }
            }, 30, ct).ConfigureAwait(false);
            var r = reply.PatchFileResult ?? throw new InvalidOperationException("Agent 未返回 Patch 结果。");
            if (!r.Patched) throw new InvalidOperationException(r.Error ?? "文件局部替换失败。");
            return new PatchFileResult(true, r.Path, r.Replacements, r.Bytes);
        }, norm);
    }

    public Task<TailLogResult> TailLogAsync(StoredServer server, string remotePath, int lines, string actor, CancellationToken ct = default)
    {
        var norm = NormalizeWindowsPath(remotePath);
        if (lines is < 1 or > 2000) throw new ArgumentException("lines 应在 1–2000 之间。");
        EnforceWindowsPathPolicy(server.View, norm, actor, isWrite: false);
        return LoggedAsync(server, actor, "agent.tail_log", async () =>
        {
            var reply = await SendRequestAsync(server, new AgentMessage
            {
                Type = AgentMessageTypes.TailLog,
                TailLog = new AgentTailLogRequest { Path = norm, Lines = lines }
            }, 30, ct).ConfigureAwait(false);
            var r = reply.TailLogResult ?? throw new InvalidOperationException("Agent 未返回日志内容。");
            if (!string.IsNullOrEmpty(r.Error)) throw new InvalidOperationException(r.Error);
            if (actor.StartsWith("mcp:", StringComparison.OrdinalIgnoreCase))
            {
                CommandGuard.RedactPrivateKeys(r.Content, out var hadKey);
                if (hadKey)
                {
                    _store.Audit(actor, server.View.Name, "security.anti_bypass", "blocked", $"[日志防泄露] 检测到私钥 · 路径：{norm}", alwaysRecordDetail: true);
                    throw new InvalidOperationException("[L1 安全强制拦截] 检测到日志内容包含私钥，已阻止返回给 MCP 客户端。");
                }
            }
            return new TailLogResult(server.View.Name, r.Path, r.RequestedLines, r.ReturnedLines, r.FileSize, r.Content, r.Truncated);
        }, norm);
    }

    public Task<UploadResult> UploadStreamAsync(StoredServer server, string sourceName, string remotePath, Stream input, long length, bool overwrite, string actor, CancellationToken ct = default)
    {
        var norm = NormalizeWindowsPath(remotePath);
        if (length is < 0 or > MaxFileBytes) throw new ArgumentException($"文件大小不能超过 {MaxFileBytes / (1024 * 1024)} MiB。");
        EnforceWindowsPathPolicy(server.View, norm, actor, isWrite: true);
        return LoggedAsync(server, actor, "agent.upload", async () =>
        {
            using var sendLock = new SemaphoreSlim(1, 1);
            var (tcp, ssl, tunnel, _) = await OpenAuthenticatedConnectionAsync(server, sendLock, ct).ConfigureAwait(false);
            using (tcp)
            using (tunnel)
            await using (ssl)
            {
                await AgentFraming.SendAsync(ssl, new AgentMessage
                {
                    Type = AgentMessageTypes.FileUploadStream,
                    FileStream = new AgentFileStreamHeader { Path = norm, FileSize = length, Overwrite = overwrite }
                }, sendLock, ct).ConfigureAwait(false);

                var ready = await AgentFraming.ReceiveAsync(ssl, ct).ConfigureAwait(false);
                if (ready is null || ready.Type != AgentMessageTypes.StreamReady)
                    throw new InvalidOperationException(ready?.Message ?? "Windows Agent 拒绝接收上传流。");

                await AgentFraming.CopyExactAsync(input, ssl, length, ct).ConfigureAwait(false);
                var done = await AgentFraming.ReceiveAsync(ssl, ct).ConfigureAwait(false);
                EnsureActionSuccess(done?.ActionResult, done?.Message ?? "未收到上传完成确认。");
                return new UploadResult(true, sourceName, norm, length);
            }
        }, $"{sourceName} -> {norm}");
    }

    public async Task<(Stream Stream, string FileName)> DirectDownloadAsync(StoredServer server, string remotePath, string actor, CancellationToken ct = default)
    {
        var norm = NormalizeWindowsPath(remotePath);
        EnforceWindowsPathPolicy(server.View, norm, actor, isWrite: false);
        GuardAccess(server, actor);

        var sendLock = new SemaphoreSlim(1, 1);
        var (tcp, ssl, tunnel, _) = await OpenAuthenticatedConnectionAsync(server, sendLock, ct).ConfigureAwait(false);
        try
        {
            await AgentFraming.SendAsync(ssl, new AgentMessage
            {
                Type = AgentMessageTypes.FileDownloadStream,
                FileStream = new AgentFileStreamHeader { Path = norm }
            }, sendLock, ct).ConfigureAwait(false);

            var ready = await AgentFraming.ReceiveAsync(ssl, ct).ConfigureAwait(false);
            if (ready is null || ready.Type != AgentMessageTypes.StreamReady || ready.FileStream is null)
                throw new InvalidOperationException(ready?.Message ?? "Windows Agent 拒绝下载文件。");
            if (ready.FileStream.FileSize > MaxFileBytes)
                throw new InvalidOperationException($"文件超过 {MaxFileBytes / (1024 * 1024)} MiB 下载上限。");

            _store.Audit(actor, server.View.Name, "agent.download", "success", norm);
            sendLock.Dispose();
            var fileName = Path.GetFileName(norm);
            if (string.IsNullOrWhiteSpace(fileName)) fileName = "download.bin";
            return (new BoundedAgentDownloadStream(ssl, tcp, tunnel, ready.FileStream.FileSize), fileName);
        }
        catch
        {
            sendLock.Dispose();
            try { ssl.Dispose(); } catch { }
            try { tcp.Dispose(); } catch { }
            try { tunnel?.Dispose(); } catch { }
            throw;
        }
    }

    public Task<DownloadResult> DownloadToStagingAsync(StoredServer server, string remotePath, string stagingFile, string stagingPath, string actor, CancellationToken ct = default)
    {
        var norm = NormalizeWindowsPath(remotePath);
        EnforceWindowsPathPolicy(server.View, norm, actor, isWrite: false);
        return LoggedAsync(server, actor, "agent.download_staging", async () =>
        {
            using var sendLock = new SemaphoreSlim(1, 1);
            var (tcp, ssl, tunnel, _) = await OpenAuthenticatedConnectionAsync(server, sendLock, ct).ConfigureAwait(false);
            using (tcp)
            using (tunnel)
            await using (ssl)
            {
                await AgentFraming.SendAsync(ssl, new AgentMessage
                {
                    Type = AgentMessageTypes.FileDownloadStream,
                    FileStream = new AgentFileStreamHeader { Path = norm }
                }, sendLock, ct).ConfigureAwait(false);

                var ready = await AgentFraming.ReceiveAsync(ssl, ct).ConfigureAwait(false);
                if (ready is null || ready.Type != AgentMessageTypes.StreamReady || ready.FileStream is null)
                    throw new InvalidOperationException(ready?.Message ?? "Windows Agent 拒绝下载文件。");
                if (ready.FileStream.FileSize > MaxFileBytes)
                    throw new InvalidOperationException($"文件超过 {MaxFileBytes / (1024 * 1024)} MiB 限制。");

                var size = ready.FileStream.FileSize;
                try
                {
                    await using var fs = new FileStream(stagingPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 262144, useAsync: true);
                    await AgentFraming.CopyExactAsync(ssl, fs, size, ct).ConfigureAwait(false);
                }
                catch
                {
                    try { if (File.Exists(stagingPath)) File.Delete(stagingPath); } catch { }
                    throw;
                }
                _store.SetStagingMeta(stagingFile, actor, server.View.Id);
                return new DownloadResult(true, stagingFile, norm, size);
            }
        }, $"{norm} -> {stagingFile}");
    }

    // --- Services, Processes, Ports, Event Logs, Scheduled Tasks ---

    public Task<ServiceStatusResult> GetServiceStatusAsync(StoredServer server, bool failedOnly, string? filter, string actor, CancellationToken ct = default) =>
        LoggedAsync(server, actor, "agent.service_status", async () =>
        {
            var reply = await SendRequestAsync(server, new AgentMessage
            {
                Type = AgentMessageTypes.ListServices,
                ListServices = new AgentListServicesRequest { Filter = filter }
            }, 25, ct).ConfigureAwait(false);
            var r = reply.ServicesResult ?? throw new InvalidOperationException("Agent 未返回服务列表。");
            if (!string.IsNullOrEmpty(r.Error)) throw new InvalidOperationException(r.Error);

            var items = r.Services.AsEnumerable();
            if (failedOnly && string.IsNullOrWhiteSpace(filter))
                items = items.Where(s => !string.Equals(s.Status, "Running", StringComparison.OrdinalIgnoreCase) && string.Equals(s.StartType, "Automatic", StringComparison.OrdinalIgnoreCase));

            var units = items.Select(s => new ServiceUnitInfo(
                s.Name,
                s.StartType,
                string.Equals(s.Status, "Running", StringComparison.OrdinalIgnoreCase) ? "active" : "inactive",
                s.Status.ToLowerInvariant(),
                s.DisplayName)).ToList();

            var stoppedAuto = r.Services.Count(s => !string.Equals(s.Status, "Running", StringComparison.OrdinalIgnoreCase) && string.Equals(s.StartType, "Automatic", StringComparison.OrdinalIgnoreCase));
            return new ServiceStatusResult(server.View.Name, true, stoppedAuto, units);
        }, filter ?? (failedOnly ? "stopped-auto" : "all"));

    public async Task<HostActionResult> ControlServiceAsync(StoredServer server, string serviceName, string action, string actor, bool confirmDangerous = false, CancellationToken ct = default)
    {
        var svc = (serviceName ?? "").Trim();
        var act = (action ?? "").Trim().ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(svc)) throw new ArgumentException("serviceName 不能为空。");
        if (act is not ("start" or "stop" or "restart")) throw new ArgumentException("action 仅支持 start、stop 或 restart。");

        if (act is "stop" or "restart")
            await EnforceCommandAsync(server.View.Name, $"sc {act} {svc}", actor, confirmDangerous, ct).ConfigureAwait(false);

        return await LoggedAsync(server, actor, $"agent.service.{act}", async () =>
        {
            var reply = await SendRequestAsync(server, new AgentMessage
            {
                Type = AgentMessageTypes.ControlService,
                ControlService = new AgentControlServiceRequest { ServiceName = svc, Action = act }
            }, 35, ct).ConfigureAwait(false);
            var msg = EnsureActionSuccess(reply.ActionResult, $"服务 {act} 失败。");
            return new HostActionResult(true, server.View.Name, msg);
        }, $"{svc} ({act})", alwaysRecordDetail: true).ConfigureAwait(false);
    }

    public Task<ServiceLogsResult> GetServiceLogsAsync(StoredServer server, string unit, int lines, string actor, CancellationToken ct = default)
    {
        var clean = (unit ?? "").Trim();
        if (string.IsNullOrWhiteSpace(clean)) throw new ArgumentException("unit / 服务来源名称不能为空。");
        var max = Math.Clamp(lines, 1, 200);
        return LoggedAsync(server, actor, "agent.service_logs", async () =>
        {
            var reply = await SendRequestAsync(server, new AgentMessage
            {
                Type = AgentMessageTypes.GetEventLogs,
                EventLogs = new AgentEventLogsRequest { LogName = "System", MaxCount = max, Provider = clean }
            }, 30, ct).ConfigureAwait(false);
            var r = reply.EventLogsResult ?? throw new InvalidOperationException("Agent 未返回事件日志。");
            if (!string.IsNullOrEmpty(r.Error)) throw new InvalidOperationException(r.Error);

            var sb = new StringBuilder();
            foreach (var ev in r.Events)
                sb.AppendLine($"[{ev.TimeCreated}] [{ev.Level}] ({ev.Provider} #{ev.EventId}) {ev.Message}");
            return new ServiceLogsResult(server.View.Name, clean, r.Events.Length, sb.ToString().TrimEnd(), false);
        }, clean);
    }

    public Task<ProcessListResult> ListProcessesAsync(StoredServer server, string? filter, int limit, string actor, CancellationToken ct = default) =>
        LoggedAsync(server, actor, "agent.list_processes", async () =>
        {
            var reply = await SendRequestAsync(server, new AgentMessage
            {
                Type = AgentMessageTypes.ListProcesses,
                ListProcesses = new AgentListProcessesRequest { Filter = filter, Limit = Math.Clamp(limit <= 0 ? 80 : limit, 1, 300) }
            }, 25, ct).ConfigureAwait(false);
            var r = reply.ProcessesResult ?? throw new InvalidOperationException("Agent 未返回进程列表。");
            if (!string.IsNullOrEmpty(r.Error)) throw new InvalidOperationException(r.Error);
            var list = r.Processes.Select(p => new ProcessItemInfo(p.Pid, p.Name, p.MemoryMb, p.CpuSeconds, p.WindowTitle, p.Path)).ToList();
            return new ProcessListResult(server.View.Name, list);
        }, filter ?? "all");

    public async Task<HostActionResult> KillProcessAsync(StoredServer server, int? pid, string? name, string actor, bool confirmDangerous = false, CancellationToken ct = default)
    {
        if (pid is not > 0 && string.IsNullOrWhiteSpace(name))
            throw new ArgumentException("请提供 pid 或 name。");

        var syntheticCmd = pid is > 0 ? $"taskkill /F /PID {pid.Value}" : $"taskkill /F /IM {name}";
        await EnforceCommandAsync(server.View.Name, syntheticCmd, actor, confirmDangerous, ct).ConfigureAwait(false);

        return await LoggedAsync(server, actor, "agent.kill_process", async () =>
        {
            var reply = await SendRequestAsync(server, new AgentMessage
            {
                Type = AgentMessageTypes.KillProcess,
                KillProcess = new AgentKillProcessRequest { Pid = pid, Name = name }
            }, 20, ct).ConfigureAwait(false);
            var msg = EnsureActionSuccess(reply.ActionResult, "终止进程失败。");
            return new HostActionResult(true, server.View.Name, msg);
        }, pid is > 0 ? $"PID={pid}" : name, alwaysRecordDetail: true).ConfigureAwait(false);
    }

    public async Task<StartProcessResult> StartProcessAsync(StoredServer server, StartProcessInput input, string actor, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(input.FilePath))
            throw new ArgumentException("filePath 不能为空。");

        var syntheticCmd = $"{input.FilePath} {input.Arguments}".Trim();
        await EnforceCommandAsync(server.View.Name, syntheticCmd, actor, input.ConfirmDangerous, ct).ConfigureAwait(false);

        return await LoggedAsync(server, actor, "agent.start_process", async () =>
        {
            var wait = Math.Clamp(input.WaitSeconds, 0, 300);
            var reply = await SendRequestAsync(server, new AgentMessage
            {
                Type = AgentMessageTypes.StartProcess,
                StartProcess = new AgentStartProcessRequest
                {
                    FilePath = input.FilePath,
                    Arguments = input.Arguments,
                    WorkingDirectory = input.WorkingDirectory,
                    Hidden = input.Hidden,
                    WaitSeconds = wait
                }
            }, wait + 20, ct).ConfigureAwait(false);
            var r = reply.StartProcessResult ?? throw new InvalidOperationException("Agent 未返回启动进程结果。");
            if (!r.Success) throw new InvalidOperationException(r.Error ?? "启动进程失败。");
            return new StartProcessResult(true, server.View.Name, r.Pid, r.ProcessName, r.ExitCode, r.Message ?? $"Started PID {r.Pid}");
        }, syntheticCmd, alwaysRecordDetail: true).ConfigureAwait(false);
    }

    public Task<NetworkPortsResult> ListPortsAsync(StoredServer server, string? filter, string actor, CancellationToken ct = default) =>
        LoggedAsync(server, actor, "agent.list_ports", async () =>
        {
            var reply = await SendRequestAsync(server, new AgentMessage
            {
                Type = AgentMessageTypes.GetNetworkPorts,
                NetworkPorts = new AgentNetworkPortsRequest { Filter = filter }
            }, 25, ct).ConfigureAwait(false);
            var r = reply.NetworkPortsResult ?? throw new InvalidOperationException("Agent 未返回端口列表。");
            if (!string.IsNullOrEmpty(r.Error)) throw new InvalidOperationException(r.Error);
            var list = r.Ports.Select(p => new PortBindingInfo(p.Protocol, p.LocalAddress, p.LocalPort, p.RemoteAddress, p.RemotePort, p.State, p.Pid, p.ProcessName, p.ExecutablePath)).ToList();
            return new NetworkPortsResult(server.View.Name, list);
        }, filter ?? "all");

    public Task<EventLogsResult> GetEventLogsAsync(StoredServer server, string? logName, int maxCount, int? level, string? provider, string actor, CancellationToken ct = default)
    {
        var log = string.IsNullOrWhiteSpace(logName) ? "System" : logName.Trim();
        var max = Math.Clamp(maxCount <= 0 ? 50 : maxCount, 1, 200);
        return LoggedAsync(server, actor, "agent.event_logs", async () =>
        {
            var reply = await SendRequestAsync(server, new AgentMessage
            {
                Type = AgentMessageTypes.GetEventLogs,
                EventLogs = new AgentEventLogsRequest { LogName = log, MaxCount = max, Level = level, Provider = provider }
            }, 30, ct).ConfigureAwait(false);
            var r = reply.EventLogsResult ?? throw new InvalidOperationException("Agent 未返回事件日志。");
            if (!string.IsNullOrEmpty(r.Error)) throw new InvalidOperationException(r.Error);
            var list = r.Events.Select(e => new EventLogEntryInfo(e.TimeCreated, e.EventId, e.Level, e.Provider, e.Message)).ToList();
            return new EventLogsResult(server.View.Name, log, list);
        }, $"{log} (max={max})");
    }

    public Task<TaskListResult> ListTasksAsync(StoredServer server, string? filter, string actor, CancellationToken ct = default) =>
        LoggedAsync(server, actor, "agent.list_tasks", async () =>
        {
            var reply = await SendRequestAsync(server, new AgentMessage
            {
                Type = AgentMessageTypes.ListTasks,
                ListTasks = new AgentListTasksRequest { Filter = filter }
            }, 30, ct).ConfigureAwait(false);
            var r = reply.TasksResult ?? throw new InvalidOperationException("Agent 未返回计划任务列表。");
            if (!string.IsNullOrEmpty(r.Error)) throw new InvalidOperationException(r.Error);
            var list = r.Tasks.Select(t => new ScheduledTaskInfo(t.Name, t.Status, t.NextRunTime, t.LastRunTime, t.LastResult, t.TaskToRun)).ToList();
            return new TaskListResult(server.View.Name, list);
        }, filter ?? "all");

    public async Task<HostActionResult> ControlTaskAsync(StoredServer server, string taskName, string action, string actor, bool confirmDangerous = false, CancellationToken ct = default)
    {
        var tn = (taskName ?? "").Trim();
        var act = (action ?? "").Trim().ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(tn)) throw new ArgumentException("taskName 不能为空。");
        if (act is not ("run" or "end" or "enable" or "disable")) throw new ArgumentException("action 仅支持 run、end、enable 或 disable。");

        if (act is "end" or "disable")
            await EnforceCommandAsync(server.View.Name, $"schtasks /change /tn \"{tn}\" /{act}", actor, confirmDangerous, ct).ConfigureAwait(false);

        return await LoggedAsync(server, actor, $"agent.task.{act}", async () =>
        {
            var reply = await SendRequestAsync(server, new AgentMessage
            {
                Type = AgentMessageTypes.ControlTask,
                ControlTask = new AgentControlTaskRequest { TaskName = tn, Action = act }
            }, 25, ct).ConfigureAwait(false);
            var msg = EnsureActionSuccess(reply.ActionResult, $"计划任务 {act} 失败。");
            return new HostActionResult(true, server.View.Name, msg);
        }, $"{tn} ({act})", alwaysRecordDetail: true).ConfigureAwait(false);
    }

    private static string EnsureActionSuccess(AgentActionResponse? res, string fallbackError)
    {
        if (res is null) throw new InvalidOperationException(fallbackError);
        if (!res.Success) throw new InvalidOperationException(string.IsNullOrWhiteSpace(res.Error) ? fallbackError : res.Error);
        return res.Message ?? "OK";
    }

    // --- Bounded Download Stream owning TCP/TLS/Tunnel lifetime ---
    private sealed class BoundedAgentDownloadStream(SslStream ssl, TcpClient tcp, IDisposable? tunnel, long totalBytes) : Stream
    {
        private readonly long _totalBytes = totalBytes;
        private long _remaining = totalBytes;
        private int _disposed;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => _totalBytes;
        public override long Position { get => _totalBytes - _remaining; set => throw new NotSupportedException(); }
        public override void Flush() { }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_remaining <= 0) return 0;
            var toRead = (int)Math.Min(count, _remaining);
            var n = ssl.Read(buffer, offset, toRead);
            _remaining -= n;
            return n;
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            if (_remaining <= 0) return 0;
            var slice = buffer.Length > _remaining ? buffer[..(int)_remaining] : buffer;
            var n = await ssl.ReadAsync(slice, ct).ConfigureAwait(false);
            _remaining -= n;
            return n;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            if (disposing)
            {
                try { ssl.Dispose(); } catch { }
                try { tcp.Dispose(); } catch { }
                try { tunnel?.Dispose(); } catch { }
            }
            base.Dispose(disposing);
        }
    }
}

/// <summary>
/// Bridges a Windows Agent ConPTY TLS stream directly into ServerPilot's TerminalSessionManager.
/// </summary>
public sealed class AgentPtyTerminalSession : TerminalSession
{
    private readonly TcpClient _tcp;
    private readonly SslStream _ssl;
    private readonly IDisposable? _tunnel;
    private readonly SemaphoreSlim _sendLock;
    private readonly BlockingCollection<byte[]> _rxQueue = new(256);
    private readonly CancellationTokenSource _cts = new();
    private byte[]? _currentChunk;
    private int _currentOffset;
    private int _disposed;

    internal AgentPtyTerminalSession(TcpClient tcp, SslStream ssl, IDisposable? tunnel, SemaphoreSlim sendLock)
    {
        _tcp = tcp;
        _ssl = ssl;
        _tunnel = tunnel;
        _sendLock = sendLock;
        _ = Task.Run(ReceivePumpAsync);
    }

    private async Task ReceivePumpAsync()
    {
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                var msg = await AgentFraming.ReceiveAsync(_ssl, _cts.Token).ConfigureAwait(false);
                if (msg is null || msg.Type == AgentMessageTypes.PtyExit) break;
                if (msg.Type == AgentMessageTypes.PtyData && !string.IsNullOrEmpty(msg.PtyDataBase64))
                {
                    var bytes = Convert.FromBase64String(msg.PtyDataBase64);
                    if (bytes.Length > 0 && !_rxQueue.IsAddingCompleted)
                        _rxQueue.Add(bytes, _cts.Token);
                }
            }
        }
        catch { }
        finally
        {
            try { _rxQueue.CompleteAdding(); } catch { }
        }
    }

    public override int Read(byte[] buffer, int offset, int count)
    {
        if (Volatile.Read(ref _disposed) != 0) return 0;
        while (_currentChunk is null || _currentOffset >= _currentChunk.Length)
        {
            if (!_rxQueue.TryTake(out var next, Timeout.Infinite))
                return 0;
            _currentChunk = next;
            _currentOffset = 0;
        }
        var avail = _currentChunk.Length - _currentOffset;
        var take = Math.Min(avail, count);
        Buffer.BlockCopy(_currentChunk, _currentOffset, buffer, offset, take);
        _currentOffset += take;
        return take;
    }

    public override void Write(byte[] buffer, int offset, int count)
    {
        if (Volatile.Read(ref _disposed) != 0 || count <= 0) return;
        var b64 = Convert.ToBase64String(buffer, offset, count);
        AgentFraming.SendAsync(_ssl, new AgentMessage
        {
            Type = AgentMessageTypes.PtyData,
            PtyDataBase64 = b64
        }, _sendLock, _cts.Token).GetAwaiter().GetResult();
    }

    public override void Resize(int cols, int rows)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        var c = Math.Clamp(cols, 20, 400);
        var r = Math.Clamp(rows, 5, 200);
        try
        {
            AgentFraming.SendAsync(_ssl, new AgentMessage
            {
                Type = AgentMessageTypes.PtyResize,
                PtyResize = new AgentPtyResizeRequest { Cols = c, Rows = r }
            }, _sendLock, _cts.Token).GetAwaiter().GetResult();
        }
        catch { }
    }

    public override void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try { _cts.Cancel(); } catch { }
        try { _rxQueue.CompleteAdding(); } catch { }
        try { _ssl.Dispose(); } catch { }
        try { _tcp.Dispose(); } catch { }
        try { _tunnel?.Dispose(); } catch { }
        try { _sendLock.Dispose(); } catch { }
        try { _cts.Dispose(); } catch { }
        try { _rxQueue.Dispose(); } catch { }
    }
}
