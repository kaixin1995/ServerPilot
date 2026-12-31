using System.Collections.Concurrent;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ServerPilot;

/// <summary>
/// Plan A (ZeroGate Remote KMS Envelope Unseal + Lease Kill-Switch)
/// and Plan B (ZeroGate OpenSSH User CA Ephemeral Certificates).
/// </summary>
public sealed class ZeroGateKmsAndSshCaService : IDisposable
{
    public sealed class CachedEphemeralSshCert
    {
        public required byte[] PrivateKeyPemBytes { get; init; }
        public required byte[] CertificateBytes { get; init; }
        public required DateTimeOffset ValidBefore { get; init; }
        public required string CaFingerprint { get; init; }
        public required ulong Serial { get; init; }

        public void Wipe()
        {
            CryptographicOperations.ZeroMemory(PrivateKeyPemBytes);
            CryptographicOperations.ZeroMemory(CertificateBytes);
        }
    }

    private readonly ServerStore _store;
    private readonly VaultKeyManager _vault;
    private readonly ILogger<ZeroGateKmsAndSshCaService> _logger;
    private readonly HttpClient _http;
    private readonly ConcurrentDictionary<string, CachedEphemeralSshCert> _certCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _certLock = new();

    public ZeroGateKmsAndSshCaService(ServerStore store, VaultKeyManager vault, ILogger<ZeroGateKmsAndSshCaService> logger)
    {
        _store = store;
        _vault = vault;
        _logger = logger;
        _http = new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
    }

    private (string IssuerUrl, string ClientId, string ClientSecret) RequireZeroGateCredentials(bool allowSealedMeta)
    {
        if (allowSealedMeta)
        {
            var meta = _vault.GetZeroGateKmsMeta();
            if (meta is not null)
                return (meta.Value.IssuerUrl, meta.Value.ClientId, meta.Value.ClientSecret);
        }
        if (_vault.IsSealed)
            throw new VaultSealedException("保险库处于锁定状态，且未找到 ZeroGate KMS 元数据。请使用离线恢复密钥或应急口令解封。");

        var cfg = _store.GetExternalAuthConfig();
        if (string.IsNullOrWhiteSpace(cfg.IssuerUrl) || string.IsNullOrWhiteSpace(cfg.ClientId) || string.IsNullOrWhiteSpace(cfg.ClientSecret))
            throw new InvalidOperationException("请先在「ZeroGate 安全中心」保存 ZeroGate 地址、Client ID 与 Client Secret。");
        return (cfg.IssuerUrl.Trim().TrimEnd('/'), cfg.ClientId.Trim(), cfg.ClientSecret.Trim());
    }

    private async Task<(int StatusCode, string Body)> SendZeroGateAppRequestAsync(
        HttpMethod method,
        string issuerUrl,
        string clientId,
        string clientSecret,
        string path,
        object? payload,
        CancellationToken ct)
    {
        var url = $"{issuerUrl.TrimEnd('/')}{path}";
        using var req = new HttpRequestMessage(method, url);
        req.Headers.TryAddWithoutValidation("X-ZeroGate-Client-Id", clientId);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", clientSecret);
        if (payload is not null)
        {
            var json = JsonSerializer.Serialize(payload);
            req.Content = new StringContent(json, Encoding.UTF8, "application/json");
        }
        using var resp = await _http.SendAsync(req, ct);
        var body = await resp.Content.ReadAsStringAsync(ct);
        return ((int)resp.StatusCode, body);
    }

    // --- Plan A: Remote KMS Envelope Wrap, Unseal & Lease Heartbeat ---

    public async Task<(string KeyId, string WrappedDek, string LeaseId)> WrapDekWithZeroGateAsync(
        string dekB64,
        bool requireApproval,
        CancellationToken ct = default)
    {
        var (issuer, cid, sec) = RequireZeroGateCredentials(allowSealedMeta: false);
        var (status, body) = await SendZeroGateAppRequestAsync(
            HttpMethod.Post, issuer, cid, sec, "/api/v1/kms/wrap",
            new { dekB64, hostName = Environment.MachineName, requireApproval }, ct);
        if (status != 200)
            throw new InvalidOperationException($"ZeroGate KMS 封装失败 (HTTP {status})：{ExtractError(body)}");

        using var doc = JsonDocument.Parse(body);
        var root = doc.RootElement;
        var keyId = GetStr(root, "keyId") ?? "";
        var wrapped = GetStr(root, "wrappedDek") ?? "";
        var leaseId = GetStr(root, "leaseId") ?? "";
        if (string.IsNullOrWhiteSpace(wrapped))
            throw new InvalidOperationException("ZeroGate KMS 返回的封装密文为空。");
        return (keyId, wrapped, leaseId);
    }

    public async Task<ZeroGateKmsStatusView> GetKmsStatusAsync(CancellationToken ct = default)
    {
        var meta = _vault.GetZeroGateKmsMeta();
        var localEnabled = _vault.IsZeroGateKmsMode;
        var envPresent = _vault.EnvKeyStillPresent;

        string issuer, cid, sec;
        bool configured = false;
        try
        {
            (issuer, cid, sec) = RequireZeroGateCredentials(allowSealedMeta: true);
            configured = true;
        }
        catch
        {
            return new ZeroGateKmsStatusView(localEnabled, _vault.IsSealed, meta?.KeyId, _vault.ActiveKmsLeaseId, envPresent, false, false, false, true, null, null);
        }

        try
        {
            var (status, body) = await SendZeroGateAppRequestAsync(HttpMethod.Get, issuer, cid, sec, "/api/v1/kms/status", null, ct);
            if (status != 200)
                return new ZeroGateKmsStatusView(localEnabled, _vault.IsSealed, meta?.KeyId, _vault.ActiveKmsLeaseId, envPresent, configured, false, false, true, null, null, $"ZeroGate 返回 HTTP {status}: {ExtractError(body)}");

            using var doc = JsonDocument.Parse(body);
            var r = doc.RootElement;
            return new ZeroGateKmsStatusView(
                localEnabled,
                _vault.IsSealed,
                meta?.KeyId ?? GetStr(r, "keyId"),
                _vault.ActiveKmsLeaseId,
                envPresent,
                configured,
                GetBool(r, "provisioned"),
                GetBool(r, "frozen"),
                GetBool(r, "requireApproval", true),
                GetStr(r, "lastUnsealAt"),
                GetStr(r, "lastUnsealIp"));
        }
        catch (Exception ex)
        {
            return new ZeroGateKmsStatusView(localEnabled, _vault.IsSealed, meta?.KeyId, _vault.ActiveKmsLeaseId, envPresent, configured, false, false, true, null, null, ex.Message);
        }
    }

    public async Task<ZeroGateKmsUnsealStartResult> StartRemoteKmsUnsealAsync(string reason, CancellationToken ct = default)
    {
        var metaOpt = _vault.GetZeroGateKmsMeta()
            ?? throw new InvalidOperationException("当前实例未启用 ZeroGate 远程 KMS 托管模式。");
        var meta = metaOpt;

        var (status, body) = await SendZeroGateAppRequestAsync(
            HttpMethod.Post, meta.IssuerUrl, meta.ClientId, meta.ClientSecret, "/api/v1/kms/unseal",
            new { wrappedDek = meta.WrappedDek, hostName = Environment.MachineName, reason }, ct);

        using var doc = JsonDocument.Parse(string.IsNullOrWhiteSpace(body) ? "{}" : body);
        var r = doc.RootElement;

        if (status == 200)
        {
            var dekB64 = GetStr(r, "dekB64") ?? throw new InvalidOperationException("ZeroGate 未返回解封 DEK。");
            var leaseId = GetStr(r, "leaseId");
            var rawDek = Convert.FromBase64String(dekB64);
            _vault.UnsealWithRawDek(rawDek, leaseId);
            return new ZeroGateKmsUnsealStartResult("unsealed", Message: "已通过 ZeroGate KMS 自动解封并载入内存主密钥。");
        }
        if (status == 202)
        {
            return new ZeroGateKmsUnsealStartResult(
                "pending_approval",
                TicketId: GetStr(r, "ticketId"),
                ApprovePageUrl: GetStr(r, "approvePageUrl"),
                ChallengeCode: GetStr(r, "challengeCode"),
                ChannelsSent: GetStrList(r, "channelsSent"),
                ExpiresIn: GetInt(r, "expiresIn", 300),
                Message: "已向 ZeroGate 发起远程解封审批，请在手机端核对后点批准。");
        }

        throw new InvalidOperationException(ExtractError(body));
    }

    public async Task<ZeroGateKmsUnsealStartResult> CompleteRemoteKmsUnsealAsync(string ticketId, CancellationToken ct = default)
    {
        var metaOpt = _vault.GetZeroGateKmsMeta()
            ?? throw new InvalidOperationException("当前实例未启用 ZeroGate 远程 KMS 托管模式。");
        var meta = metaOpt;

        var (status, body) = await SendZeroGateAppRequestAsync(
            HttpMethod.Post, meta.IssuerUrl, meta.ClientId, meta.ClientSecret, "/api/v1/kms/unseal/complete",
            new { ticketId = ticketId.Trim(), wrappedDek = meta.WrappedDek, hostName = Environment.MachineName }, ct);

        using var doc = JsonDocument.Parse(string.IsNullOrWhiteSpace(body) ? "{}" : body);
        var r = doc.RootElement;

        if (status == 200)
        {
            var dekB64 = GetStr(r, "dekB64") ?? throw new InvalidOperationException("ZeroGate 未返回解封 DEK。");
            var leaseId = GetStr(r, "leaseId");
            var rawDek = Convert.FromBase64String(dekB64);
            _vault.UnsealWithRawDek(rawDek, leaseId);
            return new ZeroGateKmsUnsealStartResult("unsealed", TicketId: ticketId, Message: "ZeroGate 审批通过，已完成远程解封。");
        }
        if (status == 202)
        {
            return new ZeroGateKmsUnsealStartResult("pending_approval", TicketId: ticketId, ExpiresIn: GetInt(r, "remainingSeconds", 0));
        }

        return new ZeroGateKmsUnsealStartResult(GetStr(r, "status") ?? "rejected", TicketId: ticketId, Message: ExtractError(body));
    }

    public async Task<(bool Active, bool Revoked, string Reason)> SendKmsHeartbeatAsync(CancellationToken ct = default)
    {
        var metaOpt = _vault.GetZeroGateKmsMeta();
        var leaseId = _vault.ActiveKmsLeaseId;
        if (metaOpt is null || string.IsNullOrWhiteSpace(leaseId) || _vault.IsSealed)
            return (true, false, "");
        var meta = metaOpt.Value;

        var (status, body) = await SendZeroGateAppRequestAsync(
            HttpMethod.Post, meta.IssuerUrl, meta.ClientId, meta.ClientSecret,
            $"/api/v1/kms/leases/{Uri.EscapeDataString(leaseId)}/heartbeat", new { }, ct);

        if (status == 401 || status == 403)
            return (false, true, "ZeroGate 拒绝了 KMS 心跳（应用凭证已被吊销或禁用）");
        if (status != 200)
            throw new HttpRequestException($"KMS 心跳暂不可达 (HTTP {status})");

        using var doc = JsonDocument.Parse(body);
        var r = doc.RootElement;
        return (GetBool(r, "active"), GetBool(r, "revoked"), GetStr(r, "reason") ?? "");
    }

    // --- Plan B: OpenSSH User CA Ephemeral Certificates ---

    public async Task<ZeroGateSshCaStatusView> GetSshCaStatusAsync(CancellationToken ct = default)
    {
        var certHosts = 0;
        if (!_vault.IsSealed)
        {
            try { certHosts = _store.List().Count(s => string.Equals(s.AuthType, "sshCert", StringComparison.OrdinalIgnoreCase)); }
            catch { }
        }

        string issuer, cid, sec;
        try
        {
            (issuer, cid, sec) = RequireZeroGateCredentials(allowSealedMeta: false);
        }
        catch (Exception ex)
        {
            return new ZeroGateSshCaStatusView(false, false, SshCertServerCount: certHosts, Error: ex.Message);
        }

        try
        {
            var (status, body) = await SendZeroGateAppRequestAsync(HttpMethod.Get, issuer, cid, sec, "/api/v1/ssh-ca/public-key", null, ct);
            if (status != 200)
                return new ZeroGateSshCaStatusView(true, false, SshCertServerCount: certHosts, Error: $"ZeroGate SSH CA 返回 HTTP {status}: {ExtractError(body)}");

            using var doc = JsonDocument.Parse(body);
            var r = doc.RootElement;
            return new ZeroGateSshCaStatusView(
                true,
                GetBool(r, "appEnabled"),
                GetStr(r, "publicKey"),
                GetStr(r, "fingerprint"),
                GetStrList(r, "allowedPrincipals"),
                GetInt(r, "maxTtlSeconds", 1800),
                GetBool(r, "requireApproval"),
                certHosts);
        }
        catch (Exception ex)
        {
            return new ZeroGateSshCaStatusView(true, false, SshCertServerCount: certHosts, Error: ex.Message);
        }
    }

    public async Task<CachedEphemeralSshCert> MintFreshEphemeralSshCertAsync(
        string username,
        string host,
        string serverName,
        string actor,
        int ttlSeconds = 900,
        CancellationToken ct = default)
    {
        var (issuer, cid, sec) = RequireZeroGateCredentials(allowSealedMeta: false);
        var (privPem, pubLine) = OpenSshKeyGenerator.GeneratePair("ed25519", $"zg-ephem-{serverName}");
        var privBytes = Encoding.UTF8.GetBytes(privPem);
        try
        {
            var (status, body) = await SendZeroGateAppRequestAsync(
                HttpMethod.Post, issuer, cid, sec, "/api/v1/ssh-ca/sign",
                new
                {
                    publicKey = pubLine,
                    principals = new[] { username },
                    targetHost = host,
                    serverName,
                    ttlSeconds,
                    disableForwarding = true,
                    actor
                }, ct);

            if (status == 202)
                throw new InvalidOperationException("ZeroGate 已对该应用开启「SSH 证书签发需手动审批」，请在 ZeroGate「KMS 与 SSH 证书」中关闭按次审批或先放行。");
            if (status != 200)
                throw new InvalidOperationException($"ZeroGate 签发短期 SSH 证书失败 (HTTP {status})：{ExtractError(body)}");

            using var doc = JsonDocument.Parse(body);
            var r = doc.RootElement;
            var certLine = GetStr(r, "certificate") ?? throw new InvalidOperationException("ZeroGate 返回的 SSH 证书为空。");
            var validBeforeStr = GetStr(r, "validBefore") ?? "";
            var validBefore = DateTimeOffset.TryParse(validBeforeStr, out var vb)
                ? vb
                : DateTimeOffset.UtcNow.AddSeconds(ttlSeconds);
            var fp = GetStr(r, "caFingerprint") ?? "";
            ulong serial = 0;
            if (r.TryGetProperty("serial", out var sel) && sel.ValueKind == JsonValueKind.Number)
                sel.TryGetUInt64(out serial);

            return new CachedEphemeralSshCert
            {
                PrivateKeyPemBytes = privBytes,
                CertificateBytes = Encoding.UTF8.GetBytes(certLine + "\n"),
                ValidBefore = validBefore,
                CaFingerprint = fp,
                Serial = serial
            };
        }
        catch
        {
            CryptographicOperations.ZeroMemory(privBytes);
            throw;
        }
    }

    public (byte[] PrivateKeyCopy, byte[] CertificateCopy) GetOrMintEphemeralSshCertBytes(ServerView server, string actor = "serverpilot")
    {
        var cacheKey = $"{server.Id}:{server.Username}";
        var minRemain = TimeSpan.FromMinutes(2);
        if (_certCache.TryGetValue(cacheKey, out var cached) && cached.ValidBefore - DateTimeOffset.UtcNow > minRemain)
        {
            lock (_certLock)
            {
                if (_certCache.TryGetValue(cacheKey, out var cur) && cur.ValidBefore - DateTimeOffset.UtcNow > minRemain)
                    return (cur.PrivateKeyPemBytes.ToArray(), cur.CertificateBytes.ToArray());
            }
        }

        var minted = MintFreshEphemeralSshCertAsync(server.Username, server.Host, server.Name, actor, ttlSeconds: 900).GetAwaiter().GetResult();
        lock (_certLock)
        {
            if (_certCache.TryGetValue(cacheKey, out var old))
            {
                _certCache[cacheKey] = minted;
                try { old.Wipe(); } catch { }
            }
            else
            {
                _certCache[cacheKey] = minted;
            }
            return (minted.PrivateKeyPemBytes.ToArray(), minted.CertificateBytes.ToArray());
        }
    }

    public void ClearSshCertCache()
    {
        lock (_certLock)
        {
            foreach (var kv in _certCache)
            {
                try { kv.Value.Wipe(); } catch { }
            }
            _certCache.Clear();
        }
    }

    private static string? GetStr(JsonElement r, string name) =>
        r.ValueKind == JsonValueKind.Object && r.TryGetProperty(name, out var e) && e.ValueKind == JsonValueKind.String ? e.GetString() : null;

    private static bool GetBool(JsonElement r, string name, bool def = false) =>
        r.ValueKind == JsonValueKind.Object && r.TryGetProperty(name, out var e) && (e.ValueKind == JsonValueKind.True || e.ValueKind == JsonValueKind.False) ? e.GetBoolean() : def;

    private static int GetInt(JsonElement r, string name, int def = 0) =>
        r.ValueKind == JsonValueKind.Object && r.TryGetProperty(name, out var e) && e.ValueKind == JsonValueKind.Number && e.TryGetInt32(out var v) ? v : def;

    private static List<string> GetStrList(JsonElement r, string name)
    {
        var list = new List<string>();
        if (r.ValueKind == JsonValueKind.Object && r.TryGetProperty(name, out var e) && e.ValueKind == JsonValueKind.Array)
            foreach (var it in e.EnumerateArray())
                if (it.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(it.GetString()))
                    list.Add(it.GetString()!);
        return list;
    }

    private static string ExtractError(string body)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            var msg = GetStr(doc.RootElement, "error");
            if (!string.IsNullOrWhiteSpace(msg)) return msg;
        }
        catch { }
        return string.IsNullOrWhiteSpace(body) ? "未知错误" : (body.Length > 200 ? body[..200] : body);
    }

    public void Dispose()
    {
        ClearSshCertCache();
        _http.Dispose();
    }
}

/// <summary>
/// Periodic KMS Lease Heartbeat service: polls ZeroGate every 45s while unsealed in zerogate_kms mode.
/// On explicit remote revocation/freeze, immediately wipes in-memory DEK and closes all SSH/WebSSH sessions.
/// Transient network blips NEVER self-DoS local servers.
/// </summary>
public sealed class ZeroGateKmsLeaseHostedService : BackgroundService
{
    private readonly VaultKeyManager _vault;
    private readonly TierVaultManager _tierVault;
    private readonly ZeroGateKmsAndSshCaService _zg;
    private readonly SshOperations _ssh;
    private readonly TerminalSessionManager _terminals;
    private readonly StagingDownloadTokenService _downloads;
    private readonly PanelSecurityService _security;
    private readonly ServerStore _store;
    private readonly ZeroGateOfflineEmergencyService _offline;
    private readonly ILogger<ZeroGateKmsLeaseHostedService> _logger;

    public ZeroGateKmsLeaseHostedService(
        VaultKeyManager vault,
        TierVaultManager tierVault,
        ZeroGateKmsAndSshCaService zg,
        SshOperations ssh,
        TerminalSessionManager terminals,
        StagingDownloadTokenService downloads,
        PanelSecurityService security,
        ServerStore store,
        ZeroGateOfflineEmergencyService offline,
        ILogger<ZeroGateKmsLeaseHostedService> logger)
    {
        _vault = vault;
        _tierVault = tierVault;
        _zg = zg;
        _ssh = ssh;
        _terminals = terminals;
        _downloads = downloads;
        _security = security;
        _store = store;
        _offline = offline;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var intervalSec = 45;
        if (int.TryParse(Environment.GetEnvironmentVariable("SERVERPILOT_KMS_HEARTBEAT_SECONDS"), out var parsed))
            intervalSec = Math.Clamp(parsed, 2, 300);
        try { await _offline.SyncOfflineTrustAndAuditAsync(force: true, stoppingToken); } catch { }
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(intervalSec));
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                try { await _offline.SyncOfflineTrustAndAuditAsync(force: false, stoppingToken); } catch { }
                if (!_vault.IsZeroGateKmsMode || _vault.IsSealed || string.IsNullOrEmpty(_vault.ActiveKmsLeaseId))
                    continue;
                try
                {
                    var (_, revoked, reason) = await _zg.SendKmsHeartbeatAsync(stoppingToken);
                    if (revoked)
                    {
                        _logger.LogWarning("ZeroGate 远程 KMS 熔断触发：{Reason} — 立即擦除内存主密钥并自锁！", reason);
                        try { _store.Audit("zerogate-kms", "-", "vault.remote_seal", "success", $"ZeroGate 远程熔断触发自锁：{reason}", alwaysRecordDetail: true); } catch { }
                        try { _terminals.CloseAll(); } catch { }
                        try { _downloads.RevokeAll(); } catch { }
                        try { _ssh.CloseAllConnectionsForSeal(); } catch { }
                        try { _zg.ClearSshCertCache(); } catch { }
                        try { _tierVault.SealAllTiers(); } catch { }
                        try { _store.RotateSessionEpoch(); } catch { }
                        _vault.SealFromRemoteKillSwitch();
                    }
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex)
                {
                    _logger.LogDebug(ex, "ZeroGate KMS 心跳暂不可达（网络抖动不触发自锁，将在下个周期重试）。");
                }
            }
        }
        catch (OperationCanceledException) { }
    }
}
