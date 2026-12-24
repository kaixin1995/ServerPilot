using System.Collections.Concurrent;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;

namespace ServerPilot;

public sealed class ExternalAuthService : IDisposable
{
    private sealed record OidcDiscoveryDoc(
        string Issuer,
        string AuthorizationEndpoint,
        string TokenEndpoint,
        string? UserInfoEndpoint,
        string JwksUri,
        DateTimeOffset FetchedAt);

    private sealed record JwkRsaKey(string Kid, byte[] Modulus, byte[] Exponent);

    private sealed record JwksCacheEntry(string JwksUri, List<JwkRsaKey> Keys, DateTimeOffset FetchedAt);

    private sealed record PendingOidcLogin(
        string State,
        string Nonce,
        string CodeVerifier,
        string RedirectUri,
        string ClientIp,
        DateTimeOffset ExpiresAt);

    private sealed class PendingExternalStepUp
    {
        public required string TicketId { get; init; }
        public required string RequesterIp { get; init; }
        public required string ApprovePageUrl { get; init; }
        public required DateTimeOffset ExpiresAt { get; init; }
        public bool Consumed { get; set; }
    }

    public sealed record VerifiedJwtClaims(
        string Sub,
        string PreferredUsername,
        string Name,
        string Email,
        string Typ,
        string TicketId,
        string Decision,
        string DecidedVia,
        string DecidedBy,
        string Issuer);

    public sealed record OidcVerifiedUser(string Sub, string Username, string DisplayName, string Email);

    public sealed record ZeroGateCreateApprovalResult(
        string TicketId,
        string Status,
        List<string> ChannelsSent,
        string ApprovePageUrl,
        string ExpiresAt,
        int ExpiresIn);

    public sealed record ZeroGateApprovalStatus(
        string TicketId,
        string Status,
        string DecidedBy,
        string DecidedVia,
        List<string> ChannelsSent,
        int RemainingSeconds,
        string ApprovalJwt);

    private readonly ServerStore _store;
    private readonly ILogger<ExternalAuthService> _logger;
    private readonly HttpClient _http;
    private readonly HttpClient _waitHttp;
    private readonly CancellationTokenSource _disposeCts = new();
    private readonly object _cacheGate = new();
    private readonly object _stepUpGate = new();

    private string? _cachedIssuerKey;
    private OidcDiscoveryDoc? _cachedDiscovery;
    private JwksCacheEntry? _cachedJwks;

    private readonly ConcurrentDictionary<string, PendingOidcLogin> _pendingLogins = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, PendingExternalStepUp> _pendingStepUps = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, string> _bridgedLocalApprovals = new(StringComparer.OrdinalIgnoreCase);

    public ExternalAuthService(ServerStore store, ILogger<ExternalAuthService> logger)
    {
        _store = store;
        _logger = logger;
        _http = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
        _waitHttp = new HttpClient { Timeout = TimeSpan.FromSeconds(40) };
    }

    public ExternalAuthConfig GetConfigSafe()
    {
        try { return _store.GetExternalAuthConfig(); }
        catch { return ExternalAuthConfig.Disabled; }
    }

    public bool IsOidcLoginEnabled
    {
        get
        {
            var c = GetConfigSafe();
            return c.Enabled && !string.IsNullOrWhiteSpace(c.IssuerUrl) && !string.IsNullOrWhiteSpace(c.ClientId);
        }
    }

    public bool IsApprovalHubEnabled
    {
        get
        {
            var c = GetConfigSafe();
            return c.Enabled && c.UseForApprovals
                && !string.IsNullOrWhiteSpace(c.IssuerUrl)
                && !string.IsNullOrWhiteSpace(c.ClientId)
                && !string.IsNullOrWhiteSpace(c.ClientSecret);
        }
    }

    public void InvalidateCache()
    {
        lock (_cacheGate)
        {
            _cachedIssuerKey = null;
            _cachedDiscovery = null;
            _cachedJwks = null;
        }
    }

    // --- OIDC Discovery & JWKS ---
    private async Task<OidcDiscoveryDoc> GetDiscoveryAsync(string issuerUrl, bool forceRefresh, CancellationToken ct)
    {
        var normalized = NormalizeIssuer(issuerUrl);
        if (string.IsNullOrEmpty(normalized))
            throw new InvalidOperationException("尚未配置外置认证中心地址（Issuer URL）。");

        var now = DateTimeOffset.UtcNow;
        if (!forceRefresh)
        {
            lock (_cacheGate)
            {
                if (_cachedDiscovery is not null
                    && string.Equals(_cachedIssuerKey, normalized, StringComparison.OrdinalIgnoreCase)
                    && (now - _cachedDiscovery.FetchedAt) < TimeSpan.FromMinutes(5))
                {
                    return _cachedDiscovery;
                }
            }
        }

        var wellKnown = normalized + "/.well-known/openid-configuration";
        using var resp = await _http.GetAsync(wellKnown, ct);
        var body = await resp.Content.ReadAsStringAsync(ct);
        if (!resp.IsSuccessStatusCode)
            throw new InvalidOperationException($"无法读取 OIDC 发现文档（HTTP {(int)resp.StatusCode}）：{Trunc(body, 200)}");

        using var doc = JsonDocument.Parse(body);
        var root = doc.RootElement;
        var issuer = GetJsonString(root, "issuer");
        var authEp = GetJsonString(root, "authorization_endpoint");
        var tokenEp = GetJsonString(root, "token_endpoint");
        var userInfoEp = GetJsonString(root, "userinfo_endpoint");
        var jwksUri = GetJsonString(root, "jwks_uri");

        if (string.IsNullOrWhiteSpace(issuer) || string.IsNullOrWhiteSpace(authEp) || string.IsNullOrWhiteSpace(tokenEp) || string.IsNullOrWhiteSpace(jwksUri))
            throw new InvalidOperationException("OIDC 发现文档缺少必要字段（issuer / authorization_endpoint / token_endpoint / jwks_uri）。");

        var parsed = new OidcDiscoveryDoc(
            NormalizeIssuer(issuer),
            authEp.Trim(),
            tokenEp.Trim(),
            string.IsNullOrWhiteSpace(userInfoEp) ? null : userInfoEp.Trim(),
            jwksUri.Trim(),
            now);

        lock (_cacheGate)
        {
            _cachedIssuerKey = normalized;
            _cachedDiscovery = parsed;
        }
        return parsed;
    }

    private async Task<List<JwkRsaKey>> GetJwksAsync(string jwksUri, bool forceRefresh, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        if (!forceRefresh)
        {
            lock (_cacheGate)
            {
                if (_cachedJwks is not null
                    && string.Equals(_cachedJwks.JwksUri, jwksUri, StringComparison.OrdinalIgnoreCase)
                    && (now - _cachedJwks.FetchedAt) < TimeSpan.FromMinutes(5))
                {
                    return _cachedJwks.Keys;
                }
            }
        }

        using var resp = await _http.GetAsync(jwksUri, ct);
        var body = await resp.Content.ReadAsStringAsync(ct);
        if (!resp.IsSuccessStatusCode)
            throw new InvalidOperationException($"无法读取 JWKS 公钥集（HTTP {(int)resp.StatusCode}）：{Trunc(body, 200)}");

        using var doc = JsonDocument.Parse(body);
        if (!doc.RootElement.TryGetProperty("keys", out var keysEl) || keysEl.ValueKind != JsonValueKind.Array)
            throw new InvalidOperationException("JWKS 响应格式无效：缺少 keys 数组。");

        var list = new List<JwkRsaKey>();
        foreach (var item in keysEl.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object) continue;
            var kty = GetJsonString(item, "kty");
            var use = GetJsonString(item, "use");
            var nStr = GetJsonString(item, "n");
            var eStr = GetJsonString(item, "e");
            var kid = GetJsonString(item, "kid") ?? "";
            if (!string.Equals(kty, "RSA", StringComparison.OrdinalIgnoreCase)) continue;
            if (!string.IsNullOrEmpty(use) && !string.Equals(use, "sig", StringComparison.OrdinalIgnoreCase)) continue;
            if (string.IsNullOrWhiteSpace(nStr) || string.IsNullOrWhiteSpace(eStr)) continue;
            try
            {
                list.Add(new JwkRsaKey(kid, WebEncoders.Base64UrlDecode(nStr), WebEncoders.Base64UrlDecode(eStr)));
            }
            catch { }
        }

        if (list.Count == 0)
            throw new InvalidOperationException("JWKS 中未包含有效的 RSA 签名公钥。");

        lock (_cacheGate)
        {
            _cachedJwks = new JwksCacheEntry(jwksUri, list, now);
        }
        return list;
    }

    public async Task<ExternalAuthTestResult> TestConnectionAsync(CancellationToken ct)
    {
        var cfg = _store.GetExternalAuthConfig();
        if (string.IsNullOrWhiteSpace(cfg.IssuerUrl))
            return new ExternalAuthTestResult(false, "请先填写并保存外置认证中心地址（Issuer URL）。");

        try
        {
            var disc = await GetDiscoveryAsync(cfg.IssuerUrl, forceRefresh: true, ct);
            var keys = await GetJwksAsync(disc.JwksUri, forceRefresh: true, ct);
            var msg = $"连通成功！已获取 OIDC 发现文档与 {keys.Count} 个 RS256 验签公钥（Issuer: {disc.Issuer}）。";
            if (cfg.UseForApprovals && (string.IsNullOrWhiteSpace(cfg.ClientId) || string.IsNullOrWhiteSpace(cfg.ClientSecret)))
                msg += " 提示：若需使用统一审批中心，请同时填写 Client ID 与 Client Secret。";
            return new ExternalAuthTestResult(true, msg, disc.Issuer, disc.AuthorizationEndpoint, disc.TokenEndpoint, disc.JwksUri, keys.Count);
        }
        catch (Exception ex)
        {
            return new ExternalAuthTestResult(false, $"连通测试失败：{ex.Message}");
        }
    }

    // --- RS256 JWT Verification ---
    private async Task<VerifiedJwtClaims> VerifyJwtRs256Async(
        string jwt,
        ExternalAuthConfig cfg,
        string expectedAudience,
        string? expectedNonce,
        string? expectedTyp,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(jwt))
            throw new UnauthorizedAccessException("外置认证中心返回的签名令牌为空。");

        var parts = jwt.Trim().Split('.');
        if (parts.Length != 3)
            throw new UnauthorizedAccessException("签名令牌格式无效（非三段式 JWT）。");

        byte[] headerBytes, payloadBytes, sigBytes;
        try
        {
            headerBytes = WebEncoders.Base64UrlDecode(parts[0]);
            payloadBytes = WebEncoders.Base64UrlDecode(parts[1]);
            sigBytes = WebEncoders.Base64UrlDecode(parts[2]);
        }
        catch
        {
            throw new UnauthorizedAccessException("签名令牌 Base64Url 解码失败。");
        }

        string? alg, kid;
        using (var hdoc = JsonDocument.Parse(headerBytes))
        {
            alg = GetJsonString(hdoc.RootElement, "alg");
            kid = GetJsonString(hdoc.RootElement, "kid");
        }
        if (!string.Equals(alg, "RS256", StringComparison.Ordinal))
            throw new UnauthorizedAccessException($"不支持的 JWT 签名算法：{alg ?? "none"}（仅允许 RS256）。");

        var disc = await GetDiscoveryAsync(cfg.IssuerUrl, forceRefresh: false, ct);
        var keys = await GetJwksAsync(disc.JwksUri, forceRefresh: false, ct);
        var signingInput = Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}");

        bool verified = TryVerifyWithJwks(keys, kid, signingInput, sigBytes);
        if (!verified)
        {
            // Force refresh JWKS once in case signing key rotated
            keys = await GetJwksAsync(disc.JwksUri, forceRefresh: true, ct);
            verified = TryVerifyWithJwks(keys, kid, signingInput, sigBytes);
        }
        if (!verified)
            throw new UnauthorizedAccessException("JWT RS256 数字签名校验失败（公钥不匹配或令牌被篡改）。");

        using var pdoc = JsonDocument.Parse(payloadBytes);
        var root = pdoc.RootElement;
        var nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        var iss = NormalizeIssuer(GetJsonString(root, "iss") ?? "");
        if (!string.Equals(iss, disc.Issuer, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException($"JWT 签发者不匹配（期望 {disc.Issuer}，实际 {iss}）。");

        if (!MatchesAudience(root, expectedAudience))
            throw new UnauthorizedAccessException("JWT 受众 (aud) 与当前 Client ID 不匹配。");

        var exp = GetJsonInt64(root, "exp");
        if (exp is null || nowUnix > exp.Value + 60)
            throw new UnauthorizedAccessException("JWT 令牌已过期。");

        var nbf = GetJsonInt64(root, "nbf");
        if (nbf is not null && nowUnix + 120 < nbf.Value)
            throw new UnauthorizedAccessException("JWT 令牌尚未生效。");

        if (!string.IsNullOrEmpty(expectedNonce))
        {
            var nonce = GetJsonString(root, "nonce") ?? "";
            if (!Secrets.Equal(nonce, expectedNonce))
                throw new UnauthorizedAccessException("OIDC Nonce 防重放校验失败。");
        }

        var typ = GetJsonString(root, "typ") ?? "";
        if (!string.IsNullOrEmpty(expectedTyp) && !string.Equals(typ, expectedTyp, StringComparison.Ordinal))
            throw new UnauthorizedAccessException($"JWT 令牌类型不匹配（期望 {expectedTyp}）。");

        return new VerifiedJwtClaims(
            Sub: GetJsonString(root, "sub") ?? "",
            PreferredUsername: GetJsonString(root, "preferred_username") ?? "",
            Name: GetJsonString(root, "name") ?? "",
            Email: GetJsonString(root, "email") ?? "",
            Typ: typ,
            TicketId: GetJsonString(root, "ticket_id") ?? "",
            Decision: GetJsonString(root, "decision") ?? "",
            DecidedVia: GetJsonString(root, "decided_via") ?? "",
            DecidedBy: GetJsonString(root, "decided_by") ?? "",
            Issuer: iss);
    }

    private static bool TryVerifyWithJwks(List<JwkRsaKey> keys, string? kid, byte[] data, byte[] signature)
    {
        IEnumerable<JwkRsaKey> candidates = !string.IsNullOrEmpty(kid)
            ? keys.Where(k => string.Equals(k.Kid, kid, StringComparison.Ordinal))
            : keys;
        var list = candidates.ToList();
        if (list.Count == 0 && !string.IsNullOrEmpty(kid))
            return false;

        foreach (var key in list)
        {
            try
            {
                using var rsa = RSA.Create();
                rsa.ImportParameters(new RSAParameters { Modulus = key.Modulus, Exponent = key.Exponent });
                if (rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
                    return true;
            }
            catch { }
        }
        return false;
    }

    private static bool MatchesAudience(JsonElement root, string expectedAudience)
    {
        if (!root.TryGetProperty("aud", out var audEl)) return false;
        if (audEl.ValueKind == JsonValueKind.String)
            return string.Equals(audEl.GetString(), expectedAudience, StringComparison.Ordinal);
        if (audEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in audEl.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String && string.Equals(item.GetString(), expectedAudience, StringComparison.Ordinal))
                    return true;
            }
        }
        return false;
    }

    // --- OIDC Login (Authorization Code + PKCE S256) ---
    public async Task<string> BeginOidcLoginAsync(string clientIp, string callbackUrl, CancellationToken ct)
    {
        PrunePending();
        var cfg = _store.GetExternalAuthConfig();
        if (!cfg.Enabled || string.IsNullOrWhiteSpace(cfg.IssuerUrl) || string.IsNullOrWhiteSpace(cfg.ClientId))
            throw new InvalidOperationException("尚未启用外置零信任 OIDC 登录。");

        var disc = await GetDiscoveryAsync(cfg.IssuerUrl, forceRefresh: false, ct);

        var state = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(24));
        var nonce = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(24));
        var codeVerifier = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        var codeChallenge = WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier)));

        _pendingLogins[state] = new PendingOidcLogin(
            state, nonce, codeVerifier, callbackUrl, clientIp, DateTimeOffset.UtcNow.AddMinutes(10));

        var sep = disc.AuthorizationEndpoint.Contains('?') ? "&" : "?";
        return $"{disc.AuthorizationEndpoint}{sep}" +
            $"response_type=code" +
            $"&client_id={Uri.EscapeDataString(cfg.ClientId)}" +
            $"&redirect_uri={Uri.EscapeDataString(callbackUrl)}" +
            $"&scope={Uri.EscapeDataString("openid profile email")}" +
            $"&state={Uri.EscapeDataString(state)}" +
            $"&nonce={Uri.EscapeDataString(nonce)}" +
            $"&code_challenge={Uri.EscapeDataString(codeChallenge)}" +
            $"&code_challenge_method=S256";
    }

    public async Task<OidcVerifiedUser> CompleteOidcCallbackAsync(string code, string state, string clientIp, CancellationToken ct)
    {
        PrunePending();
        if (string.IsNullOrWhiteSpace(code) || string.IsNullOrWhiteSpace(state))
            throw new UnauthorizedAccessException("外置认证回调缺少必要参数（code 或 state）。");

        if (!_pendingLogins.TryRemove(state.Trim(), out var pending) || pending.ExpiresAt <= DateTimeOffset.UtcNow)
            throw new UnauthorizedAccessException("OIDC 登录状态已过期或无效，请返回重试。");

        var cfg = _store.GetExternalAuthConfig();
        if (!cfg.Enabled || string.IsNullOrWhiteSpace(cfg.IssuerUrl) || string.IsNullOrWhiteSpace(cfg.ClientId))
            throw new UnauthorizedAccessException("外置 OIDC 登录当前未启用。");

        var disc = await GetDiscoveryAsync(cfg.IssuerUrl, forceRefresh: false, ct);

        var formFields = new List<KeyValuePair<string, string>>
        {
            new("grant_type", "authorization_code"),
            new("code", code.Trim()),
            new("redirect_uri", pending.RedirectUri),
            new("client_id", cfg.ClientId),
            new("code_verifier", pending.CodeVerifier)
        };
        if (!string.IsNullOrWhiteSpace(cfg.ClientSecret))
            formFields.Add(new("client_secret", cfg.ClientSecret));

        using var req = new HttpRequestMessage(HttpMethod.Post, disc.TokenEndpoint)
        {
            Content = new FormUrlEncodedContent(formFields)
        };
        using var resp = await _http.SendAsync(req, ct);
        var body = await resp.Content.ReadAsStringAsync(ct);
        if (!resp.IsSuccessStatusCode)
            throw new UnauthorizedAccessException($"外置认证中心换取令牌失败（HTTP {(int)resp.StatusCode}）：{ExtractErrorMessage(body)}");

        string? idToken;
        using (var doc = JsonDocument.Parse(body))
        {
            idToken = GetJsonString(doc.RootElement, "id_token");
        }
        if (string.IsNullOrWhiteSpace(idToken))
            throw new UnauthorizedAccessException("外置认证中心响应中缺少 id_token。");

        var claims = await VerifyJwtRs256Async(idToken, cfg, cfg.ClientId, pending.Nonce, expectedTyp: null, ct);
        if (string.IsNullOrWhiteSpace(claims.Sub))
            throw new UnauthorizedAccessException("ID Token 缺少 sub 用户标识。");

        if (!IsSubjectAllowed(cfg.AllowedSubjects, claims))
        {
            var identityDesc = !string.IsNullOrEmpty(claims.PreferredUsername) ? claims.PreferredUsername
                : (!string.IsNullOrEmpty(claims.Email) ? claims.Email : claims.Sub);
            throw new UnauthorizedAccessException($"账号「{identityDesc}」不在 ServerPilot 允许的外置认证白名单中，已拒绝登录。");
        }

        var username = !string.IsNullOrEmpty(claims.PreferredUsername) ? claims.PreferredUsername
            : (!string.IsNullOrEmpty(claims.Email) ? claims.Email : claims.Sub);
        var displayName = !string.IsNullOrEmpty(claims.Name) ? claims.Name : username;
        return new OidcVerifiedUser(claims.Sub, username, displayName, claims.Email);
    }

    private static bool IsSubjectAllowed(string allowedSubjects, VerifiedJwtClaims claims)
    {
        var raw = (allowedSubjects ?? "").Trim();
        if (string.IsNullOrEmpty(raw)) return true;

        var allowed = raw.Split([',', ';', '\n', '\r', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (allowed.Length == 0) return true;

        foreach (var entry in allowed)
        {
            if (entry == "*") return true;
            if (!string.IsNullOrEmpty(claims.Sub) && string.Equals(entry, claims.Sub, StringComparison.OrdinalIgnoreCase)) return true;
            if (!string.IsNullOrEmpty(claims.PreferredUsername) && string.Equals(entry, claims.PreferredUsername, StringComparison.OrdinalIgnoreCase)) return true;
            if (!string.IsNullOrEmpty(claims.Email) && string.Equals(entry, claims.Email, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    // --- External ZeroGate Unified Approval Hub ---
    private async Task<ZeroGateCreateApprovalResult> CreateExternalApprovalAsync(
        ExternalAuthConfig cfg,
        string actionTitle,
        string actionDetail,
        string riskLevel,
        string sourceIp,
        string actor,
        string targetResource,
        int ttlSeconds,
        CancellationToken ct)
    {
        var baseUrl = NormalizeIssuer(cfg.IssuerUrl);
        var payload = new ZeroGateApprovalCreatePayload(
            actionTitle,
            actionDetail,
            riskLevel,
            sourceIp,
            actor,
            targetResource,
            ttlSeconds,
            "auto");

        using var req = new HttpRequestMessage(HttpMethod.Post, $"{baseUrl}/api/v1/approvals")
        {
            Content = new StringContent(
                JsonSerializer.Serialize(payload, ApiJsonContext.Default.ZeroGateApprovalCreatePayload),
                Encoding.UTF8,
                "application/json")
        };
        req.Headers.Add("X-ZeroGate-Client-Id", cfg.ClientId);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", cfg.ClientSecret);

        using var resp = await _http.SendAsync(req, ct);
        var body = await resp.Content.ReadAsStringAsync(ct);
        if (!resp.IsSuccessStatusCode)
            throw new InvalidOperationException($"ZeroGate 审批中心拒绝创建审批单（HTTP {(int)resp.StatusCode}）：{ExtractErrorMessage(body)}");

        using var doc = JsonDocument.Parse(body);
        var root = doc.RootElement;
        var ticketId = GetJsonString(root, "ticketId") ?? "";
        if (string.IsNullOrWhiteSpace(ticketId))
            throw new InvalidOperationException("ZeroGate 审批中心未返回 ticketId。");

        return new ZeroGateCreateApprovalResult(
            TicketId: ticketId,
            Status: GetJsonString(root, "status") ?? "pending",
            ChannelsSent: GetJsonStringList(root, "channelsSent"),
            ApprovePageUrl: GetJsonString(root, "approvePageUrl") ?? "",
            ExpiresAt: GetJsonString(root, "expiresAt") ?? DateTimeOffset.UtcNow.AddSeconds(ttlSeconds).ToString("O"),
            ExpiresIn: (int)(GetJsonInt64(root, "expiresIn") ?? ttlSeconds));
    }

    private async Task<ZeroGateApprovalStatus> QueryExternalApprovalAsync(
        ExternalAuthConfig cfg,
        string ticketId,
        int? waitTimeoutSeconds,
        CancellationToken ct)
    {
        var baseUrl = NormalizeIssuer(cfg.IssuerUrl);
        var url = waitTimeoutSeconds is > 0
            ? $"{baseUrl}/api/v1/approvals/{Uri.EscapeDataString(ticketId)}/wait?timeout={waitTimeoutSeconds.Value}"
            : $"{baseUrl}/api/v1/approvals/{Uri.EscapeDataString(ticketId)}";

        var client = waitTimeoutSeconds is > 0 ? _waitHttp : _http;
        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.Add("X-ZeroGate-Client-Id", cfg.ClientId);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", cfg.ClientSecret);

        using var resp = await client.SendAsync(req, ct);
        var body = await resp.Content.ReadAsStringAsync(ct);
        if (!resp.IsSuccessStatusCode)
            throw new InvalidOperationException($"查询 ZeroGate 审批单失败（HTTP {(int)resp.StatusCode}）：{ExtractErrorMessage(body)}");

        using var doc = JsonDocument.Parse(body);
        var root = doc.RootElement;
        return new ZeroGateApprovalStatus(
            TicketId: GetJsonString(root, "ticketId") ?? ticketId,
            Status: (GetJsonString(root, "status") ?? "pending").ToLowerInvariant(),
            DecidedBy: GetJsonString(root, "decidedBy") ?? "",
            DecidedVia: GetJsonString(root, "decidedVia") ?? "",
            ChannelsSent: GetJsonStringList(root, "channelsSent"),
            RemainingSeconds: (int)(GetJsonInt64(root, "remainingSeconds") ?? 0),
            ApprovalJwt: GetJsonString(root, "approvalJwt") ?? "");
    }

    private async Task VerifyApprovalJwtAsync(string approvalJwt, ExternalAuthConfig cfg, string expectedTicketId, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(approvalJwt))
            throw new UnauthorizedAccessException("ZeroGate 审批结果缺少 RS256 签名凭证 (approvalJwt)，已拒绝放行。");

        var claims = await VerifyJwtRs256Async(approvalJwt, cfg, cfg.ClientId, expectedNonce: null, expectedTyp: "zerogate.approval", ct);
        if (!string.Equals(claims.TicketId, expectedTicketId, StringComparison.Ordinal))
            throw new UnauthorizedAccessException("审批签名凭证中的 ticket_id 与当前审批单不匹配。");
        if (!string.Equals(claims.Decision, "approved", StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("审批签名凭证中的决策状态不是 approved。");
    }

    private async Task CancelExternalApprovalBestEffortAsync(ExternalAuthConfig cfg, string ticketId)
    {
        try
        {
            var baseUrl = NormalizeIssuer(cfg.IssuerUrl);
            using var req = new HttpRequestMessage(HttpMethod.Post, $"{baseUrl}/api/v1/approvals/{Uri.EscapeDataString(ticketId)}/cancel");
            req.Headers.Add("X-ZeroGate-Client-Id", cfg.ClientId);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", cfg.ClientSecret);
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            using var _ = await _http.SendAsync(req, cts.Token);
        }
        catch { }
    }

    // --- Step-Up via ZeroGate Approval Hub ---
    public async Task<ExternalStepUpStartResult> StartStepUpAsync(string actionTitle, string actionDetail, string requesterIp, CancellationToken ct)
    {
        PrunePending();
        var cfg = _store.GetExternalAuthConfig();
        if (!cfg.Enabled || !cfg.UseForApprovals || string.IsNullOrWhiteSpace(cfg.IssuerUrl) || string.IsNullOrWhiteSpace(cfg.ClientId) || string.IsNullOrWhiteSpace(cfg.ClientSecret))
            throw new InvalidOperationException("尚未启用外置 ZeroGate 统一审批中心（请确认已勾选「接入统一审批中心」并配置 Client ID 与 Client Secret）。");

        var created = await CreateExternalApprovalAsync(
            cfg,
            string.IsNullOrWhiteSpace(actionTitle) ? "ServerPilot 敏感操作确认" : actionTitle.Trim(),
            string.IsNullOrWhiteSpace(actionDetail) ? $"来源 IP：{requesterIp}\n时间：{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss}" : actionDetail.Trim(),
            riskLevel: "high",
            sourceIp: requesterIp,
            actor: "serverpilot:web",
            targetResource: "ServerPilot Step-Up",
            ttlSeconds: 120,
            ct: ct);

        _pendingStepUps[created.TicketId] = new PendingExternalStepUp
        {
            TicketId = created.TicketId,
            RequesterIp = requesterIp,
            ApprovePageUrl = created.ApprovePageUrl,
            ExpiresAt = DateTimeOffset.UtcNow.AddSeconds(Math.Clamp(created.ExpiresIn, 30, 300))
        };

        return new ExternalStepUpStartResult(
            created.TicketId,
            created.ChannelsSent,
            created.ApprovePageUrl,
            created.ExpiresIn,
            created.ExpiresAt);
    }

    public async Task<ExternalStepUpStatusView> CheckStepUpStatusAsync(string ticketId, string requesterIp, MfaSecurityService mfa, CancellationToken ct)
    {
        PrunePending();
        if (!_pendingStepUps.TryGetValue(ticketId.Trim(), out var entry)
            || !string.Equals(entry.RequesterIp, requesterIp, StringComparison.OrdinalIgnoreCase))
        {
            throw new UnauthorizedAccessException("无权查询此外置审批单或审批单已过期。");
        }

        var cfg = _store.GetExternalAuthConfig();
        var status = await QueryExternalApprovalAsync(cfg, entry.TicketId, waitTimeoutSeconds: null, ct);

        string? stepUpToken = null;
        if (status.Status == "approved")
        {
            await VerifyApprovalJwtAsync(status.ApprovalJwt, cfg, entry.TicketId, ct);
            bool shouldIssue;
            lock (_stepUpGate)
            {
                shouldIssue = !entry.Consumed;
                entry.Consumed = true;
            }
            if (shouldIssue)
            {
                stepUpToken = mfa.IssueStepUpToken(requesterIp);
                var via = string.IsNullOrWhiteSpace(status.DecidedVia) ? "ZeroGate 审批中心" : status.DecidedVia;
                _store.Audit("web", "-", "auth.external_stepup", "success", $"已通过外置 ZeroGate 审批单 #{entry.TicketId} 签发敏感操作临时令牌（审批渠道：{via}，RS256 验签通过）", clientIp: requesterIp, alwaysRecordDetail: true);
            }
        }

        return new ExternalStepUpStatusView(
            entry.TicketId,
            status.Status,
            status.ChannelsSent,
            status.DecidedBy,
            status.DecidedVia,
            stepUpToken,
            status.RemainingSeconds,
            entry.ApprovePageUrl);
    }

    // --- MCP L2 Command Approval Bridge ---
    public async Task<bool> TryBridgeCommandApprovalAsync(
        string localApprovalId,
        Task<CommandApprovalService.Decision> localWaitTask,
        string serverLabel,
        string actor,
        string clientName,
        string clientIp,
        string rule,
        string summary,
        string impact,
        string command,
        CommandApprovalService localApprovals,
        CancellationToken ct)
    {
        if (!IsApprovalHubEnabled) return false;
        if (_bridgedLocalApprovals.ContainsKey(localApprovalId)) return true;

        ExternalAuthConfig cfg;
        try { cfg = _store.GetExternalAuthConfig(); }
        catch { return false; }

        var who = string.IsNullOrEmpty(clientName) ? actor : $"{clientName} ({actor})";
        var detail = $"目标主机：{serverLabel}\n来源客户端：{who} · {clientIp}\n命中规则：{rule}\n动作摘要：{summary}\n风险影响：{impact}\n原命令：{ServerStore.RedactDetail(command)}";
        ZeroGateCreateApprovalResult created;
        try
        {
            using var createCts = CancellationTokenSource.CreateLinkedTokenSource(ct, _disposeCts.Token);
            createCts.CancelAfter(TimeSpan.FromSeconds(8));
            created = await CreateExternalApprovalAsync(
                cfg,
                $"AI 高危命令审批：{serverLabel}",
                detail,
                riskLevel: "critical",
                sourceIp: clientIp,
                actor: who,
                targetResource: serverLabel,
                ttlSeconds: 180,
                ct: createCts.Token);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "向 ZeroGate 外置审批中心提交 MCP L2 审批单失败，将自动降级为本机推送审批。");
            _store.Audit(actor, serverLabel, "command.guard_external_fallback", "blocked", $"外置 ZeroGate 审批中心暂不可达（{ex.Message}），已自动回退本机审批通道", clientIp: clientIp, alwaysRecordDetail: true);
            return false;
        }

        if (!_bridgedLocalApprovals.TryAdd(localApprovalId, created.TicketId))
        {
            _ = CancelExternalApprovalBestEffortAsync(cfg, created.TicketId);
            return true;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                await BridgePollLoopAsync(cfg, created.TicketId, localApprovalId, localWaitTask, serverLabel, localApprovals);
            }
            finally
            {
                _bridgedLocalApprovals.TryRemove(localApprovalId, out _);
            }
        });

        return true;
    }

    private async Task BridgePollLoopAsync(
        ExternalAuthConfig cfg,
        string externalTicketId,
        string localApprovalId,
        Task<CommandApprovalService.Decision> localWaitTask,
        string serverLabel,
        CommandApprovalService localApprovals)
    {
        var deadline = DateTimeOffset.UtcNow.AddSeconds(190);
        using var pollCts = CancellationTokenSource.CreateLinkedTokenSource(_disposeCts.Token);
        _ = localWaitTask.ContinueWith(_ =>
        {
            try { pollCts.Cancel(); } catch { }
        }, TaskScheduler.Default);

        while (!pollCts.IsCancellationRequested && !localWaitTask.IsCompleted && DateTimeOffset.UtcNow < deadline)
        {
            try
            {
                var st = await QueryExternalApprovalAsync(cfg, externalTicketId, waitTimeoutSeconds: 25, pollCts.Token);
                if (st.Status == "approved")
                {
                    await VerifyApprovalJwtAsync(st.ApprovalJwt, cfg, externalTicketId, pollCts.Token);
                    try
                    {
                        localApprovals.Decide(localApprovalId, approve: true);
                        var via = string.IsNullOrWhiteSpace(st.DecidedVia) ? "ZeroGate" : st.DecidedVia;
                        _store.Audit("zerogate", serverLabel, "command.guard_external_approve", "success", $"ZeroGate 外置中心批准审批单 #{localApprovalId}（外部单 #{externalTicketId}，渠道：{via}，RS256 验签通过）", alwaysRecordDetail: true);
                    }
                    catch { /* Local approval may already have been decided in Web UI */ }
                    return;
                }
                if (st.Status == "rejected")
                {
                    try
                    {
                        localApprovals.Decide(localApprovalId, approve: false);
                        var via = string.IsNullOrWhiteSpace(st.DecidedVia) ? "ZeroGate" : st.DecidedVia;
                        _store.Audit("zerogate", serverLabel, "command.guard_external_reject", "blocked", $"ZeroGate 外置中心拒绝审批单 #{localApprovalId}（外部单 #{externalTicketId}，渠道：{via}）", alwaysRecordDetail: true);
                    }
                    catch { }
                    return;
                }
                if (st.Status is "expired" or "canceled")
                    return;
            }
            catch (OperationCanceledException) when (localWaitTask.IsCompleted || _disposeCts.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "轮询 ZeroGate 审批单 {TicketId} 出现短暂异常，2 秒后重试。", externalTicketId);
                try { await Task.Delay(TimeSpan.FromSeconds(2), pollCts.Token); } catch { break; }
            }
        }

        if (localWaitTask.IsCompleted)
            await CancelExternalApprovalBestEffortAsync(cfg, externalTicketId);
    }

    private void PrunePending()
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var kv in _pendingLogins)
            if (kv.Value.ExpiresAt <= now) _pendingLogins.TryRemove(kv.Key, out _);
        foreach (var kv in _pendingStepUps)
            if (kv.Value.ExpiresAt <= now) _pendingStepUps.TryRemove(kv.Key, out _);
    }

    private static string NormalizeIssuer(string raw) => (raw ?? "").Trim().TrimEnd('/');

    private static string? GetJsonString(JsonElement obj, string prop) =>
        obj.ValueKind == JsonValueKind.Object
        && obj.TryGetProperty(prop, out var el)
        && el.ValueKind == JsonValueKind.String
            ? el.GetString()
            : null;

    private static long? GetJsonInt64(JsonElement obj, string prop)
    {
        if (obj.ValueKind != JsonValueKind.Object || !obj.TryGetProperty(prop, out var el)) return null;
        if (el.ValueKind == JsonValueKind.Number && el.TryGetInt64(out var v)) return v;
        if (el.ValueKind == JsonValueKind.Number && el.TryGetDouble(out var d)) return (long)d;
        return null;
    }

    private static List<string> GetJsonStringList(JsonElement obj, string prop)
    {
        var list = new List<string>();
        if (obj.ValueKind == JsonValueKind.Object
            && obj.TryGetProperty(prop, out var el)
            && el.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in el.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String)
                {
                    var s = item.GetString();
                    if (!string.IsNullOrWhiteSpace(s)) list.Add(s);
                }
            }
        }
        return list;
    }

    private static string ExtractErrorMessage(string body)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            var err = GetJsonString(doc.RootElement, "error") ?? GetJsonString(doc.RootElement, "error_description");
            if (!string.IsNullOrWhiteSpace(err)) return Trunc(err, 200);
        }
        catch { }
        return Trunc(body, 200);
    }

    private static string Trunc(string s, int max) =>
        string.IsNullOrEmpty(s) ? "" : (s.Length <= max ? s : s[..max] + "…");

    public void Dispose()
    {
        try { _disposeCts.Cancel(); } catch { }
        _disposeCts.Dispose();
        _http.Dispose();
        _waitHttp.Dispose();
    }
}
