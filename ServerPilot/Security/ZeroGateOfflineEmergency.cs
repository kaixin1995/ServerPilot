using System.Collections.Concurrent;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace ServerPilot;

/// <summary>
/// ServerPilot ZeroGate 30 天离线应急授权与手机端 KMS 应急解封服务（纯 .NET 8 BCL，零额外依赖）。
/// </summary>
public sealed class ZeroGateOfflineEmergencyService : IDisposable
{
    public const int OfflineEmergencySessionMinutes = 30;
    private const string KmsSlotSalt = "zerogate-offline-kms-salt-v1";
    private const string KmsResponseSalt = "zerogate-offline-kms-resp-v1";
    private const string EnvelopePrefix = "zgphone1:";

    private sealed record TrustedOfflineDevice(
        string DeviceId,
        string DeviceName,
        string Username,
        string DisplayName,
        bool HardwareBiometric,
        string OfflineSignPublicKeyB64,
        string OfflineKmsPublicKeyB64);

    private sealed record VerifiedOfflineTrust(
        string Issuer,
        string Audience,
        long ExpiresAtUnix,
        List<TrustedOfflineDevice> Devices);

    private sealed class PendingChallenge
    {
        public required string ChallengeId { get; init; }
        public required string Action { get; init; }
        public required string Host { get; init; }
        public required string ClientId { get; init; }
        public required long ExpUnix { get; init; }
        public required bool IncludesKms { get; init; }
        public ECDiffieHellman? RespKey { get; set; }
        public required DateTimeOffset ExpiresAt { get; init; }
        public bool Approved { get; set; }
        public bool Consumed { get; set; }
        public string Username { get; set; } = "admin";
        public string DeviceName { get; set; } = "";
        public bool KmsUnsealed { get; set; }
    }

    private readonly AppOptions _options;
    private readonly ServerStore _store;
    private readonly VaultKeyManager _vault;
    private readonly ILogger<ZeroGateOfflineEmergencyService> _logger;
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(15) };
    private readonly object _fileLock = new();
    private readonly ConcurrentDictionary<string, PendingChallenge> _challenges = new(StringComparer.Ordinal);
    private DateTimeOffset _lastSyncUtc = DateTimeOffset.MinValue;

    public ZeroGateOfflineEmergencyService(
        AppOptions options,
        ServerStore store,
        VaultKeyManager vault,
        ILogger<ZeroGateOfflineEmergencyService> logger)
    {
        _options = options;
        _store = store;
        _vault = vault;
        _logger = logger;
    }

    private string CachePath => Path.Combine(_options.DataDirectory, "zerogate-offline-trust.json");

    public void Dispose()
    {
        foreach (var kv in _challenges) kv.Value.RespKey?.Dispose();
        _challenges.Clear();
        _http.Dispose();
    }

    private (string IssuerUrl, string ClientId, string ClientSecret)? TryResolveCredentials()
    {
        var kmsMeta = _vault.GetZeroGateKmsMeta();
        if (kmsMeta is not null)
            return (kmsMeta.Value.IssuerUrl.Trim().TrimEnd('/'), kmsMeta.Value.ClientId.Trim(), kmsMeta.Value.ClientSecret.Trim());
        if (_vault.IsSealed) return null;
        try
        {
            var cfg = _store.GetExternalAuthConfig();
            if (!string.IsNullOrWhiteSpace(cfg.IssuerUrl) && !string.IsNullOrWhiteSpace(cfg.ClientId) && !string.IsNullOrWhiteSpace(cfg.ClientSecret))
                return (cfg.IssuerUrl.Trim().TrimEnd('/'), cfg.ClientId.Trim(), cfg.ClientSecret.Trim());
        }
        catch { }
        return null;
    }

    public (bool Ready, bool HasKmsSlot) GetSummary()
    {
        var creds = TryResolveCredentials();
        if (creds is null) return (false, false);
        var (bundle, slots) = LoadVerifiedCache(creds.Value.IssuerUrl, creds.Value.ClientId);
        if (bundle is null || bundle.Devices.Count == 0) return (false, false);
        return (true, slots.Count > 0);
    }

    public async Task SyncOfflineTrustAndAuditAsync(bool force = false, CancellationToken ct = default)
    {
        if (!force && (DateTimeOffset.UtcNow - _lastSyncUtc) < TimeSpan.FromMinutes(15))
            return;
        _lastSyncUtc = DateTimeOffset.UtcNow;

        var creds = TryResolveCredentials();
        if (creds is null) return;
        var (issuer, cid, secret) = creds.Value;

        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, $"{issuer}/api/v1/offline-trust");
            req.Headers.TryAddWithoutValidation("X-ZeroGate-Client-Id", cid);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", secret);
            using var resp = await _http.SendAsync(req, ct);
            if (resp.IsSuccessStatusCode)
            {
                var body = await resp.Content.ReadAsStringAsync(ct);
                if (JsonNode.Parse(body) is JsonObject obj)
                {
                    var enabled = obj["enabled"]?.GetValue<bool>() ?? false;
                    var trustJwt = obj["trustJwt"]?.GetValue<string>() ?? "";
                    var jwksJson = obj["jwks"]?.ToJsonString() ?? "";
                    var expiresAt = obj["expiresAt"]?.GetValue<string>() ?? "";
                    if (!enabled || string.IsNullOrWhiteSpace(trustJwt))
                    {
                        MutateCache(root =>
                        {
                            root["trustJwt"] = "";
                            root["jwksJson"] = "";
                            root["expiresAt"] = "";
                            root["phoneKmsSlots"] = new JsonObject();
                        });
                    }
                    else if (!string.IsNullOrWhiteSpace(jwksJson))
                    {
                        var verified = VerifyOfflineTrustJwt(trustJwt, jwksJson, issuer, cid);
                        var slots = SealPhoneKmsSlotsIfUnsealed(cid, verified.Devices);
                        MutateCache(root =>
                        {
                            root["trustJwt"] = trustJwt;
                            root["jwksJson"] = jwksJson;
                            root["expiresAt"] = expiresAt;
                            root["syncedAt"] = DateTimeOffset.UtcNow.ToString("O");
                            if (slots is { Count: > 0 })
                            {
                                var so = new JsonObject();
                                foreach (var kv in slots) so[kv.Key] = kv.Value;
                                root["phoneKmsSlots"] = so;
                            }
                        });
                    }
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug("同步 ServerPilot ZeroGate 离线信任包失败: {Message}", ex.Message);
        }

        // Flush buffered offline emergency audits
        try
        {
            JsonArray? pending = null;
            lock (_fileLock)
            {
                var root = ReadCacheNoLock();
                if (root["pendingAudits"] is JsonArray arr && arr.Count > 0)
                    pending = JsonNode.Parse(arr.ToJsonString()) as JsonArray;
            }
            if (pending is { Count: > 0 })
            {
                var payload = new JsonObject { ["events"] = pending };
                using var req = new HttpRequestMessage(HttpMethod.Post, $"{issuer}/api/v1/offline-audit")
                {
                    Content = new StringContent(payload.ToJsonString(), Encoding.UTF8, "application/json")
                };
                req.Headers.TryAddWithoutValidation("X-ZeroGate-Client-Id", cid);
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", secret);
                using var resp = await _http.SendAsync(req, ct);
                if (resp.IsSuccessStatusCode)
                    MutateCache(root => root["pendingAudits"] = new JsonArray());
            }
        }
        catch { }
    }

    private Dictionary<string, string>? SealPhoneKmsSlotsIfUnsealed(string clientId, List<TrustedOfflineDevice> devices)
    {
        if (_vault.IsSealed || devices.Count == 0) return null;
        byte[]? dek = null;
        try
        {
            dek = Convert.FromBase64String(_vault.ExportDekBase64ForKmsWrap());
            if (dek.Length != 32) return null;
            var slots = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var d in devices)
            {
                if (string.IsNullOrWhiteSpace(d.OfflineKmsPublicKeyB64)) continue;
                var aad = $"zerogate:offline-kms:v1:{clientId}:{d.DeviceId}";
                slots[d.DeviceId] = SealP256Envelope(d.OfflineKmsPublicKeyB64, dek, KmsSlotSalt, aad);
            }
            return slots;
        }
        catch { return null; }
        finally
        {
            if (dek is not null) CryptographicOperations.ZeroMemory(dek);
        }
    }

    private async Task<bool> IsZeroGateReadyAsync(string issuer, CancellationToken ct)
    {
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromMilliseconds(2500));
            using var resp = await _http.GetAsync($"{issuer}/readyz", cts.Token);
            return resp.IsSuccessStatusCode;
        }
        catch { return false; }
    }

    public async Task<(int StatusCode, OfflineEmergencyChallengeResult Body)> CreateChallengeAsync(HttpContext ctx, CancellationToken ct = default)
    {
        CleanupExpired();
        var creds = TryResolveCredentials();
        if (creds is null)
            return (412, new OfflineEmergencyChallengeResult(false, "", "", "login", "", false, 0, "尚未配置 ZeroGate 凭证"));

        var (issuer, cid, _) = creds.Value;
        var (bundle, slots) = LoadVerifiedCache(issuer, cid);
        if (bundle is null || bundle.Devices.Count == 0)
            return (412, new OfflineEmergencyChallengeResult(false, "", "", "login", "", false, 0, "尚未缓存有效的 30 天手机离线信任包，请先在 ZeroGate 安卓端激活离线应急密钥"));

        if (await IsZeroGateReadyAsync(issuer, ct))
            return (409, new OfflineEmergencyChallengeResult(false, "", "", "login", "", false, 0, "ZeroGate 当前在线且正常，请使用正常登录（仅在 ZeroGate 失联或封印时开放离线应急）"));

        var chId = "ch_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(12)).ToLowerInvariant();
        var fwdProto = ctx.Request.Headers["X-Forwarded-Proto"].ToString().Split(',').LastOrDefault()?.Trim();
        var scheme = string.Equals(fwdProto, "https", StringComparison.OrdinalIgnoreCase)
            ? "https"
            : ctx.Request.Scheme;
        var fwdHost = ctx.Request.Headers["X-Forwarded-Host"].ToString().Split(',').FirstOrDefault()?.Trim();
        var rawHost = !string.IsNullOrWhiteSpace(fwdHost)
            ? fwdHost
            : (ctx.Request.Host.HasValue ? ctx.Request.Host.Value : "localhost");
        var host = rawHost.Trim().ToLowerInvariant();
        var cbUrl = $"{scheme}://{rawHost}/api/auth/offline/submit";

        var needKms = _vault.IsZeroGateKmsMode && _vault.IsSealed && slots.Count > 0;
        var act = needKms ? "login_and_kms" : "login";
        var title = needKms ? "离线应急登录并解封 ServerPilot KMS" : "离线应急登录 ServerPilot";
        ECDiffieHellman? respKey = null;
        string? rp = null;
        string? singleWd = null;
        JsonObject? multiWds = null;

        if (needKms)
        {
            respKey = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            rp = B64Url(ExportP256Uncompressed(respKey.ExportParameters(false)));
            if (slots.Count == 1) singleWd = slots.Values.First();
            else
            {
                multiWds = new JsonObject();
                foreach (var kv in slots) multiWds[kv.Key] = kv.Value;
            }
        }

        var exp = DateTimeOffset.UtcNow.AddSeconds(120);
        var expUnix = exp.ToUnixTimeSeconds();
        var qrObj = new JsonObject
        {
            ["v"] = 1, ["cid"] = chId, ["app"] = cid, ["name"] = "ServerPilot",
            ["host"] = host, ["act"] = act, ["title"] = title, ["exp"] = expUnix, ["cb"] = cbUrl
        };
        if (!string.IsNullOrEmpty(singleWd)) qrObj["wd"] = singleWd;
        if (multiWds is not null) qrObj["wds"] = multiWds;
        if (!string.IsNullOrEmpty(rp)) qrObj["rp"] = rp;

        var qrUri = "zg-offline://auth?d=" + Uri.EscapeDataString(B64Url(Encoding.UTF8.GetBytes(qrObj.ToJsonString())));
        _challenges[chId] = new PendingChallenge
        {
            ChallengeId = chId, Action = act, Host = host, ClientId = cid,
            ExpUnix = expUnix, IncludesKms = needKms, RespKey = respKey, ExpiresAt = exp
        };

        return (200, new OfflineEmergencyChallengeResult(true, chId, qrUri, act, host, needKms, 120, "请使用手机 ZeroGate App 扫码按指纹完成离线应急授权"));
    }

    public (bool Ok, string Message, string? Username, string? DeviceName, bool KmsUnsealed) VerifyProof(
        OfflineEmergencyProofInput proof,
        string clientIp,
        bool consumeImmediately = false)
    {
        CleanupExpired();
        var cid = (proof.Cid ?? "").Trim();
        var did = (proof.Did ?? "").Trim();
        var sig = (proof.Sig ?? "").Trim();
        if (string.IsNullOrEmpty(cid) || string.IsNullOrEmpty(did) || string.IsNullOrEmpty(sig))
            return (false, "离线凭证缺少必要字段", null, null, false);
        if (!_challenges.TryGetValue(cid, out var ch) || DateTimeOffset.UtcNow > ch.ExpiresAt)
            return (false, "离线应急挑战不存在或已过期，请刷新二维码", null, null, false);
        if (ch.Approved || ch.Consumed)
            return (false, "该离线应急挑战已被消费", null, null, false);
        if (proof.Exp != ch.ExpUnix || !string.Equals(proof.Act, ch.Action, StringComparison.Ordinal))
            return (false, "离线凭证参数与当前挑战不匹配", null, null, false);

        var creds = TryResolveCredentials();
        if (creds is null) return (false, "未找到 ZeroGate 配置", null, null, false);
        var (bundle, _) = LoadVerifiedCache(creds.Value.IssuerUrl, creds.Value.ClientId);
        if (bundle is null) return (false, "本地 30 天离线信任包无效或已过期", null, null, false);

        var dev = bundle.Devices.FirstOrDefault(d => string.Equals(d.DeviceId, did, StringComparison.Ordinal));
        if (dev is null || !dev.HardwareBiometric || string.IsNullOrWhiteSpace(dev.OfflineSignPublicKeyB64))
            return (false, "该手机不在受信任的硬件指纹离线设备列表中", null, null, false);

        var rdHash = string.IsNullOrWhiteSpace(proof.Rd)
            ? ""
            : Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(proof.Rd.Trim()))).ToLowerInvariant();
        var canonical = $"zerogate:offline:v1:{ch.ClientId}:{ch.Host}:{ch.Action}:{ch.ChallengeId}:{did}:{ch.ExpUnix}:{rdHash}";
        if (!VerifyP256Fixed64(dev.OfflineSignPublicKeyB64, Encoding.UTF8.GetBytes(canonical), sig))
            return (false, "手机硬件 P-256 签名校验失败", null, null, false);

        var kmsUnsealed = false;
        if (ch.IncludesKms)
        {
            if (string.IsNullOrWhiteSpace(proof.Rd) || ch.RespKey is null)
                return (false, "缺少手机加密回传的 KMS 解封密钥", null, null, false);
            var respAad = $"zerogate:offline-kms-resp:v1:{ch.ClientId}:{ch.ChallengeId}:{did}";
            byte[] dek;
            try { dek = OpenP256Envelope(ch.RespKey, proof.Rd, KmsResponseSalt, respAad); }
            catch { return (false, "解密手机回传 KMS 密钥失败", null, null, false); }
            try
            {
                _vault.UnsealWithRawDek(dek, leaseId: null);
                kmsUnsealed = true;
            }
            catch (Exception ex)
            {
                return (false, $"使用手机回传密钥解封失败：{ex.Message}", null, null, false);
            }
        }

        ch.RespKey?.Dispose();
        ch.RespKey = null;
        ch.Approved = true;
        ch.Username = string.IsNullOrWhiteSpace(dev.Username) ? "admin" : dev.Username;
        ch.DeviceName = dev.DeviceName;
        ch.KmsUnsealed = kmsUnsealed;
        if (consumeImmediately)
        {
            ch.Consumed = true;
            _challenges.TryRemove(cid, out _);
        }

        var detail = $"手机 [{dev.DeviceName}] 离线硬件指纹应急授权通过 (act={ch.Action}, kmsUnsealed={kmsUnsealed})";
        try { _store.Audit("web", "-", "auth.offline_emergency", "success", detail, clientIp: clientIp, alwaysRecordDetail: true); } catch { }
        MutateCache(root =>
        {
            var arr = root["pendingAudits"] as JsonArray ?? new JsonArray();
            arr.Add((JsonNode)new JsonObject
            {
                ["at"] = DateTimeOffset.UtcNow.ToString("O"),
                ["action"] = ch.Action,
                ["actor"] = ch.Username,
                ["deviceId"] = dev.DeviceId,
                ["deviceName"] = dev.DeviceName,
                ["sourceIp"] = clientIp,
                ["host"] = ch.Host,
                ["challengeId"] = ch.ChallengeId,
                ["detail"] = detail
            });
            while (arr.Count > 50) arr.RemoveAt(0);
            root["pendingAudits"] = arr;
        });

        var msg = kmsUnsealed ? "离线应急授权通过并已解封 ServerPilot KMS" : "离线应急授权通过，电脑端将自动登录";
        return (true, msg, ch.Username, dev.DeviceName, kmsUnsealed);
    }

    public (string Status, string? Username, string? DeviceName, bool KmsUnsealed, int RemainingSeconds) PollAndConsume(string challengeId)
    {
        CleanupExpired();
        var cid = (challengeId ?? "").Trim();
        if (string.IsNullOrEmpty(cid) || !_challenges.TryGetValue(cid, out var ch))
            return ("expired", null, null, false, 0);
        if (DateTimeOffset.UtcNow > ch.ExpiresAt)
        {
            ch.RespKey?.Dispose();
            _challenges.TryRemove(cid, out _);
            return ("expired", null, null, false, 0);
        }
        if (!ch.Approved)
            return ("pending", null, null, false, Math.Max(0, (int)(ch.ExpiresAt - DateTimeOffset.UtcNow).TotalSeconds));
        if (ch.Consumed) return ("expired", null, null, false, 0);
        ch.Consumed = true;
        _challenges.TryRemove(cid, out _);
        return ("approved", ch.Username, ch.DeviceName, ch.KmsUnsealed, 0);
    }

    public (bool Ok, string Message, string? Username, string? DeviceName, bool KmsUnsealed) VerifyPasteToken(string rawToken, string clientIp)
    {
        var trimmed = (rawToken ?? "").Trim();
        if (string.IsNullOrEmpty(trimmed)) return (false, "请粘贴手机端显示的离线回填码 (zgoff1....)", null, null, false);
        try
        {
            var json = trimmed.StartsWith("zgoff1.", StringComparison.Ordinal)
                ? Encoding.UTF8.GetString(DecodeB64Url(trimmed["zgoff1.".Length..]))
                : trimmed;
            var obj = JsonNode.Parse(json) as JsonObject ?? throw new FormatException("回填码 JSON 无效");
            var proof = new OfflineEmergencyProofInput(
                obj["v"]?.GetValue<int>() ?? 1,
                obj["cid"]?.GetValue<string>() ?? "",
                obj["did"]?.GetValue<string>() ?? "",
                obj["act"]?.GetValue<string>() ?? "",
                obj["exp"]?.GetValue<long>() ?? 0,
                obj["sig"]?.GetValue<string>() ?? "",
                obj["rd"]?.GetValue<string>());
            return VerifyProof(proof, clientIp, consumeImmediately: true);
        }
        catch (Exception ex) { return (false, $"离线回填码解析失败：{ex.Message}", null, null, false); }
    }

    // --- Pure .NET 8 BCL Crypto Helpers ---

    private (VerifiedOfflineTrust? Bundle, Dictionary<string, string> Slots) LoadVerifiedCache(string issuer, string clientId)
    {
        string jwt, jwks;
        var slots = new Dictionary<string, string>(StringComparer.Ordinal);
        lock (_fileLock)
        {
            var root = ReadCacheNoLock();
            jwt = root["trustJwt"]?.GetValue<string>() ?? "";
            jwks = root["jwksJson"]?.GetValue<string>() ?? "";
            if (root["phoneKmsSlots"] is JsonObject so)
                foreach (var kv in so)
                    if (!string.IsNullOrWhiteSpace(kv.Value?.GetValue<string>())) slots[kv.Key] = kv.Value!.GetValue<string>();
        }
        if (string.IsNullOrWhiteSpace(jwt) || string.IsNullOrWhiteSpace(jwks)) return (null, slots);
        try { return (VerifyOfflineTrustJwt(jwt, jwks, issuer, clientId), slots); }
        catch { return (null, slots); }
    }

    private JsonObject ReadCacheNoLock()
    {
        try
        {
            if (File.Exists(CachePath) && JsonNode.Parse(File.ReadAllText(CachePath, Encoding.UTF8)) is JsonObject o)
                return o;
        }
        catch { }
        return new JsonObject();
    }

    private void MutateCache(Action<JsonObject> mutate)
    {
        lock (_fileLock)
        {
            var root = ReadCacheNoLock();
            mutate(root);
            var tmp = CachePath + ".tmp";
            File.WriteAllText(tmp, root.ToJsonString(), Encoding.UTF8);
            File.Move(tmp, CachePath, overwrite: true);
        }
    }

    private void CleanupExpired()
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var kv in _challenges)
            if (now > kv.Value.ExpiresAt && _challenges.TryRemove(kv.Key, out var r)) r.RespKey?.Dispose();
    }

    private static string B64Url(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] DecodeB64Url(string s)
    {
        var t = s.Trim().Replace('-', '+').Replace('_', '/');
        if (t.Length % 4 == 2) t += "==";
        else if (t.Length % 4 == 3) t += "=";
        return Convert.FromBase64String(t);
    }

    private static byte[] DecodeB64Flex(string s) =>
        (s.Contains('-') || s.Contains('_') || s.Trim().Length % 4 != 0) ? DecodeB64Url(s) : Convert.FromBase64String(s.Trim());

    private static ECParameters ImportP256Pub(string b64)
    {
        var raw = DecodeB64Flex(b64);
        if (raw.Length != 65 || raw[0] != 0x04) throw new CryptographicException("Invalid P-256 public key");
        return new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = raw.AsSpan(1, 32).ToArray(), Y = raw.AsSpan(33, 32).ToArray() }
        };
    }

    private static byte[] ExportP256Uncompressed(ECParameters p)
    {
        var raw = new byte[65];
        raw[0] = 0x04;
        var x = p.Q.X!;
        var y = p.Q.Y!;
        x.AsSpan(Math.Max(0, x.Length - 32)).CopyTo(raw.AsSpan(1 + Math.Max(0, 32 - x.Length)));
        y.AsSpan(Math.Max(0, y.Length - 32)).CopyTo(raw.AsSpan(33 + Math.Max(0, 32 - y.Length)));
        return raw;
    }

    private static bool VerifyP256Fixed64(string pubB64, byte[] msg, string sigB64Url)
    {
        try
        {
            var sig = DecodeB64Flex(sigB64Url);
            if (sig.Length != 64) return false;
            using var ecdsa = ECDsa.Create(ImportP256Pub(pubB64));
            return ecdsa.VerifyData(msg, sig, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch { return false; }
    }

    private static string SealP256Envelope(string recipPubB64, byte[] plain, string salt, string aad)
    {
        using var recip = ECDiffieHellman.Create(ImportP256Pub(recipPubB64));
        using var ephem = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var shared = ephem.DeriveRawSecretAgreement(recip.PublicKey);
        var key = new byte[32];
        try
        {
            var aadBytes = Encoding.UTF8.GetBytes(aad);
            HKDF.DeriveKey(HashAlgorithmName.SHA256, shared, key, Encoding.UTF8.GetBytes(salt), aadBytes);
            var nonce = RandomNumberGenerator.GetBytes(12);
            var ct = new byte[plain.Length];
            var tag = new byte[16];
            using var gcm = new AesGcm(key, 16);
            gcm.Encrypt(nonce, plain, ct, tag, aadBytes);
            var ctTag = new byte[ct.Length + 16];
            Buffer.BlockCopy(ct, 0, ctTag, 0, ct.Length);
            Buffer.BlockCopy(tag, 0, ctTag, ct.Length, 16);
            return $"{EnvelopePrefix}{B64Url(ExportP256Uncompressed(ephem.ExportParameters(false)))}:{B64Url(nonce)}:{B64Url(ctTag)}";
        }
        finally
        {
            CryptographicOperations.ZeroMemory(shared);
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static byte[] OpenP256Envelope(ECDiffieHellman priv, string env, string salt, string aad)
    {
        if (!env.StartsWith(EnvelopePrefix, StringComparison.Ordinal)) throw new CryptographicException("Bad prefix");
        var parts = env[EnvelopePrefix.Length..].Split(':');
        if (parts.Length != 3) throw new CryptographicException("Bad format");
        using var ephem = ECDiffieHellman.Create(ImportP256Pub(parts[0]));
        var nonce = DecodeB64Flex(parts[1]);
        var ctTag = DecodeB64Flex(parts[2]);
        if (nonce.Length != 12 || ctTag.Length < 16) throw new CryptographicException("Bad lengths");
        var shared = priv.DeriveRawSecretAgreement(ephem.PublicKey);
        var key = new byte[32];
        try
        {
            var aadBytes = Encoding.UTF8.GetBytes(aad);
            HKDF.DeriveKey(HashAlgorithmName.SHA256, shared, key, Encoding.UTF8.GetBytes(salt), aadBytes);
            var plain = new byte[ctTag.Length - 16];
            using var gcm = new AesGcm(key, 16);
            gcm.Decrypt(nonce, ctTag.AsSpan(0, plain.Length), ctTag.AsSpan(plain.Length, 16), plain, aadBytes);
            return plain;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(shared);
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static VerifiedOfflineTrust VerifyOfflineTrustJwt(string jwt, string jwksJson, string expectedIssuer, string expectedClientId)
    {
        var keys = new Dictionary<string, RSAParameters>(StringComparer.Ordinal);
        if (JsonNode.Parse(jwksJson) is JsonObject jRoot && jRoot["keys"] is JsonArray jArr)
            foreach (var n in jArr)
                if (n is JsonObject ko && ko["kty"]?.GetValue<string>() == "RSA" && !string.IsNullOrWhiteSpace(ko["n"]?.GetValue<string>()) && !string.IsNullOrWhiteSpace(ko["e"]?.GetValue<string>()))
                    keys[ko["kid"]?.GetValue<string>() ?? ""] = new RSAParameters { Modulus = DecodeB64Url(ko["n"]!.GetValue<string>()), Exponent = DecodeB64Url(ko["e"]!.GetValue<string>()) };

        var parts = jwt.Trim().Split('.');
        if (parts.Length != 3) throw new CryptographicException("Invalid JWT");
        var hdr = JsonNode.Parse(DecodeB64Url(parts[0]))!.AsObject();
        if (hdr["alg"]?.GetValue<string>() != "RS256") throw new CryptographicException("Unsupported alg");
        var kid = hdr["kid"]?.GetValue<string>() ?? "";
        var rsaParams = keys.TryGetValue(kid, out var found) ? found : (keys.Count == 1 ? keys.Values.First() : throw new CryptographicException("Unknown kid"));
        using (var rsa = RSA.Create(rsaParams))
            if (!rsa.VerifyData(Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}"), DecodeB64Url(parts[2]), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
                throw new CryptographicException("Invalid RS256 signature");

        var pay = JsonNode.Parse(DecodeB64Url(parts[1]))!.AsObject();
        if (pay["typ"]?.GetValue<string>() != "zerogate.offline_trust") throw new CryptographicException("Invalid typ");
        var iss = (pay["iss"]?.GetValue<string>() ?? "").Trim().TrimEnd('/');
        var aud = (pay["aud"]?.GetValue<string>() ?? "").Trim();
        var exp = pay["exp"]?.GetValue<long>() ?? 0;
        if (!string.IsNullOrWhiteSpace(expectedClientId) && aud != expectedClientId.Trim()) throw new CryptographicException("aud mismatch");
        if (!string.IsNullOrWhiteSpace(expectedIssuer) && !string.IsNullOrEmpty(iss) && !string.Equals(iss, expectedIssuer.Trim().TrimEnd('/'), StringComparison.OrdinalIgnoreCase))
            throw new CryptographicException("iss mismatch");
        if (DateTimeOffset.UtcNow.ToUnixTimeSeconds() >= exp) throw new InvalidOperationException("离线信任包已过期");

        var devs = new List<TrustedOfflineDevice>();
        if (pay["devices"] is JsonArray dArr)
            foreach (var item in dArr)
                if (item is JsonObject dObj && (dObj["hardwareBiometric"]?.GetValue<bool>() ?? false) && !string.IsNullOrWhiteSpace(dObj["offlineSignPublicKeyB64"]?.GetValue<string>()))
                    devs.Add(new TrustedOfflineDevice(
                        dObj["deviceId"]?.GetValue<string>() ?? "",
                        dObj["deviceName"]?.GetValue<string>() ?? "Android",
                        dObj["username"]?.GetValue<string>() ?? "admin",
                        dObj["displayName"]?.GetValue<string>() ?? "",
                        true,
                        dObj["offlineSignPublicKeyB64"]!.GetValue<string>(),
                        dObj["offlineKmsPublicKeyB64"]?.GetValue<string>() ?? ""));
        return new VerifiedOfflineTrust(iss, aud, exp, devs);
    }
}
