using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;

namespace ServerPilot;

/// <summary>
/// Pure .NET 8 MFA service providing RFC 6238 TOTP (with emergency recovery codes),
/// WebAuthn / Passkey (FIDO2) verification supporting ES256 (-7) and RS256 (-257) via a
/// self-contained RFC 8949 CBOR reader, plus single-use login and step-up tokens.
/// Zero external NuGet dependencies and works even when the Main Vault is sealed.
/// </summary>
public enum MfaVerifyStatus
{
    SuccessTotp,
    SuccessRecoveryCode,
    Replay,
    ClockDrift,
    InvalidFormat,
    InvalidCode
}

public sealed record MfaVerifyResult(
    MfaVerifyStatus Status,
    int? DriftSeconds = null,
    int? RemainingRecoveryCodes = null)
{
    public bool Succeeded => Status is MfaVerifyStatus.SuccessTotp or MfaVerifyStatus.SuccessRecoveryCode;
}

public sealed class MfaSecurityService
{
    private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private const string RecoveryAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    private const int TotpDigits = 6;
    private const int TotpStepSeconds = 30;
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
    private static readonly byte[] TotpKeyAad = "ServerPilot-mfa-totp-secret-v1"u8.ToArray();

    private sealed record ChallengeEntry(string Challenge, string RpId, string Purpose, DateTimeOffset ExpiresAt);
    private sealed record PendingLoginEntry(string Ip, string PasswordVersion, DateTimeOffset ExpiresAt);
    private sealed record StepUpEntry(string Ip, DateTimeOffset ExpiresAt);

    private readonly string _configPath;
    private readonly string _keyPath;
    private readonly object _gate = new();
    private readonly byte[] _mfaLocalKey;
    private MfaConfigFile _config;

    private byte[]? _pendingTotpSecret;
    private DateTimeOffset _pendingTotpExpiresAt;
    private long _lastAcceptedTotpStep = long.MinValue;

    private readonly ConcurrentDictionary<string, ChallengeEntry> _challenges = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, PendingLoginEntry> _pendingLogins = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, StepUpEntry> _stepUpTokens = new(StringComparer.Ordinal);

    public MfaSecurityService(AppOptions options)
    {
        _configPath = Path.Combine(options.DataDirectory, "mfa-config.json");
        _keyPath = Path.Combine(options.DataDirectory, ".mfa-key");

        _mfaLocalKey = LoadOrCreateMfaKey(_keyPath);

        if (File.Exists(_configPath))
        {
            var raw = File.ReadAllText(_configPath, Encoding.UTF8);
            var parsed = JsonSerializer.Deserialize(raw, StorageJsonContext.Default.MfaConfigFile);
            _config = parsed is not null
                ? parsed with
                {
                    RecoveryCodeHashes = parsed.RecoveryCodeHashes ?? [],
                    Passkeys = parsed.Passkeys ?? []
                }
                : EmptyConfig();
        }
        else
        {
            _config = EmptyConfig();
        }
    }

    private static MfaConfigFile EmptyConfig() => new(1, false, null, null, [], []);

    public bool IsEnabled
    {
        get { lock (_gate) return _config.TotpEnabled || _config.Passkeys.Count > 0; }
    }

    public bool IsTotpEnabled
    {
        get { lock (_gate) return _config.TotpEnabled && !string.IsNullOrEmpty(_config.TotpSecretEnc); }
    }

    public int PasskeyCount
    {
        get { lock (_gate) return _config.Passkeys.Count; }
    }

    public MfaStatusView GetStatus()
    {
        lock (_gate)
        {
            var views = _config.Passkeys
                .Select(p => new PasskeyView(p.Id, p.Name, p.Algorithm, p.CreatedAt, p.LastUsedAt))
                .ToList();
            return new MfaStatusView(
                _config.TotpEnabled || views.Count > 0,
                _config.TotpEnabled,
                _config.TotpEnabledAt,
                _config.RecoveryCodeHashes.Count,
                views);
        }
    }

    // --- TOTP (RFC 6238) ---
    public MfaTotpSetupResult BeginTotpSetup(string issuer = "ServerPilot", string account = "admin")
    {
        var secret = RandomNumberGenerator.GetBytes(20);
        var secretB32 = Base32Encode(secret);
        lock (_gate)
        {
            if (_pendingTotpSecret is not null) CryptographicOperations.ZeroMemory(_pendingTotpSecret);
            _pendingTotpSecret = secret;
            _pendingTotpExpiresAt = DateTimeOffset.UtcNow.AddMinutes(10);
        }
        var label = Uri.EscapeDataString($"{issuer}:{account}");
        var uri = $"otpauth://totp/{label}?secret={secretB32}&issuer={Uri.EscapeDataString(issuer)}&algorithm=SHA1&digits={TotpDigits}&period={TotpStepSeconds}";
        return new MfaTotpSetupResult(secretB32, uri);
    }

    public MfaTotpEnableResult EnableTotp(string code)
    {
        byte[] secret;
        lock (_gate)
        {
            if (_pendingTotpSecret is null || _pendingTotpExpiresAt <= DateTimeOffset.UtcNow)
                throw new InvalidOperationException("TOTP 初始化会话已过期，请重新点击「生成密钥」。");
            secret = _pendingTotpSecret.ToArray();
        }

        try
        {
            var digitsOnly = new string((code ?? "").Where(char.IsDigit).ToArray());
            var check = CheckTotpCodeDetailed(secret, digitsOnly, DateTimeOffset.UtcNow, long.MinValue);
            if (check.MatchedStep is not long step)
            {
                if (check.DriftSeconds is int drift)
                    throw new UnauthorizedAccessException($"检测到验证码与服务器存在约 {Math.Abs(drift)} 秒时钟偏差，请确认手机已开启自动校准时间后重试。");
                throw new UnauthorizedAccessException("6 位动态验证码不正确，请确认手机时间准确后重试。");
            }

            var recoveryCodes = new List<string>(8);
            var recoveryHashes = new List<string>(8);
            for (var i = 0; i < 8; i++)
            {
                var rc = GenerateRecoveryCode();
                recoveryCodes.Add(rc);
                recoveryHashes.Add(HashRecoveryCode(rc));
            }

            var encSecret = EncryptSecret(secret);
            lock (_gate)
            {
                _config = _config with
                {
                    TotpEnabled = true,
                    TotpSecretEnc = encSecret,
                    TotpEnabledAt = DateTimeOffset.UtcNow.ToString("O"),
                    RecoveryCodeHashes = recoveryHashes
                };
                SaveConfigLocked();
                _lastAcceptedTotpStep = step;
                if (_pendingTotpSecret is not null)
                {
                    CryptographicOperations.ZeroMemory(_pendingTotpSecret);
                    _pendingTotpSecret = null;
                }
            }
            return new MfaTotpEnableResult(recoveryCodes, GetStatus());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    public bool VerifyTotpOrRecoveryCode(string? input) =>
        VerifyTotpOrRecoveryCodeDetailed(input).Succeeded;

    public MfaVerifyResult VerifyTotpOrRecoveryCodeDetailed(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return new(MfaVerifyStatus.InvalidFormat);
        var clean = input.Trim();

        bool totpEnabled;
        string? encSecret;
        long lastStep;
        List<string> recHashes;
        lock (_gate)
        {
            totpEnabled = _config.TotpEnabled;
            encSecret = _config.TotpSecretEnc;
            lastStep = _lastAcceptedTotpStep;
            recHashes = _config.RecoveryCodeHashes.ToList();
        }

        // Try 6-digit TOTP first (only digits/spaces/hyphens allowed so recovery codes don't collide)
        var digitsOnly = new string(clean.Where(char.IsDigit).ToArray());
        var isTotpFormat = digitsOnly.Length == TotpDigits && clean.All(c => char.IsDigit(c) || char.IsWhiteSpace(c) || c == '-');
        if (totpEnabled && !string.IsNullOrEmpty(encSecret) && isTotpFormat)
        {
            var secret = DecryptSecret(encSecret);
            try
            {
                var utcNow = DateTimeOffset.UtcNow;
                var check = CheckTotpCodeDetailed(secret, digitsOnly, utcNow, lastStep);
                if (check.MatchedStep is long step)
                {
                    lock (_gate)
                    {
                        if (step <= _lastAcceptedTotpStep)
                            return new(MfaVerifyStatus.Replay);
                        _lastAcceptedTotpStep = step;
                    }
                    return new(MfaVerifyStatus.SuccessTotp);
                }
                if (check.IsReplay)
                    return new(MfaVerifyStatus.Replay);
                if (check.DriftSeconds is int drift)
                    return new(MfaVerifyStatus.ClockDrift, DriftSeconds: drift);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(secret);
            }
        }

        // Fallback: single-use emergency recovery code (8-char Crockford-like XXXX-XXXX, not SPVR-/SPVT- vault keys)
        var isVaultRecoveryKey = clean.StartsWith("SPV", StringComparison.OrdinalIgnoreCase);
        var norm = isVaultRecoveryKey ? "" : NormalizeRecoveryCode(clean);
        if (!isTotpFormat && recHashes.Count > 0 && norm.Length == 8)
        {
            lock (_gate)
            {
                for (var i = 0; i < _config.RecoveryCodeHashes.Count; i++)
                {
                    if (VerifyRecoveryCodeHash(norm, _config.RecoveryCodeHashes[i]))
                    {
                        _config.RecoveryCodeHashes.RemoveAt(i);
                        SaveConfigLocked();
                        return new(MfaVerifyStatus.SuccessRecoveryCode, RemainingRecoveryCodes: _config.RecoveryCodeHashes.Count);
                    }
                }
            }
        }

        if (isTotpFormat || (norm.Length == 8 && !isVaultRecoveryKey))
            return new(MfaVerifyStatus.InvalidCode);

        return new(MfaVerifyStatus.InvalidFormat);
    }

    public void DisableTotp()
    {
        lock (_gate)
        {
            _config = _config with
            {
                TotpEnabled = false,
                TotpSecretEnc = null,
                TotpEnabledAt = null,
                RecoveryCodeHashes = []
            };
            SaveConfigLocked();
            _lastAcceptedTotpStep = long.MinValue;
        }
    }

    // --- WebAuthn / Passkey (FIDO2) ---
    public WebAuthnBeginResult BeginPasskeyRegistration(string rpId, string rpName = "ServerPilot")
    {
        PruneTransient();
        var id = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(16));
        var challenge = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        _challenges[id] = new ChallengeEntry(challenge, rpId, "register", DateTimeOffset.UtcNow.AddMinutes(2));
        List<string> existingIds;
        lock (_gate) existingIds = _config.Passkeys.Select(p => p.CredentialIdB64Url).ToList();
        return new WebAuthnBeginResult(id, challenge, rpId, rpName, existingIds);
    }

    public MfaStatusView FinishPasskeyRegistration(
        string challengeId,
        string name,
        string clientDataJsonB64Url,
        string attestationObjectB64Url,
        string expectedOrigin,
        string expectedRpId)
    {
        if (!_challenges.TryRemove(challengeId, out var ch) || ch.Purpose != "register" || ch.ExpiresAt <= DateTimeOffset.UtcNow)
            throw new InvalidOperationException("Passkey 注册挑战已过期或无效，请重新发起。");

        var clientDataBytes = DecodeBase64Url(clientDataJsonB64Url);
        ValidateClientData(clientDataBytes, "webauthn.create", ch.Challenge, expectedOrigin);

        var attestBytes = DecodeBase64Url(attestationObjectB64Url);
        var attestObj = CborMini.ReadValue(attestBytes) as Dictionary<string, object?>
            ?? throw new InvalidOperationException("WebAuthn attestationObject 格式无效。");
        if (!attestObj.TryGetValue("authData", out var adObj) || adObj is not byte[] authData || authData.Length < 55)
            throw new InvalidOperationException("WebAuthn authData 缺失或过短。");

        var expectedRpHash = SHA256.HashData(Encoding.UTF8.GetBytes(expectedRpId));
        if (!CryptographicOperations.FixedTimeEquals(authData.AsSpan(0, 32), expectedRpHash))
            throw new InvalidOperationException("Passkey RP ID 校验不匹配（请确认域名未变化）。");

        var flags = authData[32];
        if ((flags & 0x01) == 0) throw new InvalidOperationException("未检测到用户存在确认 (UP)。");
        if ((flags & 0x40) == 0) throw new InvalidOperationException("缺少注册凭证数据标志 (AT)。");

        var signCount = BinaryPrimitives.ReadUInt32BigEndian(authData.AsSpan(33, 4));
        var credIdLen = BinaryPrimitives.ReadUInt16BigEndian(authData.AsSpan(53, 2));
        if (credIdLen == 0 || 55 + credIdLen >= authData.Length)
            throw new InvalidOperationException("Passkey credentialId 长度无效。");

        var credId = authData.AsSpan(55, credIdLen).ToArray();
        var credIdB64Url = WebEncoders.Base64UrlEncode(credId);
        var coseSpan = authData.AsMemory(55 + credIdLen);
        var (alg, spkiB64) = ExtractCosePublicKeySpki(coseSpan.Span);

        var cleanName = string.IsNullOrWhiteSpace(name) ? "硬件密钥 / Passkey" : name.Trim();
        if (cleanName.Length > 60) cleanName = cleanName[..60];

        lock (_gate)
        {
            if (_config.Passkeys.Any(p => string.Equals(p.CredentialIdB64Url, credIdB64Url, StringComparison.Ordinal)))
                throw new InvalidOperationException("该 Passkey 设备已经注册过了。");
            var stored = new StoredPasskeyCredential(
                Guid.NewGuid().ToString("N"),
                cleanName,
                credIdB64Url,
                spkiB64,
                alg,
                signCount,
                DateTimeOffset.UtcNow.ToString("O"),
                null);
            _config.Passkeys.Add(stored);
            SaveConfigLocked();
        }
        return GetStatus();
    }

    public WebAuthnBeginResult BeginPasskeyAssertion(string rpId, string rpName = "ServerPilot")
    {
        PruneTransient();
        List<string> allowIds;
        lock (_gate) allowIds = _config.Passkeys.Select(p => p.CredentialIdB64Url).ToList();
        if (allowIds.Count == 0)
            throw new InvalidOperationException("尚未注册任何 Passkey / 指纹确认设备。");

        var id = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(16));
        var challenge = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        _challenges[id] = new ChallengeEntry(challenge, rpId, "assert", DateTimeOffset.UtcNow.AddMinutes(2));
        return new WebAuthnBeginResult(id, challenge, rpId, rpName, allowIds);
    }

    public bool FinishPasskeyAssertion(
        string challengeId,
        string credentialIdB64Url,
        string clientDataJsonB64Url,
        string authenticatorDataB64Url,
        string signatureB64Url,
        string expectedOrigin,
        string expectedRpId)
    {
        if (!_challenges.TryRemove(challengeId, out var ch) || ch.Purpose != "assert" || ch.ExpiresAt <= DateTimeOffset.UtcNow)
            throw new UnauthorizedAccessException("Passkey 验证挑战已过期，请重试。");

        StoredPasskeyCredential? cred;
        lock (_gate)
        {
            cred = _config.Passkeys.FirstOrDefault(p => string.Equals(p.CredentialIdB64Url, credentialIdB64Url, StringComparison.Ordinal));
        }
        if (cred is null) throw new UnauthorizedAccessException("未识别的 Passkey 设备。");

        var clientDataBytes = DecodeBase64Url(clientDataJsonB64Url);
        ValidateClientData(clientDataBytes, "webauthn.get", ch.Challenge, expectedOrigin);

        var authData = DecodeBase64Url(authenticatorDataB64Url);
        if (authData.Length < 37) throw new UnauthorizedAccessException("authenticatorData 无效。");

        var expectedRpHash = SHA256.HashData(Encoding.UTF8.GetBytes(expectedRpId));
        if (!CryptographicOperations.FixedTimeEquals(authData.AsSpan(0, 32), expectedRpHash))
            throw new UnauthorizedAccessException("Passkey RP ID 校验失败。");

        var flags = authData[32];
        if ((flags & 0x01) == 0) throw new UnauthorizedAccessException("未完成用户存在确认 (UP)。");

        var clientDataHash = SHA256.HashData(clientDataBytes);
        var signedData = new byte[authData.Length + clientDataHash.Length];
        Buffer.BlockCopy(authData, 0, signedData, 0, authData.Length);
        Buffer.BlockCopy(clientDataHash, 0, signedData, authData.Length, clientDataHash.Length);

        var sigBytes = DecodeBase64Url(signatureB64Url);
        var spkiBytes = Convert.FromBase64String(cred.PublicKeySpkiB64);

        bool verified;
        if (cred.Algorithm == -7) // ES256
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(spkiBytes, out _);
            verified = ecdsa.VerifyData(signedData, sigBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        }
        else if (cred.Algorithm == -257) // RS256
        {
            using var rsa = RSA.Create();
            rsa.ImportSubjectPublicKeyInfo(spkiBytes, out _);
            verified = rsa.VerifyData(signedData, sigBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
        else
        {
            throw new InvalidOperationException("不支持的 Passkey 算法。");
        }

        if (!verified) throw new UnauthorizedAccessException("Passkey 签名校验失败。");

        var newSignCount = BinaryPrimitives.ReadUInt32BigEndian(authData.AsSpan(33, 4));
        lock (_gate)
        {
            var idx = _config.Passkeys.FindIndex(p => p.Id == cred.Id);
            if (idx >= 0)
            {
                var current = _config.Passkeys[idx];
                if (current.SignCount > 0 && newSignCount > 0 && newSignCount <= current.SignCount)
                    throw new UnauthorizedAccessException("检测到异常的 Passkey 签名计数器（可能存在设备克隆风险），已拒绝登录。");
                _config.Passkeys[idx] = current with
                {
                    SignCount = Math.Max(current.SignCount, newSignCount),
                    LastUsedAt = DateTimeOffset.UtcNow.ToString("O")
                };
                SaveConfigLocked();
            }
        }
        return true;
    }

    public bool RemovePasskey(string id)
    {
        lock (_gate)
        {
            var removed = _config.Passkeys.RemoveAll(p => p.Id == id) > 0;
            if (removed) SaveConfigLocked();
            return removed;
        }
    }

    // --- Pending Login & Step-Up Tokens ---
    public string CreatePendingLogin(string ip, string passwordVersion)
    {
        PruneTransient();
        var token = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        _pendingLogins[token] = new PendingLoginEntry(ip, passwordVersion, DateTimeOffset.UtcNow.AddMinutes(3));
        return token;
    }

    public string? PeekPendingLogin(string? token, string ip)
    {
        if (string.IsNullOrWhiteSpace(token)) return null;
        if (!_pendingLogins.TryGetValue(token.Trim(), out var entry)) return null;
        if (entry.ExpiresAt <= DateTimeOffset.UtcNow || !string.Equals(entry.Ip, ip, StringComparison.OrdinalIgnoreCase))
            return null;
        return entry.PasswordVersion;
    }

    public string? ConsumePendingLogin(string? token, string ip)
    {
        if (string.IsNullOrWhiteSpace(token)) return null;
        if (!_pendingLogins.TryRemove(token.Trim(), out var entry)) return null;
        if (entry.ExpiresAt <= DateTimeOffset.UtcNow || !string.Equals(entry.Ip, ip, StringComparison.OrdinalIgnoreCase))
            return null;
        return entry.PasswordVersion;
    }

    public string IssueStepUpToken(string ip)
    {
        PruneTransient();
        var token = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        _stepUpTokens[token] = new StepUpEntry(ip, DateTimeOffset.UtcNow.AddMinutes(2));
        return token;
    }

    public bool ConsumeStepUpToken(string? token, string ip)
    {
        if (string.IsNullOrWhiteSpace(token)) return false;
        if (!_stepUpTokens.TryRemove(token.Trim(), out var entry)) return false;
        return entry.ExpiresAt > DateTimeOffset.UtcNow && string.Equals(entry.Ip, ip, StringComparison.OrdinalIgnoreCase);
    }

    public void EnsureStepUpIfMfaEnabled(string? stepUpToken, string ip, string actionLabel)
    {
        if (!IsEnabled) return;
        if (!ConsumeStepUpToken(stepUpToken, ip))
            throw new MfaStepUpRequiredException($"执行「{actionLabel}」需要完成推送一键批准、Passkey 指纹或 6 位动态码确认。");
    }

    // --- Trusted Device Token (HMAC-SHA256 bound to .mfa-key + sessionEpoch + User-Agent) ---
    public const string TrustedDeviceCookieName = "ServerPilot.TrustedDevice";

    public string IssueTrustedDeviceToken(string sessionEpoch, string userAgent, int days)
    {
        var effDays = Math.Clamp(days, 1, 30);
        var expUnix = DateTimeOffset.UtcNow.AddDays(effDays).ToUnixTimeSeconds();
        var uaHash = ComputeUaHash(userAgent);
        var payload = $"v1.{expUnix}.{uaHash}";
        var mac = ComputeTrustedDeviceMac(sessionEpoch, payload);
        return $"{payload}.{mac}";
    }

    public bool VerifyTrustedDeviceToken(string? token, string sessionEpoch, string userAgent)
    {
        if (string.IsNullOrWhiteSpace(token)) return false;
        var parts = token.Trim().Split('.');
        if (parts.Length != 4 || parts[0] != "v1") return false;
        if (!long.TryParse(parts[1], out var expUnix)) return false;
        if (DateTimeOffset.FromUnixTimeSeconds(expUnix) <= DateTimeOffset.UtcNow) return false;
        var expectedUaHash = ComputeUaHash(userAgent);
        if (!Secrets.Equal(parts[2], expectedUaHash)) return false;
        var payload = $"{parts[0]}.{parts[1]}.{parts[2]}";
        var expectedMac = ComputeTrustedDeviceMac(sessionEpoch, payload);
        return Secrets.Equal(parts[3], expectedMac);
    }

    private string ComputeTrustedDeviceMac(string sessionEpoch, string payload)
    {
        var subkey = HMACSHA256.HashData(_mfaLocalKey, Encoding.UTF8.GetBytes($"ServerPilot-trusted-device:{sessionEpoch}"));
        try
        {
            var mac = HMACSHA256.HashData(subkey, Encoding.UTF8.GetBytes(payload));
            return WebEncoders.Base64UrlEncode(mac);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(subkey);
        }
    }

    private static string ComputeUaHash(string userAgent)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes((userAgent ?? "").Trim()));
        return Convert.ToHexString(hash.AsSpan(0, 8)).ToLowerInvariant();
    }

    // --- Private Crypto Helpers ---
    private void PruneTransient()
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var kv in _challenges) if (kv.Value.ExpiresAt <= now) _challenges.TryRemove(kv.Key, out _);
        foreach (var kv in _pendingLogins) if (kv.Value.ExpiresAt <= now) _pendingLogins.TryRemove(kv.Key, out _);
        foreach (var kv in _stepUpTokens) if (kv.Value.ExpiresAt <= now) _stepUpTokens.TryRemove(kv.Key, out _);
    }

    private void SaveConfigLocked()
    {
        var json = JsonSerializer.Serialize(_config, StorageJsonContext.Default.MfaConfigFile);
        var tmp = _configPath + ".tmp";
        File.WriteAllText(tmp, json, Utf8NoBom);
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        File.Move(tmp, _configPath, overwrite: true);
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(_configPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    private static byte[] LoadOrCreateMfaKey(string path)
    {
        if (File.Exists(path))
        {
            var raw = Convert.FromBase64String(File.ReadAllText(path, Encoding.UTF8).Trim());
            if (raw.Length == 32) return raw;
        }
        var key = RandomNumberGenerator.GetBytes(32);
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, Convert.ToBase64String(key), Utf8NoBom);
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        File.Move(tmp, path, overwrite: true);
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        return key;
    }

    private string EncryptSecret(byte[] secret) =>
        VaultKeyManager.EncryptV2WithKey(_mfaLocalKey, secret, TotpKeyAad);

    private byte[] DecryptSecret(string enc) =>
        VaultKeyManager.DecryptAnyWithKey(_mfaLocalKey, enc, TotpKeyAad);

    private sealed record TotpCheckResult(long? MatchedStep, bool IsReplay, int? DriftSeconds);

    private static TotpCheckResult CheckTotpCodeDetailed(byte[] secret, string digitsOnly, DateTimeOffset utcNow, long lastAcceptedStep)
    {
        if (digitsOnly.Length != TotpDigits) return new(null, false, null);

        var currentStep = utcNow.ToUnixTimeSeconds() / TotpStepSeconds;
        var targetBytes = Encoding.ASCII.GetBytes(digitsOnly);
        var sawReplay = false;
        foreach (var delta in new[] { 0, -1, 1 })
        {
            var step = currentStep + delta;
            var expected = ComputeTotp(secret, step);
            if (CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(expected), targetBytes))
            {
                if (step <= lastAcceptedStep)
                {
                    sawReplay = true;
                    continue;
                }
                return new(step, false, null);
            }
        }
        if (sawReplay)
            return new(null, true, null);

        // Diagnostic only: detect clock drift within +/- 3 minutes (never accepted)
        foreach (var delta in new[] { -2, 2, -3, 3, -4, 4, -5, 5, -6, 6 })
        {
            var step = currentStep + delta;
            var expected = ComputeTotp(secret, step);
            if (CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(expected), targetBytes))
                return new(null, false, delta * TotpStepSeconds);
        }
        return new(null, false, null);
    }

    private static string ComputeTotp(byte[] secret, long counter)
    {
        Span<byte> msg = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(msg, counter);
        Span<byte> hash = stackalloc byte[20];
        HMACSHA1.HashData(secret, msg, hash);
        var offset = hash[19] & 0x0F;
        var binary = ((hash[offset] & 0x7F) << 24)
            | ((hash[offset + 1] & 0xFF) << 16)
            | ((hash[offset + 2] & 0xFF) << 8)
            | (hash[offset + 3] & 0xFF);
        var otp = binary % 1_000_000;
        return otp.ToString("D6");
    }

    private static string GenerateRecoveryCode()
    {
        var bytes = RandomNumberGenerator.GetBytes(8);
        Span<char> chars = stackalloc char[8];
        for (var i = 0; i < 8; i++) chars[i] = RecoveryAlphabet[bytes[i] & 31];
        return $"{new string(chars[..4])}-{new string(chars[4..])}";
    }

    private static string NormalizeRecoveryCode(string raw) =>
        new string(raw.ToUpperInvariant().Where(c => RecoveryAlphabet.Contains(c)).ToArray());

    private static string HashRecoveryCode(string code)
    {
        var norm = NormalizeRecoveryCode(code);
        var salt = RandomNumberGenerator.GetBytes(16);
        var hash = SHA256.HashData(salt.Concat(Encoding.UTF8.GetBytes(norm)).ToArray());
        return $"{Convert.ToBase64String(salt)}:{Convert.ToBase64String(hash)}";
    }

    private static bool VerifyRecoveryCodeHash(string normCode, string stored)
    {
        var parts = stored.Split(':');
        if (parts.Length != 2) return false;
        try
        {
            var salt = Convert.FromBase64String(parts[0]);
            var expected = Convert.FromBase64String(parts[1]);
            var actual = SHA256.HashData(salt.Concat(Encoding.UTF8.GetBytes(normCode)).ToArray());
            return CryptographicOperations.FixedTimeEquals(expected, actual);
        }
        catch { return false; }
    }

    private static string Base32Encode(ReadOnlySpan<byte> data)
    {
        var sb = new StringBuilder((data.Length * 8 + 4) / 5);
        int buffer = 0, bitsLeft = 0;
        foreach (var b in data)
        {
            buffer = (buffer << 8) | b;
            bitsLeft += 8;
            while (bitsLeft >= 5)
            {
                sb.Append(Base32Alphabet[(buffer >> (bitsLeft - 5)) & 31]);
                bitsLeft -= 5;
            }
        }
        if (bitsLeft > 0)
            sb.Append(Base32Alphabet[(buffer << (5 - bitsLeft)) & 31]);
        return sb.ToString();
    }

    private static byte[] DecodeBase64Url(string input)
    {
        try { return WebEncoders.Base64UrlDecode(input.Trim()); }
        catch { throw new ArgumentException("Base64Url 数据格式无效。"); }
    }

    private static void ValidateClientData(byte[] clientDataBytes, string expectedType, string expectedChallenge, string expectedOrigin)
    {
        using var doc = JsonDocument.Parse(clientDataBytes);
        var root = doc.RootElement;
        var type = root.TryGetProperty("type", out var tp) ? tp.GetString() : null;
        var challenge = root.TryGetProperty("challenge", out var cp) ? cp.GetString() : null;
        var origin = root.TryGetProperty("origin", out var op) ? op.GetString() : null;
        if (!string.Equals(type, expectedType, StringComparison.Ordinal))
            throw new UnauthorizedAccessException("WebAuthn clientData.type 不匹配。");
        if (!string.Equals(challenge, expectedChallenge, StringComparison.Ordinal))
            throw new UnauthorizedAccessException("WebAuthn challenge 校验失败。");
        if (!string.Equals(origin?.TrimEnd('/'), expectedOrigin.TrimEnd('/'), StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException($"WebAuthn origin 不匹配（期望 {expectedOrigin}）。");
    }

    private static (int Algorithm, string SpkiB64) ExtractCosePublicKeySpki(ReadOnlySpan<byte> coseBytes)
    {
        var map = CborMini.ReadValue(coseBytes) as Dictionary<object, object?>
            ?? throw new InvalidOperationException("COSE 公钥格式无效。");

        static long GetInt(Dictionary<object, object?> m, long key)
        {
            if (m.TryGetValue(key, out var v) && v is long lv) return lv;
            throw new InvalidOperationException($"COSE 公钥缺少字段 {key}。");
        }
        static byte[] GetBytes(Dictionary<object, object?> m, long key)
        {
            if (m.TryGetValue(key, out var v) && v is byte[] bv) return bv;
            throw new InvalidOperationException($"COSE 公钥缺少字节字段 {key}。");
        }

        var kty = GetInt(map, 1);
        var alg = (int)GetInt(map, 3);

        if (kty == 2 && alg == -7) // EC2 P-256 (ES256)
        {
            var crv = GetInt(map, -1);
            if (crv != 1) throw new InvalidOperationException("仅支持 P-256 曲线的 ES256 Passkey。");
            var x = GetBytes(map, -2);
            var y = GetBytes(map, -3);
            var parameters = new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint { X = x, Y = y }
            };
            using var ecdsa = ECDsa.Create(parameters);
            return (alg, Convert.ToBase64String(ecdsa.ExportSubjectPublicKeyInfo()));
        }

        if (kty == 3 && alg == -257) // RSA (RS256)
        {
            var n = GetBytes(map, -1);
            var e = GetBytes(map, -2);
            var parameters = new RSAParameters { Modulus = n, Exponent = e };
            using var rsa = RSA.Create(parameters);
            return (alg, Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo()));
        }

        throw new InvalidOperationException($"不支持的 COSE 公钥类型/算法（kty={kty}, alg={alg}），请使用 ES256 或 RS256 兼容设备。");
    }

    /// <summary>Minimal RFC 8949 CBOR decoder supporting WebAuthn attestationObject and COSE keys.</summary>
    private static class CborMini
    {
        public static object? ReadValue(ReadOnlySpan<byte> data)
        {
            var offset = 0;
            return ReadItem(data, ref offset);
        }

        private static object? ReadItem(ReadOnlySpan<byte> data, ref int offset)
        {
            if (offset >= data.Length) throw new InvalidOperationException("CBOR data truncated.");
            var initial = data[offset++];
            var major = initial >> 5;
            var addInfo = initial & 0x1F;
            var arg = ReadArgument(data, addInfo, ref offset);

            switch (major)
            {
                case 0: // unsigned int
                    return checked((long)arg);
                case 1: // negative int
                    return -1L - checked((long)arg);
                case 2: // byte string
                {
                    var len = checked((int)arg);
                    if (offset + len > data.Length) throw new InvalidOperationException("CBOR bytes truncated.");
                    var bytes = data.Slice(offset, len).ToArray();
                    offset += len;
                    return bytes;
                }
                case 3: // text string
                {
                    var len = checked((int)arg);
                    if (offset + len > data.Length) throw new InvalidOperationException("CBOR string truncated.");
                    var str = Encoding.UTF8.GetString(data.Slice(offset, len));
                    offset += len;
                    return str;
                }
                case 4: // array
                {
                    var len = checked((int)arg);
                    var list = new List<object?>(len);
                    for (var i = 0; i < len; i++) list.Add(ReadItem(data, ref offset));
                    return list;
                }
                case 5: // map
                {
                    var len = checked((int)arg);
                    var entries = new List<(object? Key, object? Val)>(len);
                    var allStrings = true;
                    for (var i = 0; i < len; i++)
                    {
                        var k = ReadItem(data, ref offset);
                        var v = ReadItem(data, ref offset);
                        if (k is not string) allStrings = false;
                        entries.Add((k, v));
                    }
                    if (allStrings)
                    {
                        var sdict = new Dictionary<string, object?>(StringComparer.Ordinal);
                        foreach (var (k, v) in entries) sdict[(string)k!] = v;
                        return sdict;
                    }
                    var odict = new Dictionary<object, object?>();
                    foreach (var (k, v) in entries) if (k is not null) odict[k] = v;
                    return odict;
                }
                case 7:
                    return addInfo switch
                    {
                        20 => false,
                        21 => true,
                        22 => null,
                        _ => null
                    };
                default:
                    throw new InvalidOperationException($"Unsupported CBOR major type {major}.");
            }
        }

        private static ulong ReadArgument(ReadOnlySpan<byte> data, int addInfo, ref int offset)
        {
            if (addInfo < 24) return (ulong)addInfo;
            if (addInfo == 24)
            {
                if (offset + 1 > data.Length) throw new InvalidOperationException("CBOR arg truncated.");
                return data[offset++];
            }
            if (addInfo == 25)
            {
                if (offset + 2 > data.Length) throw new InvalidOperationException("CBOR arg truncated.");
                var v = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset, 2));
                offset += 2;
                return v;
            }
            if (addInfo == 26)
            {
                if (offset + 4 > data.Length) throw new InvalidOperationException("CBOR arg truncated.");
                var v = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(offset, 4));
                offset += 4;
                return v;
            }
            if (addInfo == 27)
            {
                if (offset + 8 > data.Length) throw new InvalidOperationException("CBOR arg truncated.");
                var v = BinaryPrimitives.ReadUInt64BigEndian(data.Slice(offset, 8));
                offset += 8;
                return v;
            }
            throw new InvalidOperationException("Unsupported CBOR indefinite length.");
        }
    }
}

public sealed class MfaStepUpRequiredException(string message) : InvalidOperationException(message);
