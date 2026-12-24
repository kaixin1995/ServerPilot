using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ServerPilot;

public sealed class TierVaultSealedException(string tier, string? message = null)
    : InvalidOperationException(message ?? $"安全域「{TierVaultManager.GetTierLabel(tier)}」当前处于密封锁定状态，请先临时解锁后再访问。")
{
    public string Tier { get; } = tier;
}

/// <summary>
/// Manages isolated blast-radius vaults (Tier 1: production, Tier 2: core) with completely independent
/// 256-bit DEKs wrapped via PBKDF2-SHA256 (600,000 iterations) dual slots (passphrase + offline recovery key).
/// Each unlocked tier automatically re-seals and zeroes its DEK from memory once its TTL expires (default 60 min).
/// </summary>
public sealed class TierVaultManager : IDisposable
{
    public const int Pbkdf2Iterations = 600_000;
    public const int DefaultTtlMinutes = 60;
    public const int MinTtlMinutes = 5;
    public const int MaxTtlMinutes = 240;

    private const int KeyBytes = 32;
    private const int SaltBytes = 16;
    private const int NonceBytes = 12;
    private const int TagBytes = 16;
    private const string RecoveryAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // Base32 unambiguous
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    public static readonly string[] IsolatedTiers = ["production", "core"];
    public event Action<string>? TierSealed;

    private sealed class TierState
    {
        public required string Tier { get; init; }
        public required string Prefix { get; init; }
        public required string FilePath { get; init; }
        public readonly object Gate = new();
        public SealedTierVaultFile? Meta;
        public byte[]? Dek;
        public DateTimeOffset? UnlockedAt;
        public DateTimeOffset? ExpiresAt;
    }

    private readonly Dictionary<string, TierState> _tiers;
    private bool _disposed;

    public TierVaultManager(AppOptions options)
    {
        _tiers = new(StringComparer.OrdinalIgnoreCase)
        {
            ["production"] = new TierState
            {
                Tier = "production",
                Prefix = "t1:",
                FilePath = Path.Combine(options.DataDirectory, "vault.tier.production.json")
            },
            ["core"] = new TierState
            {
                Tier = "core",
                Prefix = "t2:",
                FilePath = Path.Combine(options.DataDirectory, "vault.tier.core.json")
            }
        };

        foreach (var st in _tiers.Values)
        {
            if (!File.Exists(st.FilePath)) continue;
            var json = File.ReadAllText(st.FilePath, Encoding.UTF8);
            var parsed = JsonSerializer.Deserialize(json, StorageJsonContext.Default.SealedTierVaultFile)
                ?? throw new InvalidOperationException($"安全域密封文件损坏：{Path.GetFileName(st.FilePath)}");
            if (parsed.Version != 1
                || !string.Equals(parsed.Tier, st.Tier, StringComparison.OrdinalIgnoreCase)
                || string.IsNullOrWhiteSpace(parsed.PrimarySlot?.Ciphertext)
                || string.IsNullOrWhiteSpace(parsed.RecoverySlot?.Ciphertext)
                || string.IsNullOrWhiteSpace(parsed.KeyCheckMac))
            {
                throw new InvalidOperationException($"安全域密封文件格式无效：{Path.GetFileName(st.FilePath)}");
            }
            st.Meta = st.Tier == "core" ? parsed with { AllowMcpWhenUnlocked = false } : parsed;
        }
    }

    public static string NormalizeTier(string? tier)
    {
        var clean = (tier ?? "standard").Trim().ToLowerInvariant();
        if (clean.Length == 0) return "standard";
        return clean switch
        {
            "standard" or "tier0" or "0" => "standard",
            "production" or "prod" or "tier1" or "1" => "production",
            "core" or "critical" or "tier2" or "2" => "core",
            _ => throw new ArgumentException("无效的安全域分级，仅支持 standard（日常域）、production（生产域）或 core（核心域）。")
        };
    }

    public static string NormalizeIsolatedTier(string? tier)
    {
        var norm = NormalizeTier(tier);
        if (norm == "standard")
            throw new ArgumentException("仅支持操作 production（生产安全域）或 core（核心资产域）。");
        return norm;
    }

    public static string GetTierLabel(string tier) => tier switch
    {
        "production" => "生产安全域 (Tier 1)",
        "core" => "核心资产域 (Tier 2)",
        _ => "日常域 (Tier 0)"
    };

    public static string? TryGetCipherTier(string? ciphertext)
    {
        if (string.IsNullOrEmpty(ciphertext)) return null;
        if (ciphertext.StartsWith("t1:", StringComparison.Ordinal)) return "production";
        if (ciphertext.StartsWith("t2:", StringComparison.Ordinal)) return "core";
        return null;
    }

    private TierState GetState(string tier)
    {
        var norm = NormalizeIsolatedTier(tier);
        return _tiers[norm];
    }

    public bool IsInitialized(string tier)
    {
        var norm = NormalizeTier(tier);
        if (norm == "standard") return true;
        var st = _tiers[norm];
        lock (st.Gate) return st.Meta is not null;
    }

    public bool IsLocked(string tier)
    {
        var norm = NormalizeTier(tier);
        if (norm == "standard") return false;
        var st = _tiers[norm];
        lock (st.Gate)
        {
            CheckExpiryLocked(st);
            return st.Meta is null || st.Dek is null;
        }
    }

    public bool CanMcpAccess(string tier)
    {
        var norm = NormalizeTier(tier);
        if (norm == "standard") return true;
        if (norm == "core") return false; // Tier 2 is unconditionally blocked from MCP
        var st = _tiers[norm];
        lock (st.Gate)
        {
            CheckExpiryLocked(st);
            return st.Meta is not null && st.Dek is not null && st.Meta.AllowMcpWhenUnlocked;
        }
    }

    public (string RecoveryKey, TierVaultStatusView Status) InitializeTier(string tier, string passphrase, int defaultTtlMinutes, bool allowMcpWhenUnlocked, int serverCount = 0)
    {
        ValidatePassphrase(passphrase);
        var st = GetState(tier);
        var ttl = Math.Clamp(defaultTtlMinutes <= 0 ? DefaultTtlMinutes : defaultTtlMinutes, MinTtlMinutes, MaxTtlMinutes);
        var effectiveAllowMcp = st.Tier == "core" ? false : allowMcpWhenUnlocked;

        lock (st.Gate)
        {
            if (st.Meta is not null)
                throw new InvalidOperationException($"{GetTierLabel(st.Tier)} 已经初始化，请使用「临时解锁」或「修改口令」。");

            var dek = RandomNumberGenerator.GetBytes(KeyBytes);
            var recoveryKey = GenerateRecoveryKey();
            var now = DateTimeOffset.UtcNow;
            var nowStr = now.ToString("O");
            var keyId = ComputeKeyId(dek);
            var mac = ComputeKeyCheckMac(dek, st.Tier);
            var primary = WrapSlot(dek, passphrase, Pbkdf2Iterations, PrimarySlotAad(st.Tier));
            var recovery = WrapSlot(dek, recoveryKey, Pbkdf2Iterations, RecoverySlotAad(st.Tier));

            var meta = new SealedTierVaultFile(1, st.Tier, nowStr, nowStr, keyId, Pbkdf2Iterations, ttl, effectiveAllowMcp, mac, primary, recovery);
            WriteJsonAtomic(st.FilePath, JsonSerializer.Serialize(meta, StorageJsonContext.Default.SealedTierVaultFile));

            st.Meta = meta;
            st.Dek = dek;
            st.UnlockedAt = now;
            st.ExpiresAt = now.AddMinutes(ttl);
            return (recoveryKey, BuildStatusLocked(st, serverCount));
        }
    }

    public TierVaultStatusView UnlockTier(string tier, string secret, bool useRecoveryKey, int? ttlMinutes, int serverCount = 0)
    {
        if (string.IsNullOrWhiteSpace(secret))
            throw new ArgumentException(useRecoveryKey ? "请输入安全域离线恢复密钥。" : "请输入安全域解锁口令。");

        var st = GetState(tier);
        SealedTierVaultFile meta;
        lock (st.Gate)
        {
            if (st.Meta is null)
                throw new InvalidOperationException($"{GetTierLabel(st.Tier)} 尚未初始化，请先在「安全与设置」中设置独立口令。");
            meta = st.Meta;
        }

        byte[] candidateDek;
        if (useRecoveryKey)
        {
            var normalized = NormalizeRecoveryKey(secret);
            candidateDek = UnwrapSlot(meta.RecoverySlot, normalized, RecoverySlotAad(st.Tier), $"{GetTierLabel(st.Tier)} 离线恢复密钥不正确。");
        }
        else
        {
            candidateDek = UnwrapSlot(meta.PrimarySlot, secret, PrimarySlotAad(st.Tier), $"{GetTierLabel(st.Tier)} 解锁口令不正确。");
        }

        try
        {
            var expectedMac = Convert.FromBase64String(meta.KeyCheckMac);
            var actualMac = HMACSHA256.HashData(candidateDek, KeyCheckContext(st.Tier));
            if (expectedMac.Length != 32 || !CryptographicOperations.FixedTimeEquals(expectedMac, actualMac))
                throw new UnauthorizedAccessException("解封出的安全域密钥校验失败。");

            var ttl = Math.Clamp(ttlMinutes ?? meta.DefaultTtlMinutes, MinTtlMinutes, MaxTtlMinutes);
            var now = DateTimeOffset.UtcNow;
            lock (st.Gate)
            {
                if (st.Dek is not null) CryptographicOperations.ZeroMemory(st.Dek);
                st.Dek = candidateDek;
                st.UnlockedAt = now;
                st.ExpiresAt = now.AddMinutes(ttl);
                return BuildStatusLocked(st, serverCount);
            }
        }
        catch
        {
            CryptographicOperations.ZeroMemory(candidateDek);
            throw;
        }
    }

    public TierVaultStatusView ExtendUnlock(string tier, int? ttlMinutes, int serverCount = 0)
    {
        var st = GetState(tier);
        lock (st.Gate)
        {
            CheckExpiryLocked(st);
            if (st.Meta is null || st.Dek is null)
                throw new TierVaultSealedException(st.Tier, $"{GetTierLabel(st.Tier)} 当前已锁定，请先重新解锁。");
            var ttl = Math.Clamp(ttlMinutes ?? st.Meta.DefaultTtlMinutes, MinTtlMinutes, MaxTtlMinutes);
            st.ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(ttl);
            return BuildStatusLocked(st, serverCount);
        }
    }

    public bool SealTier(string tier)
    {
        var st = GetState(tier);
        bool hadDek;
        lock (st.Gate) hadDek = SealLocked(st);
        if (hadDek) try { TierSealed?.Invoke(st.Tier); } catch { }
        return hadDek;
    }

    public List<string> SealAllTiers()
    {
        var sealedNow = new List<string>();
        foreach (var st in _tiers.Values)
        {
            lock (st.Gate)
            {
                if (SealLocked(st)) sealedNow.Add(st.Tier);
            }
        }
        foreach (var t in sealedNow)
            try { TierSealed?.Invoke(t); } catch { }
        return sealedNow;
    }

    public List<string> CheckAndSealExpired()
    {
        var expired = new List<string>();
        var now = DateTimeOffset.UtcNow;
        foreach (var st in _tiers.Values)
        {
            lock (st.Gate)
            {
                if (st.Dek is not null && st.ExpiresAt is DateTimeOffset exp && exp <= now)
                {
                    if (SealLocked(st)) expired.Add(st.Tier);
                }
            }
        }
        return expired;
    }

    public void ChangePassphrase(string tier, string currentPassphrase, string newPassphrase)
    {
        if (string.IsNullOrEmpty(currentPassphrase))
            throw new ArgumentException("请输入当前安全域口令。");
        ValidatePassphrase(newPassphrase);

        var st = GetState(tier);
        SealedTierVaultFile meta;
        lock (st.Gate)
        {
            if (st.Meta is null) throw new InvalidOperationException($"{GetTierLabel(st.Tier)} 尚未初始化。");
            meta = st.Meta;
        }

        var verifiedDek = UnwrapSlot(meta.PrimarySlot, currentPassphrase, PrimarySlotAad(st.Tier), "当前安全域口令不正确。");
        try
        {
            var nextPrimary = WrapSlot(verifiedDek, newPassphrase, Pbkdf2Iterations, PrimarySlotAad(st.Tier));
            var nextMeta = meta with
            {
                UpdatedAt = DateTimeOffset.UtcNow.ToString("O"),
                KdfIterations = Pbkdf2Iterations,
                PrimarySlot = nextPrimary
            };
            lock (st.Gate)
            {
                WriteJsonAtomic(st.FilePath, JsonSerializer.Serialize(nextMeta, StorageJsonContext.Default.SealedTierVaultFile));
                st.Meta = nextMeta;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(verifiedDek);
        }
    }

    public TierVaultStatusView UpdateSettings(string tier, int defaultTtlMinutes, bool allowMcpWhenUnlocked, int serverCount = 0)
    {
        var st = GetState(tier);
        var ttl = Math.Clamp(defaultTtlMinutes, MinTtlMinutes, MaxTtlMinutes);
        var effectiveAllowMcp = st.Tier == "core" ? false : allowMcpWhenUnlocked;
        lock (st.Gate)
        {
            if (st.Meta is null) throw new InvalidOperationException($"{GetTierLabel(st.Tier)} 尚未初始化。");
            var nextMeta = st.Meta with
            {
                UpdatedAt = DateTimeOffset.UtcNow.ToString("O"),
                DefaultTtlMinutes = ttl,
                AllowMcpWhenUnlocked = effectiveAllowMcp
            };
            WriteJsonAtomic(st.FilePath, JsonSerializer.Serialize(nextMeta, StorageJsonContext.Default.SealedTierVaultFile));
            st.Meta = nextMeta;
            return BuildStatusLocked(st, serverCount);
        }
    }

    public string EncryptForTier(string tier, ReadOnlySpan<byte> plaintext, string aad)
    {
        var st = GetState(tier);
        lock (st.Gate)
        {
            CheckExpiryLocked(st);
            if (st.Meta is null)
                throw new InvalidOperationException($"{GetTierLabel(st.Tier)} 尚未初始化，请先在「安全与设置」初始化该安全域。");
            if (st.Dek is null)
                throw new TierVaultSealedException(st.Tier);

            var boundAad = Encoding.UTF8.GetBytes($"tier:{st.Tier}|{aad}");
            var nonce = RandomNumberGenerator.GetBytes(NonceBytes);
            var buf = new byte[NonceBytes + TagBytes + plaintext.Length];
            nonce.CopyTo(buf, 0);
            using var aes = new AesGcm(st.Dek, TagBytes);
            aes.Encrypt(nonce, plaintext, buf.AsSpan(NonceBytes + TagBytes), buf.AsSpan(NonceBytes, TagBytes), boundAad);
            return st.Prefix + Convert.ToBase64String(buf);
        }
    }

    public byte[] DecryptTierCipher(string ciphertext, string aad)
    {
        var tier = TryGetCipherTier(ciphertext)
            ?? throw new CryptographicException("Ciphertext does not belong to an isolated security tier.");
        var st = _tiers[tier];
        lock (st.Gate)
        {
            CheckExpiryLocked(st);
            if (st.Meta is null || st.Dek is null)
                throw new TierVaultSealedException(st.Tier);

            var data = Convert.FromBase64String(ciphertext[3..]);
            if (data.Length < NonceBytes + TagBytes) throw new CryptographicException("Ciphertext truncated.");
            var boundAad = Encoding.UTF8.GetBytes($"tier:{st.Tier}|{aad}");
            var plain = new byte[data.Length - NonceBytes - TagBytes];
            using var aes = new AesGcm(st.Dek, TagBytes);
            aes.Decrypt(
                data.AsSpan(0, NonceBytes),
                data.AsSpan(NonceBytes + TagBytes),
                data.AsSpan(NonceBytes, TagBytes),
                plain,
                boundAad);

            // Sliding idle renewal: when actively used with <20m left, extend so active sessions are never abruptly cut off
            if (st.ExpiresAt is DateTimeOffset exp && st.Meta is not null)
            {
                var now = DateTimeOffset.UtcNow;
                var remain = exp - now;
                if (remain > TimeSpan.Zero && remain < TimeSpan.FromMinutes(20))
                {
                    var slideMinutes = Math.Clamp(st.Meta.DefaultTtlMinutes, 20, 60);
                    var nextExp = now.AddMinutes(slideMinutes);
                    if (nextExp > exp) st.ExpiresAt = nextExp;
                }
            }
            return plain;
        }
    }

    public TierVaultStatusView GetTierStatus(string tier, int serverCount)
    {
        var st = GetState(tier);
        lock (st.Gate)
        {
            CheckExpiryLocked(st);
            return BuildStatusLocked(st, serverCount);
        }
    }

    private static TierVaultStatusView BuildStatusLocked(TierState st, int serverCount)
    {
        var initialized = st.Meta is not null;
        var locked = !initialized || st.Dek is null;
        var remain = 0;
        if (!locked && st.ExpiresAt is DateTimeOffset exp)
            remain = Math.Max(0, (int)Math.Ceiling((exp - DateTimeOffset.UtcNow).TotalSeconds));
        var allowMcp = st.Tier != "core" && (st.Meta?.AllowMcpWhenUnlocked ?? false);
        var mcpEffective = st.Tier != "core" && !locked && allowMcp;

        return new TierVaultStatusView(
            st.Tier,
            GetTierLabel(st.Tier),
            initialized,
            locked,
            st.Meta?.KeyId ?? "",
            st.Meta?.DefaultTtlMinutes ?? DefaultTtlMinutes,
            allowMcp,
            mcpEffective,
            serverCount,
            locked ? null : st.UnlockedAt?.ToString("O"),
            locked ? null : st.ExpiresAt?.ToString("O"),
            remain,
            st.Meta?.UpdatedAt);
    }

    private static bool SealLocked(TierState st)
    {
        var wasUnlocked = st.Dek is not null;
        if (st.Dek is not null)
        {
            CryptographicOperations.ZeroMemory(st.Dek);
            st.Dek = null;
        }
        st.UnlockedAt = null;
        st.ExpiresAt = null;
        return wasUnlocked;
    }

    private static void CheckExpiryLocked(TierState st)
    {
        if (st.Dek is not null && st.ExpiresAt is DateTimeOffset exp && exp <= DateTimeOffset.UtcNow)
            SealLocked(st);
    }

    private static void ValidatePassphrase(string? passphrase)
    {
        if (string.IsNullOrWhiteSpace(passphrase) || passphrase.Length is < 10 or > 1024)
            throw new ArgumentException("安全域解锁口令长度应在 10–1024 个字符之间，且不能全为空白。");
    }

    private static byte[] PrimarySlotAad(string tier) => Encoding.UTF8.GetBytes($"ServerPilot-tier-primary-v1:{tier}");
    private static byte[] RecoverySlotAad(string tier) => Encoding.UTF8.GetBytes($"ServerPilot-tier-recovery-v1:{tier}");
    private static byte[] KeyCheckContext(string tier) => Encoding.UTF8.GetBytes($"ServerPilot-tier-check-v1:{tier}");
    private static string ComputeKeyCheckMac(byte[] dek, string tier) => Convert.ToBase64String(HMACSHA256.HashData(dek, KeyCheckContext(tier)));

    private static string ComputeKeyId(byte[] dek)
    {
        var hash = SHA256.HashData(dek);
        return Convert.ToHexString(hash.AsSpan(0, 6)).ToLowerInvariant();
    }

    private static SealedKeySlot WrapSlot(byte[] dek, string secret, int iterations, byte[] aad)
    {
        var salt = RandomNumberGenerator.GetBytes(SaltBytes);
        var nonce = RandomNumberGenerator.GetBytes(NonceBytes);
        var tag = new byte[TagBytes];
        var cipher = new byte[dek.Length];
        var secretBytes = Encoding.UTF8.GetBytes(secret);
        var kek = Rfc2898DeriveBytes.Pbkdf2(secretBytes, salt, iterations, HashAlgorithmName.SHA256, KeyBytes);
        try
        {
            using var aes = new AesGcm(kek, TagBytes);
            aes.Encrypt(nonce, dek, cipher, tag, aad);
            return new SealedKeySlot(
                Convert.ToBase64String(salt),
                Convert.ToBase64String(nonce),
                Convert.ToBase64String(tag),
                Convert.ToBase64String(cipher),
                iterations);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secretBytes);
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    private static byte[] UnwrapSlot(SealedKeySlot slot, string secret, byte[] aad, string failureMessage)
    {
        byte[] salt, nonce, tag, cipher;
        try
        {
            salt = Convert.FromBase64String(slot.Salt);
            nonce = Convert.FromBase64String(slot.Nonce);
            tag = Convert.FromBase64String(slot.Tag);
            cipher = Convert.FromBase64String(slot.Ciphertext);
        }
        catch (FormatException)
        {
            throw new InvalidOperationException("安全域密封槽数据损坏。");
        }

        if (salt.Length != SaltBytes || nonce.Length != NonceBytes || tag.Length != TagBytes || cipher.Length != KeyBytes || slot.Iterations < 100_000)
            throw new InvalidOperationException("安全域密封槽参数无效。");

        var secretBytes = Encoding.UTF8.GetBytes(secret);
        var kek = Rfc2898DeriveBytes.Pbkdf2(secretBytes, salt, slot.Iterations, HashAlgorithmName.SHA256, KeyBytes);
        var dek = new byte[KeyBytes];
        try
        {
            using var aes = new AesGcm(kek, TagBytes);
            aes.Decrypt(nonce, cipher, tag, dek, aad);
            return dek;
        }
        catch (CryptographicException)
        {
            CryptographicOperations.ZeroMemory(dek);
            throw new UnauthorizedAccessException(failureMessage);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secretBytes);
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    private static string GenerateRecoveryKey()
    {
        var chars = new char[40];
        var bytes = RandomNumberGenerator.GetBytes(40);
        try
        {
            for (var i = 0; i < 40; i++)
                chars[i] = RecoveryAlphabet[bytes[i] & 31];
            var sb = new StringBuilder("SPVT", 50);
            for (var i = 0; i < 40; i += 4)
                sb.Append('-').Append(chars, i, 4);
            return sb.ToString();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            Array.Clear(chars);
        }
    }

    private static string NormalizeRecoveryKey(string input)
    {
        var clean = new StringBuilder(44);
        foreach (var ch in input.Trim().ToUpperInvariant())
        {
            if (ch is '-' or ' ' or '\t' or '\r' or '\n') continue;
            clean.Append(ch);
        }
        var raw = clean.ToString();
        if (raw.StartsWith("SPVT", StringComparison.Ordinal))
            raw = raw[4..];
        if (raw.Length != 40 || raw.Any(c => !RecoveryAlphabet.Contains(c)))
            throw new ArgumentException("安全域恢复密钥格式无效（应为 SPVT- 开头的 10 组 4 位字符）。");
        var formatted = new StringBuilder("SPVT", 50);
        for (var i = 0; i < 40; i += 4)
            formatted.Append('-').Append(raw, i, 4);
        return formatted.ToString();
    }

    private static void WriteJsonAtomic(string path, string content)
    {
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, content, Utf8NoBom);
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        File.Move(tmp, path, overwrite: true);
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        SealAllTiers();
    }
}
