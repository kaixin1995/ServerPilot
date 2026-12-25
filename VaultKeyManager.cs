using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ServerPilot;

public sealed class VaultSealedException(string? message = null)
    : InvalidOperationException(message ?? "保险库当前处于锁定（Sealed）状态，主加密密钥未载入内存。请先使用 Vault 主口令或离线恢复密钥解锁。");

public sealed class VaultKeyManager : IDisposable
{
    public const int Pbkdf2Iterations = 600_000;
    private const int KeyBytes = 32;
    private const int SaltBytes = 16;
    private const int NonceBytes = 12;
    private const int TagBytes = 16;
    private const string RecoveryAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // 32 unambiguous chars (Base32)
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
    private static readonly byte[] PrimarySlotAad = Encoding.UTF8.GetBytes("ServerPilot-vault-slot-primary-v1");
    private static readonly byte[] RecoverySlotAad = Encoding.UTF8.GetBytes("ServerPilot-vault-slot-recovery-v1");
    private static readonly byte[] KeyCheckContext = Encoding.UTF8.GetBytes("ServerPilot-key-check-v1");
    private static readonly byte[] AutoBackupContext = Encoding.UTF8.GetBytes("ServerPilot-key-autobackup-v1");
    private static readonly byte[] LegacyEnvBackupAad = Encoding.UTF8.GetBytes("ServerPilot-legacy-env-backup-v1");

    private readonly AppOptions _options;
    private readonly object _lock = new();
    private readonly string _sealedFilePath;
    private readonly string _legacyKeyFilePath;
    private readonly string _keyCheckPath;

    private byte[]? _dek;
    private SealedVaultFile? _sealedMeta;
    private string _keyMode;
    private string _keyId = "";
    private string? _unsealedAt;
    private string? _activeKmsLeaseId;
    private bool _disposed;

    public VaultKeyManager(AppOptions options)
    {
        _options = options;
        _sealedFilePath = Path.Combine(options.DataDirectory, "vault.sealed.json");
        _legacyKeyFilePath = Path.Combine(options.DataDirectory, ".encryption-key");
        _keyCheckPath = Path.Combine(options.DataDirectory, ".keycheck");

        if (File.Exists(_sealedFilePath))
        {
            var json = File.ReadAllText(_sealedFilePath, Encoding.UTF8);
            var parsed = JsonSerializer.Deserialize(json, StorageJsonContext.Default.SealedVaultFile)
                ?? throw new InvalidOperationException("保险库密封文件 (vault.sealed.json) 损坏。");
            var isKms = string.Equals(parsed.Mode, "zerogate_kms", StringComparison.OrdinalIgnoreCase);
            if ((parsed.Version is not (1 or 2))
                || string.IsNullOrWhiteSpace(parsed.PrimarySlot?.Ciphertext)
                || string.IsNullOrWhiteSpace(parsed.RecoverySlot?.Ciphertext)
                || (isKms && string.IsNullOrWhiteSpace(parsed.ZeroGateWrappedDek)))
            {
                throw new InvalidOperationException("保险库密封文件格式无效或版本不支持。");
            }
            _sealedMeta = parsed;
            _keyMode = isKms ? "zerogate_kms" : "vault_sealed";
            _keyId = parsed.KeyId;
            _dek = null;
        }
        else
        {
            var bootstrap = options.TakeBootstrapEncryptionKey()
                ?? throw new InvalidOperationException("无法初始化主加密密钥。");
            try
            {
                if (bootstrap.Length != KeyBytes)
                    throw new InvalidOperationException("加密密钥长度必须为 32 字节（256 位）。");
                VerifyOrInitializeKeyCheck(bootstrap);
                _dek = bootstrap.ToArray();
                _keyMode = options.KeyMode;
                _keyId = ComputeKeyId(_dek);
                _unsealedAt = DateTimeOffset.UtcNow.ToString("O");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bootstrap);
            }
        }
    }

    public bool IsSealed
    {
        get { lock (_lock) return _dek is null; }
    }

    public bool SealEnabled
    {
        get { lock (_lock) return _sealedMeta is not null; }
    }

    public string KeyMode
    {
        get { lock (_lock) return _keyMode; }
    }

    public string KeyId
    {
        get { lock (_lock) return _keyId; }
    }

    public bool ExternalKeyConfigured
    {
        get { lock (_lock) return _keyMode is "external_env" or "external_key_file"; }
    }

    public bool IsZeroGateKmsMode
    {
        get { lock (_lock) return _keyMode == "zerogate_kms" && _sealedMeta is not null; }
    }

    public string? ActiveKmsLeaseId
    {
        get { lock (_lock) return _activeKmsLeaseId; }
    }

    public bool EnvKeyStillPresent =>
        !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("SERVERPILOT_ENCRYPTION_KEY"));

    public LegacyEnvCleanupResult BackupAndCleanupLegacyEnvKey(string? backupPassphrase = null)
    {
        byte[]? backupKey = null;
        string keyId;
        lock (_lock)
        {
            if (_sealedMeta is null)
                throw new InvalidOperationException("请先启用保险库密封或 ZeroGate 远程 KMS 托管，再清理旧环境变量密钥。");
            if (_dek is null)
                throw new VaultSealedException("请先解封保险库，再执行旧环境变量加密备份与清理。");
            keyId = _keyId;
            if (string.IsNullOrWhiteSpace(backupPassphrase))
                backupKey = HMACSHA256.HashData(_dek, AutoBackupContext);
        }

        try
        {
            var candidateDirs = new List<string>();
            void AddDir(string? d)
            {
                if (string.IsNullOrWhiteSpace(d)) return;
                try
                {
                    var full = Path.GetFullPath(d);
                    if (Directory.Exists(full) && !candidateDirs.Contains(full, StringComparer.OrdinalIgnoreCase))
                        candidateDirs.Add(full);
                }
                catch { }
            }
            AddDir(AppContext.BaseDirectory);
            AddDir(Directory.GetCurrentDirectory());
            AddDir(Path.GetDirectoryName(Path.GetFullPath(_options.DataDirectory)));

            var envFileNames = new[] { "runtime.env", ".env", "serverpilot.env" };
            var matchedFiles = new List<(string Path, string NewContent, List<string> RemovedLines)>();
            var removedLinesAll = new List<string>();

            foreach (var dir in candidateDirs)
            {
                foreach (var name in envFileNames)
                {
                    var fullPath = Path.Combine(dir, name);
                    if (!File.Exists(fullPath)) continue;
                    string raw;
                    try { raw = File.ReadAllText(fullPath, Encoding.UTF8); }
                    catch { continue; }

                    var newline = raw.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
                    var hasTrailingNewline = raw.EndsWith('\n');
                    var lines = raw.Replace("\r\n", "\n").Split('\n');
                    if (hasTrailingNewline && lines.Length > 0 && lines[^1].Length == 0)
                        lines = lines[..^1];

                    var kept = new List<string>(lines.Length);
                    var removed = new List<string>();
                    foreach (var line in lines)
                    {
                        if (IsLegacyEncryptionKeyEnvLine(line))
                            removed.Add(line);
                        else
                            kept.Add(line);
                    }
                    if (removed.Count == 0) continue;

                    var newContent = string.Join(newline, kept) + (kept.Count > 0 && hasTrailingNewline ? newline : "");
                    matchedFiles.Add((fullPath, newContent, removed));
                    removedLinesAll.AddRange(removed);
                }
            }

            var procEnvKey = Environment.GetEnvironmentVariable("SERVERPILOT_ENCRYPTION_KEY");
            if (matchedFiles.Count == 0 && string.IsNullOrWhiteSpace(procEnvKey))
            {
                return new LegacyEnvCleanupResult(false, 0, [], null, "未检测到旧环境变量 SERVERPILOT_ENCRYPTION_KEY 残留。");
            }

            // 1. Encrypted backup BEFORE modifying any file
            var now = DateTimeOffset.UtcNow;
            var backupDir = Path.Combine(_options.DataDirectory, "backups");
            Directory.CreateDirectory(backupDir);
            if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(backupDir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

            var payload = new LegacyEnvBackupPayload(
                now.ToString("O"),
                keyId,
                string.IsNullOrWhiteSpace(procEnvKey) ? null : procEnvKey,
                matchedFiles.Select(m => m.Path).ToList(),
                removedLinesAll);
            var plainBytes = JsonSerializer.SerializeToUtf8Bytes(payload, StorageJsonContext.Default.LegacyEnvBackupPayload);
            LegacyEnvBackupEnvelope envelope;
            try
            {
                if (!string.IsNullOrWhiteSpace(backupPassphrase))
                {
                    var salt = RandomNumberGenerator.GetBytes(SaltBytes);
                    var derived = Rfc2898DeriveBytes.Pbkdf2(backupPassphrase, salt, Pbkdf2Iterations, HashAlgorithmName.SHA256, KeyBytes);
                    try
                    {
                        var cipher = EncryptV2WithKey(derived, plainBytes, LegacyEnvBackupAad);
                        envelope = new LegacyEnvBackupEnvelope(1, now.ToString("O"), "pbkdf2-aes256gcm", "AES-256-GCM", "PBKDF2-SHA256", Pbkdf2Iterations, Convert.ToBase64String(salt), cipher);
                    }
                    finally { CryptographicOperations.ZeroMemory(derived); }
                }
                else
                {
                    var cipher = EncryptV2WithKey(backupKey!, plainBytes, LegacyEnvBackupAad);
                    envelope = new LegacyEnvBackupEnvelope(1, now.ToString("O"), "vault-dek-aes256gcm", "AES-256-GCM", "HKDF/HMAC-DEK", 0, null, cipher);
                }
            }
            finally { CryptographicOperations.ZeroMemory(plainBytes); }

            var backupName = $"legacy-env-key-{now:yyyyMMdd-HHmmss}.enc.json";
            var backupPath = Path.Combine(backupDir, backupName);
            WriteTextAtomic(backupPath, JsonSerializer.Serialize(envelope, StorageJsonContext.Default.LegacyEnvBackupEnvelope));

            // 2. Atomically strip SERVERPILOT_ENCRYPTION_KEY from each matched env file
            var cleanedPaths = new List<string>();
            foreach (var (path, newContent, _) in matchedFiles)
            {
                WriteTextAtomic(path, newContent);
                cleanedPaths.Add(path);
            }

            if (cleanedPaths.Count > 0)
            {
                Environment.SetEnvironmentVariable("SERVERPILOT_ENCRYPTION_KEY", null);
                var names = string.Join("、", cleanedPaths.Select(Path.GetFileName));
                return new LegacyEnvCleanupResult(
                    true,
                    cleanedPaths.Count,
                    cleanedPaths,
                    $"backups/{backupName}",
                    $"已将旧环境变量加密备份至 data/backups/{backupName}，并自动清理了 {names} 与当前进程残留。");
            }

            return new LegacyEnvCleanupResult(
                false,
                0,
                [],
                $"backups/{backupName}",
                $"已加密备份旧密钥至 data/backups/{backupName}；但当前目录未找到含该变量的 runtime.env/.env 文件（可能由 systemd 或 Docker 外部注入），请从外部容器/服务配置中移除后重启。");
        }
        finally
        {
            if (backupKey is not null) CryptographicOperations.ZeroMemory(backupKey);
        }
    }

    private static bool IsLegacyEncryptionKeyEnvLine(string line)
    {
        var span = line.AsSpan().TrimStart();
        if (span.IsEmpty || span[0] == '#') return false;
        if (span.StartsWith("export ", StringComparison.Ordinal) || span.StartsWith("export\t", StringComparison.Ordinal))
            span = span[7..].TrimStart();
        if (!span.StartsWith("SERVERPILOT_ENCRYPTION_KEY", StringComparison.OrdinalIgnoreCase))
            return false;
        var rest = span["SERVERPILOT_ENCRYPTION_KEY".Length..].TrimStart();
        return !rest.IsEmpty && rest[0] == '=';
    }

    public (string IssuerUrl, string ClientId, string ClientSecret, string KeyId, string WrappedDek)? GetZeroGateKmsMeta()
    {
        lock (_lock)
        {
            if (_sealedMeta is null || _keyMode != "zerogate_kms") return null;
            if (string.IsNullOrWhiteSpace(_sealedMeta.ZeroGateIssuerUrl)
                || string.IsNullOrWhiteSpace(_sealedMeta.ZeroGateClientId)
                || string.IsNullOrWhiteSpace(_sealedMeta.ZeroGateClientSecret)
                || string.IsNullOrWhiteSpace(_sealedMeta.ZeroGateWrappedDek))
                return null;
            return (_sealedMeta.ZeroGateIssuerUrl, _sealedMeta.ZeroGateClientId, _sealedMeta.ZeroGateClientSecret, _sealedMeta.ZeroGateKeyId ?? "", _sealedMeta.ZeroGateWrappedDek);
        }
    }

    public string ExportDekBase64ForKmsWrap()
    {
        lock (_lock)
        {
            if (_dek is null) throw new VaultSealedException();
            return Convert.ToBase64String(_dek);
        }
    }

    public (string RecoveryKey, string KeyId) EnableZeroGateKmsSeal(
        string issuerUrl,
        string clientId,
        string clientSecret,
        string zeroGateKeyId,
        string wrappedDek,
        string emergencyPassphrase,
        string? leaseId)
    {
        ValidateMasterPassphrase(emergencyPassphrase);
        if (string.IsNullOrWhiteSpace(wrappedDek) || !wrappedDek.StartsWith("zgkms1:", StringComparison.Ordinal))
            throw new ArgumentException("ZeroGate KMS 封装密文格式无效。");

        lock (_lock)
        {
            if (_dek is null) throw new VaultSealedException();
            var recoveryKey = GenerateRecoveryKey();
            var now = DateTimeOffset.UtcNow.ToString("O");
            var primarySlot = WrapSlot(_dek, emergencyPassphrase, Pbkdf2Iterations, PrimarySlotAad);
            var recoverySlot = WrapSlot(_dek, recoveryKey, Pbkdf2Iterations, RecoverySlotAad);
            var keyId = ComputeKeyId(_dek);

            var sealedFile = new SealedVaultFile(
                Version: 2,
                CreatedAt: _sealedMeta?.CreatedAt ?? now,
                UpdatedAt: now,
                KeyId: keyId,
                KdfIterations: Pbkdf2Iterations,
                PrimarySlot: primarySlot,
                RecoverySlot: recoverySlot,
                Mode: "zerogate_kms",
                ZeroGateIssuerUrl: issuerUrl.Trim().TrimEnd('/'),
                ZeroGateClientId: clientId.Trim(),
                ZeroGateClientSecret: clientSecret.Trim(),
                ZeroGateKeyId: zeroGateKeyId,
                ZeroGateWrappedDek: wrappedDek);

            WriteSealedFileAtomic(sealedFile);
            if (File.Exists(_legacyKeyFilePath))
                SecureDeleteFile(_legacyKeyFilePath);

            _sealedMeta = sealedFile;
            _keyMode = "zerogate_kms";
            _keyId = keyId;
            _activeKmsLeaseId = leaseId;
            _unsealedAt ??= now;
            return (recoveryKey, keyId);
        }
    }

    public void UnsealWithRawDek(byte[] candidateDek, string? leaseId)
    {
        if (candidateDek is null || candidateDek.Length != KeyBytes)
            throw new ArgumentException("ZeroGate KMS 返回的主密钥长度无效。");
        try
        {
            VerifyKeyCheckExact(candidateDek);
            lock (_lock)
            {
                if (_dek is not null)
                {
                    CryptographicOperations.ZeroMemory(_dek);
                }
                _dek = candidateDek.ToArray();
                _keyId = ComputeKeyId(_dek);
                _unsealedAt = DateTimeOffset.UtcNow.ToString("O");
                _activeKmsLeaseId = leaseId;
            }
            if (File.Exists(_legacyKeyFilePath))
                SecureDeleteFile(_legacyKeyFilePath);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(candidateDek);
        }
    }

    public void SealFromRemoteKillSwitch()
    {
        lock (_lock)
        {
            if (_dek is not null)
            {
                CryptographicOperations.ZeroMemory(_dek);
                _dek = null;
            }
            _activeKmsLeaseId = null;
            _unsealedAt = null;
        }
    }

    public void UpdateKmsLeaseId(string? leaseId)
    {
        lock (_lock) _activeKmsLeaseId = leaseId;
    }

    public void SyncZeroGateCredentialsIfKmsMode(string issuerUrl, string clientId, string clientSecret)
    {
        if (string.IsNullOrWhiteSpace(issuerUrl) || string.IsNullOrWhiteSpace(clientId) || string.IsNullOrWhiteSpace(clientSecret))
            return;
        lock (_lock)
        {
            if (_keyMode != "zerogate_kms" || _sealedMeta is null) return;
            var normIssuer = issuerUrl.Trim().TrimEnd('/');
            var normCid = clientId.Trim();
            var normSec = clientSecret.Trim();
            if (string.Equals(_sealedMeta.ZeroGateIssuerUrl, normIssuer, StringComparison.Ordinal)
                && string.Equals(_sealedMeta.ZeroGateClientId, normCid, StringComparison.Ordinal)
                && string.Equals(_sealedMeta.ZeroGateClientSecret, normSec, StringComparison.Ordinal))
                return;

            var nextFile = _sealedMeta with
            {
                UpdatedAt = DateTimeOffset.UtcNow.ToString("O"),
                ZeroGateIssuerUrl = normIssuer,
                ZeroGateClientId = normCid,
                ZeroGateClientSecret = normSec
            };
            WriteSealedFileAtomic(nextFile);
            _sealedMeta = nextFile;
        }
    }

    public (string KeyMode, string KeyModeLabel, string RiskLevel, string RiskSummary, bool SealEnabled, bool IsSealed, string KeyId, int KdfIterations, string? UpdatedAt, string? UnsealedAt, bool ExternalKeyConfigured, bool ZeroGateKmsEnabled, string? ZeroGateKmsKeyId, string? ZeroGateKmsLeaseId, bool EnvKeyStillPresent) GetSnapshot()
    {
        lock (_lock)
        {
            var isKms = _keyMode == "zerogate_kms" && _sealedMeta is not null;
            var envPresent = EnvKeyStillPresent;
            var (label, risk, summary) = _keyMode switch
            {
                "zerogate_kms" when _dek is null => (
                    "ZeroGate 远程 KMS 托管密封（已锁定）",
                    "low",
                    "主加密密钥未保存在本机磁盘且已从内存擦除。需通过 ZeroGate 远程审批解封（断网时可用离线恢复密钥/应急口令破窗解封）。"),
                "zerogate_kms" => (
                    "ZeroGate 远程 KMS 托管密封（防整盘拖库 · 运行中）",
                    envPresent ? "medium" : "low",
                    envPresent
                        ? "已开启 ZeroGate 远程 KMS 托管解封与远程一键自锁！提示：检测到系统仍存在旧环境变量 SERVERPILOT_ENCRYPTION_KEY，请从 runtime.env 删除并重启以实现磁盘 0 明文密钥。"
                        : "最高防拖库级别：本机磁盘零明文主密钥，解封密文仅能由异地 ZeroGate 审批解开，并支持手机端一键冻结远程擦除内存密钥；同时保留离线恢复密钥防断网锁死。"),
                "vault_sealed" when _dek is null => (
                    "保险库双槽加密密封（Vault Seal · 已锁定）",
                    "low",
                    "主加密密钥当前未保存在磁盘且已从内存擦除，即使整库（包含 data 目录）被窃取也无法解密任何凭据。"),
                "vault_sealed" => (
                    "保险库双槽加密密封（Vault Seal · 已解锁）",
                    "low",
                    "磁盘不保存任何明文 DEK；主密钥仅由 PBKDF2-SHA256 (600,000 次) 封装并在内存中解密运行，可随时手动锁定。"),
                "external_key_file" => (
                    "独立密钥文件（数据目录外）",
                    "low",
                    "主密钥保存在 data 目录之外的独立文件中，与 SQLite 数据库分离存储；建议同时做好备份。"),
                "external_env" => (
                    "环境变量注入 (SERVERPILOT_ENCRYPTION_KEY)",
                    "medium",
                    "主密钥通过环境变量/配置注入，与 data 目录分离；可保持当前方式，或进一步切换为本地「Vault 主口令密封」/ 可选外置「ZeroGate 远程 KMS 托管」。"),
                _ => (
                    "本地密钥文件（data/.encryption-key · 同目录高风险）",
                    "high",
                    "风险提示：当前主加密密钥文件 (data/.encryption-key) 与 SQLite 数据库位于同一目录。若攻击者打包窃取整个 data 目录，将可直接解密所有服务器密码与私钥！请立即启用内置「Vault 主口令密封」（亦可选配外置 ZeroGate 远程 KMS）。")
            };
            return (
                _keyMode,
                label,
                risk,
                summary,
                _sealedMeta is not null,
                _dek is null,
                _keyId,
                _sealedMeta?.KdfIterations ?? 0,
                _sealedMeta?.UpdatedAt,
                _unsealedAt,
                _keyMode is "external_env" or "external_key_file",
                isKms,
                _sealedMeta?.ZeroGateKeyId,
                _activeKmsLeaseId,
                envPresent);
        }
    }

    public string EncryptV2(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad)
    {
        lock (_lock)
        {
            if (_dek is null) throw new VaultSealedException();
            return EncryptV2WithKey(_dek, plaintext, aad);
        }
    }

    public byte[] DecryptAny(string ciphertext, ReadOnlySpan<byte> aad)
    {
        lock (_lock)
        {
            if (_dek is null) throw new VaultSealedException();
            return DecryptAnyWithKey(_dek, ciphertext, aad);
        }
    }

    public byte[] DeriveAutoBackupKey()
    {
        lock (_lock)
        {
            if (_dek is null) throw new VaultSealedException();
            return HMACSHA256.HashData(_dek, AutoBackupContext);
        }
    }

    public void Seal()
    {
        lock (_lock)
        {
            if (_sealedMeta is null)
                throw new InvalidOperationException("尚未启用「保险库主口令密封」，请先设置 Vault 主口令后再执行锁定。");
            if (_dek is not null)
            {
                CryptographicOperations.ZeroMemory(_dek);
                _dek = null;
            }
            _activeKmsLeaseId = null;
            _unsealedAt = null;
        }
    }

    public void Unseal(string secret, bool useRecoveryKey)
    {
        if (string.IsNullOrWhiteSpace(secret))
            throw new ArgumentException(useRecoveryKey ? "请输入离线恢复密钥。" : "请输入 Vault 主口令。");

        SealedVaultFile meta;
        lock (_lock)
        {
            if (_sealedMeta is null)
                throw new InvalidOperationException("当前未启用保险库密封模式。");
            if (_dek is not null)
                return;
            meta = _sealedMeta;
        }

        byte[] candidateDek;
        if (useRecoveryKey)
        {
            var normalizedRecovery = NormalizeRecoveryKey(secret);
            candidateDek = UnwrapSlot(meta.RecoverySlot, normalizedRecovery, RecoverySlotAad, "离线恢复密钥不正确。");
        }
        else
        {
            candidateDek = UnwrapSlot(meta.PrimarySlot, secret, PrimarySlotAad, "Vault 主口令不正确。");
        }

        try
        {
            VerifyKeyCheckExact(candidateDek);
            lock (_lock)
            {
                if (_dek is not null)
                {
                    CryptographicOperations.ZeroMemory(candidateDek);
                    return;
                }
                _dek = candidateDek;
                _keyId = ComputeKeyId(_dek);
                _unsealedAt = DateTimeOffset.UtcNow.ToString("O");
            }
            // If an interrupted migration left an old plaintext key file matching .keycheck, wipe it securely.
            if (File.Exists(_legacyKeyFilePath))
                SecureDeleteFile(_legacyKeyFilePath);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(candidateDek);
            throw;
        }
    }

    public (string RecoveryKey, string KeyId) EnableSeal(string masterPassphrase)
    {
        ValidateMasterPassphrase(masterPassphrase);

        lock (_lock)
        {
            if (_dek is null) throw new VaultSealedException();
            if (_sealedMeta is not null)
                throw new InvalidOperationException("保险库密封已处于启用状态。如需更换主口令请使用「修改 Vault 主口令」。");
            if (_keyMode is "external_env" or "external_key_file")
                throw new InvalidOperationException("当前正通过环境变量或独立文件提供主密钥；若需切换为 Vault 主口令密封，请先移除外部密钥配置并重启后再开启。");

            var recoveryKey = GenerateRecoveryKey();
            var now = DateTimeOffset.UtcNow.ToString("O");
            var primarySlot = WrapSlot(_dek, masterPassphrase, Pbkdf2Iterations, PrimarySlotAad);
            var recoverySlot = WrapSlot(_dek, recoveryKey, Pbkdf2Iterations, RecoverySlotAad);
            var keyId = ComputeKeyId(_dek);

            var sealedFile = new SealedVaultFile(1, now, now, keyId, Pbkdf2Iterations, primarySlot, recoverySlot);
            WriteSealedFileAtomic(sealedFile);
            SecureDeleteFile(_legacyKeyFilePath);

            _sealedMeta = sealedFile;
            _keyMode = "vault_sealed";
            _keyId = keyId;
            return (recoveryKey, keyId);
        }
    }

    public void ChangePassphrase(string currentPassphrase, string newPassphrase)
    {
        if (string.IsNullOrEmpty(currentPassphrase))
            throw new ArgumentException("请输入当前 Vault 主口令。");
        ValidateMasterPassphrase(newPassphrase);

        lock (_lock)
        {
            if (_sealedMeta is null) throw new InvalidOperationException("当前未启用保险库密封模式。");
            if (_dek is null) throw new VaultSealedException();

            var verifiedDek = UnwrapSlot(_sealedMeta.PrimarySlot, currentPassphrase, PrimarySlotAad, "当前 Vault 主口令不正确。");
            try
            {
                if (!CryptographicOperations.FixedTimeEquals(verifiedDek, _dek))
                    throw new InvalidOperationException("当前 Vault 主口令验证未通过。");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(verifiedDek);
            }

            var now = DateTimeOffset.UtcNow.ToString("O");
            var nextPrimary = WrapSlot(_dek, newPassphrase, Pbkdf2Iterations, PrimarySlotAad);
            var nextFile = _sealedMeta with { UpdatedAt = now, KdfIterations = Pbkdf2Iterations, PrimarySlot = nextPrimary };
            WriteSealedFileAtomic(nextFile);
            _sealedMeta = nextFile;
        }
    }

    public void DisableSeal(string currentPassphrase)
    {
        if (string.IsNullOrEmpty(currentPassphrase))
            throw new ArgumentException("请输入当前 Vault 主口令以确认降级。");

        lock (_lock)
        {
            if (_sealedMeta is null) throw new InvalidOperationException("当前未启用保险库密封模式。");
            if (_dek is null) throw new VaultSealedException();

            var verifiedDek = UnwrapSlot(_sealedMeta.PrimarySlot, currentPassphrase, PrimarySlotAad, "Vault 主口令不正确。");
            try
            {
                if (!CryptographicOperations.FixedTimeEquals(verifiedDek, _dek))
                    throw new InvalidOperationException("Vault 主口令验证未通过。");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(verifiedDek);
            }

            WriteRawKeyFileAtomic(_legacyKeyFilePath, _dek);
            SecureDeleteFile(_sealedFilePath);
            _sealedMeta = null;
            _activeKmsLeaseId = null;
            _keyMode = "local_key_file";
        }
    }

    public (int RowsUpdated, string? NewRecoveryKey, string KeyId) RotateDek(
        string? verifyPassphrase,
        Func<byte[], byte[], Action, int> runDbTransaction)
    {
        byte[]? nextDek = null;
        string? prevKeyCheckBackup = File.Exists(_keyCheckPath) ? Convert.ToBase64String(File.ReadAllBytes(_keyCheckPath)) : null;
        string? prevSealedBackup = File.Exists(_sealedFilePath) ? File.ReadAllText(_sealedFilePath, Encoding.UTF8) : null;
        string? prevExtKeyBackup = _options.EncryptionKeyFilePath is not null && File.Exists(_options.EncryptionKeyFilePath)
            ? File.ReadAllText(_options.EncryptionKeyFilePath, Encoding.UTF8)
            : null;
        string? prevLocalKeyBackup = File.Exists(_legacyKeyFilePath) ? File.ReadAllText(_legacyKeyFilePath, Encoding.UTF8) : null;

        lock (_lock)
        {
            if (_dek is null) throw new VaultSealedException();
            if (_keyMode == "external_env")
                throw new InvalidOperationException("当前主密钥由环境变量 SERVERPILOT_ENCRYPTION_KEY 注入，不支持在线轮换密钥值；可执行「全量重加密升级」将历史记录升级为 v2-AAD 密文格式。");
            if (_keyMode == "zerogate_kms")
                throw new InvalidOperationException("当前为 ZeroGate 远程 KMS 托管模式，直接本地轮换 DEK 会导致 ZeroGate 远端密文不同步；请在「ZeroGate 远程 KMS」中操作或先降级后再轮换。");

            if (_sealedMeta is not null)
            {
                if (string.IsNullOrEmpty(verifyPassphrase))
                    throw new ArgumentException("轮换主加密密钥 (DEK) 需要输入当前 Vault 主口令。");
                var check = UnwrapSlot(_sealedMeta.PrimarySlot, verifyPassphrase, PrimarySlotAad, "Vault 主口令不正确。");
                CryptographicOperations.ZeroMemory(check);
            }

            nextDek = RandomNumberGenerator.GetBytes(KeyBytes);
            var nextKeyId = ComputeKeyId(nextDek);
            string? newRecoveryKey = null;
            SealedVaultFile? nextSealed = null;
            var wroteStorage = false;

            if (_sealedMeta is not null)
            {
                newRecoveryKey = GenerateRecoveryKey();
                var now = DateTimeOffset.UtcNow.ToString("O");
                var nextPrimary = WrapSlot(nextDek, verifyPassphrase!, Pbkdf2Iterations, PrimarySlotAad);
                var nextRecovery = WrapSlot(nextDek, newRecoveryKey, Pbkdf2Iterations, RecoverySlotAad);
                nextSealed = _sealedMeta with
                {
                    UpdatedAt = now,
                    KeyId = nextKeyId,
                    KdfIterations = Pbkdf2Iterations,
                    PrimarySlot = nextPrimary,
                    RecoverySlot = nextRecovery
                };
            }

            void PersistBeforeCommit()
            {
                WriteKeyCheckFile(_keyCheckPath, nextDek);
                if (nextSealed is not null)
                {
                    WriteSealedFileAtomic(nextSealed);
                }
                else if (_keyMode == "external_key_file")
                {
                    var extPath = _options.EncryptionKeyFilePath
                        ?? throw new InvalidOperationException("外部密钥文件路径无效。");
                    WriteRawKeyFileAtomic(extPath, nextDek);
                }
                else
                {
                    WriteRawKeyFileAtomic(_legacyKeyFilePath, nextDek);
                }
                wroteStorage = true;
            }

            try
            {
                var rows = runDbTransaction(_dek, nextDek, PersistBeforeCommit);
                CryptographicOperations.ZeroMemory(_dek);
                _dek = nextDek;
                nextDek = null;
                if (nextSealed is not null) _sealedMeta = nextSealed;
                _keyId = nextKeyId;
                return (rows, newRecoveryKey, _keyId);
            }
            catch
            {
                if (wroteStorage)
                {
                    try
                    {
                        if (prevKeyCheckBackup is not null) File.WriteAllBytes(_keyCheckPath, Convert.FromBase64String(prevKeyCheckBackup));
                        if (prevSealedBackup is not null) WriteTextAtomic(_sealedFilePath, prevSealedBackup);
                        if (_options.EncryptionKeyFilePath is not null && prevExtKeyBackup is not null)
                            WriteTextAtomic(_options.EncryptionKeyFilePath, prevExtKeyBackup);
                        if (prevLocalKeyBackup is not null) WriteTextAtomic(_legacyKeyFilePath, prevLocalKeyBackup);
                    }
                    catch { /* Best-effort rollback of key metadata on catastrophic failure */ }
                }
                if (nextDek is not null) CryptographicOperations.ZeroMemory(nextDek);
                throw;
            }
        }
    }

    public int UpgradeCiphertextsInPlace(Func<byte[], int> runDbTransaction)
    {
        lock (_lock)
        {
            if (_dek is null) throw new VaultSealedException();
            return runDbTransaction(_dek);
        }
    }

    public static string EncryptV2WithKey(byte[] key, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad)
    {
        var nonce = RandomNumberGenerator.GetBytes(NonceBytes);
        var buf = new byte[NonceBytes + TagBytes + plaintext.Length];
        nonce.CopyTo(buf, 0);
        using var aes = new AesGcm(key, TagBytes);
        aes.Encrypt(nonce, plaintext, buf.AsSpan(NonceBytes + TagBytes), buf.AsSpan(NonceBytes, TagBytes), aad);
        return "v2:" + Convert.ToBase64String(buf);
    }

    public static byte[] DecryptAnyWithKey(byte[] key, string ciphertext, ReadOnlySpan<byte> aad)
    {
        if (ciphertext.StartsWith("v2:", StringComparison.Ordinal))
        {
            var data = Convert.FromBase64String(ciphertext[3..]);
            if (data.Length < NonceBytes + TagBytes) throw new CryptographicException("Ciphertext truncated.");
            var plain = new byte[data.Length - NonceBytes - TagBytes];
            using var aes = new AesGcm(key, TagBytes);
            aes.Decrypt(
                data.AsSpan(0, NonceBytes),
                data.AsSpan(NonceBytes + TagBytes),
                data.AsSpan(NonceBytes, TagBytes),
                plain,
                aad);
            return plain;
        }
        else
        {
            var data = Convert.FromBase64String(ciphertext);
            if (data.Length < NonceBytes + TagBytes) throw new CryptographicException("Ciphertext truncated.");
            var plain = new byte[data.Length - NonceBytes - TagBytes];
            using var aes = new AesGcm(key, TagBytes);
            aes.Decrypt(
                data.AsSpan(0, NonceBytes),
                data.AsSpan(NonceBytes + TagBytes),
                data.AsSpan(NonceBytes, TagBytes),
                plain);
            return plain;
        }
    }

    private static void ValidateMasterPassphrase(string? passphrase)
    {
        if (string.IsNullOrWhiteSpace(passphrase) || passphrase.Length is < 10 or > 1024)
            throw new ArgumentException("Vault 主口令长度应在 10–1024 个字符之间，且不能全为空白。");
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
            throw new InvalidOperationException("保险库密封槽数据损坏。");
        }

        if (salt.Length != SaltBytes || nonce.Length != NonceBytes || tag.Length != TagBytes || cipher.Length != KeyBytes || slot.Iterations < 100_000)
            throw new InvalidOperationException("保险库密封槽参数无效或已损坏。");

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
            var sb = new StringBuilder("SPVR", 50);
            for (var i = 0; i < 40; i += 4)
            {
                sb.Append('-').Append(chars, i, 4);
            }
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
        if (raw.StartsWith("SPVR", StringComparison.Ordinal))
            raw = raw[4..];
        if (raw.Length != 40 || raw.Any(c => !RecoveryAlphabet.Contains(c)))
            throw new ArgumentException("离线恢复密钥格式无效（应为 SPVR- 开头的 10 组 4 位字符）。");
        var formatted = new StringBuilder("SPVR", 50);
        for (var i = 0; i < 40; i += 4)
            formatted.Append('-').Append(raw, i, 4);
        return formatted.ToString();
    }

    private void VerifyOrInitializeKeyCheck(byte[] dek)
    {
        var existingDb = new FileInfo(Path.Combine(_options.DataDirectory, "serverpilot.db"));
        if (!File.Exists(_keyCheckPath) && existingDb is { Exists: true, Length: > 0 })
            throw new InvalidOperationException("Missing .keycheck for existing data; restore it together with the database and encryption key.");

        using var keyCheck = new FileStream(_keyCheckPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        var expected = HMACSHA256.HashData(dek, KeyCheckContext);
        if (keyCheck.Length == 0)
        {
            if (existingDb is { Exists: true, Length: > 0 })
                throw new InvalidOperationException("Missing .keycheck for existing data; restore it together with the database and encryption key.");
            keyCheck.Write(expected);
            keyCheck.Flush(true);
            SetOwnerOnlyPermissions(_keyCheckPath);
        }
        else
        {
            var actual = new byte[32];
            var count = keyCheck.Read(actual);
            if (count != 32 || keyCheck.Length != 32 || !CryptographicOperations.FixedTimeEquals(expected, actual))
                throw new InvalidOperationException("The encryption key does not match this data directory.");
        }
    }

    private void VerifyKeyCheckExact(byte[] dek)
    {
        if (!File.Exists(_keyCheckPath))
            throw new InvalidOperationException("缺少 .keycheck 校验文件，无法验证主密钥完整性。");
        var actual = File.ReadAllBytes(_keyCheckPath);
        var expected = HMACSHA256.HashData(dek, KeyCheckContext);
        if (actual.Length != 32 || !CryptographicOperations.FixedTimeEquals(expected, actual))
            throw new UnauthorizedAccessException("解封出的主密钥与当前数据库 .keycheck 校验不匹配。");
    }

    private static string ComputeKeyId(byte[] dek)
    {
        var hash = SHA256.HashData(dek);
        return Convert.ToHexString(hash.AsSpan(0, 6)).ToLowerInvariant();
    }

    private void WriteSealedFileAtomic(SealedVaultFile model)
    {
        var json = JsonSerializer.Serialize(model, StorageJsonContext.Default.SealedVaultFile);
        WriteTextAtomic(_sealedFilePath, json);
    }

    private static void WriteRawKeyFileAtomic(string path, byte[] dek)
    {
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        WriteTextAtomic(path, Convert.ToBase64String(dek));
    }

    private static void WriteKeyCheckFile(string path, byte[] dek)
    {
        var mac = HMACSHA256.HashData(dek, KeyCheckContext);
        var tmp = path + ".tmp";
        File.WriteAllBytes(tmp, mac);
        File.Move(tmp, path, overwrite: true);
        SetOwnerOnlyPermissions(path);
    }

    private static void WriteTextAtomic(string path, string content)
    {
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, content, Utf8NoBom);
        SetOwnerOnlyPermissions(tmp);
        File.Move(tmp, path, overwrite: true);
        SetOwnerOnlyPermissions(path);
    }

    private static void SecureDeleteFile(string path)
    {
        if (!File.Exists(path)) return;
        try
        {
            var len = new FileInfo(path).Length;
            if (len > 0)
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None);
                var rnd = RandomNumberGenerator.GetBytes((int)Math.Min(len, 65536));
                fs.Write(rnd, 0, rnd.Length);
                fs.Flush(true);
                fs.Position = 0;
                Array.Clear(rnd);
                fs.Write(rnd, 0, rnd.Length);
                fs.Flush(true);
            }
        }
        catch { }
        File.Delete(path);
    }

    private static void SetOwnerOnlyPermissions(string path)
    {
        if (!OperatingSystem.IsWindows() && File.Exists(path))
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    public void Dispose()
    {
        lock (_lock)
        {
            if (_disposed) return;
            _disposed = true;
            if (_dek is not null)
            {
                CryptographicOperations.ZeroMemory(_dek);
                _dek = null;
            }
        }
    }
}
