using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ServerPilot;

/// <summary>
/// Zero-trust scheduled encrypted backup service.
/// Uses an RSA-2048 hybrid keypair so scheduled background backups are encrypted to the admin's
/// LOGIN PASSWORD WITHOUT ever storing the login password in plaintext on disk or in RAM:
///   - On admin login / setup / password-change, generates (or re-wraps) an RSA-2048 keypair:
///       * Public key is saved in data/auto-backup-keypair.json so background jobs can encrypt anytime.
///       * Private key is encrypted with PBKDF2-SHA256 (600,000 iters) derived from the admin login password.
///   - Each scheduled backup generates a fresh random 256-bit AES-GCM DEK, encrypts the full BackupBundle,
///     wraps the DEK with RSA-OAEP-SHA256, and embeds the password-wrapped private key inside the
///     self-contained BackupEnvelope (Version = 2).
///   - Stores rolling encrypted .spbak.json files in data/auto-backups/ (plus optional extra directory
///     and optional off-site Telegram Bot sendDocument delivery).
/// </summary>
public sealed class AutoBackupService : IDisposable
{
    public const int Pbkdf2Iterations = 600_000;
    public const int DefaultIntervalHours = 24;
    public const int DefaultMaxRetention = 14;

    private static readonly byte[] PrivKeyAad = "ServerPilot-auto-backup-privkey-v1"u8.ToArray();
    private static readonly byte[] EnvelopeV2Aad = "ServerPilot-Backup-v2"u8.ToArray();
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    private readonly AppOptions _options;
    private readonly ServerStore _store;
    private readonly VaultKeyManager _vault;
    private readonly NotificationService _notifications;
    private readonly ILogger<AutoBackupService> _logger;
    private readonly HttpClient _http;
    private readonly string _telegramApiBase;
    private readonly string _keyPairPath;
    private readonly string _backupDir;
    private readonly object _gate = new();
    private readonly SemaphoreSlim _runLock = new(1, 1);

    private AutoBackupKeyPairFile? _keyPair;

    public AutoBackupService(
        AppOptions options,
        ServerStore store,
        VaultKeyManager vault,
        NotificationService notifications,
        ILogger<AutoBackupService> logger)
    {
        _options = options;
        _store = store;
        _vault = vault;
        _notifications = notifications;
        _logger = logger;
        _http = new HttpClient { Timeout = TimeSpan.FromSeconds(25) };
        var customTgBase = (Environment.GetEnvironmentVariable("SERVERPILOT_TELEGRAM_API_BASE") ?? "").Trim().TrimEnd('/');
        _telegramApiBase = string.IsNullOrEmpty(customTgBase) ? "https://api.telegram.org" : customTgBase;
        _keyPairPath = Path.Combine(options.DataDirectory, "auto-backup-keypair.json");
        _backupDir = Path.Combine(options.DataDirectory, "auto-backups");
        Directory.CreateDirectory(_backupDir);
        if (!OperatingSystem.IsWindows())
            try { File.SetUnixFileMode(_backupDir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute); } catch { }

        if (File.Exists(_keyPairPath))
        {
            try
            {
                var raw = File.ReadAllText(_keyPairPath, Encoding.UTF8);
                var parsed = JsonSerializer.Deserialize(raw, StorageJsonContext.Default.AutoBackupKeyPairFile);
                if (parsed is not null
                    && parsed.Version == 1
                    && !string.IsNullOrWhiteSpace(parsed.PublicKeySpkiB64)
                    && !string.IsNullOrWhiteSpace(parsed.WrappedPrivKey?.Ciphertext))
                {
                    _keyPair = parsed;
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "读取自动备份密钥对文件失败，将在下次管理员登录后自动重建。");
            }
        }
    }

    public bool IsArmed
    {
        get { lock (_gate) return _keyPair is not null; }
    }

    /// <summary>
    /// Ensures the hybrid RSA-2048 backup keypair is initialized and wrapped with the current admin login password.
    /// Called transparently during /api/setup, /api/login, and /api/password so the login password is NEVER stored in plaintext.
    /// </summary>
    public void EnsureArmedWithLoginPassword(string adminPassword, string passwordVersion, bool forceRotate = false)
    {
        if (string.IsNullOrEmpty(adminPassword)) return;
        lock (_gate)
        {
            if (!forceRotate && _keyPair is not null && string.Equals(_keyPair.PasswordVersion, passwordVersion, StringComparison.Ordinal))
                return;

            using var rsa = RSA.Create(2048);
            var pubSpki = rsa.ExportSubjectPublicKeyInfo();
            var privPkcs8 = rsa.ExportPkcs8PrivateKey();
            try
            {
                var wrappedPriv = WrapPrivateKey(privPkcs8, adminPassword);
                var now = DateTimeOffset.UtcNow.ToString("O");
                var next = new AutoBackupKeyPairFile(
                    1,
                    Convert.ToBase64String(pubSpki),
                    wrappedPriv,
                    passwordVersion ?? "",
                    _keyPair?.CreatedAt ?? now,
                    now);
                WriteKeyPairAtomic(next);
                _keyPair = next;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(privPkcs8);
            }
        }
    }

    public AutoBackupStatusView GetStatus()
    {
        var cfg = GetConfig();
        var files = ListBackupFiles();
        var latest = files.FirstOrDefault();
        NotificationConfig? ncfg = null;
        try { ncfg = _store.GetNotificationConfig(); } catch { }
        var tgReady = ncfg is not null
            && !string.IsNullOrWhiteSpace(ncfg.TelegramBotToken)
            && !string.IsNullOrWhiteSpace(ncfg.TelegramChatId);
        string? nextRunAt = null;
        if (cfg.Enabled && IsArmed)
        {
            var lastAt = ParseIso(cfg.LastRunAt) ?? ParseIso(latest?.CreatedAt);
            var next = lastAt is DateTimeOffset l ? l.AddHours(cfg.IntervalHours) : DateTimeOffset.UtcNow.AddMinutes(1);
            nextRunAt = next.ToString("O");
        }
        return new AutoBackupStatusView(
            cfg.Enabled,
            IsArmed,
            cfg.IntervalHours,
            cfg.MaxRetention,
            cfg.SendToTelegram,
            tgReady,
            cfg.ExtraDirectory,
            cfg.LastRunAt,
            cfg.LastResult,
            nextRunAt,
            files.Count,
            files);
    }

    public AutoBackupConfig GetConfig()
    {
        var enabled = _store.GetSetting("auto_backup_enabled") != "0"; // Enabled by default
        var interval = int.TryParse(_store.GetSetting("auto_backup_interval_hours"), out var ih)
            ? Math.Clamp(ih, 1, 720) : DefaultIntervalHours;
        var retention = int.TryParse(_store.GetSetting("auto_backup_max_retention"), out var mr)
            ? Math.Clamp(mr, 1, 90) : DefaultMaxRetention;
        var tgRaw = _store.GetSetting("auto_backup_send_telegram");
        var sendTg = tgRaw is null ? true : tgRaw != "0"; // Default true when Telegram is configured
        var extraDir = (_store.GetSetting("auto_backup_extra_dir") ?? "").Trim();
        var lastRun = _store.GetSetting("auto_backup_last_run_at");
        var lastRes = _store.GetSetting("auto_backup_last_result") ?? "";
        return new AutoBackupConfig(enabled, interval, retention, sendTg, extraDir, lastRun, lastRes);
    }

    public AutoBackupStatusView UpdateConfig(AutoBackupConfigInput input)
    {
        if (input.IntervalHours is < 1 or > 720)
            throw new ArgumentException("自动备份间隔应在 1–720 小时（最长 30 天）之间。");
        if (input.MaxRetention is < 1 or > 90)
            throw new ArgumentException("保留备份份数应在 1–90 份之间。");
        var extra = (input.ExtraDirectory ?? "").Trim();
        if (!string.IsNullOrEmpty(extra))
        {
            if (!Path.IsPathRooted(extra))
                throw new ArgumentException("附加备份目录必须是绝对路径（例如 /mnt/nas/serverpilot-backups）。");
            if (!Directory.Exists(extra))
                Directory.CreateDirectory(extra);
        }

        _store.SetSetting("auto_backup_enabled", input.Enabled ? "1" : "0");
        _store.SetSetting("auto_backup_interval_hours", input.IntervalHours.ToString(System.Globalization.CultureInfo.InvariantCulture));
        _store.SetSetting("auto_backup_max_retention", input.MaxRetention.ToString(System.Globalization.CultureInfo.InvariantCulture));
        _store.SetSetting("auto_backup_send_telegram", input.SendToTelegram ? "1" : "0");
        _store.SetSetting("auto_backup_extra_dir", extra);
        _store.Audit("web", "-", "backup.auto_config", "success",
            $"更新定时加密备份策略：{(input.Enabled ? "已启用" : "已暂停")} · 每 {input.IntervalHours} 小时 · 保留 {input.MaxRetention} 份 · Telegram 异地备份：{(input.SendToTelegram ? "开" : "关")}",
            alwaysRecordDetail: true);
        return GetStatus();
    }

    public bool IsDueNow()
    {
        if (_vault.IsSealed || !IsArmed) return false;
        var cfg = GetConfig();
        if (!cfg.Enabled) return false;
        var lastAt = ParseIso(cfg.LastRunAt);
        if (lastAt is null) return true;
        return DateTimeOffset.UtcNow - lastAt.Value >= TimeSpan.FromHours(cfg.IntervalHours);
    }

    public async Task<AutoBackupRunResult> RunNowAsync(string trigger = "manual", CancellationToken ct = default)
    {
        if (_vault.IsSealed)
            throw new VaultSealedException("保险库处于密封锁定状态，无法执行自动加密备份。");

        AutoBackupKeyPairFile keyPair;
        lock (_gate)
        {
            keyPair = _keyPair ?? throw new InvalidOperationException("自动备份加密公钥尚未就绪，请先重新登录一次管理员后台以绑定登录密码（无需明文保存密码）。");
        }

        await _runLock.WaitAsync(ct);
        try
        {
            var cfg = GetConfig();
            var (bundle, skippedTiers) = _store.BuildBackupBundleForAutoBackup();
            var envelope = EncryptBundleV2(bundle, keyPair);
            var json = JsonSerializer.Serialize(envelope, StorageJsonContext.Default.BackupEnvelope);
            var bytes = Utf8NoBom.GetBytes(json);

            var stamp = DateTimeOffset.Now.ToString("yyyyMMdd-HHmmss");
            var fileName = $"serverpilot-auto-{stamp}.spbak.json";
            var fullPath = Path.Combine(_backupDir, fileName);
            Directory.CreateDirectory(_backupDir);
            await File.WriteAllBytesAsync(fullPath, bytes, ct);
            if (!OperatingSystem.IsWindows())
                try { File.SetUnixFileMode(fullPath, UnixFileMode.UserRead | UnixFileMode.UserWrite); } catch { }

            PruneOldBackups(_backupDir, cfg.MaxRetention);

            var extraCopied = false;
            var warnings = new List<string>();
            if (!string.IsNullOrWhiteSpace(cfg.ExtraDirectory))
            {
                try
                {
                    Directory.CreateDirectory(cfg.ExtraDirectory);
                    var extraPath = Path.Combine(cfg.ExtraDirectory, fileName);
                    await File.WriteAllBytesAsync(extraPath, bytes, ct);
                    if (!OperatingSystem.IsWindows())
                        try { File.SetUnixFileMode(extraPath, UnixFileMode.UserRead | UnixFileMode.UserWrite); } catch { }
                    PruneOldBackups(cfg.ExtraDirectory, cfg.MaxRetention);
                    extraCopied = true;
                }
                catch (Exception ex)
                {
                    warnings.Add($"附加目录写入失败：{ex.Message}");
                }
            }

            var telegramSent = false;
            if (cfg.SendToTelegram)
            {
                try
                {
                    var ncfg = _store.GetNotificationConfig();
                    if (!string.IsNullOrWhiteSpace(ncfg.TelegramBotToken) && !string.IsNullOrWhiteSpace(ncfg.TelegramChatId))
                    {
                        var caption = $"🛡️ ServerPilot {(trigger == "scheduled" ? "定时" : "手动")}加密备份\n" +
                                      $"主机：{bundle.Servers.Count} 台 · 共享密钥：{bundle.SharedKeys.Count} 把 · 片段：{bundle.Snippets.Count} 条\n" +
                                      (skippedTiers.Count > 0 ? $"⚠️ 未解锁已跳过安全域：{string.Join("、", skippedTiers)}\n" : "") +
                                      $"解密口令：您的面板管理员登录密码";
                        await SendTelegramDocumentAsync(ncfg.TelegramBotToken, ncfg.TelegramChatId, fileName, bytes, caption, ct);
                        telegramSent = true;
                    }
                }
                catch (Exception ex)
                {
                    warnings.Add($"Telegram 异地推送失败：{ex.Message}");
                    _logger.LogWarning(ex, "自动备份发送至 Telegram 失败");
                }
            }

            var nowIso = DateTimeOffset.UtcNow.ToString("O");
            var summary = $"成功（{bundle.Servers.Count} 台主机 / {bundle.SharedKeys.Count} 把共享密钥 / {bytes.Length} B"
                + (telegramSent ? " · 已推 Telegram" : "")
                + (extraCopied ? " · 已同步附加目录" : "")
                + (skippedTiers.Count > 0 ? $" · 跳过锁定域：{string.Join("/", skippedTiers)}" : "")
                + (warnings.Count > 0 ? $" · 注意：{string.Join("；", warnings)}" : "")
                + "）";

            _store.SetSetting("auto_backup_last_run_at", nowIso);
            _store.SetSetting("auto_backup_last_result", summary);
            _store.Audit(trigger == "scheduled" ? "system" : "web", "-", "backup.auto_run", "success",
                $"已生成加密备份 {fileName}：{summary}", alwaysRecordDetail: true);

            if (warnings.Count > 0)
            {
                _notifications.Fire("security", "⚠️ ServerPilot 自动备份部分告警",
                    $"文件：{fileName}\n详情：{summary}", highPriority: false);
            }

            return new AutoBackupRunResult(
                true,
                fileName,
                bytes.Length,
                bundle.Servers.Count,
                bundle.SharedKeys.Count,
                bundle.Snippets.Count,
                telegramSent,
                extraCopied,
                skippedTiers,
                summary,
                GetStatus());
        }
        finally
        {
            _runLock.Release();
        }
    }

    public List<AutoBackupFileView> ListBackupFiles()
    {
        if (!Directory.Exists(_backupDir)) return [];
        var list = new List<AutoBackupFileView>();
        foreach (var path in Directory.GetFiles(_backupDir, "serverpilot-auto-*.spbak.json"))
        {
            var fi = new FileInfo(path);
            list.Add(new AutoBackupFileView(fi.Name, fi.Length, fi.LastWriteTimeUtc.ToString("O")));
        }
        list.Sort((a, b) => string.CompareOrdinal(b.CreatedAt, a.CreatedAt));
        return list;
    }

    public (byte[] Bytes, string FileName) ReadBackupFile(string fileName)
    {
        var safePath = ResolveSafeBackupPath(fileName);
        if (!File.Exists(safePath)) throw new FileNotFoundException("指定的自动备份文件不存在。");
        return (File.ReadAllBytes(safePath), Path.GetFileName(safePath));
    }

    public void DeleteBackupFile(string fileName)
    {
        var safePath = ResolveSafeBackupPath(fileName);
        if (File.Exists(safePath)) File.Delete(safePath);
        _store.Audit("web", "-", "backup.auto_delete", "success", $"删除本地自动备份文件：{Path.GetFileName(safePath)}", alwaysRecordDetail: true);
    }

    public static byte[] DecryptEnvelopeV2(BackupEnvelope envelope, string passphrase)
    {
        if (envelope.Version != 2 || string.IsNullOrWhiteSpace(envelope.WrappedDek) || envelope.WrappedPrivKey is null)
            throw new ArgumentException("备份文件格式无效（缺少 v2 加密头）。");

        var privPkcs8 = UnwrapPrivateKey(envelope.WrappedPrivKey, passphrase);
        byte[] dek;
        try
        {
            using var rsa = RSA.Create();
            rsa.ImportPkcs8PrivateKey(privPkcs8, out _);
            var wrappedDekBytes = Convert.FromBase64String(envelope.WrappedDek);
            dek = rsa.Decrypt(wrappedDekBytes, RSAEncryptionPadding.OaepSHA256);
        }
        catch (CryptographicException)
        {
            throw new ArgumentException("备份口令不正确或备份文件已损坏。");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privPkcs8);
        }

        try
        {
            var nonce = Convert.FromBase64String(envelope.Nonce);
            var tag = Convert.FromBase64String(envelope.Tag);
            var cipher = Convert.FromBase64String(envelope.Ciphertext);
            var plain = new byte[cipher.Length];
            using var aes = new AesGcm(dek, 16);
            aes.Decrypt(nonce, cipher, tag, plain, EnvelopeV2Aad);
            return plain;
        }
        catch (CryptographicException)
        {
            throw new ArgumentException("备份口令不正确或备份文件已损坏。");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
        }
    }

    private static BackupEnvelope EncryptBundleV2(BackupBundle bundle, AutoBackupKeyPairFile keyPair)
    {
        var plain = JsonSerializer.SerializeToUtf8Bytes(bundle, StorageJsonContext.Default.BackupBundle);
        var dek = RandomNumberGenerator.GetBytes(32);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var tag = new byte[16];
        var cipher = new byte[plain.Length];
        try
        {
            using (var aes = new AesGcm(dek, 16))
                aes.Encrypt(nonce, plain, cipher, tag, EnvelopeV2Aad);

            byte[] wrappedDek;
            using (var rsa = RSA.Create())
            {
                rsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(keyPair.PublicKeySpkiB64), out _);
                wrappedDek = rsa.Encrypt(dek, RSAEncryptionPadding.OaepSHA256);
            }

            return new BackupEnvelope(
                2,
                DateTimeOffset.UtcNow.ToString("O"),
                "",
                Convert.ToBase64String(nonce),
                Convert.ToBase64String(tag),
                Convert.ToBase64String(cipher),
                Convert.ToBase64String(wrappedDek),
                keyPair.WrappedPrivKey,
                "admin_login_password");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
            CryptographicOperations.ZeroMemory(dek);
        }
    }

    private static SealedKeySlot WrapPrivateKey(byte[] privPkcs8, string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var tag = new byte[16];
        var cipher = new byte[privPkcs8.Length];
        var kek = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), salt, Pbkdf2Iterations, HashAlgorithmName.SHA256, 32);
        try
        {
            using var aes = new AesGcm(kek, 16);
            aes.Encrypt(nonce, privPkcs8, cipher, tag, PrivKeyAad);
            return new SealedKeySlot(
                Convert.ToBase64String(salt),
                Convert.ToBase64String(nonce),
                Convert.ToBase64String(tag),
                Convert.ToBase64String(cipher),
                Pbkdf2Iterations);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    private static byte[] UnwrapPrivateKey(SealedKeySlot slot, string password)
    {
        byte[] salt, nonce, tag, cipher;
        try
        {
            salt = Convert.FromBase64String(slot.Salt);
            nonce = Convert.FromBase64String(slot.Nonce);
            tag = Convert.FromBase64String(slot.Tag);
            cipher = Convert.FromBase64String(slot.Ciphertext);
        }
        catch
        {
            throw new ArgumentException("备份文件密钥头损坏。");
        }
        var iters = slot.Iterations >= 100_000 ? slot.Iterations : Pbkdf2Iterations;
        var kek = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), salt, iters, HashAlgorithmName.SHA256, 32);
        var plain = new byte[cipher.Length];
        try
        {
            using var aes = new AesGcm(kek, 16);
            aes.Decrypt(nonce, cipher, tag, plain, PrivKeyAad);
            return plain;
        }
        catch (CryptographicException)
        {
            CryptographicOperations.ZeroMemory(plain);
            throw new ArgumentException("备份解密口令不正确（自动备份请使用生成该备份时的管理员登录密码）。");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    private async Task SendTelegramDocumentAsync(string botToken, string chatId, string fileName, byte[] fileBytes, string caption, CancellationToken ct)
    {
        var url = $"{_telegramApiBase}/bot{botToken.Trim()}/sendDocument";
        using var form = new MultipartFormDataContent();
        form.Add(new StringContent(chatId.Trim()), "chat_id");
        form.Add(new StringContent(caption), "caption");
        var fileContent = new ByteArrayContent(fileBytes);
        fileContent.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
        form.Add(fileContent, "document", fileName);
        using var resp = await _http.PostAsync(url, form, ct);
        if (!resp.IsSuccessStatusCode)
            throw new InvalidOperationException($"Telegram 返回 HTTP {(int)resp.StatusCode}");
    }

    private void WriteKeyPairAtomic(AutoBackupKeyPairFile data)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_keyPairPath)!);
        var tmp = _keyPairPath + ".tmp";
        var json = JsonSerializer.Serialize(data, StorageJsonContext.Default.AutoBackupKeyPairFile);
        File.WriteAllText(tmp, json, Utf8NoBom);
        if (!OperatingSystem.IsWindows())
            try { File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite); } catch { }
        File.Move(tmp, _keyPairPath, overwrite: true);
    }

    private string ResolveSafeBackupPath(string fileName)
    {
        var clean = Path.GetFileName((fileName ?? "").Trim());
        if (string.IsNullOrEmpty(clean) || !clean.StartsWith("serverpilot-auto-", StringComparison.Ordinal) || !clean.EndsWith(".spbak.json", StringComparison.Ordinal))
            throw new ArgumentException("备份文件名无效。");
        return Path.Combine(_backupDir, clean);
    }

    private static void PruneOldBackups(string dir, int maxKeep)
    {
        if (!Directory.Exists(dir)) return;
        var files = Directory.GetFiles(dir, "serverpilot-auto-*.spbak.json")
            .Select(p => new FileInfo(p))
            .OrderByDescending(f => f.LastWriteTimeUtc)
            .ToList();
        foreach (var old in files.Skip(Math.Max(1, maxKeep)))
        {
            try { old.Delete(); } catch { }
        }
    }

    private static DateTimeOffset? ParseIso(string? raw) =>
        DateTimeOffset.TryParse(raw, out var dt) ? dt : null;

    public void Dispose()
    {
        _http.Dispose();
        _runLock.Dispose();
    }
}

public sealed class AutoBackupHostedService(AutoBackupService autoBackup, ILogger<AutoBackupHostedService> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try { await Task.Delay(TimeSpan.FromSeconds(20), stoppingToken); }
        catch (OperationCanceledException) { return; }

        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(10));
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                if (autoBackup.IsDueNow())
                    await autoBackup.RunNowAsync("scheduled", stoppingToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning("自动定时加密备份执行异常：{Msg}", ex.Message);
            }

            try { if (!await timer.WaitForNextTickAsync(stoppingToken)) break; }
            catch (OperationCanceledException) { break; }
        }
    }
}
