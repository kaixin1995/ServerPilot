using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.WebUtilities;
using ServerPilot.AgentProtocol;

namespace ServerPilot;

public sealed class AgentBootstrapService
{
    public const int DefaultTtlSeconds = 1800; // 30 minutes
    public const int MinTtlSeconds = 60;
    public const int MaxTtlSeconds = 7 * 24 * 3600; // Up to 7 days for weak/offline delayed claim
    public const int MaxUsesLimit = 50;
    public const long MaxBinaryBytes = 100L * 1024 * 1024; // 100 MiB

    private readonly AppOptions _options;
    private readonly ServerStore _store;
    private readonly string _contentRoot;
    private readonly object _enrollGate = new();

    private readonly object _binCacheLock = new();
    private string? _cachedPath;
    private DateTime _cachedMtimeUtc;
    private long _cachedSize;
    private string _cachedSha256 = "";
    private string _cachedVersion = "";

    public AgentBootstrapService(AppOptions options, ServerStore store, IWebHostEnvironment env)
    {
        _options = options;
        _store = store;
        _contentRoot = env.ContentRootPath;
    }

    public string ManagedBinaryPath => Path.Combine(_options.DataDirectory, "agents", "ServerPilot.Agent.exe");

    public string? ResolveAgentBinaryPath()
    {
        string[] candidates =
        [
            ManagedBinaryPath,
            Path.Combine(AppContext.BaseDirectory, "agents", "ServerPilot.Agent.exe"),
            Path.Combine(_contentRoot, "agents", "ServerPilot.Agent.exe"),
            Path.GetFullPath(Path.Combine(_contentRoot, "..", "ServerPilot.Agent", "publish", "win-x64", "ServerPilot.Agent.exe")),
            Path.Combine(AppContext.BaseDirectory, "ServerPilot.Agent.exe")
        ];
        foreach (var path in candidates)
        {
            if (File.Exists(path)) return path;
        }
        return null;
    }

    public AgentBinaryInfoView GetBinaryInfo()
    {
        var path = ResolveAgentBinaryPath();
        if (path is null)
            return new AgentBinaryInfoView(false, "", 0, "", "", "");

        var fi = new FileInfo(path);
        var mtime = fi.LastWriteTimeUtc;
        var size = fi.Length;

        string sha256, version;
        lock (_binCacheLock)
        {
            if (string.Equals(_cachedPath, path, StringComparison.OrdinalIgnoreCase) &&
                _cachedMtimeUtc == mtime && _cachedSize == size && !string.IsNullOrEmpty(_cachedSha256))
            {
                sha256 = _cachedSha256;
                version = _cachedVersion;
            }
            else
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    sha256 = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
                }
                version = ReadFileVersion(path);
                _cachedPath = path;
                _cachedMtimeUtc = mtime;
                _cachedSize = size;
                _cachedSha256 = sha256;
                _cachedVersion = version;
            }
        }

        var source = string.Equals(path, ManagedBinaryPath, StringComparison.OrdinalIgnoreCase)
            ? "已上传托管 (data/agents)"
            : Path.GetRelativePath(_contentRoot, path);
        return new AgentBinaryInfoView(true, version, size, sha256, mtime.ToString("O"), source);
    }

    private static string ReadFileVersion(string path)
    {
        try
        {
            var fvi = FileVersionInfo.GetVersionInfo(path);
            var v = fvi.ProductVersion ?? fvi.FileVersion ?? "";
            var plus = v.IndexOf('+');
            if (plus > 0) v = v[..plus];
            return string.IsNullOrWhiteSpace(v) ? "1.0.0" : v.Trim();
        }
        catch { return "1.0.0"; }
    }

    public async Task<AgentBinaryInfoView> SaveUploadedBinaryAsync(Stream stream, long length, CancellationToken ct)
    {
        if (length is <= 64 or > MaxBinaryBytes)
            throw new ArgumentException($"Agent 文件大小无效（允许 64 B – {MaxBinaryBytes / (1024 * 1024)} MiB）。");

        var dir = Path.GetDirectoryName(ManagedBinaryPath)!;
        Directory.CreateDirectory(dir);
        var tmp = ManagedBinaryPath + ".upload." + Guid.NewGuid().ToString("N");
        try
        {
            long written = 0;
            byte[] head = new byte[2];
            int headRead = 0;
            await using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 262144, useAsync: true))
            {
                var buf = new byte[262144];
                int n;
                while ((n = await stream.ReadAsync(buf, ct).ConfigureAwait(false)) > 0)
                {
                    if (headRead < 2)
                    {
                        var take = Math.Min(2 - headRead, n);
                        Buffer.BlockCopy(buf, 0, head, headRead, take);
                        headRead += take;
                    }
                    written += n;
                    if (written > MaxBinaryBytes)
                        throw new ArgumentException($"Agent 文件超过 {MaxBinaryBytes / (1024 * 1024)} MiB 限制。");
                    await fs.WriteAsync(buf.AsMemory(0, n), ct).ConfigureAwait(false);
                }
            }

            if (headRead < 2 || head[0] != (byte)'M' || head[1] != (byte)'Z')
                throw new ArgumentException("上传文件不是有效的 Windows 可执行程序 (.exe)。");

            File.Move(tmp, ManagedBinaryPath, overwrite: true);
            lock (_binCacheLock) { _cachedPath = null; _cachedSha256 = ""; }
            return GetBinaryInfo();
        }
        catch
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            throw;
        }
    }

    public AgentEnrollCreateResult CreateTicket(AgentEnrollCreateInput input, string issuedBy, string fallbackBaseUrl)
    {
        var bin = GetBinaryInfo();
        if (!bin.Available)
            throw new InvalidOperationException("服务端尚未托管 ServerPilot.Agent.exe，请先在此弹窗上传或在源码目录发布 Agent（dotnet publish Agent/ServerPilot.Agent.csproj -c Release -r win-x64 -o Agent/publish/win-x64）。");

        var ttl = Math.Clamp(input.TtlSeconds <= 0 ? DefaultTtlSeconds : input.TtlSeconds, MinTtlSeconds, MaxTtlSeconds);
        var maxUses = Math.Clamp(input.MaxUses <= 0 ? 1 : input.MaxUses, 1, MaxUsesLimit);
        var port = input.Port is >= 1 and <= 65535 ? input.Port : 9527;
        var baseUrl = NormalizeBaseUrl(string.IsNullOrWhiteSpace(input.BaseUrl) ? fallbackBaseUrl : input.BaseUrl);
        var defaultName = (input.Name ?? "").Trim();
        if (defaultName.Length > 80) throw new ArgumentException("预设节点名不能超过 80 个字符。");
        var defaultTags = (input.Tags ?? "").Trim();
        if (defaultTags.Length > 300) throw new ArgumentException("预设标签过长。");

        var now = DateTime.UtcNow;
        var expiresAt = now.AddSeconds(ttl);
        var rawEnrollToken = "spen_" + WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        var rawHubAuthKey = "sphk_" + WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        var tokenHash = HashToken(rawEnrollToken);
        var id = Guid.NewGuid().ToString("N")[..12];

        var stored = new ServerStore.StoredAgentEnrollTicket(
            id, tokenHash, rawHubAuthKey, issuedBy, baseUrl, defaultName, defaultTags, port,
            input.AllowOverwrite, input.InsecureHub, now, expiresAt, maxUses, 0, false, []);

        lock (_enrollGate)
        {
            _store.PruneOldAgentEnrollTickets();
            _store.SaveAgentEnrollTicket(stored);
        }

        // URL carries both the enrollment ticket (t) and the hub mutual-auth secret (k)
        // so both the downloading script and the Agent can mutually verify the legitimate ServerPilot hub.
        var installUrl = $"{baseUrl}/agent-bootstrap/install.ps1?t={Uri.EscapeDataString(rawEnrollToken)}&k={Uri.EscapeDataString(rawHubAuthKey)}";
        var command = input.InsecureHub && baseUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
            ? $"[Net.ServicePointManager]::ServerCertificateValidationCallback = {{$true}}; irm \"{installUrl}\" | iex"
            : $"irm \"{installUrl}\" | iex";

        return new AgentEnrollCreateResult(
            id,
            installUrl,
            command,
            expiresAt.ToString("O"),
            ttl,
            maxUses,
            port,
            bin);
    }

    public AgentEnrollStatusView? GetStatus(string id)
    {
        if (string.IsNullOrWhiteSpace(id)) return null;
        var ticket = _store.GetAgentEnrollTicketById(id.Trim());
        return ticket is null ? null : ToStatusView(ticket, DateTime.UtcNow);
    }

    public List<AgentEnrollStatusView> ListRecentTickets(int limit = 15)
    {
        var now = DateTime.UtcNow;
        return _store.ListAgentEnrollTickets(limit).Select(t => ToStatusView(t, now)).ToList();
    }

    private static AgentEnrollStatusView ToStatusView(ServerStore.StoredAgentEnrollTicket t, DateTime now)
    {
        var expired = t.ExpiresAtUtc <= now;
        var active = !t.Revoked && !expired && t.Uses < t.MaxUses;
        return new AgentEnrollStatusView(
            t.Id,
            active,
            t.Revoked,
            expired,
            t.Uses,
            t.MaxUses,
            t.ExpiresAtUtc.ToString("O"),
            Math.Max(0, (int)Math.Ceiling((t.ExpiresAtUtc - now).TotalSeconds)),
            t.Registered,
            t.DefaultName,
            t.DefaultTags,
            t.DefaultPort,
            t.CreatedAtUtc.ToString("O"));
    }

    public bool Revoke(string id)
    {
        if (string.IsNullOrWhiteSpace(id)) return false;
        lock (_enrollGate)
        {
            return _store.RevokeAgentEnrollTicket(id.Trim());
        }
    }

    public bool TryValidateForBootstrap(string? rawToken, string? rawHubKey, out string failReason, out AgentEnrollContext? ctx)
    {
        ctx = null;
        if (string.IsNullOrWhiteSpace(rawToken) || rawToken.Length > 128 ||
            string.IsNullOrWhiteSpace(rawHubKey) || rawHubKey.Length > 128)
        {
            failReason = "missing_or_malformed";
            return false;
        }

        var hash = HashToken(rawToken.Trim());
        var now = DateTime.UtcNow;
        var ticket = _store.GetAgentEnrollTicketByHash(hash);
        if (ticket is null) { failReason = "not_found"; return false; }
        if (ticket.Revoked) { failReason = "revoked"; return false; }
        if (ticket.ExpiresAtUtc <= now) { failReason = "expired"; return false; }
        if (ticket.Uses >= ticket.MaxUses) { failReason = "exhausted"; return false; }
        if (!AgentEnrollmentCrypto.FixedTimeEquals(ticket.HubAuthKey, rawHubKey.Trim()))
        {
            failReason = "hub_key_mismatch";
            return false;
        }

        failReason = "";
        ctx = new AgentEnrollContext(
            ticket.Id,
            ticket.IssuedBy,
            ticket.BaseUrl,
            ticket.DefaultName,
            ticket.DefaultTags,
            ticket.DefaultPort,
            ticket.AllowOverwrite,
            ticket.InsecureHub,
            ticket.HubAuthKey);
        return true;
    }

    public enum EnrollConsumeOutcome
    {
        Ok,
        Unauthorized,
        TerminalGone,
        MutualAuthFailed
    }

    public EnrollConsumeOutcome TryConsumeMutualEnrollment(
        string? rawToken,
        string clientNonce,
        string hostFingerprint,
        string encryptedToken,
        string clientProof,
        Func<AgentEnrollContext, string, AgentEnrolledServerItem> registerAction,
        out AgentEnrolledServerItem? enrolled,
        out string serverProof,
        out string failReason)
    {
        enrolled = null;
        serverProof = "";

        if (string.IsNullOrWhiteSpace(rawToken) || rawToken.Length > 128)
        {
            failReason = "missing_or_malformed";
            return EnrollConsumeOutcome.Unauthorized;
        }

        var hash = HashToken(rawToken.Trim());
        var now = DateTime.UtcNow;

        lock (_enrollGate)
        {
            var ticket = _store.GetAgentEnrollTicketByHash(hash);
            if (ticket is null)
            {
                failReason = "not_found";
                return EnrollConsumeOutcome.Unauthorized;
            }
            if (ticket.Revoked)
            {
                failReason = "revoked";
                return EnrollConsumeOutcome.TerminalGone;
            }
            if (ticket.ExpiresAtUtc <= now)
            {
                failReason = "expired";
                return EnrollConsumeOutcome.TerminalGone;
            }
            if (ticket.Uses >= ticket.MaxUses)
            {
                failReason = "exhausted";
                return EnrollConsumeOutcome.TerminalGone;
            }

            // 1. Verify client possesses the hubAuthKey issued inside the install link (HMAC-SHA256)
            if (!AgentEnrollmentCrypto.VerifyClientProof(ticket.HubAuthKey, clientNonce, hostFingerprint, encryptedToken, clientProof))
            {
                failReason = "client_proof_invalid";
                return EnrollConsumeOutcome.MutualAuthFailed;
            }

            // 2. Decrypt the client's locally random-generated agent token (AES-256-GCM bound to nonce + fingerprint)
            if (!AgentEnrollmentCrypto.TryDecryptAgentToken(ticket.HubAuthKey, clientNonce, hostFingerprint, encryptedToken, out var decryptedAgentToken))
            {
                failReason = "token_decrypt_failed";
                return EnrollConsumeOutcome.MutualAuthFailed;
            }

            var ctx = new AgentEnrollContext(
                ticket.Id,
                ticket.IssuedBy,
                ticket.BaseUrl,
                ticket.DefaultName,
                ticket.DefaultTags,
                ticket.DefaultPort,
                ticket.AllowOverwrite,
                ticket.InsecureHub,
                ticket.HubAuthKey);

            // 3. Persist the new/updated Windows Agent server into SQLite
            enrolled = registerAction(ctx, decryptedAgentToken);

            // 4. Persist ticket consumption & enrolled host record
            var updatedList = new List<AgentEnrolledServerItem>(ticket.Registered) { enrolled };
            _store.UpdateAgentEnrollTicketProgress(ticket.Id, ticket.Uses + 1, updatedList);

            // 5. Compute reverse HMAC-SHA256 proof so the Agent can cryptographically verify the legitimate ServerPilot hub!
            serverProof = AgentEnrollmentCrypto.ComputeServerProof(
                ticket.HubAuthKey, clientNonce, hostFingerprint, decryptedAgentToken, enrolled.ServerId);

            failReason = "";
            return EnrollConsumeOutcome.Ok;
        }
    }

    public string RenderInstallPowerShellScript(
        string rawToken,
        string rawHubKey,
        AgentEnrollContext ctx,
        AgentBinaryInfoView bin,
        string? overrideName,
        string? overrideTags,
        int? overridePort)
    {
        var baseUrl = ctx.BaseUrl;
        var port = overridePort is >= 1 and <= 65535 ? overridePort.Value : ctx.DefaultPort;
        var name = !string.IsNullOrWhiteSpace(overrideName) ? overrideName.Trim() : ctx.DefaultName;
        var tags = !string.IsNullOrWhiteSpace(overrideTags) ? overrideTags.Trim() : ctx.DefaultTags;
        var downloadUrl = $"{baseUrl}/agent-bootstrap/agent.exe?t={Uri.EscapeDataString(rawToken)}&k={Uri.EscapeDataString(rawHubKey)}";

        static string PsQuote(string s) => "'" + s.Replace("'", "''", StringComparison.Ordinal) + "'";

        var installArgs = new List<string>
        {
            "'--install'",
            "'--register'",
            "'--port'",
            port.ToString(),
            "'--hub'",
            PsQuote(baseUrl),
            "'--enroll-token'",
            PsQuote(rawToken),
            "'--hub-key'",
            PsQuote(rawHubKey)
        };
        if (!string.IsNullOrWhiteSpace(name)) { installArgs.Add("'--name'"); installArgs.Add(PsQuote(name)); }
        if (!string.IsNullOrWhiteSpace(tags)) { installArgs.Add("'--tags'"); installArgs.Add(PsQuote(tags)); }
        if (ctx.InsecureHub) { installArgs.Add("'--insecure-hub'"); }

        var argsArray = "@(" + string.Join(", ", installArgs) + ")";
        var insecureBlock = ctx.InsecureHub
            ? "[Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }\r\n"
            : "";

        return $$"""
$ErrorActionPreference = 'Stop'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host '[Error] 请使用【管理员身份】打开 PowerShell 再执行此命令！' -ForegroundColor Red
    return
}

$installDir = 'C:\ServerPilotAgent'
New-Item -ItemType Directory -Path $installDir -Force | Out-Null
$exePath = Join-Path $installDir 'ServerPilot.Agent.exe'
$tmpExe = Join-Path $installDir ('ServerPilot.Agent.new.' + [Guid]::NewGuid().ToString('N') + '.exe')

Write-Host '[1/4] 正在从 ServerPilot 下载最新版 ServerPilot.Agent.exe (v{{bin.Version}}) ...' -ForegroundColor Cyan
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
{{insecureBlock}}Invoke-WebRequest -Uri {{PsQuote(downloadUrl)}} -OutFile $tmpExe -UseBasicParsing

Write-Host '[2/4] 正在校验客户端 SHA-256 完整性 ...' -ForegroundColor Cyan
$actualHash = (Get-FileHash -Path $tmpExe -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualHash -ne '{{bin.Sha256}}') {
    Remove-Item -Path $tmpExe -Force -ErrorAction SilentlyContinue
    throw "下载文件 SHA-256 校验不匹配！期望 {{bin.Sha256}}，实际 $actualHash"
}

Write-Host '[3/4] 正在更新程序并保留本机随机密钥与 TLS 证书（首次安装将自动随机生成）...' -ForegroundColor Cyan
if (Get-Service 'ServerPilotAgent' -ErrorAction SilentlyContinue) {
    Stop-Service 'ServerPilotAgent' -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
}
Stop-Process -Name 'ServerPilot.Agent' -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 400
Move-Item -Path $tmpExe -Destination $exePath -Force

Write-Host '[4/4] 正在写入临时认领凭据、注册开机自启服务并进行双向认证回传 ...' -ForegroundColor Cyan
$agentArgs = {{argsArray}}
& $exePath @agentArgs
if ($LASTEXITCODE -ne 0) {
    throw "安装失败，退出码: $LASTEXITCODE"
}
""";
    }

    private static string NormalizeBaseUrl(string raw)
    {
        var clean = raw.Trim().TrimEnd('/');
        if (!Uri.TryCreate(clean, UriKind.Absolute, out var uri) ||
            (uri.Scheme != "http" && uri.Scheme != "https"))
            throw new ArgumentException("ServerPilot 访问地址必须是有效的 http:// 或 https:// 地址。");
        return $"{uri.Scheme}://{uri.Authority}";
    }

    public static string SanitizeNodeName(string? raw)
    {
        var s = (raw ?? "").Trim();
        s = Regex.Replace(s, @"[\r\n\t]+", " ");
        if (s.Length > 70) s = s[..70].Trim();
        return string.IsNullOrWhiteSpace(s) ? "win-agent" : s;
    }

    private static string HashToken(string token) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
}

public sealed record AgentEnrollContext(
    string Id,
    string IssuedBy,
    string BaseUrl,
    string DefaultName,
    string DefaultTags,
    int DefaultPort,
    bool AllowOverwrite,
    bool InsecureHub,
    string HubAuthKey);
