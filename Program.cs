using System.Net.WebSockets;
using System.Reflection;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.RateLimiting;
using ModelContextProtocol;
using ModelContextProtocol.AspNetCore;
using ServerPilot;

var useBaseDir = !File.Exists(Path.Combine(Directory.GetCurrentDirectory(), "appsettings.json"))
    && File.Exists(Path.Combine(AppContext.BaseDirectory, "appsettings.json"));
var builder = useBaseDir
    ? WebApplication.CreateBuilder(new WebApplicationOptions { Args = args, ContentRootPath = AppContext.BaseDirectory })
    : WebApplication.CreateBuilder(args);
builder.WebHost.ConfigureKestrel(o => o.Limits.MaxRequestBodySize = 513L * 1024 * 1024);
builder.Services.Configure<FormOptions>(o => o.MultipartBodyLengthLimit = 513L * 1024 * 1024);
builder.Services.ConfigureHttpJsonOptions(o =>
{
    o.SerializerOptions.TypeInfoResolverChain.Insert(0, ApiJsonContext.Default);
});
var appSettingsPath = Path.Combine(builder.Environment.ContentRootPath, "appsettings.json");
var fileConfig = new ConfigurationBuilder()
    .AddJsonFile(appSettingsPath, optional: true, reloadOnChange: false)
    .Build();

var listenUrls = (fileConfig["ServerPilot:Urls"] ?? "").Trim();
if (!string.IsNullOrEmpty(listenUrls))
{
    builder.WebHost.UseUrls(listenUrls.Split(';', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries));
}
else
{
    var host = (fileConfig["ServerPilot:Host"] ?? "0.0.0.0").Trim();
    if (string.IsNullOrEmpty(host)) host = "0.0.0.0";
    if (host.Contains(':') && !host.StartsWith('[')) host = $"[{host}]";
    var portText = fileConfig["ServerPilot:Port"];
    var port = 5080;
    if (!string.IsNullOrWhiteSpace(portText) && (!int.TryParse(portText, out port) || port is < 1 or > 65535))
        throw new InvalidOperationException("appsettings.json 中的 ServerPilot:Port 必须在 1–65535 之间。");
    builder.WebHost.UseUrls($"http://{host}:{port}");
}
var options = AppOptions.Load(builder.Configuration, fileConfig, builder.Environment.ContentRootPath);
Directory.CreateDirectory(options.DataDirectory);
Directory.CreateDirectory(options.StagingDirectory);
if (!OperatingSystem.IsWindows())
{
    File.SetUnixFileMode(options.DataDirectory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    File.SetUnixFileMode(options.StagingDirectory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
}
var vaultKeyManager = new VaultKeyManager(options);
var tierVaultManager = new TierVaultManager(options);
var mfaSecurityService = new MfaSecurityService(options);
var cookieSigningKey = RandomNumberGenerator.GetBytes(32);
builder.Services.AddSingleton(options);
builder.Services.AddSingleton(vaultKeyManager);
builder.Services.AddSingleton(tierVaultManager);
builder.Services.AddSingleton(mfaSecurityService);
builder.Services.AddSingleton<AdminPasswordStore>();
builder.Services.AddSingleton<ServerStore>();
builder.Services.AddSingleton<NotificationService>();
builder.Services.AddSingleton<CommandApprovalService>();
builder.Services.AddSingleton<PushApprovalService>();
builder.Services.AddSingleton<ExternalAuthService>();
builder.Services.AddSingleton<ZeroGateKmsAndSshCaService>();
builder.Services.AddSingleton<ZeroGateOfflineEmergencyService>();
builder.Services.AddSingleton<AutoBackupService>();
builder.Services.AddSingleton<PanelSecurityService>();
builder.Services.AddHostedService<AuditCleanupService>();
builder.Services.AddSingleton<StagingDownloadTokenService>();
builder.Services.AddSingleton<AgentBootstrapService>();
builder.Services.AddSingleton<AgentOperations>();
builder.Services.AddSingleton<SshOperations>();
builder.Services.AddSingleton<TerminalSessionManager>();
builder.Services.AddSingleton<JobService>();
builder.Services.AddHostedService<DirectLeaseCleanupService>();
builder.Services.AddHostedService<StagingCleanupService>();
builder.Services.AddHostedService<TierAutoSealService>();
builder.Services.AddHostedService<AutoBackupHostedService>();
builder.Services.AddHostedService<ZeroGateKmsLeaseHostedService>();
builder.Services.Configure<ForwardedHeadersOptions>(o =>
{
    o.ForwardedHeaders = ForwardedHeaders.XForwardedProto;
});
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie(o =>
{
    o.Cookie.Name = "serverpilot.session";
    o.Cookie.HttpOnly = true;
    o.Cookie.SameSite = SameSiteMode.Strict;
    o.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
    o.ExpireTimeSpan = TimeSpan.FromHours(8);
    o.SlidingExpiration = false;
    o.TicketDataFormat = new AesGcmTicketDataFormat(cookieSigningKey);
    o.Events.OnRedirectToLogin = c => { c.Response.StatusCode = 401; return Task.CompletedTask; };
    o.Events.OnRedirectToAccessDenied = c => { c.Response.StatusCode = 403; return Task.CompletedTask; };
    o.Events.OnValidatePrincipal = async context =>
    {
        var passwords = context.HttpContext.RequestServices.GetRequiredService<AdminPasswordStore>();
        var store = context.HttpContext.RequestServices.GetRequiredService<ServerStore>();
        var version = passwords.Version;
        var epoch = store.GetSessionEpoch();
        var claimVer = context.Principal?.FindFirst("password-version")?.Value;
        var claimEpoch = context.Principal?.FindFirst("session-epoch")?.Value;
        if (version is null || claimVer != version || (!string.IsNullOrEmpty(claimEpoch) && claimEpoch != epoch))
        {
            context.RejectPrincipal();
            await context.HttpContext.SignOutAsync();
        }
    };
});
builder.Services.AddAuthorization();
builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    o.AddPolicy("login", ctx => RateLimitPartition.GetFixedWindowLimiter(
        ClientIp(ctx),
        _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = 30,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0
        }));
});
var mcpJsonOptions = new JsonSerializerOptions(McpJsonUtilities.DefaultOptions);
mcpJsonOptions.TypeInfoResolverChain.Insert(0, ApiJsonContext.Default);
builder.Services.AddMcpServer(o =>
{
    o.ServerInstructions = """
        ServerPilot SSH & Windows Agent Management MCP Gateway.
        1. Call list_servers first to discover configured servers (IDs, names, tags, transport: "ssh"|"agent", osType: "linux"|"windows"; credentials are never returned).
        2. Prefer read-only inspection tools before execute_command whenever possible:
           - server_snapshot: OS, kernel, uptime, CPU, memory, swap, multi-mount disks, live network speed, ports, Docker and service summary (works on both Linux SSH and Windows Agent).
           - tail_log: read trailing lines of remote UTF-8/GBK text log files (respects allowedRemotePaths).
           - docker_status / docker_logs: structured Docker container state and container logs (Linux).
           - service_status / service_logs: structured systemd units & journalctl logs on Linux, or Windows Services & Event Logs on Windows Agent.
           - list_ports / list_processes / get_event_logs / list_tasks: native Windows Agent structured inspection (TCP/UDP port-to-PID map, processes, Event Viewer logs, Scheduled Tasks).
           - list_directory / read_file: browse and read remote files (on Windows Agent, pass empty remotePath "" to list drives, or "C:\\..." paths; read_file returns sha256 when whole file is read).
        3. For Windows Agent command execution, execute_command / batch_execute accept shell="cmd" (default) or shell="powershell" (supports multi-line PowerShell scripts without the 8191-char cmd limit) and optional workingDirectory.
        4. For Windows process/service/task control, prefer structured tools: control_service (also works on Linux systemd), start_process, kill_process, control_task.
        5. For text edits, prefer patch_file over write_file and pass expectedSha256 from read_file to guard against concurrent edits.
        6. For long-running Linux tasks (>60s, builds, backups), use start_job + job_status + job_kill instead of blocking execute_command.
        7. list_staged_files, upload_file, and download_file use the ServerPilot host's staging directory, NOT the AI client's local disk. To pull a staged file directly to the AI client's local computer (or share a temporary URL), call create_staged_download_link and fetch the returned short-lived downloadUrl (e.g. via curl).
        8. Command Guard protects destructive operations on both Linux and Windows: catastrophic L1 commands are always blocked; high-risk L2 commands via MCP are blocked by default and require human confirmation in the Web UI (do not retry blocked commands repeatedly).
        9. Anti-Bypass Policy: Creating/exfiltrating SSH keys or Windows Agent credentials (agent.json/agent-cert.pfx), modifying authorized_keys/sshd_config, creating admin accounts, dumping SAM/LSASS, or opening reverse tunnels/portproxy to bypass ServerPilot is unconditionally hard-blocked.
        """;
}).WithHttpTransport(o => o.SessionMode = HttpServerSessionMode.Stateless).WithTools<SshTools>(mcpJsonOptions);

var app = builder.Build();
app.Services.GetRequiredService<ServerStore>().Initialize();
var startupTierVault = app.Services.GetRequiredService<TierVaultManager>();
var startupStore = app.Services.GetRequiredService<ServerStore>();
var startupTermMgr = app.Services.GetRequiredService<TerminalSessionManager>();
startupTierVault.TierSealed += tier =>
{
    try { startupTermMgr.CloseSessionsForServers(startupStore.ListServerIdsByTier(tier)); } catch { }
};
var startupPasswords = app.Services.GetRequiredService<AdminPasswordStore>();
if (vaultKeyManager.IsSealed)
    app.Logger.LogInformation("保险库处于密封锁定状态 (vault_sealed)：主加密密钥尚未加载进内存，请登录 Web 面板使用 Vault 主口令或恢复密钥解锁。");
else if (options.AutoGeneratedKey)
    app.Logger.LogInformation("未配置 SERVERPILOT_ENCRYPTION_KEY，已自动生成加密密钥并保存至数据目录。建议启用 Vault 主口令密封或独立密钥文件分离存储。");
if (!startupPasswords.IsConfigured)
    app.Logger.LogInformation("尚未设置管理员密码，请在浏览器打开管理后台完成首次密码设置。");

app.UseForwardedHeaders();
app.UseWebSockets(new WebSocketOptions { KeepAliveInterval = TimeSpan.FromSeconds(20) });
app.Use(async (ctx, next) =>
{
    ctx.Response.Headers.XContentTypeOptions = "nosniff";
    ctx.Response.Headers.XFrameOptions = "DENY";
    ctx.Response.Headers["Referrer-Policy"] = "no-referrer";
    ctx.Response.Headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()";
    ctx.Response.Headers.ContentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
    ctx.Response.Headers.CacheControl = "no-store";
    if (ctx.Request.IsHttps)
        ctx.Response.Headers["Strict-Transport-Security"] = "max-age=31536000";
    if (!options.AllowedHosts.Contains("*", StringComparer.Ordinal) &&
        !options.AllowedHosts.Contains(ctx.Request.Host.Host, StringComparer.OrdinalIgnoreCase))
    { ctx.Response.StatusCode = 400; await ctx.Response.WriteAsync("Invalid Host header."); return; }
    if (ctx.Request.Headers.TryGetValue("Origin", out var origin) &&
        !string.Equals(origin.ToString(), $"{ctx.Request.Scheme}://{ctx.Request.Host}", StringComparison.OrdinalIgnoreCase))
    { ctx.Response.StatusCode = 403; return; }
    if (ctx.Request.Path.StartsWithSegments("/mcp"))
    {
        var ip = ClientIp(ctx);
        var ua = ctx.Request.Headers.UserAgent.ToString();
        var auth = ctx.Request.Headers.Authorization.ToString();
        var store = ctx.RequestServices.GetRequiredService<ServerStore>();
        var security = ctx.RequestServices.GetRequiredService<PanelSecurityService>();
        var notifications = ctx.RequestServices.GetRequiredService<NotificationService>();

        var locked = security.CheckLocked(ip, "mcp");
        if (locked.IsLocked)
        {
            ctx.Response.StatusCode = 429;
            ctx.Response.Headers["Retry-After"] = locked.RetryAfterSeconds.ToString();
            await ctx.Response.WriteAsync(locked.Reason);
            return;
        }
        if (vaultKeyManager.IsSealed)
        {
            ctx.Response.StatusCode = 503;
            ctx.Response.Headers["Retry-After"] = "30";
            ctx.Response.ContentType = "application/json; charset=utf-8";
            await ctx.Response.WriteAsync(JsonSerializer.Serialize(
                new ErrorResponse("ServerPilot 保险库当前处于锁定（Sealed）状态，MCP 服务已暂停响应；请管理员登录 Web 面板解锁后重试。", VaultSealed: true),
                ApiJsonContext.Default.ErrorResponse));
            return;
        }

        void HandleMcpAuthFail(string reasonLabel)
        {
            var outcome = security.RecordFailure(ip, "mcp", ua);
            if (outcome.JustLocked)
            {
                store.Audit("mcp:security", "-", "auth.ip_blocked", "blocked", $"MCP 连续鉴权失败 {outcome.FailCount} 次（{reasonLabel}），已封禁 IP {ip} {outcome.LockSeconds / 60} 分钟 · UA: {ua}", clientIp: ip, alwaysRecordDetail: true);
                notifications.Fire("security", "🚨 安全告警：MCP 暴力试探已自动封禁 IP",
                    $"来源 IP：{ip}\n失败次数：10 分钟内 {outcome.FailCount} 次\n封禁时长：{outcome.LockSeconds / 60} 分钟{(outcome.Escalated ? "（重复触发已升级封禁）" : "")}\n原因：{reasonLabel}\nUA：{(string.IsNullOrEmpty(ua) ? "-" : ua)}", highPriority: true);
            }
            else if (outcome.JustWarned)
            {
                store.Audit("mcp:security", "-", "auth.brute_warn", "blocked", $"MCP 连续鉴权失败 {outcome.FailCount} 次（{reasonLabel}）· UA: {ua}", clientIp: ip, alwaysRecordDetail: true);
                notifications.Fire("security", "⚠️ 安全告警：MCP 接口连续鉴权失败",
                    $"来源 IP：{ip}\n失败次数：10 分钟内 {outcome.FailCount} 次（达 {PanelSecurityService.LockThreshold} 次将自动封禁 IP）\n原因：{reasonLabel}\nUA：{(string.IsNullOrEmpty(ua) ? "-" : ua)}", highPriority: true);
            }
        }

        if (!auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            store.RecordMcpAccess("auth_failed", "", "未提供 Bearer 令牌", "", ip, ua, $"401:missing_bearer ({ctx.Request.Method})", null, null, null);
            HandleMcpAuthFail("缺少 Bearer 令牌");
            ctx.Response.StatusCode = 401; ctx.Response.Headers.WWWAuthenticate = "Bearer"; return;
        }
        var rawToken = auth[7..].Trim();
        var passwords = ctx.RequestServices.GetRequiredService<AdminPasswordStore>();
        McpAuthContext? mcpAuth = null;
        string authKind = "auth_failed", tokenId = "", tokenName = "", tokenPrefix = "";
        if (rawToken.StartsWith("sp_", StringComparison.Ordinal))
        {
            var insp = store.InspectMcpToken(rawToken);
            if (insp.ValidToken is not null)
            {
                mcpAuth = McpAuthContext.FromToken(insp.ValidToken);
                authKind = "token";
                tokenId = insp.ValidToken.Id;
                tokenName = insp.ValidToken.Name;
                tokenPrefix = insp.ValidToken.Prefix;
            }
            else
            {
                store.RecordMcpAccess("auth_failed", insp.TokenId ?? "", insp.TokenName ?? "未知独立令牌", insp.TokenPrefix ?? "", ip, ua, $"401:{insp.FailureReason}", null, null, null);
                HandleMcpAuthFail($"无效独立令牌 ({insp.FailureReason})");
                ctx.Response.StatusCode = 401; ctx.Response.Headers.WWWAuthenticate = "Bearer"; return;
            }
        }
        else if (store.GetAllowAdminPasswordForMcp() && passwords.Verify(rawToken))
        {
            mcpAuth = McpAuthContext.Admin;
            authKind = "admin_password";
            tokenId = "admin";
            tokenName = "管理员密码 (共用)";
            tokenPrefix = "admin";
        }
        else
        {
            store.RecordMcpAccess("auth_failed", "", "无效令牌或管理员密码", "", ip, ua, "401:invalid_credentials", null, null, null);
            HandleMcpAuthFail("无效令牌或管理员密码");
            ctx.Response.StatusCode = 401; ctx.Response.Headers.WWWAuthenticate = "Bearer"; return;
        }

        security.RecordAuthSuccess(ip, "mcp");

        var (rpcMethod, initName, initVersion, toolName) = await TryInspectMcpEnvelopeAsync(ctx.Request, ctx.RequestAborted);
        if (string.IsNullOrEmpty(rpcMethod)) rpcMethod = ctx.Request.Method;
        var clientLabel = store.RecordMcpAccess(authKind, tokenId, tokenName, tokenPrefix, ip, ua, rpcMethod, initName, initVersion, toolName);

        McpAuthContext.Current.Value = mcpAuth;
        RequestAuditContext.Current.Value = new AuditAmbient(ip, clientLabel, $"{ctx.Request.Scheme}://{ctx.Request.Host}");
        try { await next(); }
        finally
        {
            McpAuthContext.Current.Value = null;
            RequestAuditContext.Current.Value = null;
        }
        return;
    }
    else if (ctx.Request.Path.StartsWithSegments("/api") && !HttpMethods.IsGet(ctx.Request.Method)
        && !ctx.Request.Path.Equals("/api/auth/offline/submit", StringComparison.OrdinalIgnoreCase))
    {
        if (ctx.Request.Headers["X-ServerPilot"].ToString() != "1") { ctx.Response.StatusCode = 403; return; }
    }
    RequestAuditContext.Current.Value = new AuditAmbient(ClientIp(ctx), BaseUrl: $"{ctx.Request.Scheme}://{ctx.Request.Host}");
    try { await next(); }
    finally { RequestAuditContext.Current.Value = null; }
});
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();
app.Use(async (ctx, next) =>
{
    if (vaultKeyManager.IsSealed && ctx.Request.Path.StartsWithSegments("/api"))
    {
        var allowWhenSealed = ctx.Request.Path.Equals("/api/session", StringComparison.OrdinalIgnoreCase)
            || ctx.Request.Path.Equals("/api/version", StringComparison.OrdinalIgnoreCase)
            || ctx.Request.Path.Equals("/api/login", StringComparison.OrdinalIgnoreCase)
            || ctx.Request.Path.Equals("/api/login/mfa", StringComparison.OrdinalIgnoreCase)
            || ctx.Request.Path.StartsWithSegments("/api/mfa/webauthn/login", StringComparison.OrdinalIgnoreCase)
            || ctx.Request.Path.StartsWithSegments("/api/push-approve", StringComparison.OrdinalIgnoreCase)
            || ctx.Request.Path.StartsWithSegments("/api/auth/oidc", StringComparison.OrdinalIgnoreCase)
            || ctx.Request.Path.StartsWithSegments("/api/auth/offline", StringComparison.OrdinalIgnoreCase)
            || ctx.Request.Path.Equals("/api/logout", StringComparison.OrdinalIgnoreCase)
            || ctx.Request.Path.Equals("/api/setup", StringComparison.OrdinalIgnoreCase)
            || ctx.Request.Path.Equals("/api/vault/status", StringComparison.OrdinalIgnoreCase)
            || ctx.Request.Path.Equals("/api/vault/unseal", StringComparison.OrdinalIgnoreCase)
            || ctx.Request.Path.StartsWithSegments("/api/vault/zerogate-kms/unseal", StringComparison.OrdinalIgnoreCase)
            || ctx.Request.Path.Equals("/api/vault/zerogate-kms/status", StringComparison.OrdinalIgnoreCase)
            || ctx.Request.Path.Equals("/api/security/status", StringComparison.OrdinalIgnoreCase)
            || ctx.Request.Path.Equals("/api/security/unblock-ip", StringComparison.OrdinalIgnoreCase);
        if (!allowWhenSealed && ctx.User.Identity?.IsAuthenticated == true)
        {
            ctx.Response.StatusCode = 423;
            ctx.Response.ContentType = "application/json; charset=utf-8";
            await ctx.Response.WriteAsync(JsonSerializer.Serialize(
                new ErrorResponse("保险库当前处于锁定（Sealed）状态，请先使用 Vault 主口令或离线恢复密钥解锁。", VaultSealed: true),
                ApiJsonContext.Default.ErrorResponse));
            return;
        }
    }
    await next();
});
app.UseDefaultFiles();
app.UseStaticFiles();

app.MapPost("/api/setup", async Task<IResult> (PasswordSetupInput input, AdminPasswordStore passwords, ServerStore store, AutoBackupService autoBackup, HttpContext ctx) =>
{
    var ip = ClientIp(ctx);
    var error = ValidatePassword(input.NewPassword, input.ConfirmPassword);
    if (error is not null) return TypedResults.BadRequest(new ErrorResponse(error));
    string? version;
    try { version = passwords.Initialize(input.NewPassword!); }
    catch (IOException) { return ServerError("密码保存失败，请检查数据目录权限。"); }
    catch (UnauthorizedAccessException) { return ServerError("密码保存失败，请检查数据目录权限。"); }
    if (version is null)
    {
        store.Audit("web", "-", "auth.setup", "blocked", "尝试重复初始化管理员密码（已拒绝）", clientIp: ip, alwaysRecordDetail: true);
        return TypedResults.BadRequest(new ErrorResponse("管理员密码已设置，请直接登录。"));
    }
    try { autoBackup.EnsureArmedWithLoginPassword(input.NewPassword!, version); } catch { }
    var epoch = store.GetSessionEpoch();
    store.RecordKnownLoginIp(ip);
    var identity = new ClaimsIdentity([new Claim(ClaimTypes.Name, "admin"), new Claim("password-version", version), new Claim("session-epoch", epoch)], CookieAuthenticationDefaults.AuthenticationScheme);
    await ctx.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, new ClaimsPrincipal(identity));
    store.Audit("web", "-", "auth.setup", "success", "首次设置管理员密码", clientIp: ip, alwaysRecordDetail: true);
    return TypedResults.Ok(new OkResponse(true));
}).RequireRateLimiting("login");

app.MapPost("/api/login", async Task<IResult> (LoginInput input, AdminPasswordStore passwords, ServerStore store, MfaSecurityService mfa, PushApprovalService pushApprove, AutoBackupService autoBackup, NotificationService notifications, PanelSecurityService security, HttpContext ctx) =>
{
    if (!passwords.IsConfigured) return TypedResults.BadRequest(new ErrorResponse("尚未设置管理员密码，请先完成首次设置。"));
    var ip = ClientIp(ctx);
    var ua = ctx.Request.Headers.UserAgent.ToString();
    var locked = security.CheckLocked(ip);
    if (locked.IsLocked)
    {
        ctx.Response.Headers["Retry-After"] = locked.RetryAfterSeconds.ToString();
        return TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse(locked.Reason), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: 429);
    }

    var version = passwords.Authenticate(input.Password ?? "");
    if (version is null)
    {
        var fail = security.RecordFailure(ip, "web-login", ua);
        store.Audit("web", "-", "auth.login", "failed", $"管理员密码错误（10 分钟内第 {fail.FailCount} 次）· UA: {ua}", clientIp: ip, alwaysRecordDetail: true);
        if (fail.JustLocked)
        {
            store.Audit("web", "-", "auth.ip_blocked", "blocked", $"连续输错管理员密码 {fail.FailCount} 次，已自动封禁 IP {ip} {fail.LockSeconds / 60} 分钟", clientIp: ip, alwaysRecordDetail: true);
            notifications.Fire("security", "🚨 安全告警：有人连续输错密码，已自动封禁 IP",
                $"来源 IP：{ip}\n错误次数：10 分钟内连续 {fail.FailCount} 次\n处置动作：已自动封禁该 IP {fail.LockSeconds / 60} 分钟{(fail.Escalated ? "（重复触发已升级封禁）" : "")}\n浏览器/UA：{(string.IsNullOrEmpty(ua) ? "-" : ua)}\n时间：{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss}", highPriority: true);
            ctx.Response.Headers["Retry-After"] = fail.LockSeconds.ToString();
            return TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse($"连续密码错误过多，来源 IP ({ip}) 已被临时封禁 {fail.LockSeconds / 60} 分钟。"), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: 429);
        }
        if (fail.JustWarned)
        {
            store.Audit("web", "-", "auth.brute_warn", "blocked", $"连续输错管理员密码 {fail.FailCount} 次（接近封禁阈值）", clientIp: ip, alwaysRecordDetail: true);
            notifications.Fire("security", "⚠️ 安全告警：有人连续输入错误密码",
                $"来源 IP：{ip}\n错误次数：10 分钟内已连续错误 {fail.FailCount} 次（达 {PanelSecurityService.LockThreshold} 次将自动封禁 IP）\n浏览器/UA：{(string.IsNullOrEmpty(ua) ? "-" : ua)}\n时间：{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss}", highPriority: true);
        }
        return TypedResults.Unauthorized();
    }

    try { autoBackup.EnsureArmedWithLoginPassword(input.Password ?? "", version); } catch { }

    if (mfa.IsEnabled)
    {
        var trustedDays = store.GetTrustedDeviceDays();
        var trustedCookie = ctx.Request.Cookies[MfaSecurityService.TrustedDeviceCookieName];
        if (trustedDays > 0
            && store.IsKnownLoginIp(ip)
            && mfa.VerifyTrustedDeviceToken(trustedCookie, store.GetSessionEpoch(), ua))
        {
            await CompleteWebLoginAsync(ctx, store, security, notifications, version, ip, ua, "密码 + 信任设备免 MFA");
            return TypedResults.Ok(new LoginResponse(true, TrustedDeviceUsed: true));
        }

        var mfaToken = mfa.CreatePendingLogin(ip, version);
        var pushCap = pushApprove.GetCapability();
        return TypedResults.Ok(new LoginResponse(
            false,
            MfaRequired: true,
            MfaToken: mfaToken,
            TotpEnabled: mfa.IsTotpEnabled,
            PasskeyEnabled: mfa.PasskeyCount > 0,
            PushApproveEnabled: pushCap.Enabled,
            PushApproveChannels: pushCap.ActiveChannels));
    }

    await CompleteWebLoginAsync(ctx, store, security, notifications, version, ip, ua, "密码");
    return TypedResults.Ok(new LoginResponse(true));
}).RequireRateLimiting("login");

app.MapPost("/api/login/mfa", async Task<IResult> (MfaLoginVerifyInput input, MfaSecurityService mfa, ServerStore store, NotificationService notifications, PanelSecurityService security, HttpContext ctx) =>
{
    var ip = ClientIp(ctx);
    var ua = ctx.Request.Headers.UserAgent.ToString();
    var locked = security.CheckLocked(ip);
    if (locked.IsLocked)
    {
        ctx.Response.Headers["Retry-After"] = locked.RetryAfterSeconds.ToString();
        return TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse(locked.Reason), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: 429);
    }
    var version = mfa.PeekPendingLogin(input.MfaToken, ip);
    if (version is null)
        return TypedResults.BadRequest(new ErrorResponse("MFA 登录会话已过期，请返回重新输入管理员密码。"));
    var mfaRes = mfa.VerifyTotpOrRecoveryCodeDetailed(input.Code);
    if (!mfaRes.Succeeded)
    {
        if (mfaRes.Status == MfaVerifyStatus.Replay)
        {
            store.Audit("web", "-", "auth.mfa", "failed", $"MFA 动态码重放（同一 30 秒窗口已使用，不计入封禁）· UA: {ua}", clientIp: ip, alwaysRecordDetail: true);
            return TypedResults.BadRequest(new ErrorResponse("该动态码已在当前 30 秒窗口使用过，请等待下一组 6 位动态码后再试。"));
        }
        var (reasonLabel, userMsg) = FormatMfaFailure(mfaRes);
        var fail = security.RecordFailure(ip, "web-mfa", ua);
        store.Audit("web", "-", "auth.mfa", "failed", $"MFA 验证失败：{reasonLabel}（10 分钟内第 {fail.FailCount} 次）· UA: {ua}", clientIp: ip, alwaysRecordDetail: true);
        if (fail.JustLocked)
        {
            store.Audit("web", "-", "auth.ip_blocked", "blocked", $"MFA 连续验证失败 {fail.FailCount} 次，已封禁 Web 登录 IP {ip} {fail.LockSeconds / 60} 分钟", clientIp: ip, alwaysRecordDetail: true);
            notifications.Fire("security", "🚨 安全告警：MFA 连续验证失败已封禁 IP", $"来源 IP：{ip}\n失败次数：{fail.FailCount}\n封禁时长：{fail.LockSeconds / 60} 分钟{(fail.Escalated ? "（重复触发已升级封禁）" : "")}\n原因：{reasonLabel}", highPriority: true);
            ctx.Response.Headers["Retry-After"] = fail.LockSeconds.ToString();
            return TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse($"连续验证失败过多，来源 IP ({ip}) 在Web 面板已被临时封禁 {fail.LockSeconds / 60} 分钟。"), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: 429);
        }
        if (fail.JustWarned)
        {
            store.Audit("web", "-", "auth.brute_warn", "blocked", $"MFA 连续验证失败 {fail.FailCount} 次（接近封禁阈值 · {reasonLabel}）", clientIp: ip, alwaysRecordDetail: true);
            notifications.Fire("security", "⚠️ 安全告警：MFA 连续验证失败", $"来源 IP：{ip}\n失败次数：10 分钟内 {fail.FailCount} 次（达 {PanelSecurityService.LockThreshold} 次将自动封禁 IP）\n原因：{reasonLabel}", highPriority: true);
        }
        return TypedResults.BadRequest(new ErrorResponse(userMsg));
    }
    version = mfa.ConsumePendingLogin(input.MfaToken, ip);
    if (version is null)
        return TypedResults.BadRequest(new ErrorResponse("MFA 登录会话已过期，请返回重新输入管理员密码。"));
    var mfaMethod = mfaRes.Status == MfaVerifyStatus.SuccessRecoveryCode
        ? $"密码 + 应急恢复码（剩余 {mfaRes.RemainingRecoveryCodes} 个）"
        : "密码 + TOTP 动态码";
    await CompleteWebLoginAsync(ctx, store, security, notifications, version, ip, ua, mfaMethod);
    if (input.TrustDevice) SetTrustedDeviceCookie(ctx, mfa, store, ua);
    return TypedResults.Ok(new LoginResponse(true));
}).RequireRateLimiting("login");

// --- Push Approve (Telegram Bot Inline Buttons & Gotify Clickable Link) ---
app.MapPost("/api/push-approve/login/start", async Task<IResult> (PushApproveStartInput input, MfaSecurityService mfa, PushApprovalService pushApprove, PanelSecurityService security, HttpContext ctx, CancellationToken ct) =>
{
    var ip = ClientIp(ctx);
    var locked = security.CheckLocked(ip);
    if (locked.IsLocked)
    {
        ctx.Response.Headers["Retry-After"] = locked.RetryAfterSeconds.ToString();
        return TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse(locked.Reason), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: 429);
    }
    if (string.IsNullOrWhiteSpace(input.MfaToken) || mfa.PeekPendingLogin(input.MfaToken, ip) is null)
        return TypedResults.BadRequest(new ErrorResponse("MFA 登录会话已过期，请返回重新输入管理员密码。"));
    return await SafeAsync(async () =>
    {
        var ua = ctx.Request.Headers.UserAgent.ToString();
        var baseUrl = $"{ctx.Request.Scheme}://{ctx.Request.Host}";
        var detail = $"来源 IP：{ip}\n浏览器：{(string.IsNullOrEmpty(ua) ? "-" : (ua.Length > 100 ? ua[..100] + "…" : ua))}\n时间：{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss}";
        var res = await pushApprove.StartApprovalAsync("login", "登录 ServerPilot 管理后台", detail, ip, baseUrl, boundMfaToken: input.MfaToken, channelOverride: input.Channel, ct: ct);
        return TypedResults.Ok(res);
    });
}).RequireRateLimiting("login");

app.MapGet("/api/push-approve/login/{id}/status", IResult (string id, string? mfaToken, PushApprovalService pushApprove, HttpContext ctx) => Safe(() =>
    TypedResults.Ok(pushApprove.GetStatusForRequester(id, ClientIp(ctx), mfaToken))));

app.MapPost("/api/push-approve/login/complete", async Task<IResult> (PushApproveCompleteLoginInput input, MfaSecurityService mfa, PushApprovalService pushApprove, ServerStore store, NotificationService notifications, PanelSecurityService security, HttpContext ctx) =>
{
    var ip = ClientIp(ctx);
    var ua = ctx.Request.Headers.UserAgent.ToString();
    if (string.IsNullOrWhiteSpace(input.MfaToken) || string.IsNullOrWhiteSpace(input.TicketId))
        return TypedResults.BadRequest(new ErrorResponse("参数无效。"));
    if (!pushApprove.TryConsumeApprovedLogin(input.TicketId, ip, input.MfaToken, out var decidedBy))
        return TypedResults.BadRequest(new ErrorResponse("审批尚未通过或已失效。"));
    var version = mfa.ConsumePendingLogin(input.MfaToken, ip);
    if (version is null)
        return TypedResults.BadRequest(new ErrorResponse("MFA 登录会话已过期，请返回重新输入管理员密码。"));
    await CompleteWebLoginAsync(ctx, store, security, notifications, version, ip, ua, $"密码 + {decidedBy}");
    if (input.TrustDevice) SetTrustedDeviceCookie(ctx, mfa, store, ua);
    return TypedResults.Ok(new LoginResponse(true));
}).RequireRateLimiting("login");

app.MapGet("/approve/{id}", (string id, string? t, PushApprovalService pushApprove) =>
{
    var ticket = pushApprove.PeekForConfirmPage(id, t ?? "");
    return TypedResults.Content(PushApprovalService.RenderConfirmPageHtml(id, t ?? "", ticket), "text/html; charset=utf-8");
});

app.MapPost("/approve/{id}", async (string id, PushApprovalService pushApprove, HttpContext ctx) =>
{
    var form = await ctx.Request.ReadFormAsync(ctx.RequestAborted);
    var token = form["t"].ToString();
    var decision = form["decision"].ToString();
    var approve = string.Equals(decision, "approve", StringComparison.OrdinalIgnoreCase);
    var (ok, _, msg) = pushApprove.DecideByToken(id, token, approve, "Gotify 一键确认");
    var ticket = pushApprove.PeekForConfirmPage(id, token);
    var banner = $"<div class=\"banner {(ok && approve ? "ok" : "err")}\">{System.Net.WebUtility.HtmlEncode(msg)}</div>";
    return TypedResults.Content(PushApprovalService.RenderConfirmPageHtml(id, token, ticket, banner), "text/html; charset=utf-8");
}).RequireRateLimiting("login").DisableAntiforgery();

app.MapPost("/api/push-approve/{id}/decide", IResult (string id, PushApproveDecideInput input, PushApprovalService pushApprove) =>
{
    var (ok, status, msg) = pushApprove.DecideByToken(id, input.Token ?? "", input.Approve, "推送链接一键确认");
    return ok
        ? TypedResults.Ok(new PushApproveDecideResult(true, status, msg))
        : TypedResults.BadRequest(new PushApproveDecideResult(false, status, msg));
}).RequireRateLimiting("login");

app.MapPost("/api/mfa/webauthn/login/options", IResult (WebAuthnLoginOptionsInput input, MfaSecurityService mfa, HttpContext ctx) => Safe(() =>
{
    if (string.IsNullOrWhiteSpace(input.MfaToken) || mfa.PeekPendingLogin(input.MfaToken, ClientIp(ctx)) is null)
        throw new UnauthorizedAccessException("MFA 登录会话已过期或无效，请返回重新输入管理员密码。");
    var rpId = ctx.Request.Host.Host;
    return TypedResults.Ok(mfa.BeginPasskeyAssertion(rpId));
})).RequireRateLimiting("login");

app.MapPost("/api/mfa/webauthn/login/verify", async Task<IResult> (WebAuthnAssertFinishInput input, MfaSecurityService mfa, ServerStore store, NotificationService notifications, PanelSecurityService security, HttpContext ctx) =>
{
    var ip = ClientIp(ctx);
    var ua = ctx.Request.Headers.UserAgent.ToString();
    var locked = security.CheckLocked(ip);
    if (locked.IsLocked)
    {
        ctx.Response.Headers["Retry-After"] = locked.RetryAfterSeconds.ToString();
        return TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse(locked.Reason), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: 429);
    }
    var version = mfa.PeekPendingLogin(input.MfaToken, ip);
    if (version is null)
        return TypedResults.BadRequest(new ErrorResponse("MFA 登录会话已过期，请返回重新输入管理员密码。"));
    try
    {
        var origin = $"{ctx.Request.Scheme}://{ctx.Request.Host}";
        var rpId = ctx.Request.Host.Host;
        mfa.FinishPasskeyAssertion(input.ChallengeId ?? "", input.CredentialId ?? "", input.ClientDataJson ?? "", input.AuthenticatorData ?? "", input.Signature ?? "", origin, rpId);
    }
    catch (Exception ex)
    {
        security.RecordFailure(ip, "web-passkey", ua);
        store.Audit("web", "-", "auth.passkey", "failed", $"Passkey 验证失败：{Errors.Public(ex)} · UA: {ua}", clientIp: ip, alwaysRecordDetail: true);
        return TypedResults.BadRequest(new ErrorResponse(Errors.Public(ex)));
    }
    version = mfa.ConsumePendingLogin(input.MfaToken, ip);
    if (version is null)
        return TypedResults.BadRequest(new ErrorResponse("MFA 登录会话已过期，请返回重新输入管理员密码。"));
    await CompleteWebLoginAsync(ctx, store, security, notifications, version, ip, ua, "密码 + Passkey 指纹确认");
    if (input.TrustDevice) SetTrustedDeviceCookie(ctx, mfa, store, ua);
    return TypedResults.Ok(new LoginResponse(true));
}).RequireRateLimiting("login");

app.MapGet("/api/auth/oidc/login", async Task<IResult> (AdminPasswordStore passwords, ExternalAuthService externalAuth, PanelSecurityService security, HttpContext ctx, CancellationToken ct) =>
{
    var ip = ClientIp(ctx);
    var locked = security.CheckLocked(ip);
    if (locked.IsLocked)
        return TypedResults.Redirect("/?oidc_error=" + Uri.EscapeDataString(locked.Reason));
    if (!passwords.IsConfigured)
        return TypedResults.Redirect("/?oidc_error=" + Uri.EscapeDataString("请先完成首次管理员密码设置后再使用外置认证登录。"));
    try
    {
        var callbackUrl = $"{ctx.Request.Scheme}://{ctx.Request.Host}/api/auth/oidc/callback";
        var authUrl = await externalAuth.BeginOidcLoginAsync(ip, callbackUrl, ct);
        return TypedResults.Redirect(authUrl);
    }
    catch (Exception ex) when (ex is UnauthorizedAccessException or InvalidOperationException or ArgumentException)
    {
        return TypedResults.Redirect("/?oidc_error=" + Uri.EscapeDataString(ex.Message));
    }
    catch (Exception ex)
    {
        return TypedResults.Redirect("/?oidc_error=" + Uri.EscapeDataString(Errors.Public(ex)));
    }
}).RequireRateLimiting("login");

app.MapGet("/api/auth/oidc/callback", async Task<IResult> (string? code, string? state, string? error, string? error_description, AdminPasswordStore passwords, ExternalAuthService externalAuth, ServerStore store, NotificationService notifications, PanelSecurityService security, HttpContext ctx, CancellationToken ct) =>
{
    var ip = ClientIp(ctx);
    var ua = ctx.Request.Headers.UserAgent.ToString();
    var locked = security.CheckLocked(ip);
    if (locked.IsLocked)
        return TypedResults.Redirect("/?oidc_error=" + Uri.EscapeDataString(locked.Reason));
    if (!string.IsNullOrWhiteSpace(error))
    {
        var detail = string.IsNullOrWhiteSpace(error_description) ? error : $"{error}: {error_description}";
        store.Audit("web", "-", "auth.oidc", "failed", $"外置零信任中心拒绝登录：{detail}", clientIp: ip, alwaysRecordDetail: true);
        return TypedResults.Redirect("/?oidc_error=" + Uri.EscapeDataString($"外置认证未通过：{detail}"));
    }
    var version = passwords.Version;
    if (string.IsNullOrEmpty(version))
        return TypedResults.Redirect("/?oidc_error=" + Uri.EscapeDataString("请先完成首次管理员密码设置。"));
    try
    {
        var user = await externalAuth.CompleteOidcCallbackAsync(code ?? "", state ?? "", ip, ct);
        var cfg = externalAuth.GetConfigSafe();
        var providerName = string.IsNullOrWhiteSpace(cfg.DisplayName) ? "外置零信任中心" : cfg.DisplayName;
        await CompleteWebLoginAsync(ctx, store, security, notifications, version, ip, ua, $"{providerName} OIDC ({user.Username})");
        return TypedResults.Redirect("/");
    }
    catch (Exception ex)
    {
        var msg = ex is UnauthorizedAccessException or InvalidOperationException or ArgumentException ? ex.Message : Errors.Public(ex);
        store.Audit("web", "-", "auth.oidc", "failed", $"外置 OIDC 回调校验失败：{msg} · UA: {ua}", clientIp: ip, alwaysRecordDetail: true);
        return TypedResults.Redirect("/?oidc_error=" + Uri.EscapeDataString(msg));
    }
}).RequireRateLimiting("login");

app.MapPost("/api/auth/offline/challenge", async Task<IResult> (ZeroGateOfflineEmergencyService offline, HttpContext ctx, CancellationToken ct) =>
{
    var (code, body) = await offline.CreateChallengeAsync(ctx, ct);
    return TypedResults.Json(body, ApiJsonContext.Default.OfflineEmergencyChallengeResult, statusCode: code);
}).RequireRateLimiting("login");

app.MapPost("/api/auth/offline/submit", (OfflineEmergencyProofInput proof, ZeroGateOfflineEmergencyService offline, HttpContext ctx) =>
{
    var (ok, msg, _, _, kmsUnsealed) = offline.VerifyProof(proof, ClientIp(ctx), consumeImmediately: false);
    return TypedResults.Json(
        new OfflineEmergencySubmitResult(ok, kmsUnsealed, ok ? msg : "", ok ? null : msg),
        ApiJsonContext.Default.OfflineEmergencySubmitResult,
        statusCode: ok ? 200 : 403);
}).RequireRateLimiting("login");

app.MapGet("/api/auth/offline/status", async Task<IResult> (string challengeId, ZeroGateOfflineEmergencyService offline, AdminPasswordStore passwords, ServerStore store, PanelSecurityService security, NotificationService notifications, HttpContext ctx) =>
{
    var (status, username, devName, kmsUnsealed, rem) = offline.PollAndConsume(challengeId);
    if (status == "approved" && !string.IsNullOrWhiteSpace(username))
    {
        var version = passwords.Version;
        if (!string.IsNullOrEmpty(version))
            await CompleteWebLoginAsync(ctx, store, security, notifications, version, ClientIp(ctx), ctx.Request.Headers.UserAgent.ToString(), $"ZeroGate 手机离线应急 ({devName})", TimeSpan.FromMinutes(ZeroGateOfflineEmergencyService.OfflineEmergencySessionMinutes));
        return TypedResults.Ok(new OfflineEmergencyStatusResult("approved", kmsUnsealed, devName, 0, ZeroGateOfflineEmergencyService.OfflineEmergencySessionMinutes, kmsUnsealed ? "离线应急登录并解封 KMS 成功" : "离线应急登录成功"));
    }
    return TypedResults.Ok(new OfflineEmergencyStatusResult(status, false, null, rem, 0));
});

app.MapPost("/api/auth/offline/verify", async Task<IResult> (OfflineEmergencyVerifyInput input, ZeroGateOfflineEmergencyService offline, AdminPasswordStore passwords, ServerStore store, PanelSecurityService security, NotificationService notifications, HttpContext ctx) =>
{
    var (ok, msg, username, devName, kmsUnsealed) = offline.VerifyPasteToken(input.Token, ClientIp(ctx));
    if (!ok || string.IsNullOrWhiteSpace(username))
        return TypedResults.Json(new OfflineEmergencyStatusResult("rejected", false, null, 0, 0, msg), ApiJsonContext.Default.OfflineEmergencyStatusResult, statusCode: 403);
    var version = passwords.Version;
    if (!string.IsNullOrEmpty(version))
        await CompleteWebLoginAsync(ctx, store, security, notifications, version, ClientIp(ctx), ctx.Request.Headers.UserAgent.ToString(), $"ZeroGate 手机离线应急 ({devName})", TimeSpan.FromMinutes(ZeroGateOfflineEmergencyService.OfflineEmergencySessionMinutes));
    return TypedResults.Ok(new OfflineEmergencyStatusResult("approved", kmsUnsealed, devName, 0, ZeroGateOfflineEmergencyService.OfflineEmergencySessionMinutes, msg));
}).RequireRateLimiting("login");

app.MapGet("/api/version", () => TypedResults.Ok(new AppVersionResponse(AppBuildInfo.Version, AppBuildInfo.BuildTimeUtc)));

app.MapGet("/api/session", (AdminPasswordStore passwords, VaultKeyManager vault, MfaSecurityService mfa, PushApprovalService pushApprove, ExternalAuthService externalAuth, ZeroGateOfflineEmergencyService offline, ServerStore store, HttpContext ctx) =>
{
    var pushCap = pushApprove.GetCapability();
    var ua = ctx.Request.Headers.UserAgent.ToString();
    var trustedDays = store.GetTrustedDeviceDays();
    var deviceTrusted = trustedDays > 0 && mfa.VerifyTrustedDeviceToken(ctx.Request.Cookies[MfaSecurityService.TrustedDeviceCookieName], store.GetSessionEpoch(), ua);
    var extCfg = externalAuth.GetConfigSafe();
    var extEnabled = !vault.IsSealed && externalAuth.IsOidcLoginEnabled;
    var extApprovals = !vault.IsSealed && externalAuth.IsApprovalHubEnabled;
    var offSummary = offline.GetSummary();
    return TypedResults.Ok(new SessionResponse(
        ctx.User.Identity?.IsAuthenticated == true,
        !passwords.IsConfigured,
        vault.IsSealed,
        vault.KeyMode,
        vault.SealEnabled,
        mfa.IsEnabled,
        mfa.IsTotpEnabled,
        mfa.PasskeyCount,
        pushCap.Enabled,
        pushCap.ActiveChannels,
        deviceTrusted,
        trustedDays,
        extEnabled,
        extEnabled ? (string.IsNullOrWhiteSpace(extCfg.DisplayName) ? "ZeroGate 零信任中心" : extCfg.DisplayName) : "",
        extApprovals,
        offSummary.Ready,
        offSummary.HasKmsSlot,
        AppBuildInfo.Version,
        AppBuildInfo.BuildTimeUtc));
});
app.MapPost("/api/logout", async (HttpContext ctx) => { await ctx.SignOutAsync(); return TypedResults.Ok(); }).RequireAuthorization();

var api = app.MapGroup("/api").RequireAuthorization();

// --- Vault Key Encryption & Anti-Exfiltration Seal ---
api.MapGet("/vault/status", (ServerStore store) => Safe(() => TypedResults.Ok(store.GetVaultStatus())));
api.MapGet("/vault/zerogate-kms/status", async (ZeroGateKmsAndSshCaService zg, CancellationToken ct) =>
    await SafeAsync(async () => TypedResults.Ok(await zg.GetKmsStatusAsync(ct))));

api.MapPost("/vault/zerogate-kms/enable", async (ZeroGateKmsEnableInput input, VaultKeyManager vault, AdminPasswordStore passwords, ServerStore store, ZeroGateKmsAndSshCaService zg, NotificationService notifications, HttpContext ctx, CancellationToken ct) =>
    await SafeAsync(async () =>
    {
        var pass = input.EmergencyPassphrase ?? "";
        if (!Secrets.Equal(pass, input.ConfirmPassphrase ?? ""))
            throw new ArgumentException("两次输入的离线应急解封口令不一致。");
        if (pass.Length is < 10 or > 1024 || string.IsNullOrWhiteSpace(pass))
            throw new ArgumentException("离线应急解封口令长度应在 10–1024 个字符之间，且不能全为空白。");
        if (passwords.Verify(pass))
            throw new ArgumentException("离线应急解封口令不能与管理员登录密码相同，必须独立设置。");

        var ext = store.GetExternalAuthConfig();
        if (string.IsNullOrWhiteSpace(ext.IssuerUrl) || string.IsNullOrWhiteSpace(ext.ClientId) || string.IsNullOrWhiteSpace(ext.ClientSecret))
            throw new InvalidOperationException("请先在「ZeroGate 安全中心」保存 ZeroGate 地址、Client ID 与 Client Secret。");

        var dekB64 = vault.ExportDekBase64ForKmsWrap();
        var (kmsKeyId, wrappedDek, leaseId) = await zg.WrapDekWithZeroGateAsync(dekB64, input.RequireApproval, ct);
        var (recoveryKey, _) = vault.EnableZeroGateKmsSeal(ext.IssuerUrl, ext.ClientId, ext.ClientSecret, kmsKeyId, wrappedDek, pass, leaseId);
        LegacyEnvCleanupResult? envCleanup = null;
        if (vault.EnvKeyStillPresent)
        {
            try { envCleanup = vault.BackupAndCleanupLegacyEnvKey(pass); }
            catch { }
        }
        var cleanupAuditNote = envCleanup is { Cleaned: true } ? $"；已自动加密备份至 {envCleanup.BackupFile} 并清理旧环境变量" : "";
        store.Audit("web", "-", "vault.enable_zerogate_kms", "success",
            $"已切换为 ZeroGate 远程 KMS 托管解封（KMS KeyID={kmsKeyId}，启动审批={input.RequireApproval}，已签发离线应急恢复密钥{cleanupAuditNote}）",
            clientIp: ClientIp(ctx), alwaysRecordDetail: true);
        notifications.Fire("sensitive", "🛡️ 零信任升级：已启用 ZeroGate 远程 KMS 托管解封",
            $"ZeroGate KMS KeyID：{kmsKeyId}\n启动手机审批：{(input.RequireApproval ? "已开启" : "自动解封")}\n来源 IP：{ClientIp(ctx)}\n{(envCleanup is { Cleaned: true } ? $"旧环境变量：{envCleanup.Message}" : "提示：请妥善离线保存恢复密钥。")}", highPriority: true);
        return TypedResults.Ok(new ZeroGateKmsEnableResult(recoveryKey, kmsKeyId, leaseId, vault.EnvKeyStillPresent, store.GetVaultStatus()));
    })).RequireRateLimiting("login");

api.MapPost("/vault/cleanup-legacy-env", (VaultKeyManager vault, ServerStore store, HttpContext ctx) => Safe(() =>
{
    var res = vault.BackupAndCleanupLegacyEnvKey();
    if (res.Cleaned || !string.IsNullOrEmpty(res.BackupFile))
        store.Audit("web", "-", "vault.cleanup_legacy_env", res.Cleaned ? "success" : "partial", res.Message, clientIp: ClientIp(ctx), alwaysRecordDetail: true);
    return TypedResults.Ok(res);
})).RequireRateLimiting("login");

api.MapPost("/vault/zerogate-kms/unseal/start", async (VaultKeyManager vault, ServerStore store, SshOperations ssh, ZeroGateKmsAndSshCaService zg, NotificationService notifications, HttpContext ctx, CancellationToken ct) =>
    await SafeAsync(async () =>
    {
        var ip = ClientIp(ctx);
        var res = await zg.StartRemoteKmsUnsealAsync($"管理员从 {ip} 发起 ServerPilot 远程 KMS 解封", ct);
        if (res.Status == "unsealed")
        {
            store.RunPostUnsealMaintenance();
            ssh.ReloadSnapshotsFromStore();
            if (vault.EnvKeyStillPresent)
            {
                try
                {
                    var envRes = vault.BackupAndCleanupLegacyEnvKey();
                    if (envRes.Cleaned) store.Audit("system", "-", "vault.cleanup_legacy_env", "success", envRes.Message, clientIp: ip, alwaysRecordDetail: true);
                }
                catch { }
            }
            store.Audit("web", "-", "vault.unseal_kms", "success", "已通过 ZeroGate 远程 KMS 自动解封并载入内存 DEK", clientIp: ip, alwaysRecordDetail: true);
            notifications.Fire("sensitive", "🔓 ServerPilot 已通过 ZeroGate KMS 解封", $"来源 IP：{ip}", highPriority: true);
        }
        return TypedResults.Ok(res);
    })).RequireRateLimiting("login");

api.MapPost("/vault/zerogate-kms/unseal/complete", async (ZeroGateKmsUnsealCompleteInput input, VaultKeyManager vault, ServerStore store, SshOperations ssh, ZeroGateKmsAndSshCaService zg, NotificationService notifications, HttpContext ctx, CancellationToken ct) =>
    await SafeAsync(async () =>
    {
        var ip = ClientIp(ctx);
        var res = await zg.CompleteRemoteKmsUnsealAsync(input.TicketId ?? "", ct);
        if (res.Status == "unsealed")
        {
            store.RunPostUnsealMaintenance();
            ssh.ReloadSnapshotsFromStore();
            if (vault.EnvKeyStillPresent)
            {
                try
                {
                    var envRes = vault.BackupAndCleanupLegacyEnvKey();
                    if (envRes.Cleaned) store.Audit("system", "-", "vault.cleanup_legacy_env", "success", envRes.Message, clientIp: ip, alwaysRecordDetail: true);
                }
                catch { }
            }
            store.Audit("web", "-", "vault.unseal_kms", "success", $"ZeroGate 审批单 #{input.TicketId} 通过，已完成远程 KMS 解封", clientIp: ip, alwaysRecordDetail: true);
            notifications.Fire("sensitive", "🔓 ServerPilot 已通过 ZeroGate 审批解封", $"审批单：#{input.TicketId}\n来源 IP：{ip}", highPriority: true);
        }
        return TypedResults.Ok(res);
    })).RequireRateLimiting("login");

// --- Plan B: ZeroGate OpenSSH User CA Ephemeral Certificates ---
api.MapGet("/ssh-ca/status", async (ZeroGateKmsAndSshCaService zg, CancellationToken ct) =>
    await SafeAsync(async () => TypedResults.Ok(await zg.GetSshCaStatusAsync(ct))));

api.MapPost("/servers/{id}/enable-ssh-ca", async (string id, EnableSshCaServerInput input, MfaSecurityService mfa, SshOperations ssh, HttpContext ctx, CancellationToken ct) =>
    await SafeAsync(async () =>
    {
        var ip = ClientIp(ctx);
        mfa.EnsureStepUpIfMfaEnabled(input.StepUpToken, ip, "切换 ZeroGate SSH CA 短期证书");
        var res = await ssh.EnableZeroGateSshCaAsync(id, input.ClearOldCredentialHistory, "web", ct);
        return TypedResults.Ok(res);
    }));

api.MapPost("/servers/batch-enable-ssh-ca", async (BatchEnableSshCaInput input, MfaSecurityService mfa, ServerStore store, SshOperations ssh, HttpContext ctx, CancellationToken ct) =>
    await SafeAsync(async () =>
    {
        var ip = ClientIp(ctx);
        mfa.EnsureStepUpIfMfaEnabled(input.StepUpToken, ip, "批量切换 ZeroGate SSH CA 短期证书");
        var ids = (input.ServerIds is { Count: > 0 } ? input.ServerIds : store.List().Where(s => s.Transport == "ssh" && !s.Disabled && !s.IsCanary && !s.TierLocked && s.AuthType != "sshCert").Select(s => s.Id).ToList())
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var results = new List<EnableSshCaServerResult>();
        foreach (var sid in ids)
        {
            try
            {
                results.Add(await ssh.EnableZeroGateSshCaAsync(sid, input.ClearOldCredentialHistory, "web", ct));
            }
            catch (Exception ex)
            {
                var name = sid;
                try { name = store.Get(sid).View.Name; } catch { }
                results.Add(new EnableSshCaServerResult(false, sid, name, "", "", Errors.Public(ex)));
            }
        }
        return TypedResults.Ok(new BatchEnableSshCaResult(results.Count(r => r.Success), results.Count(r => !r.Success), results));
    }));
api.MapPost("/vault/unseal", IResult (VaultUnsealInput input, VaultKeyManager vault, ServerStore store, SshOperations ssh, NotificationService notifications, PanelSecurityService security, HttpContext ctx) =>
{
    var ip = ClientIp(ctx);
    var ua = ctx.Request.Headers.UserAgent.ToString();
    var locked = security.CheckLocked(ip);
    if (locked.IsLocked)
    {
        ctx.Response.Headers["Retry-After"] = locked.RetryAfterSeconds.ToString();
        return TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse(locked.Reason), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: 429);
    }
    try
    {
        vault.Unseal(input.Secret ?? "", input.UseRecoveryKey);
        security.RecordAuthSuccess(ip);
        store.RunPostUnsealMaintenance();
        ssh.ReloadSnapshotsFromStore();
        if (vault.EnvKeyStillPresent)
        {
            try
            {
                var envRes = vault.BackupAndCleanupLegacyEnvKey();
                if (envRes.Cleaned) store.Audit("system", "-", "vault.cleanup_legacy_env", "success", envRes.Message, clientIp: ip, alwaysRecordDetail: true);
            }
            catch { }
        }
        var method = input.UseRecoveryKey ? "离线恢复密钥" : "Vault 主口令";
        store.Audit("web", "-", "vault.unseal", "success", $"已使用{method}解封保险库并载入内存 DEK", clientIp: ip, alwaysRecordDetail: true);
        notifications.Fire("sensitive", "🔓 安全通知：ServerPilot 保险库已解封",
            $"解封方式：{method}\n来源 IP：{ip}\nUA：{(string.IsNullOrEmpty(ua) ? "-" : ua)}\n时间：{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss}", highPriority: true);
        return TypedResults.Ok(store.GetVaultStatus());
    }
    catch (UnauthorizedAccessException ex)
    {
        var fail = security.RecordFailure(ip, "vault-unseal", ua);
        store.Audit("web", "-", "vault.unseal", "failed", $"保险库解封口令错误（10 分钟内第 {fail.FailCount} 次）· UA: {ua}", clientIp: ip, alwaysRecordDetail: true);
        if (fail.JustLocked)
        {
            store.Audit("web", "-", "auth.ip_blocked", "blocked", $"连续输错 Vault 解封口令 {fail.FailCount} 次，已自动封禁 IP {ip} {fail.LockSeconds / 60} 分钟", clientIp: ip, alwaysRecordDetail: true);
            notifications.Fire("security", "🚨 安全告警：有人连续尝试暴力解封保险库，已封禁 IP",
                $"来源 IP：{ip}\n错误次数：10 分钟内 {fail.FailCount} 次\n封禁时长：{fail.LockSeconds / 60} 分钟\nUA：{(string.IsNullOrEmpty(ua) ? "-" : ua)}", highPriority: true);
            ctx.Response.Headers["Retry-After"] = fail.LockSeconds.ToString();
            return TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse($"连续解封口令错误过多，来源 IP ({ip}) 已被临时封禁 {fail.LockSeconds / 60} 分钟。"), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: 429);
        }
        return TypedResults.BadRequest(new ErrorResponse(ex.Message));
    }
    catch (Exception ex)
    {
        return TypedResults.BadRequest(new ErrorResponse(Errors.Public(ex)));
    }
}).RequireRateLimiting("login");

api.MapPost("/vault/seal", (VaultKeyManager vault, TierVaultManager tierVault, ServerStore store, SshOperations ssh, TerminalSessionManager termMgr, StagingDownloadTokenService downloadTokens, NotificationService notifications, HttpContext ctx) => Safe(() =>
{
    var closedTerms = termMgr.CloseAll();
    downloadTokens.RevokeAll();
    ssh.CloseAllConnectionsForSeal();
    var sealedTiers = tierVault.SealAllTiers();
    var tierSuffix = sealedTiers.Count > 0 ? $"，并同步密封擦除隔离安全域（{string.Join("/", sealedTiers)}）内存 DEK" : "";
    notifications.Fire("sensitive", "🔒 安全通知：ServerPilot 保险库已进入密封锁定状态",
        $"触发 IP：{ClientIp(ctx)}\n操作：主库与全部隔离安全域内存 DEK 已清零擦除{tierSuffix}，全部远程连接及 MCP 已停止\n时间：{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss}", highPriority: true);
    vault.Seal();
    store.Audit("web", "-", "vault.seal", "success", $"手动锁定保险库：已擦除主库内存 DEK{tierSuffix}，断开全部 SSH/SFTP 连接与 {closedTerms} 个 WebSSH 会话", clientIp: ClientIp(ctx), alwaysRecordDetail: true);
    return TypedResults.Ok(store.GetVaultStatus());
}));

api.MapPost("/vault/enable-seal", (VaultEnableSealInput input, VaultKeyManager vault, AdminPasswordStore passwords, ServerStore store, NotificationService notifications, HttpContext ctx) => Safe(() =>
{
    var pass = input.MasterPassphrase ?? "";
    if (!Secrets.Equal(pass, input.ConfirmPassphrase ?? ""))
        throw new ArgumentException("两次输入的 Vault 主口令不一致。");
    if (pass.Length is < 10 or > 1024 || string.IsNullOrWhiteSpace(pass))
        throw new ArgumentException("Vault 主口令长度应在 10–1024 个字符之间，且不能全为空白。");
    if (passwords.Verify(pass))
        throw new ArgumentException("Vault 主口令不能与管理员登录密码相同，必须独立设置，否则无法起到防扒库双重隔离作用。");
    var (recoveryKey, keyId) = vault.EnableSeal(pass);
    store.Audit("web", "-", "vault.enable_seal", "success", $"已启用保险库双槽密封（PBKDF2 600,000 次 · DEK ID: {keyId}），并已安全覆写删除本地明文密钥文件", clientIp: ClientIp(ctx), alwaysRecordDetail: true);
    notifications.Fire("sensitive", "🛡️ 安全升级：已启用保险库主口令密封（防扒库模式）",
        $"DEK 指纹：{keyId}\n来源 IP：{ClientIp(ctx)}\n说明：本地 .encryption-key 已彻底擦除删除，请务必离线保管恢复密钥。", highPriority: true);
    return TypedResults.Ok(new VaultEnableSealResult(recoveryKey, store.GetVaultStatus()));
})).RequireRateLimiting("login");

api.MapPost("/vault/change-passphrase", (VaultChangePassphraseInput input, VaultKeyManager vault, AdminPasswordStore passwords, ServerStore store, NotificationService notifications, HttpContext ctx) => Safe(() =>
{
    var next = input.NewPassphrase ?? "";
    if (!Secrets.Equal(next, input.ConfirmPassphrase ?? ""))
        throw new ArgumentException("两次输入的新 Vault 主口令不一致。");
    if (passwords.Verify(next))
        throw new ArgumentException("新的 Vault 主口令不能与管理员登录密码相同。");
    vault.ChangePassphrase(input.CurrentPassphrase ?? "", next);
    store.Audit("web", "-", "vault.change_passphrase", "success", "已更换 Vault 主口令（Primary 密钥槽已重新封装，离线恢复密钥不变）", clientIp: ClientIp(ctx), alwaysRecordDetail: true);
    notifications.Fire("sensitive", "🔑 安全通知：Vault 主口令已修改",
        $"来源 IP：{ClientIp(ctx)}\n时间：{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss}", highPriority: true);
    return TypedResults.Ok(store.GetVaultStatus());
})).RequireRateLimiting("login");

api.MapPost("/vault/rekey", (VaultDisableSealInput input, ServerStore store, NotificationService notifications, HttpContext ctx, bool rotateDek = true) => Safe(() =>
{
    var res = store.UpgradeAndRekeyAllRecords(input.MasterPassphrase, rotateDek);
    notifications.Fire("sensitive", rotateDek ? "🔄 安全通知：已完成主加密密钥 (DEK) 轮换与全库重加密" : "🔄 安全通知：已完成数据库密文格式升级 (v2-AAD)",
        $"处理记录数：{res.UpgradedOrRekeyedRows}\n新 DEK ID：{res.Status.KeyId}\n来源 IP：{ClientIp(ctx)}", highPriority: true);
    return TypedResults.Ok(res);
})).RequireRateLimiting("login");

api.MapPost("/vault/disable-seal", (VaultDisableSealInput input, VaultKeyManager vault, ServerStore store, NotificationService notifications, HttpContext ctx) => Safe(() =>
{
    vault.DisableSeal(input.MasterPassphrase ?? "");
    store.Audit("web", "-", "vault.disable_seal", "success", "已关闭保险库主口令密封，并恢复本地 .encryption-key 自动解锁", clientIp: ClientIp(ctx), alwaysRecordDetail: true);
    notifications.Fire("security", "⚠️ 安全警告：已关闭保险库密封保护",
        $"来源 IP：{ClientIp(ctx)}\n当前密钥模式已退回本地明文密钥文件 (data/.encryption-key)，防扒库隔离保护已降级。", highPriority: true);
    return TypedResults.Ok(store.GetVaultStatus());
})).RequireRateLimiting("login");

// --- Zero-Trust Multi-Tier Vaults (Tier 1: production, Tier 2: core) ---
api.MapGet("/vault/zero-trust", (ServerStore store, MfaSecurityService mfa) => Safe(() => TypedResults.Ok(store.GetZeroTrustPosture(mfa))));

api.MapPost("/vault/tiers/{tier}/init", (string tier, TierInitInput input, TierVaultManager tierVault, AdminPasswordStore passwords, MfaSecurityService mfa, ServerStore store, NotificationService notifications, HttpContext ctx) => Safe(() =>
{
    var normTier = TierVaultManager.NormalizeIsolatedTier(tier);
    var ip = ClientIp(ctx);
    mfa.EnsureStepUpIfMfaEnabled(input.StepUpToken, ip, $"初始化{TierVaultManager.GetTierLabel(normTier)}");
    var pass = input.Passphrase ?? "";
    if (!Secrets.Equal(pass, input.ConfirmPassphrase ?? ""))
        throw new ArgumentException("两次输入的安全域口令不一致。");
    if (passwords.Verify(pass))
        throw new ArgumentException("安全域解锁口令不能与管理员登录密码相同，必须独立设置。");
    var serverCount = store.ListServerIdsByTier(normTier).Count;
    var (recoveryKey, status) = tierVault.InitializeTier(normTier, pass, input.DefaultTtlMinutes, input.AllowMcpWhenUnlocked, serverCount);
    store.Audit("web", "-", "vault.tier_init", "success", $"已初始化隔离安全域：{status.Label}（默认临时解锁 {status.DefaultTtlMinutes} 分钟 · DEK ID: {status.KeyId}）", clientIp: ip, alwaysRecordDetail: true);
    notifications.Fire("sensitive", $"🛡️ 安全升级：已初始化 {status.Label}", $"DEK 指纹：{status.KeyId}\n默认解锁窗口：{status.DefaultTtlMinutes} 分钟\n来源 IP：{ip}", highPriority: true);
    return TypedResults.Ok(new TierInitResult(recoveryKey, status));
})).RequireRateLimiting("login");

api.MapPost("/vault/tiers/{tier}/unlock", IResult (string tier, TierUnlockInput input, TierVaultManager tierVault, MfaSecurityService mfa, ServerStore store, SshOperations ssh, NotificationService notifications, PanelSecurityService security, HttpContext ctx) =>
{
    var ip = ClientIp(ctx);
    var ua = ctx.Request.Headers.UserAgent.ToString();
    var locked = security.CheckLocked(ip);
    if (locked.IsLocked)
    {
        ctx.Response.Headers["Retry-After"] = locked.RetryAfterSeconds.ToString();
        return TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse(locked.Reason), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: 429);
    }
    try
    {
        var normTier = TierVaultManager.NormalizeIsolatedTier(tier);
        mfa.EnsureStepUpIfMfaEnabled(input.StepUpToken, ip, $"临时解锁{TierVaultManager.GetTierLabel(normTier)}");
        var ids = store.ListServerIdsByTier(normTier);
        var status = tierVault.UnlockTier(normTier, input.Secret ?? "", input.UseRecoveryKey, input.TtlMinutes, ids.Count);
        security.RecordAuthSuccess(ip);
        ssh.ReloadSnapshotsFromStore(ids);
        var method = input.UseRecoveryKey ? "离线恢复密钥" : "独立口令";
        store.Audit("web", "-", "vault.tier_unlock", "success", $"已使用{method}临时解锁 {status.Label}（{Math.Ceiling(status.RemainingSeconds / 60.0)} 分钟后自动重锁）", clientIp: ip, alwaysRecordDetail: true);
        notifications.Fire("sensitive", $"🔓 安全通知：{status.Label} 已临时解锁", $"方式：{method}\n有效期：{Math.Ceiling(status.RemainingSeconds / 60.0)} 分钟\n来源 IP：{ip}", highPriority: true);
        return TypedResults.Ok(status);
    }
    catch (MfaStepUpRequiredException ex)
    {
        return TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse(ex.Message, MfaRequired: true), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: 403);
    }
    catch (UnauthorizedAccessException ex)
    {
        var fail = security.RecordFailure(ip, $"tier-unlock-{tier}", ua);
        store.Audit("web", "-", "vault.tier_unlock", "failed", $"安全域 {tier} 解锁口令错误（第 {fail.FailCount} 次）· UA: {ua}", clientIp: ip, alwaysRecordDetail: true);
        if (fail.JustLocked)
        {
            notifications.Fire("security", "🚨 安全告警：有人连续尝试暴力解锁高安全域，已封禁 IP", $"来源 IP：{ip}\n目标域：{tier}\n错误次数：{fail.FailCount}", highPriority: true);
            return TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse($"连续错误过多，IP ({ip}) 已被临时封禁 {fail.LockSeconds / 60} 分钟。"), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: 429);
        }
        return TypedResults.BadRequest(new ErrorResponse(ex.Message));
    }
    catch (Exception ex) { return TypedResults.BadRequest(new ErrorResponse(Errors.Public(ex))); }
}).RequireRateLimiting("login");

api.MapPost("/vault/tiers/{tier}/extend", (string tier, TierExtendInput input, TierVaultManager tierVault, MfaSecurityService mfa, ServerStore store, HttpContext ctx) => Safe(() =>
{
    var normTier = TierVaultManager.NormalizeIsolatedTier(tier);
    mfa.EnsureStepUpIfMfaEnabled(input.StepUpToken, ClientIp(ctx), $"续期解锁{TierVaultManager.GetTierLabel(normTier)}");
    var ids = store.ListServerIdsByTier(normTier);
    var status = tierVault.ExtendUnlock(normTier, input.TtlMinutes, ids.Count);
    store.Audit("web", "-", "vault.tier_extend", "success", $"已续期 {status.Label} 临时解锁至 {Math.Ceiling(status.RemainingSeconds / 60.0)} 分钟后自动锁定", clientIp: ClientIp(ctx), alwaysRecordDetail: true);
    return TypedResults.Ok(status);
}));

api.MapPost("/vault/tiers/{tier}/seal", (string tier, TierVaultManager tierVault, ServerStore store, SshOperations ssh, TerminalSessionManager termMgr, NotificationService notifications, HttpContext ctx) => Safe(() =>
{
    var normTier = TierVaultManager.NormalizeIsolatedTier(tier);
    var ids = store.ListServerIdsByTier(normTier);
    var closedTerms = termMgr.CloseSessionsForServers(ids);
    ssh.CloseConnectionsForServers(ids);
    tierVault.SealTier(normTier);
    var status = tierVault.GetTierStatus(normTier, ids.Count);
    store.Audit("web", "-", "vault.tier_seal", "success", $"已手动锁定 {status.Label}：擦除内存 DEK，断开 {closedTerms} 个相关终端会话", clientIp: ClientIp(ctx), alwaysRecordDetail: true);
    notifications.Fire("sensitive", $"🔒 安全通知：{status.Label} 已锁定", $"触发 IP：{ClientIp(ctx)}\n已断开会话数：{closedTerms}", highPriority: false);
    return TypedResults.Ok(status);
}));

api.MapPost("/vault/tiers/{tier}/change-passphrase", (string tier, TierChangePassphraseInput input, TierVaultManager tierVault, AdminPasswordStore passwords, MfaSecurityService mfa, ServerStore store, HttpContext ctx) => Safe(() =>
{
    var normTier = TierVaultManager.NormalizeIsolatedTier(tier);
    mfa.EnsureStepUpIfMfaEnabled(input.StepUpToken, ClientIp(ctx), $"修改{TierVaultManager.GetTierLabel(normTier)}口令");
    var next = input.NewPassphrase ?? "";
    if (!Secrets.Equal(next, input.ConfirmPassphrase ?? ""))
        throw new ArgumentException("两次输入的新安全域口令不一致。");
    if (passwords.Verify(next))
        throw new ArgumentException("安全域解锁口令不能与管理员登录密码相同。");
    tierVault.ChangePassphrase(normTier, input.CurrentPassphrase ?? "", next);
    store.Audit("web", "-", "vault.tier_change_pass", "success", $"已修改 {TierVaultManager.GetTierLabel(normTier)} 解锁口令", clientIp: ClientIp(ctx), alwaysRecordDetail: true);
    return TypedResults.Ok(tierVault.GetTierStatus(normTier, store.ListServerIdsByTier(normTier).Count));
})).RequireRateLimiting("login");

api.MapPut("/vault/tiers/{tier}/settings", (string tier, TierSettingsInput input, TierVaultManager tierVault, MfaSecurityService mfa, ServerStore store, HttpContext ctx) => Safe(() =>
{
    var normTier = TierVaultManager.NormalizeIsolatedTier(tier);
    mfa.EnsureStepUpIfMfaEnabled(input.StepUpToken, ClientIp(ctx), $"修改{TierVaultManager.GetTierLabel(normTier)}策略");
    var status = tierVault.UpdateSettings(normTier, input.DefaultTtlMinutes, input.AllowMcpWhenUnlocked, store.ListServerIdsByTier(normTier).Count);
    store.Audit("web", "-", "vault.tier_settings", "success", $"已更新 {status.Label} 策略：默认解锁 {status.DefaultTtlMinutes} 分钟，解锁期间 MCP={(status.AllowMcpWhenUnlocked ? "允许" : "禁止")}", clientIp: ClientIp(ctx), alwaysRecordDetail: true);
    return TypedResults.Ok(status);
}));

// --- MFA Management (TOTP + WebAuthn Passkey) & Step-Up Confirmation ---
api.MapGet("/mfa/status", (MfaSecurityService mfa) => TypedResults.Ok(mfa.GetStatus()));
api.MapPost("/mfa/totp/setup", (MfaSecurityService mfa) => Safe(() => TypedResults.Ok(mfa.BeginTotpSetup("ServerPilot", "admin"))));
api.MapPost("/mfa/totp/enable", (MfaTotpEnableInput input, MfaSecurityService mfa, AdminPasswordStore passwords, ServerStore store, NotificationService notifications, HttpContext ctx) => Safe(() =>
{
    if (!passwords.Verify(input.AdminPassword ?? ""))
        throw new ArgumentException("管理员密码校验失败，请重新输入当前管理员密码。");
    var res = mfa.EnableTotp(input.Code ?? "");
    store.Audit("web", "-", "mfa.totp_enable", "success", "已启用手机验证器 TOTP 动态口令（生成 8 个一次性应急恢复码）", clientIp: ClientIp(ctx), alwaysRecordDetail: true);
    notifications.Fire("sensitive", "🔐 安全升级：已启用 TOTP 动态口令二次认证", $"来源 IP：{ClientIp(ctx)}", highPriority: true);
    return TypedResults.Ok(res);
})).RequireRateLimiting("login");
api.MapPost("/mfa/totp/disable", (MfaDisableInput input, MfaSecurityService mfa, AdminPasswordStore passwords, ServerStore store, NotificationService notifications, HttpContext ctx) => Safe(() =>
{
    if (!passwords.Verify(input.AdminPassword ?? ""))
        throw new ArgumentException("管理员密码不正确。");
    if (mfa.IsTotpEnabled)
    {
        var mfaRes = mfa.VerifyTotpOrRecoveryCodeDetailed(input.Code);
        if (!mfaRes.Succeeded)
            throw new ArgumentException(FormatMfaFailure(mfaRes).UserMessage);
    }
    mfa.DisableTotp();
    store.Audit("web", "-", "mfa.totp_disable", "success", "已关闭 TOTP 动态口令", clientIp: ClientIp(ctx), alwaysRecordDetail: true);
    notifications.Fire("security", "⚠️ 安全警告：已关闭 TOTP 动态口令", $"来源 IP：{ClientIp(ctx)}", highPriority: true);
    return TypedResults.Ok(mfa.GetStatus());
})).RequireRateLimiting("login");

api.MapPost("/mfa/webauthn/register/options", (MfaSecurityService mfa, HttpContext ctx) => Safe(() =>
    TypedResults.Ok(mfa.BeginPasskeyRegistration(ctx.Request.Host.Host))));
api.MapPost("/mfa/webauthn/register/verify", (WebAuthnRegisterFinishInput input, MfaSecurityService mfa, AdminPasswordStore passwords, ServerStore store, NotificationService notifications, HttpContext ctx) => Safe(() =>
{
    if (!passwords.Verify(input.AdminPassword ?? ""))
        throw new ArgumentException("管理员密码不正确，请确认后重试。");
    var origin = $"{ctx.Request.Scheme}://{ctx.Request.Host}";
    var rpId = ctx.Request.Host.Host;
    var status = mfa.FinishPasskeyRegistration(input.ChallengeId ?? "", input.Name ?? "", input.ClientDataJson ?? "", input.AttestationObject ?? "", origin, rpId);
    store.Audit("web", "-", "mfa.passkey_add", "success", $"已注册 Passkey 指纹/硬件设备：{input.Name}", clientIp: ClientIp(ctx), alwaysRecordDetail: true);
    notifications.Fire("sensitive", "👆 安全升级：已绑定新的 Passkey 指纹/硬件设备", $"设备名：{input.Name}\n来源 IP：{ClientIp(ctx)}", highPriority: true);
    return TypedResults.Ok(status);
}));
api.MapDelete("/mfa/webauthn/{id}", (string id, string? stepUpToken, MfaSecurityService mfa, ServerStore store, HttpContext ctx) => Safe(() =>
{
    mfa.EnsureStepUpIfMfaEnabled(stepUpToken, ClientIp(ctx), "移除 Passkey 设备");
    if (!mfa.RemovePasskey(id)) throw new ArgumentException("未找到该 Passkey 设备。");
    store.Audit("web", "-", "mfa.passkey_remove", "success", $"已移除 Passkey 设备 ({id})", clientIp: ClientIp(ctx), alwaysRecordDetail: true);
    return TypedResults.Ok(mfa.GetStatus());
}));

api.MapPost("/mfa/step-up/totp", (MfaStepUpInput input, MfaSecurityService mfa, HttpContext ctx) => Safe(() =>
{
    var mfaRes = mfa.VerifyTotpOrRecoveryCodeDetailed(input.Code);
    if (!mfaRes.Succeeded)
        throw new UnauthorizedAccessException(FormatMfaFailure(mfaRes).UserMessage);
    return TypedResults.Ok(new MfaStepUpResult(mfa.IssueStepUpToken(ClientIp(ctx)), 120));
})).RequireRateLimiting("login");
api.MapGet("/push-approve/capability", (PushApprovalService pushApprove) => TypedResults.Ok(pushApprove.GetCapability()));
api.MapPost("/push-approve/step-up/start", async (PushApproveStartInput input, PushApprovalService pushApprove, HttpContext ctx, CancellationToken ct) => await SafeAsync(async () =>
{
    var ip = ClientIp(ctx);
    var baseUrl = $"{ctx.Request.Scheme}://{ctx.Request.Host}";
    var title = string.IsNullOrWhiteSpace(input.ActionTitle) ? "高安全敏感操作确认" : input.ActionTitle.Trim();
    var detail = string.IsNullOrWhiteSpace(input.ActionDetail) ? $"来源 IP：{ip}\n时间：{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss}" : input.ActionDetail.Trim();
    var res = await pushApprove.StartApprovalAsync("step_up", title, detail, ip, baseUrl, channelOverride: input.Channel, ct: ct);
    return TypedResults.Ok(res);
})).RequireRateLimiting("login");
api.MapGet("/push-approve/step-up/{id}/status", (string id, PushApprovalService pushApprove, HttpContext ctx) => Safe(() =>
    TypedResults.Ok(pushApprove.GetStatusForRequester(id, ClientIp(ctx)))));
api.MapPost("/mfa/trusted-device/revoke", (HttpContext ctx) =>
{
    ctx.Response.Cookies.Delete(MfaSecurityService.TrustedDeviceCookieName);
    return TypedResults.Ok(new OkResponse(true));
});
api.MapPost("/mfa/step-up/webauthn/options", (MfaSecurityService mfa, HttpContext ctx) => Safe(() =>
    TypedResults.Ok(mfa.BeginPasskeyAssertion(ctx.Request.Host.Host))));
api.MapPost("/mfa/step-up/webauthn/verify", (WebAuthnAssertFinishInput input, MfaSecurityService mfa, HttpContext ctx) => Safe(() =>
{
    var origin = $"{ctx.Request.Scheme}://{ctx.Request.Host}";
    var rpId = ctx.Request.Host.Host;
    mfa.FinishPasskeyAssertion(input.ChallengeId ?? "", input.CredentialId ?? "", input.ClientDataJson ?? "", input.AuthenticatorData ?? "", input.Signature ?? "", origin, rpId);
    return TypedResults.Ok(new MfaStepUpResult(mfa.IssueStepUpToken(ClientIp(ctx)), 120));
})).RequireRateLimiting("login");

// --- External Zero-Trust OIDC & Approval Center (ZeroGate) ---
api.MapGet("/external-auth/config", (ServerStore store) => Safe(() => TypedResults.Ok(store.GetExternalAuthConfigView())));
api.MapPut("/external-auth/config", (ExternalAuthConfigInput input, ServerStore store, ExternalAuthService externalAuth, VaultKeyManager vault) => Safe(() =>
{
    var res = store.SaveExternalAuthConfig(input);
    externalAuth.InvalidateCache();
    var fullCfg = store.GetExternalAuthConfig();
    if (!string.IsNullOrWhiteSpace(fullCfg.IssuerUrl) && !string.IsNullOrWhiteSpace(fullCfg.ClientId) && !string.IsNullOrWhiteSpace(fullCfg.ClientSecret) && vault.IsZeroGateKmsMode)
        vault.SyncZeroGateCredentialsIfKmsMode(fullCfg.IssuerUrl, fullCfg.ClientId, fullCfg.ClientSecret);
    return TypedResults.Ok(res);
}));
api.MapPost("/external-auth/test", async (ExternalAuthService externalAuth, CancellationToken ct) =>
    await SafeAsync(async () => TypedResults.Ok(await externalAuth.TestConnectionAsync(ct))));
api.MapPost("/external-auth/step-up/start", async (ExternalStepUpStartInput input, ExternalAuthService externalAuth, HttpContext ctx, CancellationToken ct) =>
    await SafeAsync(async () => TypedResults.Ok(await externalAuth.StartStepUpAsync(input.ActionTitle ?? "", input.ActionDetail ?? "", ClientIp(ctx), ct)))).RequireRateLimiting("login");
api.MapGet("/external-auth/step-up/{id}/status", async (string id, ExternalAuthService externalAuth, MfaSecurityService mfa, HttpContext ctx, CancellationToken ct) =>
    await SafeAsync(async () => TypedResults.Ok(await externalAuth.CheckStepUpStatusAsync(id, ClientIp(ctx), mfa, ct))));

// --- Account & Settings ---
api.MapPost("/password", async Task<IResult> (PasswordChangeInput input, AdminPasswordStore passwords, ServerStore store, AutoBackupService autoBackup, NotificationService notifications, PanelSecurityService security, HttpContext ctx) =>
{
    var ip = ClientIp(ctx);
    var ua = ctx.Request.Headers.UserAgent.ToString();
    var locked = security.CheckLocked(ip);
    if (locked.IsLocked)
        return TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse(locked.Reason), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: 429);

    var error = ValidatePassword(input.NewPassword, input.ConfirmPassword);
    if (error is not null) return TypedResults.BadRequest(new ErrorResponse(error));
    try
    {
        if (!passwords.Change(input.CurrentPassword ?? "", input.NewPassword!))
        {
            var fail = security.RecordFailure(ip, "password-change", ua);
            store.Audit("web", "-", "auth.password_change", "failed", $"修改密码时当前密码错误（第 {fail.FailCount} 次）", clientIp: ip, alwaysRecordDetail: true);
            if (fail.JustLocked || fail.JustWarned)
                notifications.Fire("security", "⚠️ 安全告警：修改密码校验连续失败", $"来源 IP：{ip}\n失败次数：{fail.FailCount} 次", highPriority: true);
            return TypedResults.BadRequest(new ErrorResponse("当前密码不正确。"));
        }
    }
    catch (IOException) { return ServerError("密码保存失败，请检查数据目录权限。"); }
    catch (UnauthorizedAccessException) { return ServerError("密码保存失败，请检查数据目录权限。"); }
    try
    {
        var nextVer = passwords.Authenticate(input.NewPassword!) ?? "";
        autoBackup.EnsureArmedWithLoginPassword(input.NewPassword!, nextVer, forceRotate: true);
    }
    catch { }
    store.RotateSessionEpoch();
    store.Audit("web", "-", "auth.password_change", "success", "管理员密码已修改，全部旧会话已失效", clientIp: ip, alwaysRecordDetail: true);
    notifications.Fire("password", "敏感操作：ServerPilot 管理员密码已修改", $"来源 IP：{ip}\n所有旧会话已强制失效。", highPriority: true);
    await ctx.SignOutAsync();
    return TypedResults.Ok(new PasswordChangedResponse(true));
}).RequireRateLimiting("login");

api.MapGet("/security/status", (PanelSecurityService security, ServerStore store) => TypedResults.Ok(security.GetStatus(store)));
api.MapPost("/security/unblock-ip", (UnblockIpInput input, PanelSecurityService security, ServerStore store, HttpContext ctx) => Safe(() =>
{
    var target = (input.Ip ?? "").Trim();
    if (string.IsNullOrEmpty(target)) throw new ArgumentException("请指定要解封的 IP 地址。");
    var scope = string.IsNullOrWhiteSpace(input.Scope) ? null : input.Scope.Trim();
    security.UnblockIp(target, scope);
    store.Audit("web", "-", "auth.ip_unblocked", "success", $"管理员手动解封 IP：{target}{(scope is not null ? $"（作用域：{scope}）" : "（全部作用域）")}", clientIp: ClientIp(ctx), alwaysRecordDetail: true);
    return TypedResults.Ok(new OkResponse(true));
}));
api.MapPost("/security/revoke-sessions", async (ServerStore store, NotificationService notifications, HttpContext ctx) =>
{
    var ip = ClientIp(ctx);
    store.RotateSessionEpoch();
    store.Audit("web", "-", "auth.revoke_sessions", "success", "管理员已强制下线所有网页会话", clientIp: ip, alwaysRecordDetail: true);
    notifications.Fire("security", "🚨 安全操作：已强制所有面板会话下线", $"操作来源 IP：{ip}\n所有浏览器与设备均需重新输入管理员密码登录。", highPriority: true);
    await ctx.SignOutAsync();
    return TypedResults.Ok(new OkResponse(true));
});

api.MapGet("/settings", (ServerStore store) => TypedResults.Ok(store.GetSystemSettings()));
api.MapPut("/settings", (SystemSettingsInput input, ServerStore store, SshOperations ssh) => Safe(() =>
{
    var res = store.SaveSystemSettings(input);
    ssh.CleanupExpiredStaging(deleteAll: false, actor: "system");
    return TypedResults.Ok(res);
}));
api.MapPost("/notifications/test", async (NotificationService notifications, CancellationToken ct) => await SafeAsync(async () => TypedResults.Ok(await notifications.SendTestAsync(ct))));

// --- Backup Export / Import ---
api.MapPost("/backup/export", (BackupExportInput input, ServerStore store, NotificationService notifications, HttpContext ctx) => Safe(() =>
{
    var env = store.ExportBackup(input.Passphrase ?? "");
    notifications.Fire("sensitive", "敏感操作：已导出全量加密配置备份", $"来源 IP：{ClientIp(ctx)}\n时间：{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss}", highPriority: true);
    return TypedResults.Ok(env);
})).RequireRateLimiting("login");
api.MapPost("/backup/import", (BackupImportInput input, ServerStore store) => Safe(() => TypedResults.Ok(store.ImportBackup(input.Passphrase ?? "", input.Payload ?? "", input.OverwriteExisting)))).RequireRateLimiting("login");

// --- Scheduled Encrypted Auto-Backup (RSA-2048 hybrid wrapped to admin login password) ---
api.MapGet("/backups/auto", (AutoBackupService autoBackup) => Safe(() => TypedResults.Ok(autoBackup.GetStatus())));
api.MapPut("/backups/auto/config", (AutoBackupConfigInput input, AutoBackupService autoBackup) => Safe(() => TypedResults.Ok(autoBackup.UpdateConfig(input))));
api.MapPost("/backups/auto/arm", (LoginInput input, AdminPasswordStore passwords, AutoBackupService autoBackup) => Safe(() =>
{
    var ver = passwords.Authenticate(input.Password ?? "");
    if (ver is null) throw new UnauthorizedAccessException("管理员登录密码不正确，无法激活自动加密备份。");
    autoBackup.EnsureArmedWithLoginPassword(input.Password!, ver, forceRotate: true);
    return TypedResults.Ok(autoBackup.GetStatus());
})).RequireRateLimiting("login");
api.MapPost("/backups/auto/run", async (AutoBackupService autoBackup, CancellationToken ct) =>
    await SafeAsync(async () => TypedResults.Ok(await autoBackup.RunNowAsync("manual", ct)))).RequireRateLimiting("login");
api.MapGet("/backups/auto/{fileName}/download", (string fileName, AutoBackupService autoBackup, HttpContext ctx) => Safe(() =>
{
    var (bytes, safeName) = autoBackup.ReadBackupFile(fileName);
    ctx.Response.Headers.CacheControl = "no-store";
    return TypedResults.File(bytes, "application/json", safeName);
}));
api.MapPost("/backups/auto/{fileName}/restore", (string fileName, AutoBackupRestoreInput input, AutoBackupService autoBackup, ServerStore store) => Safe(() =>
{
    var (bytes, _) = autoBackup.ReadBackupFile(fileName);
    var json = Encoding.UTF8.GetString(bytes);
    return TypedResults.Ok(store.ImportBackup(input.Passphrase ?? "", json, input.OverwriteExisting));
})).RequireRateLimiting("login");
api.MapDelete("/backups/auto/{fileName}", (string fileName, AutoBackupService autoBackup) => Safe(() =>
{
    autoBackup.DeleteBackupFile(fileName);
    return TypedResults.Ok(autoBackup.GetStatus());
}));

// --- Servers, Snapshots, Import, Batch ---
api.MapGet("/servers", (ServerStore store) => TypedResults.Ok(store.List()));
api.MapPost("/servers/probe", async (ProbeInput input, SshOperations ssh) => await SafeAsync(async () => TypedResults.Ok(await ssh.Probe(input.Host, input.Port, input.Transport))));
api.MapPost("/servers/import-ssh-config", (SshConfigImportInput input, ServerStore store) => Safe(() => TypedResults.Ok(store.ParseSshConfig(input.ConfigText))));
api.MapGet("/servers/snapshots", (SshOperations ssh) => TypedResults.Ok(ssh.GetCachedSnapshots()));
api.MapPost("/servers/snapshots", async (SshOperations ssh, CancellationToken ct) => await SafeAsync(async () => TypedResults.Ok(await ssh.RefreshAllSnapshots("web", ct))));
api.MapPost("/servers/{id}/snapshot", async (string id, SshOperations ssh, CancellationToken ct, bool lite = false) => await SafeAsync(async () => TypedResults.Ok(await ssh.GetSnapshot(id, "web", ct, lite))));
api.MapPost("/servers/batch-execute", async (BatchExecuteInput input, ServerStore store, SshOperations ssh, CancellationToken ct) => await SafeAsync(async () =>
{
    var targets = store.List().Where(s => !s.Disabled).ToList();
    if (input.ServerIds is { Count: > 0 })
    {
        var set = input.ServerIds.ToHashSet(StringComparer.OrdinalIgnoreCase);
        targets = targets.Where(s => set.Contains(s.Id) || set.Contains(s.Name)).ToList();
    }
    if (!string.IsNullOrWhiteSpace(input.Tag))
    {
        var tag = input.Tag.Trim();
        targets = targets.Where(s => s.Tags.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Any(t => t.Equals(tag, StringComparison.OrdinalIgnoreCase))).ToList();
    }
    return TypedResults.Ok(await ssh.BatchExecute(targets, input.Command, input.TimeoutSeconds, "web", ct, input.ConfirmDangerous, input.Shell));
}));
api.MapPost("/servers", (ServerInput input, ServerStore store) => Safe(() => TypedResults.Ok(store.Save(null, input))));
api.MapPut("/servers/{id}", (string id, ServerInput input, ServerStore store) => Safe(() => TypedResults.Ok(store.Save(id, input))));
api.MapPost("/servers/{id}/disabled", (string id, ServerToggleDisabledInput input, ServerStore store) => Safe(() => TypedResults.Ok(store.SetServerDisabled(id, input.Disabled))));
api.MapDelete("/servers/{id}", (string id, ServerStore store) => Safe(() => { store.Delete(id); return TypedResults.Ok(); }));
api.MapGet("/servers/{id}/credential-history", (string id, ServerStore store) => Safe(() => TypedResults.Ok(store.ListServerCredentialHistory(id))));
api.MapPost("/servers/{id}/credential-history/{historyId}/restore", (string id, string historyId, ServerStore store) => Safe(() => TypedResults.Ok(store.RestoreServerCredentialHistory(id, historyId))));
api.MapPost("/servers/{id}/test", async (string id, SshOperations ssh) => await SafeAsync(async () => TypedResults.Ok(await ssh.Test(id, "web"))));
api.MapPost("/servers/{id}/execute", async (string id, CommandInput input, SshOperations ssh, CancellationToken ct) => await SafeAsync(async () => TypedResults.Ok(await ssh.Execute(id, input.Command, input.TimeoutSeconds, "web", ct, input.ConfirmDangerous, input.Shell, input.WorkingDirectory))));

// --- WebSSH / Windows ConPTY Interactive Terminal (WebSocket + Persistent Sessions) ---
api.MapGet("/servers/{id}/terminal", (string id, TerminalSessionManager termMgr, HttpContext ctx, int cols = 120, int rows = 32, string? sessionId = null, string? shell = null) =>
    termMgr.HandleWebSocketAsync(id, cols, rows, sessionId, ctx, shell));
api.MapGet("/terminal-sessions", (TerminalSessionManager termMgr) => TypedResults.Ok(termMgr.List()));
api.MapPut("/terminal-sessions/{sessionId}", (string sessionId, TerminalSessionRenameInput input, TerminalSessionManager termMgr) =>
    Safe(() => TypedResults.Ok(termMgr.Rename(sessionId, input.Title))));
api.MapDelete("/terminal-sessions/{sessionId}", (string sessionId, TerminalSessionManager termMgr) =>
    Safe(() => termMgr.CloseSession(sessionId) ? TypedResults.Ok(new OkResponse(true)) : TypedResults.NotFound(new ErrorResponse("终端会话不存在。"))));
api.MapGet("/terminal-sessions/{sessionId}/log", (string sessionId, TerminalSessionManager termMgr) => Safe(() =>
{
    var text = termMgr.ExportBufferText(sessionId);
    return TypedResults.File(Encoding.UTF8.GetBytes(text), "text/plain; charset=utf-8", $"terminal-{sessionId[..Math.Min(8, sessionId.Length)]}.log");
}));

// --- SFTP Visual File Browser & Patch ---
api.MapPost("/servers/{id}/sftp/list", async (string id, RemotePathInput input, SshOperations ssh) => await SafeAsync(async () => TypedResults.Ok(await ssh.ListDirectory(id, input.RemotePath, "web"))));
api.MapPost("/servers/{id}/sftp/mkdir", async (string id, RemotePathInput input, SshOperations ssh) => await SafeAsync(async () => TypedResults.Ok(await ssh.CreateDirectory(id, input.RemotePath, "web"))));
api.MapPost("/servers/{id}/sftp/rename", async (string id, RenameRemoteInput input, SshOperations ssh) => await SafeAsync(async () => TypedResults.Ok(await ssh.RenameRemote(id, input.OldPath, input.NewPath, "web"))));
api.MapPost("/servers/{id}/sftp/delete", async (string id, RemotePathInput input, SshOperations ssh) => await SafeAsync(async () => TypedResults.Ok(await ssh.DeleteRemote(id, input.RemotePath, "web"))));
api.MapPost("/servers/{id}/sftp/upload", async (string id, HttpRequest req, ServerStore store, SshOperations ssh, CancellationToken ct) => await SafeAsync(async () =>
{
    if (!req.HasFormContentType) throw new ArgumentException("请选择文件。");
    var form = await req.ReadFormAsync(ct);
    var file = form.Files.GetFile("file") ?? throw new ArgumentException("请选择文件。");
    var view = store.Get(id).View;
    var overwrite = string.Equals(form["overwrite"].ToString(), "true", StringComparison.OrdinalIgnoreCase);
    var fileName = Path.GetFileName(file.FileName);
    if (string.IsNullOrWhiteSpace(fileName) || fileName.Contains('/') || fileName.Contains('\\'))
        throw new ArgumentException("文件名无效。");
    string remotePath;
    if (view.Transport == "agent" || view.OsType == "windows")
    {
        var dir = AgentOperations.NormalizeWindowsPath(form["directory"].ToString(), allowEmptyDriveRoot: false);
        remotePath = dir.EndsWith('\\') ? dir + fileName : dir + "\\" + fileName;
    }
    else
    {
        var dir = (form["directory"].ToString() ?? "/").Trim();
        if (!dir.StartsWith('/')) throw new ArgumentException("目标目录必须是绝对路径。");
        remotePath = dir == "/" ? "/" + fileName : dir.TrimEnd('/') + "/" + fileName;
    }
    await using var stream = file.OpenReadStream();
    return TypedResults.Ok(await ssh.DirectUpload(id, remotePath, stream, file.Length, overwrite, "web"));
})).DisableAntiforgery();
api.MapGet("/servers/{id}/sftp/download", (string id, string path, SshOperations ssh) => Safe(() =>
{
    var (stream, fileName) = ssh.DirectDownload(id, path, "web");
    return TypedResults.File(stream, "application/octet-stream", fileName);
}));
api.MapPost("/servers/{id}/patch-file", async (string id, PatchFileInput input, SshOperations ssh) => await SafeAsync(async () => TypedResults.Ok(await ssh.PatchFile(id, input.RemotePath, input.OldText, input.NewText, input.ReplaceAll, "web", input.ExpectedSha256))));
api.MapPost("/servers/{id}/sftp/chmod", async (string id, SftpChmodInput input, SshOperations ssh) => await SafeAsync(async () => TypedResults.Ok(await ssh.ChmodRemote(id, input.RemotePath, input.Mode, "web"))));
api.MapPost("/servers/{id}/sftp/touch", async (string id, RemotePathInput input, SshOperations ssh) => await SafeAsync(async () => TypedResults.Ok(await ssh.TouchRemote(id, input.RemotePath, "web"))));
api.MapPost("/servers/{id}/sftp/archive", async (string id, SftpArchiveInput input, SshOperations ssh, CancellationToken ct) => await SafeAsync(async () => TypedResults.Ok(await ssh.ArchiveRemote(id, input.OutputPath, input.Paths, input.Format, "web", ct))));
api.MapPost("/servers/{id}/sftp/extract", async (string id, SftpExtractInput input, SshOperations ssh, CancellationToken ct) => await SafeAsync(async () => TypedResults.Ok(await ssh.ExtractRemote(id, input.ArchivePath, input.TargetDirectory, "web", ct))));

// --- Docker, systemd & Command Guard Precheck ---
api.MapGet("/servers/{id}/docker", async (string id, SshOperations ssh, CancellationToken ct, bool includeStopped = true, string? filter = null) =>
    await SafeAsync(async () => TypedResults.Ok(await ssh.GetDockerStatus(id, includeStopped, filter, "web", ct))));
api.MapPost("/servers/{id}/docker/{container}/action", async (string id, string container, DockerActionInput input, SshOperations ssh, CancellationToken ct) =>
    await SafeAsync(async () => TypedResults.Ok(await ssh.DockerContainerAction(id, container, input.Action, "web", ct))));
api.MapGet("/servers/{id}/docker/{container}/logs", async (string id, string container, SshOperations ssh, CancellationToken ct, int lines = 200, string? since = null) =>
    await SafeAsync(async () => TypedResults.Ok(await ssh.GetDockerLogs(id, container, lines, since, "web", ct))));
api.MapGet("/servers/{id}/services", async (string id, SshOperations ssh, CancellationToken ct, bool failedOnly = false, string? unit = null) =>
    await SafeAsync(async () => TypedResults.Ok(await ssh.GetServiceStatus(id, failedOnly, unit, "web", ct))));
api.MapPost("/servers/{id}/services/control", async (string id, ControlServiceInput input, SshOperations ssh, CancellationToken ct) =>
    await SafeAsync(async () => TypedResults.Ok(await ssh.ControlService(id, input.ServiceName, input.Action, "web", input.ConfirmDangerous, ct))));
api.MapGet("/servers/{id}/services/logs", async (string id, string unit, SshOperations ssh, CancellationToken ct, int lines = 120, string? since = null) =>
    await SafeAsync(async () => TypedResults.Ok(await ssh.GetServiceLogs(id, unit, lines, since, "web", ct))));

// --- Windows Native Host Ops (Processes, Ports, Event Logs, Scheduled Tasks) ---
api.MapGet("/servers/{id}/processes", async (string id, SshOperations ssh, CancellationToken ct, string? filter = null, int limit = 80) =>
    await SafeAsync(async () => TypedResults.Ok(await ssh.ListProcesses(id, filter, limit, "web", ct))));
api.MapPost("/servers/{id}/processes/kill", async (string id, KillProcessInput input, SshOperations ssh, CancellationToken ct) =>
    await SafeAsync(async () => TypedResults.Ok(await ssh.KillProcess(id, input.Pid, input.Name, "web", input.ConfirmDangerous, ct))));
api.MapPost("/servers/{id}/processes/start", async (string id, StartProcessInput input, SshOperations ssh, CancellationToken ct) =>
    await SafeAsync(async () => TypedResults.Ok(await ssh.StartProcess(id, input, "web", ct))));
api.MapGet("/servers/{id}/ports", async (string id, SshOperations ssh, CancellationToken ct, string? filter = null) =>
    await SafeAsync(async () => TypedResults.Ok(await ssh.ListPorts(id, filter, "web", ct))));
api.MapGet("/servers/{id}/event-logs", async (string id, SshOperations ssh, CancellationToken ct, string? logName = "System", int maxCount = 50, int? level = null, string? provider = null) =>
    await SafeAsync(async () => TypedResults.Ok(await ssh.GetEventLogs(id, logName, maxCount, level, provider, "web", ct))));
api.MapGet("/servers/{id}/tasks", async (string id, SshOperations ssh, CancellationToken ct, string? filter = null) =>
    await SafeAsync(async () => TypedResults.Ok(await ssh.ListTasks(id, filter, "web", ct))));
api.MapPost("/servers/{id}/tasks/control", async (string id, ControlTaskInput input, SshOperations ssh, CancellationToken ct) =>
    await SafeAsync(async () => TypedResults.Ok(await ssh.ControlTask(id, input.TaskName, input.Action, "web", input.ConfirmDangerous, ct))));

api.MapPost("/command-guard/check", (CommandGuardCheckInput input, ServerStore store) => Safe(() =>
{
    var cmd = input.Command ?? "";
    var match = CommandGuard.Evaluate(cmd, store.GetCommandGuardEnabled(), store.GetCommandGuardCustomRules(), input.OsType ?? "linux");
    if (match is null)
        return TypedResults.Ok(new CommandGuardCheckResult(false, false, null, null, null));
    var analysis = CommandExplainer.Explain(cmd, match);
    return TypedResults.Ok(new CommandGuardCheckResult(match.Level == "L1", match.Level == "L2", match.Level, match.Rule, match.Reason, analysis.Summary, analysis.Impact));
}));
api.MapGet("/approvals/pending", (CommandApprovalService approvals) => TypedResults.Ok(approvals.ListPending()));
api.MapGet("/approvals", (CommandApprovalService approvals, int limit = 30) => TypedResults.Ok(approvals.ListRecent(limit)));
api.MapPost("/approvals/{id}/decide", (string id, CommandApprovalDecideInput input, CommandApprovalService approvals) =>
    Safe(() => TypedResults.Ok(approvals.Decide(id, input.Approve))));

// --- Staging & File Transfer ---
api.MapGet("/files", (SshOperations ssh) => TypedResults.Ok(ssh.ListStaging()));
api.MapPost("/files", async (HttpRequest req, SshOperations ssh, CancellationToken ct) => await SafeAsync(async () =>
{
    if (!req.HasFormContentType) throw new ArgumentException("请选择文件。");
    var form = await req.ReadFormAsync(ct);
    var file = form.Files.GetFile("file") ?? throw new ArgumentException("请选择文件。");
    await using var stream = file.OpenReadStream();
    return TypedResults.Ok(await ssh.StageFile(file.FileName, stream, file.Length, ct));
})).DisableAntiforgery();
api.MapGet("/files/{name}", (string name, SshOperations ssh) => Safe(() => TypedResults.File(ssh.OpenStaged(name), "application/octet-stream", name)));
api.MapDelete("/files/{name}", (string name, SshOperations ssh) => Safe(() => { ssh.DeleteStaged(name); return TypedResults.Ok(); }));
api.MapPost("/files/cleanup", (bool? all, SshOperations ssh) => Safe(() => TypedResults.Ok(ssh.CleanupExpiredStaging(deleteAll: all == true, actor: "web"))));
api.MapPost("/files/{name}/download-link", (string name, StagingDownloadLinkInput? input, SshOperations ssh, HttpContext ctx) =>
    Safe(() => TypedResults.Ok(ssh.CreateStagedDownloadLink(name, input?.TtlSeconds ?? 300, input?.SingleUse ?? true, "web", $"{ctx.Request.Scheme}://{ctx.Request.Host}"))));
api.MapPost("/servers/{id}/upload", async (string id, TransferInput input, SshOperations ssh) => await SafeAsync(async () => TypedResults.Ok(await ssh.Upload(id, input.StagingFile, input.RemotePath, "web"))));
api.MapPost("/servers/{id}/download", async (string id, TransferInput input, SshOperations ssh) => await SafeAsync(async () => TypedResults.Ok(await ssh.Download(id, input.RemotePath, input.StagingFile, "web"))));
api.MapPost("/servers/{id}/read-file", async (string id, ReadFileInput input, SshOperations ssh) => await SafeAsync(async () => TypedResults.Ok(await ssh.ReadFile(id, input.RemotePath, input.Offset, input.Length, "web"))));
api.MapPost("/servers/{id}/write-file", async (string id, WriteFileInput input, SshOperations ssh) => await SafeAsync(async () => TypedResults.Ok(await ssh.WriteFile(id, input.RemotePath, input.Content, input.Append, input.Mode, "web"))));

// --- Background Jobs ---
api.MapPost("/servers/{id}/jobs", async (string id, JobInput input, JobService jobs, CancellationToken ct) => await SafeAsync(async () => TypedResults.Ok(await jobs.StartAsync(id, input.Command, input.TimeoutSeconds, "web-job", input.ConfirmDangerous, ct))));
api.MapGet("/servers/{id}/jobs", (string id, JobService jobs) => Safe(() => TypedResults.Ok(jobs.List(id, 50, "web-job"))));
api.MapGet("/servers/{id}/jobs/{jobId}", (string id, string jobId, JobService jobs, long? offset = null) => Safe(() => TypedResults.Ok(jobs.Status(id, jobId, offset, actor: "web-job"))));
api.MapPost("/servers/{id}/jobs/{jobId}/kill", (string id, string jobId, JobService jobs) => Safe(() => TypedResults.Ok(jobs.Kill(id, jobId, "web-job"))));
api.MapDelete("/servers/{id}/jobs/{jobId}", (string id, string jobId, JobService jobs) => Safe(() => TypedResults.Ok(jobs.Delete(id, jobId, "web-job"))));
api.MapPost("/servers/{id}/jobs/cleanup", (string id, JobCleanupInput input, JobService jobs) => Safe(() => TypedResults.Ok(jobs.Cleanup(id, input.OlderThanHours, "web-job"))));

// --- Shared Keys, Snippets, MCP Tokens, Audit ---
api.MapGet("/keys", (ServerStore store) => TypedResults.Ok(store.ListSharedKeys()));
api.MapGet("/keys/backup-status", (ServerStore store) => Safe(() => TypedResults.Ok(store.GetKeyBackupStatus())));
api.MapGet("/keys/history", (ServerStore store) => Safe(() => TypedResults.Ok(store.ListSharedKeyHistory())));
api.MapPost("/keys/history/{id}/restore", (string id, KeyHistoryRestoreInput? input, ServerStore store) => Safe(() => TypedResults.Ok(store.RestoreSharedKeyFromHistory(id, input?.Name))));
api.MapDelete("/keys/history/{id}", (string id, ServerStore store) => Safe(() => { store.DeleteSharedKeyHistory(id); return TypedResults.Ok(new OkResponse(true)); }));
api.MapPost("/keys/export-zip", (KeyExportZipInput input, ServerStore store, NotificationService notifications, HttpContext ctx) => Safe(() =>
{
    var bytes = store.ExportKeysZip(input.Passphrase ?? "", input.KeyIds, input.IncludeHistory, input.Mode);
    ctx.Response.Headers.CacheControl = "no-store";
    notifications.Fire("sensitive", "敏感操作：已批量加密导出 SSH 密钥压缩包", $"来源 IP：{ClientIp(ctx)}\n时间：{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss}", highPriority: true);
    return TypedResults.File(bytes, "application/zip", $"serverpilot-ssh-keys-{DateTime.UtcNow:yyyyMMdd-HHmmss}.zip");
})).RequireRateLimiting("login");
api.MapPost("/keys/{id}/download", (string id, KeyDownloadInput input, AdminPasswordStore passwords, ServerStore store, NotificationService notifications, PanelSecurityService security, HttpContext ctx) => Safe(() =>
{
    var ip = ClientIp(ctx);
    var ua = ctx.Request.Headers.UserAgent.ToString();
    var fmt = (input.Format ?? "key").Trim().ToLowerInvariant();
    if (fmt != "pub")
    {
        var locked = security.CheckLocked(ip);
        if (locked.IsLocked)
        {
            ctx.Response.Headers["Retry-After"] = locked.RetryAfterSeconds.ToString();
            return TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse(locked.Reason), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: 429);
        }
        if (!passwords.Verify(input.AdminPassword ?? ""))
        {
            var fail = security.RecordFailure(ip, "key-download", ua);
            store.Audit("web", "-", "key.download", "failed", $"尝试下载私钥（.{fmt}）时管理员密码校验失败（第 {fail.FailCount} 次）", clientIp: ip, alwaysRecordDetail: true);
            if (fail.JustLocked)
            {
                store.Audit("web", "-", "auth.ip_blocked", "blocked", $"下载私钥连续输错管理员密码 {fail.FailCount} 次，已封禁 IP {ip}", clientIp: ip, alwaysRecordDetail: true);
                notifications.Fire("security", "🚨 安全告警：下载私钥连续输错密码，已封禁 IP", $"来源 IP：{ip}\n错误次数：{fail.FailCount} 次\n封禁时长：{fail.LockSeconds / 60} 分钟", highPriority: true);
            }
            else if (fail.JustWarned)
            {
                notifications.Fire("security", "⚠️ 安全告警：下载私钥连续校验密码失败", $"来源 IP：{ip}\n错误次数：{fail.FailCount} 次", highPriority: true);
            }
            return TypedResults.BadRequest(new ErrorResponse("管理员密码不正确，已拒绝下载私钥。"));
        }
        security.RecordAuthSuccess(ip);
    }
    var (bytes, contentType, fileName) = store.ExportSingleKeyFile(id, input.FromHistory, fmt, input.ZipPassphrase);
    if (fmt != "pub")
        notifications.Fire("sensitive", "敏感操作：已下载 SSH 私钥文件", $"文件：{fileName}（.{fmt}）\n来源 IP：{ip}\n时间：{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss}", highPriority: true);
    ctx.Response.Headers.CacheControl = "no-store";
    return TypedResults.File(bytes, contentType, fileName);
})).RequireRateLimiting("login");
api.MapPost("/keys/import-zip", async (HttpRequest req, ServerStore store, CancellationToken ct) => await SafeAsync(async () =>
{
    if (!req.HasFormContentType) throw new ArgumentException("请选择加密密钥备份文件（.zip 或 .spkeys.enc）。");
    var form = await req.ReadFormAsync(ct);
    var file = form.Files.GetFile("file") ?? throw new ArgumentException("请选择加密密钥备份文件。");
    if (file.Length is <= 0 or > 16 * 1024 * 1024) throw new ArgumentException("备份文件为空或超过 16 MiB 限制。");
    var passphrase = form["passphrase"].ToString() ?? "";
    var overwrite = string.Equals(form["overwrite"].ToString(), "true", StringComparison.OrdinalIgnoreCase);
    await using var s = file.OpenReadStream();
    using var ms = new MemoryStream();
    await s.CopyToAsync(ms, ct);
    return TypedResults.Ok(store.ImportKeysArchive(passphrase, ms.ToArray(), overwrite));
})).DisableAntiforgery();
api.MapPost("/keys", (SharedKeyInput input, ServerStore store) => Safe(() => TypedResults.Ok(store.AddSharedKey(input))));
api.MapPost("/keys/generate", (GenerateKeyInput input, ServerStore store) => Safe(() => TypedResults.Ok(store.GenerateSharedKey(input))));
api.MapPut("/keys/{id}", (string id, SharedKeyUpdateInput input, ServerStore store) => Safe(() => TypedResults.Ok(store.UpdateSharedKey(id, input))));
api.MapDelete("/keys/{id}", (string id, ServerStore store) => Safe(() => { store.DeleteSharedKey(id); return TypedResults.Ok(); }));
api.MapPost("/servers/{id}/rotate-unique-key", async (string id, RotateUniqueKeyInput input, SshOperations ssh, MfaSecurityService mfa, HttpContext ctx, CancellationToken ct) =>
    await SafeAsync(async () =>
    {
        mfa.EnsureStepUpIfMfaEnabled(input.StepUpToken, ClientIp(ctx), "转为一机一密");
        return TypedResults.Ok(await ssh.RotateServerToUniqueKeyAsync(id, input, "web", ct));
    }));
api.MapPost("/servers/batch-rotate-unique-key", async (BatchRotateUniqueKeyInput input, SshOperations ssh, MfaSecurityService mfa, HttpContext ctx, CancellationToken ct) =>
    await SafeAsync(async () =>
    {
        mfa.EnsureStepUpIfMfaEnabled(input.StepUpToken, ClientIp(ctx), "批量转为一机一密");
        return TypedResults.Ok(await ssh.BatchRotateServersToUniqueKeyAsync(input, "web", ct));
    }));
api.MapPost("/keys/{id}/deploy", async (string id, DeployKeyInput input, SshOperations ssh, CancellationToken ct) =>
    await SafeAsync(async () => TypedResults.Ok(await ssh.DeploySharedKey(id, input.ServerIds, input.BindAfterDeploy, "web", ct, input.RestrictFromIp, input.DisableForwarding))));

api.MapGet("/snippets", (ServerStore store) => TypedResults.Ok(store.ListSnippets()));
api.MapPost("/snippets", (SnippetInput input, ServerStore store) => Safe(() => TypedResults.Ok(store.SaveSnippet(null, input))));
api.MapPut("/snippets/{id}", (string id, SnippetInput input, ServerStore store) => Safe(() => TypedResults.Ok(store.SaveSnippet(id, input))));
api.MapDelete("/snippets/{id}", (string id, ServerStore store) => Safe(() => { store.DeleteSnippet(id); return TypedResults.Ok(); }));

api.MapGet("/tokens", (ServerStore store) => TypedResults.Ok(store.ListMcpTokens()));
api.MapPost("/tokens", (McpTokenInput input, ServerStore store, NotificationService notifications, HttpContext ctx) => Safe(() =>
{
    var created = store.CreateMcpToken(input);
    notifications.Fire("sensitive", "敏感操作：已签发新 MCP 访问令牌",
        $"令牌：{created.Token.Name} ({created.Token.Prefix})\n权限：{(created.Token.ReadOnly ? "只读" : "读写")}\n来源 IP：{ClientIp(ctx)}", highPriority: true);
    return TypedResults.Ok(created);
}));
api.MapPost("/tokens/{id}/revoke", (string id, ServerStore store) => Safe(() => { store.RevokeMcpToken(id); return TypedResults.Ok(new OkResponse(true)); }));
api.MapDelete("/tokens/{id}", (string id, ServerStore store) => Safe(() => { store.DeleteMcpToken(id); return TypedResults.Ok(new OkResponse(true)); }));

api.MapGet("/mcp-clients", (ServerStore store) => TypedResults.Ok(store.ListMcpClients()));
api.MapDelete("/mcp-clients/{id}", (string id, ServerStore store) => Safe(() => { store.DeleteMcpClient(id); return TypedResults.Ok(new OkResponse(true)); }));
api.MapDelete("/mcp-clients", (ServerStore store) => { store.ClearMcpClients(); return TypedResults.Ok(new OkResponse(true)); });

api.MapGet("/audit", (ServerStore store, int page = 1, int pageSize = 50, string? server = null, string? actor = null, string? result = null, string? q = null, string? category = null) =>
    Safe(() => TypedResults.Ok(store.AuditList(page, pageSize, server, actor, result, q, category))));
api.MapGet("/audit/export", (ServerStore store, string format = "json", string? server = null, string? actor = null, string? result = null, string? q = null, string? category = null) => Safe(() =>
{
    var rows = store.AuditExport(server, actor, result, q, category);
    if (string.Equals(format, "csv", StringComparison.OrdinalIgnoreCase))
    {
        var sb = new StringBuilder();
        sb.Append('\uFEFF').AppendLine("time,actor,clientName,clientIp,server,action,result,exitCode,durationMs,detail");
        foreach (var r in rows)
            sb.AppendLine($"{Csv(r.At)},{Csv(r.Actor)},{Csv(r.ClientName)},{Csv(r.ClientIp)},{Csv(r.Server)},{Csv(r.Action)},{Csv(r.Result)},{r.ExitCode?.ToString() ?? ""},{r.DurationMs?.ToString() ?? ""},{Csv(r.Detail)}");
        return TypedResults.File(Encoding.UTF8.GetBytes(sb.ToString()), "text/csv; charset=utf-8", $"serverpilot-audit-{DateTime.UtcNow:yyyyMMdd}.csv");
    }
    var bytes = JsonSerializer.SerializeToUtf8Bytes(rows, ApiJsonContext.Default.ListAuditItem);
    return TypedResults.File(bytes, "application/json; charset=utf-8", $"serverpilot-audit-{DateTime.UtcNow:yyyyMMdd}.json");
}));

api.MapGet("/direct-leases", (ServerStore store, string? serverId = null) => TypedResults.Ok(store.ListDirectLeases(serverId)));
api.MapPost("/servers/{id}/direct-lease", async (string id, DirectLeaseInput input, ServerStore store, SshOperations ssh, CancellationToken ct) =>
{
    if (!store.GetAllowDirectConnect())
        return TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse("系统设置已全局关闭「本机直连」功能，禁止下发直连凭证。如需使用请先前往系统设置开启。"), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: 403);
    return await SafeAsync(async () => TypedResults.Ok(await ssh.CreateDirectLeaseAsync(id, input.TtlSeconds, input.Note, "web", ct, input.ConfirmRisk)));
});
api.MapPost("/direct-leases/{leaseId}/consume", async (string leaseId, SshOperations ssh, CancellationToken ct) =>
    await SafeAsync(async () => TypedResults.Ok(await ssh.RevokeDirectLeaseAsync(leaseId, consumed: true, "web", ct))));
api.MapPost("/direct-leases/{leaseId}/revoke", async (string leaseId, SshOperations ssh, CancellationToken ct) =>
    await SafeAsync(async () => TypedResults.Ok(await ssh.RevokeDirectLeaseAsync(leaseId, consumed: false, "web", ct))));

// Single-lease token endpoint so local direct CLI/PowerShell/Bash scripts can trigger burn-after-connect without admin cookie
app.MapPost("/direct-leases/{leaseId}/consume", async Task<IResult> (string leaseId, HttpContext ctx, ServerStore store, SshOperations ssh, CancellationToken ct) =>
{
    var auth = ctx.Request.Headers.Authorization.ToString();
    if (!auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        return TypedResults.Unauthorized();
    var token = auth[7..].Trim();
    if (!store.VerifyDirectLeaseConsumeToken(leaseId, token))
        return TypedResults.Unauthorized();
    return await SafeAsync(async () => TypedResults.Ok(await ssh.RevokeDirectLeaseAsync(leaseId, consumed: true, "direct-cli", ct)));
});

app.MapGet("/staging-dl/{token}/{fileName}", IResult (string token, string fileName, HttpContext ctx) =>
{
    var vault = ctx.RequestServices.GetRequiredService<VaultKeyManager>();
    if (vault.IsSealed)
        return TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse("保险库当前处于锁定（Sealed）状态，临时下载通道已暂停服务。", VaultSealed: true), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: 423);
    var store = ctx.RequestServices.GetRequiredService<ServerStore>();
    var ssh = ctx.RequestServices.GetRequiredService<SshOperations>();
    var downloadTokens = ctx.RequestServices.GetRequiredService<StagingDownloadTokenService>();
    var security = ctx.RequestServices.GetRequiredService<PanelSecurityService>();
    var notifications = ctx.RequestServices.GetRequiredService<NotificationService>();
    var ip = ClientIp(ctx);
    var ua = ctx.Request.Headers.UserAgent.ToString();
    var locked = security.CheckLocked(ip, "staging-dl");
    if (locked.IsLocked)
    {
        ctx.Response.Headers["Retry-After"] = locked.RetryAfterSeconds.ToString();
        return TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse(locked.Reason), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: 429);
    }

    if (!downloadTokens.TryConsume(token, fileName, out var ticket, out var failReason))
    {
        var outcome = security.RecordFailure(ip, "staging-dl", ua);
        store.Audit("staging-dl", "-", "staging.link_download", "failed", $"临时下载链接校验失败（{failReason}）：{fileName} · UA: {ua}", clientIp: ip, alwaysRecordDetail: true);
        if (outcome.JustLocked)
        {
            store.Audit("staging-dl", "-", "auth.ip_blocked", "blocked", $"临时下载接口连续失败 {outcome.FailCount} 次（{failReason}），已封禁 IP {ip} {outcome.LockSeconds / 60} 分钟 · UA: {ua}", clientIp: ip, alwaysRecordDetail: true);
            notifications.Fire("security", "🚨 安全告警：暂存下载接口暴力试探已自动封禁 IP",
                $"来源 IP：{ip}\n失败次数：10 分钟内 {outcome.FailCount} 次\n封禁时长：{outcome.LockSeconds / 60} 分钟{(outcome.Escalated ? "（重复触发已升级封禁）" : "")}\n原因：{failReason}\nUA：{(string.IsNullOrEmpty(ua) ? "-" : ua)}", highPriority: true);
        }
        else if (outcome.JustWarned)
        {
            store.Audit("staging-dl", "-", "auth.brute_warn", "blocked", $"临时下载接口连续失败 {outcome.FailCount} 次（{failReason}）· UA: {ua}", clientIp: ip, alwaysRecordDetail: true);
            notifications.Fire("security", "⚠️ 安全告警：暂存下载接口连续鉴权失败",
                $"来源 IP：{ip}\n失败次数：10 分钟内 {outcome.FailCount} 次（达 {PanelSecurityService.LockThreshold} 次将自动封禁 IP）\n原因：{failReason}\nUA：{(string.IsNullOrEmpty(ua) ? "-" : ua)}", highPriority: true);
        }
        return TypedResults.NotFound(new ErrorResponse("下载链接无效、已过期或已使用。"));
    }

    Stream stream;
    try
    {
        stream = ssh.OpenStaged(ticket.FileName);
    }
    catch (Exception ex) when (ex is FileNotFoundException or ArgumentException)
    {
        store.Audit("staging-dl", "-", "staging.link_download", "failed", $"暂存文件已不存在：{ticket.FileName}", clientIp: ip, alwaysRecordDetail: true);
        return TypedResults.NotFound(new ErrorResponse("文件不存在或已过期清理。"));
    }

    security.RecordAuthSuccess(ip, "staging-dl");
    var len = stream.CanSeek ? stream.Length : 0;
    store.Audit("staging-dl", "-", "staging.link_download", "success", $"通过短时链接下载暂存文件：{ticket.FileName}（{len} B，第 {ticket.Downloads}/{ticket.MaxDownloads} 次，签发人：{ticket.IssuedBy}）", clientIp: ip, alwaysRecordDetail: true);
    return TypedResults.File(stream, "application/octet-stream", ticket.FileName, enableRangeProcessing: false);
}).RequireRateLimiting("login");

// --- Windows Agent Binary Hosting & One-Click Enrollment ---
api.MapGet("/agent/binary", (AgentBootstrapService agentBootstrap) => TypedResults.Ok(agentBootstrap.GetBinaryInfo()));
api.MapPost("/agent/binary", async (HttpRequest req, AgentBootstrapService agentBootstrap, ServerStore store, HttpContext ctx, CancellationToken ct) => await SafeAsync(async () =>
{
    if (!req.HasFormContentType) throw new ArgumentException("请选择 ServerPilot.Agent.exe 文件。");
    var form = await req.ReadFormAsync(ct);
    var file = form.Files.GetFile("file") ?? throw new ArgumentException("请选择 ServerPilot.Agent.exe 文件。");
    await using var stream = file.OpenReadStream();
    var info = await agentBootstrap.SaveUploadedBinaryAsync(stream, file.Length, ct);
    store.Audit("web", "-", "agent.binary_upload", "success", $"已更新托管 Windows Agent：v{info.Version} ({info.SizeBytes} B · SHA256={info.Sha256[..Math.Min(16, info.Sha256.Length)]}…)", clientIp: ClientIp(ctx), alwaysRecordDetail: true);
    return TypedResults.Ok(info);
})).DisableAntiforgery();
api.MapGet("/agent/enroll", (AgentBootstrapService agentBootstrap) => TypedResults.Ok(agentBootstrap.ListRecentTickets(15)));
api.MapPost("/agent/enroll", (AgentEnrollCreateInput input, AgentBootstrapService agentBootstrap, ServerStore store, HttpContext ctx) => Safe(() =>
{
    var fallbackBase = $"{ctx.Request.Scheme}://{ctx.Request.Host}";
    var res = agentBootstrap.CreateTicket(input, "web", fallbackBase);
    store.Audit("web", "-", "agent.enroll_create", "success", $"已签发 Windows 双向认证接入票据 #{res.Id}（端口 {res.Port} · 限用 {res.MaxUses} 次 · 有效期 {res.TtlSeconds}s）", clientIp: ClientIp(ctx), alwaysRecordDetail: true);
    return TypedResults.Ok(res);
}));
api.MapGet("/agent/enroll/{id}", IResult (string id, AgentBootstrapService agentBootstrap) =>
{
    var status = agentBootstrap.GetStatus(id);
    return status is null ? TypedResults.NotFound(new ErrorResponse("接入票据不存在或已过期清理。")) : TypedResults.Ok(status);
});
api.MapDelete("/agent/enroll/{id}", IResult (string id, AgentBootstrapService agentBootstrap, ServerStore store, HttpContext ctx) =>
{
    var ok = agentBootstrap.Revoke(id);
    if (ok) store.Audit("web", "-", "agent.enroll_revoke", "success", $"已手动吊销 Windows 一键接入票据 #{id}", clientIp: ClientIp(ctx), alwaysRecordDetail: true);
    return ok ? TypedResults.Ok(new OkResponse(true)) : TypedResults.NotFound(new ErrorResponse("接入票据不存在。"));
});

// Public short-lived mutual-auth enrollment endpoints (strictly authenticated by ticket + hubAuthKey)
app.MapGet("/agent-bootstrap/install.ps1", IResult (string? t, string? k, string? name, string? tags, int? port, AgentBootstrapService agentBootstrap, VaultKeyManager vault, PanelSecurityService security, ServerStore store, HttpContext ctx) =>
{
    if (vault.IsSealed)
        return TypedResults.Text("# ServerPilot 保险库当前已锁定 (Sealed)，请先在 Web 面板解锁后重试。", "text/plain; charset=utf-8", statusCode: 423);
    var ip = ClientIp(ctx);
    var ua = ctx.Request.Headers.UserAgent.ToString();
    var locked = security.CheckLocked(ip, "agent-enroll");
    if (locked.IsLocked)
    {
        ctx.Response.Headers["Retry-After"] = locked.RetryAfterSeconds.ToString();
        return TypedResults.Text($"# {locked.Reason}", "text/plain; charset=utf-8", statusCode: 429);
    }
    if (!agentBootstrap.TryValidateForBootstrap(t, k, out var failReason, out var enrollCtx) || enrollCtx is null)
    {
        security.RecordFailure(ip, "agent-enroll", ua);
        store.Audit("agent-enroll", "-", "agent.install_script", "failed", $"一键安装脚本双向凭据校验失败（{failReason}）", clientIp: ip, alwaysRecordDetail: true);
        return TypedResults.Text("Write-Host '[Error] 接入命令已失效、密钥不匹配、已过期或已用尽，请在 ServerPilot 面板重新生成。' -ForegroundColor Red", "text/plain; charset=utf-8", statusCode: 401);
    }
    var bin = agentBootstrap.GetBinaryInfo();
    if (!bin.Available)
        return TypedResults.Text("Write-Host '[Error] 服务端尚未托管 ServerPilot.Agent.exe。' -ForegroundColor Red", "text/plain; charset=utf-8", statusCode: 404);
    security.RecordAuthSuccess(ip, "agent-enroll");
    var script = agentBootstrap.RenderInstallPowerShellScript(t!.Trim(), k!.Trim(), enrollCtx, bin, name, tags, port);
    return TypedResults.Text(script, "text/plain; charset=utf-8");
}).RequireRateLimiting("login");

app.MapGet("/agent-bootstrap/agent.exe", IResult (string? t, string? k, AgentBootstrapService agentBootstrap, VaultKeyManager vault, PanelSecurityService security, ServerStore store, HttpContext ctx) =>
{
    if (vault.IsSealed)
        return TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse("保险库当前已锁定。", VaultSealed: true), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: 423);
    var ip = ClientIp(ctx);
    var ua = ctx.Request.Headers.UserAgent.ToString();
    var locked = security.CheckLocked(ip, "agent-enroll");
    if (locked.IsLocked)
    {
        ctx.Response.Headers["Retry-After"] = locked.RetryAfterSeconds.ToString();
        return TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse(locked.Reason), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: 429);
    }
    if (!agentBootstrap.TryValidateForBootstrap(t, k, out var failReason, out _))
    {
        security.RecordFailure(ip, "agent-enroll", ua);
        store.Audit("agent-enroll", "-", "agent.binary_download", "failed", $"Agent 下载鉴权失败（{failReason}）", clientIp: ip, alwaysRecordDetail: true);
        return TypedResults.Unauthorized();
    }
    var binPath = agentBootstrap.ResolveAgentBinaryPath();
    if (binPath is null) return TypedResults.NotFound(new ErrorResponse("服务端未找到 ServerPilot.Agent.exe。"));
    security.RecordAuthSuccess(ip, "agent-enroll");
    return TypedResults.PhysicalFile(binPath, "application/octet-stream", "ServerPilot.Agent.exe");
}).RequireRateLimiting("login");

app.MapPost("/agent-bootstrap/register", async Task<IResult> (HttpContext ctx, AgentBootstrapService agentBootstrap, VaultKeyManager vault, PanelSecurityService security, ServerStore store, SshOperations ssh, NotificationService notifications, CancellationToken ct) =>
{
    if (vault.IsSealed)
        return TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse("保险库当前已锁定，无法自动写入新主机（Agent 将保持重试直至解锁）。", VaultSealed: true), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: 423);
    var ip = ClientIp(ctx);
    var ua = ctx.Request.Headers.UserAgent.ToString();
    var locked = security.CheckLocked(ip, "agent-enroll");
    if (locked.IsLocked)
    {
        ctx.Response.Headers["Retry-After"] = locked.RetryAfterSeconds.ToString();
        return TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse(locked.Reason), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: 429);
    }

    var auth = ctx.Request.Headers.Authorization.ToString();
    var rawToken = auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) ? auth[7..].Trim() : "";
    if (string.IsNullOrEmpty(rawToken))
    {
        security.RecordFailure(ip, "agent-enroll", ua);
        return TypedResults.Unauthorized();
    }

    AgentRegisterPayload? payload;
    try
    {
        payload = await JsonSerializer.DeserializeAsync(ctx.Request.Body, ApiJsonContext.Default.AgentRegisterPayload, ct);
    }
    catch
    {
        return TypedResults.BadRequest(new ErrorResponse("请求 JSON 格式无效。"));
    }
    if (payload is null) return TypedResults.BadRequest(new ErrorResponse("注册载荷不能为空。"));

    static string NormalizeIp(string? raw)
    {
        var s = (raw ?? "").Trim();
        if (s.StartsWith("::ffff:", StringComparison.OrdinalIgnoreCase)) s = s[7..];
        return s;
    }

    var reportedHost = NormalizeIp(payload.Host);
    var remoteIp = NormalizeIp(ip);
    var effectiveHost = !string.IsNullOrWhiteSpace(reportedHost) && reportedHost is not ("127.0.0.1" or "::1" or "localhost")
        ? reportedHost
        : (!string.IsNullOrWhiteSpace(remoteIp) && remoteIp is not ("127.0.0.1" or "::1" or "unknown")
            ? remoteIp
            : (string.IsNullOrWhiteSpace(reportedHost) ? "127.0.0.1" : reportedHost));

    var port = payload.Port is >= 1 and <= 65535 ? payload.Port : 9527;
    var fp = (payload.HostFingerprint ?? "").Trim();
    var clientNonce = (payload.ClientNonce ?? "").Trim();
    var encryptedToken = (payload.EncryptedToken ?? "").Trim();
    var clientProof = (payload.ClientProof ?? "").Trim();

    if (string.IsNullOrWhiteSpace(fp) || string.IsNullOrWhiteSpace(clientNonce) ||
        string.IsNullOrWhiteSpace(encryptedToken) || string.IsNullOrWhiteSpace(clientProof))
        return TypedResults.BadRequest(new ErrorResponse("缺少双向认证必需字段（hostFingerprint / clientNonce / encryptedToken / clientProof）。"));

    try
    {
        var outcome = agentBootstrap.TryConsumeMutualEnrollment(
            rawToken,
            clientNonce,
            fp,
            encryptedToken,
            clientProof,
            (enrollCtx, decryptedAgentToken) =>
            {
                var desiredName = AgentBootstrapService.SanitizeNodeName(
                    !string.IsNullOrWhiteSpace(payload.Name) ? payload.Name
                    : (!string.IsNullOrWhiteSpace(enrollCtx.DefaultName) ? enrollCtx.DefaultName : payload.MachineName));

                var mergedTags = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var part in (enrollCtx.DefaultTags + "," + (payload.Tags ?? "")).Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
                    mergedTags.Add(part);
                if (mergedTags.Count == 0) mergedTags.Add("Windows");

                var all = store.List();
                var existing = all.FirstOrDefault(s =>
                    s.Transport == "agent" &&
                    string.Equals(s.Host, effectiveHost, StringComparison.OrdinalIgnoreCase) &&
                    s.Port == port);

                if (existing is null && enrollCtx.AllowOverwrite)
                {
                    existing = all.FirstOrDefault(s =>
                        s.Transport == "agent" &&
                        string.Equals(s.Name, desiredName, StringComparison.OrdinalIgnoreCase));
                }

                ServerView saved;
                bool updated;
                if (existing is not null && enrollCtx.AllowOverwrite)
                {
                    foreach (var oldTag in existing.Tags.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
                        mergedTags.Add(oldTag);
                    var note = string.IsNullOrWhiteSpace(existing.Notes)
                        ? (!string.IsNullOrWhiteSpace(payload.OsName) ? payload.OsName : "Windows Agent")
                        : existing.Notes;
                    saved = store.Save(existing.Id, new ServerInput(
                        existing.Name, effectiveHost, port, "agent", "agentToken",
                        decryptedAgentToken, null, null, fp, string.Join(", ", mergedTags), note,
                        UseServiceKey: false, TryKeyboard: false, Proxy: existing.Proxy, AllowedRemotePaths: existing.AllowedRemotePaths,
                        SharedKeyId: null, JumpServerId: existing.JumpServerId,
                        Provider: existing.Provider, Region: existing.Region, ExpiresAt: existing.ExpiresAt,
                        BillingCycle: existing.BillingCycle, RenewalPrice: existing.RenewalPrice,
                        TrafficLimitGb: existing.TrafficLimitGb, TrafficResetDay: existing.TrafficResetDay,
                        Disabled: false, SecurityTier: existing.SecurityTier, IsCanary: existing.IsCanary,
                        Transport: "agent", OsType: "windows"));
                    updated = true;
                }
                else
                {
                    var finalName = desiredName;
                    var suffix = 2;
                    while (all.Any(s => string.Equals(s.Name, finalName, StringComparison.OrdinalIgnoreCase)))
                        finalName = $"{desiredName}-{suffix++}";

                    var note = !string.IsNullOrWhiteSpace(payload.OsName) ? payload.OsName : "Windows Agent";
                    saved = store.Save(null, new ServerInput(
                        finalName, effectiveHost, port, "agent", "agentToken",
                        decryptedAgentToken, null, null, fp, string.Join(", ", mergedTags), note,
                        Transport: "agent", OsType: "windows"));
                    updated = false;
                }

                return new AgentEnrolledServerItem(saved.Id, saved.Name, saved.Host, saved.Port, updated, DateTimeOffset.UtcNow.ToString("O"));
            },
            out var enrolled,
            out var serverProof,
            out var failReason);

        if (outcome != AgentBootstrapService.EnrollConsumeOutcome.Ok || enrolled is null)
        {
            if (outcome != AgentBootstrapService.EnrollConsumeOutcome.TerminalGone)
                security.RecordFailure(ip, "agent-enroll", ua);
            store.Audit("agent-enroll", "-", "agent.enroll", "failed", $"自动回传注册被拒绝（{failReason}）", clientIp: ip, alwaysRecordDetail: true);
            var statusCode = outcome switch
            {
                AgentBootstrapService.EnrollConsumeOutcome.TerminalGone => 410,
                AgentBootstrapService.EnrollConsumeOutcome.MutualAuthFailed => 403,
                _ => 401
            };
            var msg = outcome switch
            {
                AgentBootstrapService.EnrollConsumeOutcome.TerminalGone => "接入票据已过期、已用尽或已被管理员吊销。",
                AgentBootstrapService.EnrollConsumeOutcome.MutualAuthFailed => "双向互认密钥校验或密钥解密失败，已拒绝非授权认领。",
                _ => "接入票据无效。"
            };
            return TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse(msg), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: statusCode);
        }

        security.RecordAuthSuccess(ip, "agent-enroll");
        store.Audit("agent-enroll", enrolled.ServerName, "agent.enroll", "success",
            $"Windows Agent 双向认证通过并自动{(enrolled.Updated ? "更新" : "接入")}：{enrolled.Host}:{enrolled.Port}（TLS 指纹已钉扎，随机单机密钥已加密入库）",
            clientIp: ip, alwaysRecordDetail: true);
        notifications.Fire("server", $"⚡ Windows 主机已双向认证接入：{enrolled.ServerName}",
            $"地址：{enrolled.Host}:{enrolled.Port}\n动作：{(enrolled.Updated ? "更新已有节点密钥与指纹" : "自动新增 Windows Agent 节点")}\n来源 IP：{ip}");

        var enrolledId = enrolled.ServerId;
        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(800);
                await ssh.GetSnapshot(enrolledId, "system", CancellationToken.None);
            }
            catch { }
        });

        return TypedResults.Ok(new AgentRegisterResult(
            true, enrolled.ServerId, enrolled.ServerName, enrolled.Host, enrolled.Port, enrolled.Updated,
            "双向认证通过，TLS 证书指纹与随机单机密钥已加密保存。",
            serverProof));
    }
    catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or TierVaultSealedException)
    {
        return TypedResults.BadRequest(new ErrorResponse(ex.Message));
    }
}).RequireRateLimiting("login");

app.MapMcp("/mcp");

var spaIndexPath = Path.Combine(app.Environment.WebRootPath ?? Path.Combine(app.Environment.ContentRootPath, "wwwroot"), "index.html");
foreach (var spaRoute in new[] { "/servers", "/workspace", "/keys", "/batch", "/files", "/connect", "/audit", "/settings", "/security" })
    app.MapGet(spaRoute, () => TypedResults.PhysicalFile(spaIndexPath, "text/html; charset=utf-8"));

app.Lifetime.ApplicationStopping.Register(() =>
{
    app.Services.GetRequiredService<AutoBackupService>().Dispose();
    app.Services.GetRequiredService<ExternalAuthService>().Dispose();
    app.Services.GetRequiredService<ZeroGateOfflineEmergencyService>().Dispose();
    app.Services.GetRequiredService<PushApprovalService>().Dispose();
    app.Services.GetRequiredService<TerminalSessionManager>().Dispose();
    app.Services.GetRequiredService<SshOperations>().Dispose();
    app.Services.GetRequiredService<AgentOperations>().Dispose();
    app.Services.GetRequiredService<TierVaultManager>().Dispose();
    app.Services.GetRequiredService<VaultKeyManager>().Dispose();
});
app.Run();

static void SetTrustedDeviceCookie(HttpContext ctx, MfaSecurityService mfa, ServerStore store, string ua)
{
    var days = store.GetTrustedDeviceDays();
    if (days <= 0) return;
    var token = mfa.IssueTrustedDeviceToken(store.GetSessionEpoch(), ua, days);
    ctx.Response.Cookies.Append(MfaSecurityService.TrustedDeviceCookieName, token, new CookieOptions
    {
        HttpOnly = true,
        SameSite = SameSiteMode.Lax,
        Secure = ctx.Request.IsHttps,
        MaxAge = TimeSpan.FromDays(days),
        IsEssential = true
    });
}

static (string ReasonLabel, string UserMessage) FormatMfaFailure(MfaVerifyResult res) => res.Status switch
{
    MfaVerifyStatus.Replay => (
        "动态码重放（同一 30 秒窗口已使用）",
        "该动态码已在当前 30 秒窗口使用过，请等待下一组 6 位动态码后再试。"),
    MfaVerifyStatus.ClockDrift => (
        $"疑似时钟偏差 {res.DriftSeconds:+#;-#;0}s",
        $"验证码与服务器存在约 {Math.Abs(res.DriftSeconds ?? 0)} 秒时钟偏差，请确认手机已开启自动校准时间后重试。"),
    MfaVerifyStatus.InvalidFormat => (
        "格式无效（非 6 位数字或 8 位恢复码）",
        "格式不正确：请输入 6 位动态验证码，或 8 位 MFA 应急恢复码（XXXX-XXXX），请勿误填保险库恢复密钥。"),
    _ => (
        "口令不匹配（可能选错验证器条目或恢复码已失效）",
        "6 位动态验证码或恢复码不正确，请确认手机验证器中选的是当前 ServerPilot 条目。")
};

static async Task CompleteWebLoginAsync(HttpContext ctx, ServerStore store, PanelSecurityService security, NotificationService notifications, string version, string ip, string ua, string methodLabel, TimeSpan? sessionLifetime = null)
{
    var epoch = store.GetSessionEpoch();
    var identity = new ClaimsIdentity([new Claim(ClaimTypes.Name, "admin"), new Claim("password-version", version), new Claim("session-epoch", epoch)], CookieAuthenticationDefaults.AuthenticationScheme);
    var props = sessionLifetime.HasValue
        ? new AuthenticationProperties { IsPersistent = false, AllowRefresh = false, ExpiresUtc = DateTimeOffset.UtcNow.Add(sessionLifetime.Value) }
        : new AuthenticationProperties();
    await ctx.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, new ClaimsPrincipal(identity), props);
    var loginOutcome = security.RecordWebLoginSuccess(ip, store);
    var loginDetail = loginOutcome.HadRecentFailures
        ? $"登录成功（{methodLabel}，注意：近 10 分钟内存在连续错误记录）· UA: {ua}"
        : (loginOutcome.IsNewIp ? $"新 IP 首次登录面板（{methodLabel}）· UA: {ua}" : $"登录成功（{methodLabel}）· UA: {ua}");
    store.Audit("web", "-", "auth.login", "success", loginDetail, clientIp: ip, alwaysRecordDetail: true);

    if (loginOutcome.HadRecentFailures)
    {
        notifications.Fire("security", "🚨 严重安全告警：连续输错密码后面板登录成功",
            $"方式：{methodLabel}\n来源 IP：{ip}{(loginOutcome.IsNewIp ? "（新 IP！）" : "")}\n近期失败：本 IP {loginOutcome.RecentFailuresFromIp} 次 / 全局 {loginOutcome.RecentGlobalFailures} 次\n浏览器/UA：{(string.IsNullOrEmpty(ua) ? "-" : ua)}\n时间：{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss}\n⚠️ 若非本人操作，请立即进入「安全与设置」点击「强制所有会话下线」并修改管理员密码！", highPriority: true);
    }
    else if (loginOutcome.IsNewIp)
    {
        notifications.Fire("security", "⚠️ 安全提醒：新 IP 登录管理面板",
            $"方式：{methodLabel}\n来源 IP：{ip}（首次出现）\n浏览器/UA：{(string.IsNullOrEmpty(ua) ? "-" : ua)}\n时间：{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss}\n若非本人操作，请立即在「安全与设置」点击「强制所有会话下线」并修改密码。", highPriority: true);
    }
    else
    {
        notifications.Fire("login", "ServerPilot 管理员登录", $"方式：{methodLabel}\n来源 IP：{ip}\n设备：{(string.IsNullOrEmpty(ua) ? "-" : ua)}\n时间：{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss}");
    }
}

static string ClientIp(HttpContext ctx)
{
    var ip = ctx.Connection.RemoteIpAddress;
    if (ip is null) return "";
    if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
    return ip.ToString();
}

static async Task<(string? Method, string? ClientName, string? ClientVersion, string? ToolName)> TryInspectMcpEnvelopeAsync(HttpRequest req, CancellationToken ct)
{
    if (!HttpMethods.IsPost(req.Method) || string.IsNullOrEmpty(req.ContentType) || !req.ContentType.Contains("json", StringComparison.OrdinalIgnoreCase))
        return (null, null, null, null);
    if (req.ContentLength is > 256 * 1024)
        return ("tools/call", null, null, null);

    req.EnableBuffering(bufferThreshold: 65536);
    try
    {
        using var ms = new MemoryStream();
        var buf = new byte[8192];
        var reachedEof = false;
        while (ms.Length < 65536)
        {
            var n = await req.Body.ReadAsync(buf.AsMemory(0, Math.Min(buf.Length, 65536 - (int)ms.Length)), ct);
            if (n == 0) { reachedEof = true; break; }
            ms.Write(buf, 0, n);
        }
        if (!reachedEof || ms.Length == 0)
            return ("tools/call", null, null, null);

        using var doc = JsonDocument.Parse(ms.ToArray());
        var root = doc.RootElement;
        if (root.ValueKind == JsonValueKind.Array && root.GetArrayLength() > 0)
        {
            string? m = null, cn = null, cv = null, tn = null;
            foreach (var item in root.EnumerateArray())
            {
                var (im, icn, icv, itn) = ParseMcpRpcObject(item);
                if (!string.IsNullOrEmpty(icn)) { cn = icn; cv = icv; }
                if (!string.IsNullOrEmpty(itn)) tn = itn;
                if (im is "initialize" or "tools/call" or "tools/list" || m is null) m = im ?? m;
            }
            return (m, cn, cv, tn);
        }
        return ParseMcpRpcObject(root);
    }
    catch
    {
        return (null, null, null, null);
    }
    finally
    {
        try { if (req.Body.CanSeek) req.Body.Position = 0; } catch { }
    }
}

static (string? Method, string? ClientName, string? ClientVersion, string? ToolName) ParseMcpRpcObject(JsonElement el)
{
    if (el.ValueKind != JsonValueKind.Object) return (null, null, null, null);
    string? method = el.TryGetProperty("method", out var mp) && mp.ValueKind == JsonValueKind.String ? mp.GetString() : null;
    string? clientName = null, clientVersion = null, toolName = null;
    if (el.TryGetProperty("params", out var pr) && pr.ValueKind == JsonValueKind.Object)
    {
        if (string.Equals(method, "initialize", StringComparison.OrdinalIgnoreCase)
            && pr.TryGetProperty("clientInfo", out var ci) && ci.ValueKind == JsonValueKind.Object)
        {
            if (ci.TryGetProperty("name", out var np) && np.ValueKind == JsonValueKind.String) clientName = np.GetString();
            if (ci.TryGetProperty("version", out var vp) && vp.ValueKind == JsonValueKind.String) clientVersion = vp.GetString();
        }
        else if (string.Equals(method, "tools/call", StringComparison.OrdinalIgnoreCase)
            && pr.TryGetProperty("name", out var tp) && tp.ValueKind == JsonValueKind.String)
        {
            toolName = tp.GetString();
        }
    }
    return (method, clientName, clientVersion, toolName);
}
static string Csv(string? v) => "\"" + (v ?? "").Replace("\"", "\"\"") + "\"";
static string? ValidatePassword(string? password, string? confirm)
{
    if (string.IsNullOrWhiteSpace(password) || password.Length is < 8 or > 1024) return "密码需要 8–1024 个字符，不能全为空格。";
    if (!Secrets.Equal(password, confirm ?? "")) return "两次输入的密码不一致。";
    if (password.Any(character => character < '!' || character > '~')) return "密码只能包含非空白的 ASCII 字符。";
    return null;
}
static IResult ServerError(string message) =>
    TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse(message), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: 500);
static IResult Safe(Func<IResult> action)
{
    try { return action(); }
    catch (VaultSealedException ex) { return TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse(ex.Message, VaultSealed: true), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: 423); }
    catch (TierVaultSealedException ex) { return TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse(ex.Message, LockedTier: ex.Tier), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: 423); }
    catch (MfaStepUpRequiredException ex) { return TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse(ex.Message, MfaRequired: true), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: 403); }
    catch (UnauthorizedAccessException ex) { return TypedResults.BadRequest(new ErrorResponse(ex.Message)); }
    catch (CommandGuardException ex) { return TypedResults.BadRequest(new ErrorResponse(ex.Message, ex.Level == "L2", ex.Level, ex.Rule, ex.Summary, ex.Impact)); }
    catch (Exception e) { return TypedResults.BadRequest(new ErrorResponse(Errors.Public(e))); }
}
static async Task<IResult> SafeAsync(Func<Task<IResult>> action)
{
    try { return await action(); }
    catch (VaultSealedException ex) { return TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse(ex.Message, VaultSealed: true), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: 423); }
    catch (TierVaultSealedException ex) { return TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse(ex.Message, LockedTier: ex.Tier), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: 423); }
    catch (MfaStepUpRequiredException ex) { return TypedResults.Content(JsonSerializer.Serialize(new ErrorResponse(ex.Message, MfaRequired: true), ApiJsonContext.Default.ErrorResponse), "application/json; charset=utf-8", statusCode: 403); }
    catch (UnauthorizedAccessException ex) { return TypedResults.BadRequest(new ErrorResponse(ex.Message)); }
    catch (CommandGuardException ex) { return TypedResults.BadRequest(new ErrorResponse(ex.Message, ex.Level == "L2", ex.Level, ex.Rule, ex.Summary, ex.Impact)); }
    catch (Exception e) { return TypedResults.BadRequest(new ErrorResponse(Errors.Public(e))); }
}

namespace ServerPilot
{
    public sealed class AuditCleanupService(ServerStore store, ILogger<AuditCleanupService> logger) : BackgroundService
    {
        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            using var timer = new PeriodicTimer(TimeSpan.FromHours(1));
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                try { store.CleanupAudit(); }
                catch (Exception error) { logger.LogError(error, "清理过期操作记录失败。"); }
            }
        }
    }
    public sealed class DirectLeaseCleanupService(ServerStore store, SshOperations ssh, VaultKeyManager vault, ILogger<DirectLeaseCleanupService> logger) : BackgroundService
    {
        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            try { await Task.Delay(TimeSpan.FromSeconds(3), stoppingToken); }
            catch (OperationCanceledException) { return; }

            var lastPrune = DateTimeOffset.MinValue;
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(15));
            do
            {
                if (vault.IsSealed) continue;
                try
                {
                    var pending = store.GetPendingCleanupLeases();
                    if (pending.Count > 0)
                    {
                        using var sem = new SemaphoreSlim(4);
                        await Task.WhenAll(pending.Select(async rec =>
                        {
                            await sem.WaitAsync(stoppingToken);
                            try
                            {
                                var consumed = rec.View.Status == "consumed" || rec.View.ConsumedAt is not null;
                                await ssh.RevokeDirectLeaseAsync(rec.View.Id, consumed, "lease-cleanup", stoppingToken, isExpiryCleanup: !consumed && rec.View.Status != "revoked");
                            }
                            catch (Exception ex)
                            {
                                logger.LogDebug(ex, "清理短时直连公钥 {LeaseId} 时暂未成功，将在下次重试。", rec.View.Id);
                            }
                            finally { sem.Release(); }
                        }));
                    }
                    if (DateTimeOffset.UtcNow - lastPrune > TimeSpan.FromHours(1))
                    {
                        store.CleanupOldDirectLeases();
                        lastPrune = DateTimeOffset.UtcNow;
                    }
                }
                catch (Exception ex)
                {
                    logger.LogError(ex, "巡检短时直连租约失败。");
                }
            }
            while (await timer.WaitForNextTickAsync(stoppingToken));
        }
    }
    public sealed class StagingCleanupService(SshOperations ssh, ILogger<StagingCleanupService> logger) : BackgroundService
    {
        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            try { await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken); }
            catch (OperationCanceledException) { return; }

            using var timer = new PeriodicTimer(TimeSpan.FromMinutes(15));
            do
            {
                try { ssh.CleanupExpiredStaging(deleteAll: false, actor: "system"); }
                catch (Exception ex) { logger.LogError(ex, "清理过期暂存文件失败。"); }
            }
            while (await timer.WaitForNextTickAsync(stoppingToken));
        }
    }
    public sealed class TierAutoSealService(TierVaultManager tierVault, ServerStore store, SshOperations ssh, TerminalSessionManager termMgr, NotificationService notifications, ILogger<TierAutoSealService> logger) : BackgroundService
    {
        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(10));
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                try
                {
                    var expiredTiers = tierVault.CheckAndSealExpired();
                    foreach (var tier in expiredTiers)
                    {
                        var ids = store.ListServerIdsByTier(tier);
                        var closed = termMgr.CloseSessionsForServers(ids);
                        ssh.CloseConnectionsForServers(ids);
                        var label = TierVaultManager.GetTierLabel(tier);
                        store.Audit("system", "-", "vault.tier_auto_seal", "success", $"{label} 临时解锁到期，已自动重锁擦除内存 DEK 并断开 {closed} 个终端会话", alwaysRecordDetail: true);
                        notifications.Fire("sensitive", $"🔒 {label} 已到期自动重新锁定", $"内存 DEK 已清零擦除，已断开 {closed} 个相关终端会话。");
                    }
                }
                catch (Exception ex)
                {
                    logger.LogDebug(ex, "检查安全域自动重锁时发生异常。");
                }
            }
        }
    }
    public sealed class AdminPasswordStore
    {
        public const int CurrentIterations = 600_000;
        private readonly string path;
        private string? salt;
        private string? hash;
        private int iterations = 150_000;
        private readonly object gate = new();
        public AdminPasswordStore(AppOptions options)
        {
            path = Path.Combine(options.DataDirectory, "admin-password.json");
            if (File.Exists(path))
            {
                var saved = JsonSerializer.Deserialize(File.ReadAllText(path), StorageJsonContext.Default.PasswordFile);
                if (saved is null || string.IsNullOrWhiteSpace(saved.Salt) || string.IsNullOrWhiteSpace(saved.Hash)) throw new InvalidOperationException("管理员密码文件损坏。");
                salt = saved.Salt;
                hash = saved.Hash;
                iterations = saved.Iterations is >= 100_000 and <= 5_000_000 ? saved.Iterations : 150_000;
            }
            else if (!string.IsNullOrEmpty(options.AdminPassword))
            {
                salt = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
                iterations = CurrentIterations;
                hash = Derive(options.AdminPassword, salt, iterations);
                Save(salt, hash, iterations);
            }
        }
        public bool IsConfigured { get { lock (gate) return salt is not null && hash is not null; } }
        public string? Version { get { lock (gate) return salt; } }
        public bool Verify(string value) => Authenticate(value) is not null;
        public string? Authenticate(string value)
        {
            if (value.Length > 1024) return null;
            lock (gate)
            {
                if (salt is null || hash is null) return null;
                return Secrets.Equal(hash, Derive(value, salt, iterations)) ? salt : null;
            }
        }
        public string? Initialize(string value)
        {
            lock (gate)
            {
                if (salt is not null || hash is not null) return null;
                var nextSalt = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
                var nextHash = Derive(value, nextSalt, CurrentIterations);
                Save(nextSalt, nextHash, CurrentIterations);
                salt = nextSalt; hash = nextHash; iterations = CurrentIterations;
                return nextSalt;
            }
        }
        public bool Change(string current, string value)
        {
            lock (gate)
            {
                if (Authenticate(current) is null) return false;
                var nextSalt = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
                var nextHash = Derive(value, nextSalt, CurrentIterations);
                Save(nextSalt, nextHash, CurrentIterations);
                salt = nextSalt; hash = nextHash; iterations = CurrentIterations;
                return true;
            }
        }
        private void Save(string savedSalt, string savedHash, int savedIterations)
        {
            var temp = path + ".tmp";
            File.WriteAllText(temp, JsonSerializer.Serialize(new PasswordFile(savedSalt, savedHash, savedIterations), StorageJsonContext.Default.PasswordFile));
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(temp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            File.Move(temp, path, true);
        }
        private static string Derive(string value, string salt, int iter) =>
            Convert.ToBase64String(Rfc2898DeriveBytes.Pbkdf2(value, Convert.FromBase64String(salt), iter, HashAlgorithmName.SHA256, 32));
    }

    public sealed class AppOptions
    {
        private byte[]? _bootstrapEncryptionKey;
        public string DataDirectory { get; }
        public string StagingDirectory { get; }
        public string? AdminPassword { get; }
        public string[] AllowedHosts { get; }
        public string? TwoFactorCode { get; }
        public string? ServiceKeyPath { get; }
        public string? ServiceKeyPassphrase { get; }
        public bool AutoGeneratedKey { get; }
        public string KeyMode { get; }
        public string? EncryptionKeyFilePath { get; }

        private AppOptions(string dataDirectory, string stagingDirectory, string? adminPassword, byte[]? bootstrapEncryptionKey, string[] allowedHosts,
            string? twoFactorCode, string? serviceKeyPath, string? serviceKeyPassphrase, bool autoGeneratedKey, string keyMode, string? encryptionKeyFilePath)
        {
            DataDirectory = dataDirectory;
            StagingDirectory = stagingDirectory;
            AdminPassword = adminPassword;
            _bootstrapEncryptionKey = bootstrapEncryptionKey;
            AllowedHosts = allowedHosts;
            TwoFactorCode = twoFactorCode;
            ServiceKeyPath = serviceKeyPath;
            ServiceKeyPassphrase = serviceKeyPassphrase;
            AutoGeneratedKey = autoGeneratedKey;
            KeyMode = keyMode;
            EncryptionKeyFilePath = encryptionKeyFilePath;
        }

        public byte[]? TakeBootstrapEncryptionKey()
        {
            var key = _bootstrapEncryptionKey;
            _bootstrapEncryptionKey = null;
            return key;
        }

        public static AppOptions Load(IConfiguration c, IConfiguration fileConfig, string root)
        {
            var dirSetting = fileConfig["ServerPilot:DataDir"];
            var dir = Path.GetFullPath(!string.IsNullOrWhiteSpace(dirSetting)
                ? (Path.IsPathRooted(dirSetting) ? dirSetting : Path.Combine(root, dirSetting))
                : (c["SERVERPILOT_DATA_DIR"] ?? c["ServerPilot:DataDir"] ?? Path.Combine(root, "data")));
            Directory.CreateDirectory(dir);
            if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

            var admin = c["SERVERPILOT_ADMIN_PASSWORD"] ?? c["ServerPilot:AdminPassword"];
            if (!string.IsNullOrEmpty(admin))
            {
                if (admin.Length < 8 || admin.Length > 1024 || admin.Any(character => character < '!' || character > '~'))
                    throw new InvalidOperationException("Set SERVERPILOT_ADMIN_PASSWORD to 8–1024 non-whitespace ASCII characters.");
            }
            else
            {
                admin = null;
            }

            var configuredKey = c["SERVERPILOT_ENCRYPTION_KEY"] ?? c["ServerPilot:EncryptionKey"];
            var configuredKeyFile = c["SERVERPILOT_ENCRYPTION_KEY_FILE"] ?? c["ServerPilot:EncryptionKeyFile"];
            var sealedPath = Path.Combine(dir, "vault.sealed.json");
            byte[]? bytes = null;
            var autoGeneratedKey = false;
            var keyMode = "local_key_file";
            string? resolvedKeyFilePath = null;

            if (!string.IsNullOrWhiteSpace(configuredKey))
            {
                try { bytes = Convert.FromBase64String(configuredKey.Trim()); }
                catch { throw new InvalidOperationException("SERVERPILOT_ENCRYPTION_KEY must be base64 for 32 random bytes."); }
                if (bytes.Length != 32) throw new InvalidOperationException("SERVERPILOT_ENCRYPTION_KEY must be base64 for 32 random bytes.");
                keyMode = "external_env";
            }
            else if (!string.IsNullOrWhiteSpace(configuredKeyFile))
            {
                var rawPath = configuredKeyFile.Trim();
                resolvedKeyFilePath = Path.GetFullPath(Path.IsPathRooted(rawPath) ? rawPath : Path.Combine(root, rawPath));
                var keyDir = Path.GetDirectoryName(resolvedKeyFilePath);
                if (!string.IsNullOrEmpty(keyDir)) Directory.CreateDirectory(keyDir);

                if (File.Exists(resolvedKeyFilePath))
                {
                    try { bytes = Convert.FromBase64String(File.ReadAllText(resolvedKeyFilePath).Trim()); }
                    catch { throw new InvalidOperationException("SERVERPILOT_ENCRYPTION_KEY_FILE 指定的文件格式损坏。"); }
                    if (bytes.Length != 32) throw new InvalidOperationException("SERVERPILOT_ENCRYPTION_KEY_FILE 指定的密钥长度无效（应为 32 字节 Base64）。");
                }
                else
                {
                    var dbFile = new FileInfo(Path.Combine(dir, "serverpilot.db"));
                    var keyCheckFile = new FileInfo(Path.Combine(dir, ".keycheck"));
                    if (dbFile is { Exists: true, Length: > 0 } || keyCheckFile is { Exists: true, Length: > 0 })
                        throw new InvalidOperationException("检测到已有数据文件，但 SERVERPILOT_ENCRYPTION_KEY_FILE 指向的外部密钥文件不存在。");
                    bytes = RandomNumberGenerator.GetBytes(32);
                    var tempKeyPath = resolvedKeyFilePath + ".tmp";
                    File.WriteAllText(tempKeyPath, Convert.ToBase64String(bytes));
                    if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(tempKeyPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                    File.Move(tempKeyPath, resolvedKeyFilePath, true);
                    autoGeneratedKey = true;
                }
                keyMode = "external_key_file";
            }
            else if (File.Exists(sealedPath))
            {
                // Vault seal mode: master DEK stays encrypted inside data/vault.sealed.json until unsealed in memory.
                bytes = null;
                keyMode = "vault_sealed";
            }
            else
            {
                var keyFilePath = Path.Combine(dir, ".encryption-key");
                if (File.Exists(keyFilePath))
                {
                    try { bytes = Convert.FromBase64String(File.ReadAllText(keyFilePath).Trim()); }
                    catch { throw new InvalidOperationException("数据目录中的 .encryption-key 文件格式损坏。"); }
                    if (bytes.Length != 32) throw new InvalidOperationException("数据目录中的 .encryption-key 文件长度无效。");
                }
                else
                {
                    var dbFile = new FileInfo(Path.Combine(dir, "serverpilot.db"));
                    var keyCheckFile = new FileInfo(Path.Combine(dir, ".keycheck"));
                    if (dbFile is { Exists: true, Length: > 0 } || keyCheckFile is { Exists: true, Length: > 0 })
                        throw new InvalidOperationException("检测到已有数据文件，但缺少加密密钥。请设置 SERVERPILOT_ENCRYPTION_KEY / SERVERPILOT_ENCRYPTION_KEY_FILE 或恢复数据目录中的 .encryption-key 文件。");
                    bytes = RandomNumberGenerator.GetBytes(32);
                    var tempKeyPath = keyFilePath + ".tmp";
                    File.WriteAllText(tempKeyPath, Convert.ToBase64String(bytes));
                    if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(tempKeyPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                    File.Move(tempKeyPath, keyFilePath, true);
                    autoGeneratedKey = true;
                }
                keyMode = "local_key_file";
            }

            var allowedHostsRaw = new[] { fileConfig["ServerPilot:AllowedHosts"], c["SERVERPILOT_ALLOWED_HOSTS"], "*" }
                .First(value => !string.IsNullOrWhiteSpace(value))!;
            var hosts = allowedHostsRaw.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
            var twoFactor = c["SERVERPILOT_2FA_CODE"];
            if (!string.IsNullOrEmpty(twoFactor) && twoFactor.Length > 128) throw new InvalidOperationException("SERVERPILOT_2FA_CODE 过长。");
            var serviceKey = c["SERVERPILOT_SERVICE_KEY_PATH"] ?? c["SERVERPILOT_AGENT_KEY_PATH"];
            if (!string.IsNullOrWhiteSpace(serviceKey) && (!File.Exists(serviceKey) || serviceKey.Length > 2048))
                throw new InvalidOperationException("SERVERPILOT_SERVICE_KEY_PATH 指向的文件不存在。");
            var servicePassphrase = c["SERVERPILOT_SERVICE_KEY_PASSPHRASE"];
            if (!string.IsNullOrEmpty(servicePassphrase) && servicePassphrase.Length > 4096)
                throw new InvalidOperationException("SERVERPILOT_SERVICE_KEY_PASSPHRASE 过长。");
            return new(dir, Path.Combine(dir, "staging"), admin, bytes, hosts, string.IsNullOrWhiteSpace(twoFactor) ? null : twoFactor.Trim(),
                string.IsNullOrWhiteSpace(serviceKey) ? null : Path.GetFullPath(serviceKey), string.IsNullOrEmpty(servicePassphrase) ? null : servicePassphrase,
                autoGeneratedKey, keyMode, resolvedKeyFilePath);
        }
    }
    public static class AppBuildInfo
    {
        public static readonly string Version = ResolveVersion();
        public static readonly string BuildTimeUtc = ResolveBuildTimeUtc();

        private static string ResolveVersion()
        {
            var asm = typeof(AppBuildInfo).Assembly;
            var infoVer = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
            if (!string.IsNullOrWhiteSpace(infoVer))
            {
                var plus = infoVer.IndexOf('+');
                var clean = (plus > 0 ? infoVer[..plus] : infoVer).Trim();
                if (!string.IsNullOrEmpty(clean)) return clean;
            }
            var fileVer = asm.GetCustomAttribute<AssemblyFileVersionAttribute>()?.Version;
            if (!string.IsNullOrWhiteSpace(fileVer)) return fileVer.Trim();
            return asm.GetName().Version?.ToString() ?? "0.0.0.0";
        }

        private static string ResolveBuildTimeUtc()
        {
            var asm = typeof(AppBuildInfo).Assembly;
            foreach (var meta in asm.GetCustomAttributes<AssemblyMetadataAttribute>())
            {
                if (string.Equals(meta.Key, "BuildTimeUtc", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(meta.Value))
                    return meta.Value.Trim();
            }
            try
            {
                if (!string.IsNullOrWhiteSpace(asm.Location) && File.Exists(asm.Location))
                    return File.GetLastWriteTimeUtc(asm.Location).ToString("yyyy-MM-ddTHH:mm:ssZ");
            }
            catch { }
            return "";
        }
    }
    public static class Secrets
    {
        public static bool Equal(string a, string b) => CryptographicOperations.FixedTimeEquals(SHA256.HashData(Encoding.UTF8.GetBytes(a)), SHA256.HashData(Encoding.UTF8.GetBytes(b)));
    }
    public static class Errors
    {
        public static string Public(Exception e) => e switch
        {
            ArgumentException or InvalidOperationException or FileNotFoundException => e.Message,
            TimeoutException or OperationCanceledException => "操作超时或已取消；远程命令可能仍在运行。",
            Renci.SshNet.Common.SshAuthenticationException => "SSH 认证失败，请检查用户名和凭据。",
            Renci.SshNet.Common.SshException => "SSH 连接失败：请检查网络、主机指纹和 SSH 配置。",
            System.Net.Sockets.SocketException se => $"网络连接失败（{se.SocketErrorCode}），请检查服务器地址、端口和网络。",
            _ => "操作失败。请检查连接、路径及文件权限。"
        };
    }
}
