using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using ServerPilot.Agent;
using ServerPilot.AgentProtocol;

var options = AgentOptions.LoadAndParse(args);
if (options.ShowHelp)
{
    AgentOptions.PrintHelp();
    return 0;
}

using var cert = TlsIdentity.LoadOrCreateCertificate(AppContext.BaseDirectory, forceRotate: options.RotateCert);
var fingerprint = TlsIdentity.GetFingerprint(cert);

if (options.RotateToken || string.IsNullOrWhiteSpace(options.Token))
{
    options.EnsureAndPersistToken(forceRotate: options.RotateToken);
}

if (options.ShowInfo)
{
    PrintConnectionInfo(options, fingerprint);
    return 0;
}

if (options.InstallService)
{
    var hasEnrollRequest = options.HasPendingEnrollArgs();
    if (hasEnrollRequest)
    {
        PendingEnrollStore.Save(options.ToPendingEnrollFile());
        Console.WriteLine($"[Enroll] 已将临时双向认领凭据保存至根目录：{PendingEnrollStore.FilePath}");
    }

    var rc = ServiceInstaller.Install(options);
    if (rc == 0) PrintConnectionInfo(options, fingerprint);
    if (rc != 0 || !hasEnrollRequest) return rc;

    // The installed Windows Service reads pending-enroll.json on startup and performs mutual-auth enrollment.
    // Wait briefly so we can print immediate feedback; if the hub is unreachable, the service keeps retrying across reboots.
    Console.WriteLine("[Enroll] 等待后台服务完成双向认证回传（最多等待 8 秒）...");
    for (var i = 0; i < 20; i++)
    {
        if (!PendingEnrollStore.Exists())
        {
            Console.WriteLine("[OK] 双向认证回传成功！本机已自动添加到 ServerPilot，临时认领文件已自动销毁。");
            return 0;
        }
        await Task.Delay(400);
    }

    Console.WriteLine($"[Pending] 当前暂未连通 ServerPilot，临时认领文件保留在 {PendingEnrollStore.FilePath}。");
    Console.WriteLine("[Pending] 后台服务将按间隔持续自动重试（重启电脑后同样继续），直到双向认证通过并自动销毁临时文件。");
    return 0;
}

if (options.RegisterWithHub)
{
    PendingEnrollFile? pending = options.HasPendingEnrollArgs()
        ? options.ToPendingEnrollFile()
        : PendingEnrollStore.TryLoad();

    if (pending is null)
    {
        Console.WriteLine("[Error] '--register' requires '--hub', '--enroll-token', and '--hub-key' (or an existing pending-enroll.json).");
        return 1;
    }

    PendingEnrollStore.Save(pending);
    var outcome = await HubRegistrar.TryRegisterOnceAsync(options, fingerprint, pending, CancellationToken.None);
    if (outcome == EnrollAttemptOutcome.Success)
    {
        PendingEnrollStore.SecureDelete();
        Console.WriteLine("[OK] 临时认领文件已安全销毁。");
        return 0;
    }

    Console.WriteLine($"[Pending] 本次回传未完成，临时认领文件已保留于 {PendingEnrollStore.FilePath}，Agent 启动后将自动按间隔持续重试。");
    return 1;
}

if (options.UninstallService)
{
    return ServiceInstaller.Uninstall();
}

if (options.RunAsService && OperatingSystem.IsWindows())
{
    ServiceBase.Run(new ServerPilotWindowsService(options, cert, fingerprint));
    return 0;
}

var isAdmin = CheckIsAdministrator();
PrintBanner(options, fingerprint, isAdmin);

using var appCts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    Console.WriteLine("[ServerPilot.Agent] Shutting down...");
    appCts.Cancel();
};

await AgentRunner.RunAsync(options, cert, fingerprint, isAdmin, appCts.Token);
return 0;

static bool CheckIsAdministrator()
{
    if (!OperatingSystem.IsWindows()) return false;
    using var identity = WindowsIdentity.GetCurrent();
    return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
}

static void PrintConnectionInfo(AgentOptions options, string fingerprint)
{
    Console.WriteLine("=================================================================");
    Console.WriteLine("  ServerPilot.Agent — 连接配置信息（填入 ServerPilot 面板）");
    Console.WriteLine("=================================================================");
    Console.WriteLine($"  监听地址   : {options.Host}:{options.Port}");
    Console.WriteLine($"  TLS 指纹   : {fingerprint}");
    Console.WriteLine($"  Agent 密钥 : {options.Token}");
    Console.WriteLine($"  配置文件   : {Path.Combine(AppContext.BaseDirectory, AgentOptions.ConfigFileName)}");
    Console.WriteLine("=================================================================");
}

static void PrintBanner(AgentOptions options, string fingerprint, bool isAdmin)
{
    Console.WriteLine("=================================================================");
    Console.WriteLine("  ServerPilot.Agent — Windows TLS Remote Agent (v1.0.0)");
    Console.WriteLine("=================================================================");
    Console.WriteLine($"  Listen      : {options.Host}:{options.Port} (TLS 1.2/1.3)");
    Console.WriteLine($"  Machine     : {Environment.MachineName} ({RuntimeInformation.OSDescription.Trim()})");
    Console.WriteLine($"  User        : {Environment.UserName}");
    Console.WriteLine($"  Fingerprint : {fingerprint}");
    Console.WriteLine($"  Agent Token : {options.Token}");
    var prev = Console.ForegroundColor;
    Console.ForegroundColor = isAdmin ? ConsoleColor.Green : ConsoleColor.Yellow;
    Console.WriteLine(isAdmin
        ? "  Privilege   : ADMINISTRATOR"
        : "  Privilege   : STANDARD USER (some services/event logs require Admin)");
    Console.ForegroundColor = prev;
    Console.WriteLine("=================================================================");
}

internal static class AgentRunner
{
    private sealed class FailBucket
    {
        public int Count;
        public DateTimeOffset WindowStart;
        public DateTimeOffset LockedUntil;
    }

    private static readonly ConcurrentDictionary<string, FailBucket> AuthFailures = new(StringComparer.OrdinalIgnoreCase);

    public static async Task RunAsync(AgentOptions options, X509Certificate2 cert, string fingerprint, bool isAdmin, CancellationToken ct)
    {
        SystemMonitor.StartBackgroundSampler(ct);
        _ = Task.Run(() => HubRegistrar.RunBackgroundEnrollmentLoopAsync(options, fingerprint, ct), ct);

        var ip = IPAddress.Parse(options.Host);
        var listener = new TcpListener(ip, options.Port);
        listener.Start();
        Console.WriteLine($"[ServerPilot.Agent] TLS listener active on {options.Host}:{options.Port} (FP={fingerprint})");

        try
        {
            while (!ct.IsCancellationRequested)
            {
                TcpClient tcpClient;
                try
                {
                    tcpClient = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                _ = HandleConnectionAsync(tcpClient, options, cert, isAdmin, ct);
            }
        }
        finally
        {
            listener.Stop();
        }
    }

    private static bool IsIpLocked(string ip)
    {
        if (AuthFailures.TryGetValue(ip, out var b) && b.LockedUntil > DateTimeOffset.UtcNow)
            return true;
        return false;
    }

    private static void RecordAuthFail(string ip)
    {
        var now = DateTimeOffset.UtcNow;
        var b = AuthFailures.GetOrAdd(ip, _ => new FailBucket { WindowStart = now });
        lock (b)
        {
            if (now - b.WindowStart > TimeSpan.FromMinutes(5))
            {
                b.Count = 0;
                b.WindowStart = now;
            }
            b.Count++;
            if (b.Count >= 10)
            {
                b.LockedUntil = now.AddMinutes(5);
                b.Count = 0;
            }
        }
    }

    private static void ClearAuthFail(string ip) => AuthFailures.TryRemove(ip, out _);

    private static bool ConstantTimeEquals(string? a, string? b)
    {
        if (string.IsNullOrEmpty(a) || string.IsNullOrEmpty(b)) return false;
        var ba = Encoding.UTF8.GetBytes(a);
        var bb = Encoding.UTF8.GetBytes(b);
        return ba.Length == bb.Length && CryptographicOperations.FixedTimeEquals(ba, bb);
    }

    private static async Task HandleConnectionAsync(
        TcpClient tcpClient,
        AgentOptions options,
        X509Certificate2 cert,
        bool isAdmin,
        CancellationToken ct)
    {
        var remoteIp = (tcpClient.Client.RemoteEndPoint as IPEndPoint)?.Address.ToString() ?? "unknown";
        var remoteEndPoint = tcpClient.Client.RemoteEndPoint?.ToString() ?? "unknown";

        using (tcpClient)
        {
            if (IsIpLocked(remoteIp))
            {
                Console.WriteLine($"[ServerPilot.Agent] Rejected locked IP: {remoteEndPoint}");
                return;
            }

            tcpClient.NoDelay = true;
            await using var rawStream = tcpClient.GetStream();
            await using var tlsStream = new SslStream(rawStream, leaveInnerStreamOpen: false);
            using var sendLock = new SemaphoreSlim(1, 1);

            try
            {
                using var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                handshakeCts.CancelAfter(TimeSpan.FromSeconds(10));

                await tlsStream.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = cert,
                    ClientCertificateRequired = false,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                }, handshakeCts.Token).ConfigureAwait(false);

                var authMsg = await AgentFraming.ReceiveAsync(tlsStream, handshakeCts.Token).ConfigureAwait(false);
                if (authMsg is null || authMsg.Type != AgentMessageTypes.Auth)
                {
                    await AgentFraming.SendAsync(tlsStream, new AgentMessage
                    {
                        Type = AgentMessageTypes.AuthFail,
                        Message = "Expected auth message."
                    }, sendLock, ct).ConfigureAwait(false);
                    return;
                }

                if (!ConstantTimeEquals(authMsg.Token, options.Token))
                {
                    RecordAuthFail(remoteIp);
                    Console.WriteLine($"[ServerPilot.Agent] Auth failed from {remoteEndPoint}");
                    await AgentFraming.SendAsync(tlsStream, new AgentMessage
                    {
                        Type = AgentMessageTypes.AuthFail,
                        Message = "Invalid agent token."
                    }, sendLock, ct).ConfigureAwait(false);
                    return;
                }

                ClearAuthFail(remoteIp);

                var sysInfo = new AgentSystemInfo
                {
                    MachineName = Environment.MachineName,
                    OsName = RuntimeInformation.OSDescription.Trim(),
                    OsVersion = Environment.OSVersion.Version.ToString(),
                    Architecture = RuntimeInformation.OSArchitecture.ToString(),
                    UserName = Environment.UserName,
                    IsAdmin = isAdmin,
                    WorkingDirectory = Environment.CurrentDirectory,
                    AgentVersion = "1.0.0",
                    SupportsPty = OperatingSystem.IsWindows()
                };

                await AgentFraming.SendAsync(tlsStream, new AgentMessage
                {
                    Type = AgentMessageTypes.AuthOk,
                    SystemInfo = sysInfo
                }, sendLock, ct).ConfigureAwait(false);

                while (!ct.IsCancellationRequested)
                {
                    var msg = await AgentFraming.ReceiveAsync(tlsStream, ct).ConfigureAwait(false);
                    if (msg is null) break;

                    switch (msg.Type)
                    {
                        case AgentMessageTypes.Ping:
                            await SendReplyAsync(tlsStream, sendLock, new AgentMessage
                            {
                                Type = AgentMessageTypes.Pong,
                                RequestId = msg.RequestId
                            }, ct).ConfigureAwait(false);
                            break;

                        case AgentMessageTypes.Exec when msg.Exec is not null && !string.IsNullOrEmpty(msg.RequestId):
                            var execReqId = msg.RequestId;
                            var execReq = msg.Exec;
                            _ = Task.Run(async () =>
                            {
                                var res = await CmdExecutor.ExecuteAsync(execReq, ct).ConfigureAwait(false);
                                await SendReplyAsync(tlsStream, sendLock, new AgentMessage
                                {
                                    Type = AgentMessageTypes.ExecResult,
                                    RequestId = execReqId,
                                    ExecResult = res
                                }, ct).ConfigureAwait(false);
                            }, ct);
                            break;

                        case AgentMessageTypes.GetMetrics when !string.IsNullOrEmpty(msg.RequestId):
                            var metricsReqId = msg.RequestId;
                            _ = Task.Run(async () =>
                            {
                                var metrics = SystemMonitor.Collect();
                                await SendReplyAsync(tlsStream, sendLock, new AgentMessage
                                {
                                    Type = AgentMessageTypes.MetricsResult,
                                    RequestId = metricsReqId,
                                    Metrics = metrics
                                }, ct).ConfigureAwait(false);
                            }, ct);
                            break;

                        case AgentMessageTypes.StartProcess when msg.StartProcess is not null && !string.IsNullOrEmpty(msg.RequestId):
                            var spId = msg.RequestId;
                            var spReq = msg.StartProcess;
                            _ = Task.Run(async () =>
                            {
                                var res = await NodeOperations.StartProcessAsync(spReq, ct).ConfigureAwait(false);
                                await SendReplyAsync(tlsStream, sendLock, new AgentMessage
                                {
                                    Type = AgentMessageTypes.StartProcessResult,
                                    RequestId = spId,
                                    StartProcessResult = res
                                }, ct).ConfigureAwait(false);
                            }, ct);
                            break;

                        case AgentMessageTypes.ListProcesses when !string.IsNullOrEmpty(msg.RequestId):
                            var lpId = msg.RequestId;
                            var lpReq = msg.ListProcesses ?? new AgentListProcessesRequest();
                            _ = Task.Run(async () =>
                            {
                                var res = NodeOperations.ListProcesses(lpReq);
                                await SendReplyAsync(tlsStream, sendLock, new AgentMessage
                                {
                                    Type = AgentMessageTypes.ListProcessesResult,
                                    RequestId = lpId,
                                    ProcessesResult = res
                                }, ct).ConfigureAwait(false);
                            }, ct);
                            break;

                        case AgentMessageTypes.KillProcess when msg.KillProcess is not null && !string.IsNullOrEmpty(msg.RequestId):
                            var kpId = msg.RequestId;
                            var kpReq = msg.KillProcess;
                            _ = Task.Run(async () =>
                            {
                                var res = NodeOperations.KillProcess(kpReq);
                                await SendReplyAsync(tlsStream, sendLock, new AgentMessage
                                {
                                    Type = AgentMessageTypes.KillProcessResult,
                                    RequestId = kpId,
                                    ActionResult = res
                                }, ct).ConfigureAwait(false);
                            }, ct);
                            break;

                        case AgentMessageTypes.ListServices when !string.IsNullOrEmpty(msg.RequestId):
                            var lsId = msg.RequestId;
                            var lsReq = msg.ListServices ?? new AgentListServicesRequest();
                            _ = Task.Run(async () =>
                            {
                                var res = NodeOperations.ListServices(lsReq);
                                await SendReplyAsync(tlsStream, sendLock, new AgentMessage
                                {
                                    Type = AgentMessageTypes.ListServicesResult,
                                    RequestId = lsId,
                                    ServicesResult = res
                                }, ct).ConfigureAwait(false);
                            }, ct);
                            break;

                        case AgentMessageTypes.ControlService when msg.ControlService is not null && !string.IsNullOrEmpty(msg.RequestId):
                            var csId = msg.RequestId;
                            var csReq = msg.ControlService;
                            _ = Task.Run(async () =>
                            {
                                var res = NodeOperations.ControlService(csReq);
                                await SendReplyAsync(tlsStream, sendLock, new AgentMessage
                                {
                                    Type = AgentMessageTypes.ControlServiceResult,
                                    RequestId = csId,
                                    ActionResult = res
                                }, ct).ConfigureAwait(false);
                            }, ct);
                            break;

                        case AgentMessageTypes.ListFiles when !string.IsNullOrEmpty(msg.RequestId):
                            var lfId = msg.RequestId;
                            var lfReq = msg.ListFiles ?? new AgentListFilesRequest();
                            _ = Task.Run(async () =>
                            {
                                var res = NodeOperations.ListFiles(lfReq);
                                await SendReplyAsync(tlsStream, sendLock, new AgentMessage
                                {
                                    Type = AgentMessageTypes.ListFilesResult,
                                    RequestId = lfId,
                                    FilesResult = res
                                }, ct).ConfigureAwait(false);
                            }, ct);
                            break;

                        case AgentMessageTypes.ReadFile when msg.ReadFile is not null && !string.IsNullOrEmpty(msg.RequestId):
                            var rfId = msg.RequestId;
                            var rfReq = msg.ReadFile;
                            _ = Task.Run(async () =>
                            {
                                var res = NodeOperations.ReadFile(rfReq);
                                await SendReplyAsync(tlsStream, sendLock, new AgentMessage
                                {
                                    Type = AgentMessageTypes.ReadFileResult,
                                    RequestId = rfId,
                                    ReadFileResult = res
                                }, ct).ConfigureAwait(false);
                            }, ct);
                            break;

                        case AgentMessageTypes.WriteFile when msg.WriteFile is not null && !string.IsNullOrEmpty(msg.RequestId):
                            var wfId = msg.RequestId;
                            var wfReq = msg.WriteFile;
                            _ = Task.Run(async () =>
                            {
                                var res = NodeOperations.WriteFile(wfReq);
                                await SendReplyAsync(tlsStream, sendLock, new AgentMessage
                                {
                                    Type = AgentMessageTypes.WriteFileResult,
                                    RequestId = wfId,
                                    WriteFileResult = res
                                }, ct).ConfigureAwait(false);
                            }, ct);
                            break;

                        case AgentMessageTypes.PatchFile when msg.PatchFile is not null && !string.IsNullOrEmpty(msg.RequestId):
                            var pfId = msg.RequestId;
                            var pfReq = msg.PatchFile;
                            _ = Task.Run(async () =>
                            {
                                var res = NodeOperations.PatchFile(pfReq);
                                await SendReplyAsync(tlsStream, sendLock, new AgentMessage
                                {
                                    Type = AgentMessageTypes.PatchFileResult,
                                    RequestId = pfId,
                                    PatchFileResult = res
                                }, ct).ConfigureAwait(false);
                            }, ct);
                            break;

                        case AgentMessageTypes.TailLog when msg.TailLog is not null && !string.IsNullOrEmpty(msg.RequestId):
                            var tlId = msg.RequestId;
                            var tlReq = msg.TailLog;
                            _ = Task.Run(async () =>
                            {
                                var res = NodeOperations.TailLog(tlReq);
                                await SendReplyAsync(tlsStream, sendLock, new AgentMessage
                                {
                                    Type = AgentMessageTypes.TailLogResult,
                                    RequestId = tlId,
                                    TailLogResult = res
                                }, ct).ConfigureAwait(false);
                            }, ct);
                            break;

                        case AgentMessageTypes.CreateDirectory when msg.PathOp is not null && !string.IsNullOrEmpty(msg.RequestId):
                            var cdId = msg.RequestId;
                            var cdReq = msg.PathOp;
                            _ = Task.Run(async () =>
                            {
                                var res = NodeOperations.CreateDirectory(cdReq);
                                await SendReplyAsync(tlsStream, sendLock, new AgentMessage
                                {
                                    Type = AgentMessageTypes.CreateDirectoryResult,
                                    RequestId = cdId,
                                    ActionResult = res
                                }, ct).ConfigureAwait(false);
                            }, ct);
                            break;

                        case AgentMessageTypes.RenamePath when msg.RenameOp is not null && !string.IsNullOrEmpty(msg.RequestId):
                            var rnId = msg.RequestId;
                            var rnReq = msg.RenameOp;
                            _ = Task.Run(async () =>
                            {
                                var res = NodeOperations.RenamePath(rnReq);
                                await SendReplyAsync(tlsStream, sendLock, new AgentMessage
                                {
                                    Type = AgentMessageTypes.RenamePathResult,
                                    RequestId = rnId,
                                    ActionResult = res
                                }, ct).ConfigureAwait(false);
                            }, ct);
                            break;

                        case AgentMessageTypes.DeletePath when msg.PathOp is not null && !string.IsNullOrEmpty(msg.RequestId):
                            var dpId = msg.RequestId;
                            var dpReq = msg.PathOp;
                            _ = Task.Run(async () =>
                            {
                                var res = NodeOperations.DeletePath(dpReq);
                                await SendReplyAsync(tlsStream, sendLock, new AgentMessage
                                {
                                    Type = AgentMessageTypes.DeletePathResult,
                                    RequestId = dpId,
                                    ActionResult = res
                                }, ct).ConfigureAwait(false);
                            }, ct);
                            break;

                        case AgentMessageTypes.TouchFile when msg.PathOp is not null && !string.IsNullOrEmpty(msg.RequestId):
                            var tfId = msg.RequestId;
                            var tfReq = msg.PathOp;
                            _ = Task.Run(async () =>
                            {
                                var res = NodeOperations.TouchFile(tfReq);
                                await SendReplyAsync(tlsStream, sendLock, new AgentMessage
                                {
                                    Type = AgentMessageTypes.TouchFileResult,
                                    RequestId = tfId,
                                    ActionResult = res
                                }, ct).ConfigureAwait(false);
                            }, ct);
                            break;

                        case AgentMessageTypes.GetNetworkPorts when !string.IsNullOrEmpty(msg.RequestId):
                            var npId = msg.RequestId;
                            var npReq = msg.NetworkPorts ?? new AgentNetworkPortsRequest();
                            _ = Task.Run(async () =>
                            {
                                var res = AdvancedOperations.GetNetworkPorts(npReq);
                                await SendReplyAsync(tlsStream, sendLock, new AgentMessage
                                {
                                    Type = AgentMessageTypes.NetworkPortsResult,
                                    RequestId = npId,
                                    NetworkPortsResult = res
                                }, ct).ConfigureAwait(false);
                            }, ct);
                            break;

                        case AgentMessageTypes.GetEventLogs when !string.IsNullOrEmpty(msg.RequestId):
                            var elId = msg.RequestId;
                            var elReq = msg.EventLogs ?? new AgentEventLogsRequest();
                            _ = Task.Run(async () =>
                            {
                                var res = await AdvancedOperations.GetEventLogsAsync(elReq, ct).ConfigureAwait(false);
                                await SendReplyAsync(tlsStream, sendLock, new AgentMessage
                                {
                                    Type = AgentMessageTypes.EventLogsResult,
                                    RequestId = elId,
                                    EventLogsResult = res
                                }, ct).ConfigureAwait(false);
                            }, ct);
                            break;

                        case AgentMessageTypes.ListTasks when !string.IsNullOrEmpty(msg.RequestId):
                            var ltId = msg.RequestId;
                            var ltReq = msg.ListTasks ?? new AgentListTasksRequest();
                            _ = Task.Run(async () =>
                            {
                                var res = await AdvancedOperations.ListTasksAsync(ltReq, ct).ConfigureAwait(false);
                                await SendReplyAsync(tlsStream, sendLock, new AgentMessage
                                {
                                    Type = AgentMessageTypes.TasksResult,
                                    RequestId = ltId,
                                    TasksResult = res
                                }, ct).ConfigureAwait(false);
                            }, ct);
                            break;

                        case AgentMessageTypes.ControlTask when msg.ControlTask is not null && !string.IsNullOrEmpty(msg.RequestId):
                            var ctId = msg.RequestId;
                            var ctReq = msg.ControlTask;
                            _ = Task.Run(async () =>
                            {
                                var res = await AdvancedOperations.ControlTaskAsync(ctReq, ct).ConfigureAwait(false);
                                await SendReplyAsync(tlsStream, sendLock, new AgentMessage
                                {
                                    Type = AgentMessageTypes.ControlTaskResult,
                                    RequestId = ctId,
                                    ActionResult = res
                                }, ct).ConfigureAwait(false);
                            }, ct);
                            break;

                        // Dedicated-stream operations (consume this connection then close)
                        case AgentMessageTypes.FileUploadStream when msg.FileStream is not null:
                            await NodeOperations.HandleFileUploadStreamAsync(tlsStream, sendLock, msg.FileStream, ct).ConfigureAwait(false);
                            return;

                        case AgentMessageTypes.FileDownloadStream when msg.FileStream is not null:
                            await NodeOperations.HandleFileDownloadStreamAsync(tlsStream, sendLock, msg.FileStream, ct).ConfigureAwait(false);
                            return;

                        case AgentMessageTypes.PtyStart when msg.PtyStart is not null:
                            await ConPtyTerminal.RunSessionAsync(tlsStream, sendLock, msg.PtyStart, ct).ConfigureAwait(false);
                            return;

                        case AgentMessageTypes.ExecStream when msg.Exec is not null:
                            await HandleExecStreamAsync(tlsStream, sendLock, msg.Exec, ct).ConfigureAwait(false);
                            return;
                    }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
            catch (Exception ex)
            {
                Console.WriteLine($"[ServerPilot.Agent] Connection {remoteEndPoint} closed: {ex.Message}");
            }
        }
    }

    private static async Task HandleExecStreamAsync(
        Stream stream,
        SemaphoreSlim sendLock,
        AgentExecRequest req,
        CancellationToken ct)
    {
        using var execCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var watchTask = Task.Run(async () =>
        {
            try
            {
                while (!execCts.IsCancellationRequested)
                {
                    var ctrl = await AgentFraming.ReceiveAsync(stream, execCts.Token).ConfigureAwait(false);
                    if (ctrl is null || ctrl.Type == AgentMessageTypes.CancelExec)
                    {
                        execCts.Cancel();
                        break;
                    }
                }
            }
            catch
            {
                if (!execCts.IsCancellationRequested) try { execCts.Cancel(); } catch { }
            }
        });

        var result = await CmdExecutor.ExecuteStreamingAsync(
            req,
            async (isStderr, chunk) =>
            {
                await SendReplyAsync(stream, sendLock, new AgentMessage
                {
                    Type = AgentMessageTypes.StreamOutput,
                    OutputChunk = new AgentStreamOutputChunk { IsStderr = isStderr, Data = chunk }
                }, execCts.Token).ConfigureAwait(false);
            },
            execCts.Token).ConfigureAwait(false);

        try
        {
            await SendReplyAsync(stream, sendLock, new AgentMessage
            {
                Type = AgentMessageTypes.ExecResult,
                ExecResult = result
            }, ct).ConfigureAwait(false);
        }
        catch { }

        try { execCts.Cancel(); } catch { }
        try { await watchTask.WaitAsync(TimeSpan.FromMilliseconds(500)).ConfigureAwait(false); } catch { }
    }

    private static async Task SendReplyAsync(Stream stream, SemaphoreSlim sendLock, AgentMessage reply, CancellationToken ct)
    {
        try { await AgentFraming.SendAsync(stream, reply, sendLock, ct).ConfigureAwait(false); }
        catch { }
    }
}

[System.Runtime.Versioning.SupportedOSPlatform("windows")]
internal sealed class ServerPilotWindowsService : ServiceBase
{
    private readonly AgentOptions _options;
    private readonly X509Certificate2 _cert;
    private readonly string _fingerprint;
    private CancellationTokenSource? _cts;
    private Task? _runTask;

    public ServerPilotWindowsService(AgentOptions options, X509Certificate2 cert, string fingerprint)
    {
        ServiceName = ServiceInstaller.ServiceName;
        CanStop = true;
        CanShutdown = true;
        _options = options;
        _cert = cert;
        _fingerprint = fingerprint;
    }

    protected override void OnStart(string[] args)
    {
        _cts = new CancellationTokenSource();
        _runTask = Task.Run(() => AgentRunner.RunAsync(_options, _cert, _fingerprint, isAdmin: true, _cts.Token));
    }

    protected override void OnStop()
    {
        _cts?.Cancel();
        try { _runTask?.Wait(TimeSpan.FromSeconds(5)); } catch { }
        _cts?.Dispose();
    }

    protected override void OnShutdown() => OnStop();
}

internal static class ServiceInstaller
{
    public const string ServiceName = "ServerPilotAgent";
    private const string FirewallRuleName = "ServerPilot-Agent-Port";

    public static int Install(AgentOptions options)
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.WriteLine("Windows Service installation is only supported on Windows.");
            return 1;
        }

        using var id = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator))
        {
            Console.WriteLine("[Error] Please run '--install' as Administrator!");
            return 1;
        }

        var exePath = Environment.ProcessPath;
        if (string.IsNullOrEmpty(exePath))
        {
            Console.WriteLine("[Error] Cannot determine executable path.");
            return 1;
        }

        options.SaveConfig();

        Console.WriteLine($"[Install] Registering Windows Service '{ServiceName}'...");
        RunTool("sc.exe", $"stop {ServiceName}");
        Thread.Sleep(600);
        RunTool("sc.exe", $"delete {ServiceName}");
        Thread.Sleep(400);

        var binPath = $"\\\"{exePath}\\\" --service";
        var rc = RunTool("sc.exe", $"create {ServiceName} binPath= \"{binPath}\" start= auto DisplayName= \"ServerPilot Windows Agent\"");
        if (rc != 0)
        {
            Console.WriteLine($"[Error] sc create failed with exit code {rc}");
            return rc;
        }

        RunTool("sc.exe", $"description {ServiceName} \"ServerPilot TLS Windows remote management agent.\"");
        RunTool("sc.exe", $"failure {ServiceName} reset= 86400 actions= restart/5000/restart/10000/restart/30000");

        Console.WriteLine($"[Install] Opening Windows Firewall TCP port {options.Port}...");
        RunTool("netsh", $"advfirewall firewall delete rule name=\"{FirewallRuleName}\"");
        RunTool("netsh", $"advfirewall firewall add rule name=\"{FirewallRuleName}\" dir=in action=allow protocol=TCP localport={options.Port}");

        Console.WriteLine($"[Install] Starting service '{ServiceName}'...");
        var startRc = RunTool("sc.exe", $"start {ServiceName}");
        Console.WriteLine(startRc == 0
            ? $"[OK] Service '{ServiceName}' installed, set to Auto-Start, and Running!"
            : $"[Warning] Service created, but 'sc start' returned code {startRc}.");
        return startRc;
    }

    public static int Uninstall()
    {
        if (!OperatingSystem.IsWindows()) return 1;

        using var id = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator))
        {
            Console.WriteLine("[Error] Please run '--uninstall' as Administrator!");
            return 1;
        }

        Console.WriteLine($"[Uninstall] Stopping and removing service '{ServiceName}'...");
        RunTool("sc.exe", $"stop {ServiceName}");
        Thread.Sleep(600);
        var rc = RunTool("sc.exe", $"delete {ServiceName}");
        RunTool("netsh", $"advfirewall firewall delete rule name=\"{FirewallRuleName}\"");
        Console.WriteLine(rc == 0 ? "[OK] Service uninstalled." : $"[Info] sc delete returned {rc}.");
        return rc;
    }

    private static int RunTool(string fileName, string arguments)
    {
        using var p = Process.Start(new ProcessStartInfo
        {
            FileName = fileName,
            Arguments = arguments,
            UseShellExecute = false,
            CreateNoWindow = true
        });
        if (p is null) return -1;
        p.WaitForExit(15000);
        return p.ExitCode;
    }
}

internal sealed class AgentConfigFile
{
    public string? Host { get; set; }
    public int? Port { get; set; }
    public string? Token { get; set; }
}

internal sealed class PendingEnrollFile
{
    public string HubUrl { get; set; } = "";
    public string EnrollToken { get; set; } = "";
    public string HubAuthKey { get; set; } = "";
    public string? NodeName { get; set; }
    public string? AnnounceHost { get; set; }
    public string? Tags { get; set; }
    public bool InsecureHub { get; set; }
    public DateTimeOffset CreatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
}

internal sealed class HubEnrollmentPayload
{
    public string Name { get; set; } = "";
    public string Host { get; set; } = "";
    public int Port { get; set; } = 9527;
    public string HostFingerprint { get; set; } = "";
    public string MachineName { get; set; } = "";
    public string OsName { get; set; } = "";
    public string AgentVersion { get; set; } = "1.0.0";
    public string Tags { get; set; } = "";
    public string ClientNonce { get; set; } = "";
    public string EncryptedToken { get; set; } = "";
    public string ClientProof { get; set; } = "";
}

internal sealed class HubEnrollmentResponse
{
    public bool Ok { get; set; }
    public string? ServerId { get; set; }
    public string? ServerName { get; set; }
    public string? Host { get; set; }
    public int Port { get; set; }
    public bool Updated { get; set; }
    public string? Message { get; set; }
    public string? ServerProof { get; set; }
    public string? Error { get; set; }
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, PropertyNameCaseInsensitive = true, WriteIndented = true)]
[JsonSerializable(typeof(AgentConfigFile))]
[JsonSerializable(typeof(PendingEnrollFile))]
[JsonSerializable(typeof(HubEnrollmentPayload))]
[JsonSerializable(typeof(HubEnrollmentResponse))]
internal sealed partial class AgentConfigJsonContext : JsonSerializerContext;

internal static class PendingEnrollStore
{
    public const string FileName = "pending-enroll.json";
    private static readonly object IoLock = new();

    public static string FilePath => Path.Combine(AppContext.BaseDirectory, FileName);

    public static bool Exists() => File.Exists(FilePath);

    public static void Save(PendingEnrollFile data)
    {
        lock (IoLock)
        {
            var json = JsonSerializer.Serialize(data, AgentConfigJsonContext.Default.PendingEnrollFile);
            var tmp = FilePath + ".tmp";
            File.WriteAllText(tmp, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            File.Move(tmp, FilePath, overwrite: true);
        }
    }

    public static PendingEnrollFile? TryLoad()
    {
        lock (IoLock)
        {
            if (!File.Exists(FilePath)) return null;
            try
            {
                var cfg = JsonSerializer.Deserialize(File.ReadAllText(FilePath), AgentConfigJsonContext.Default.PendingEnrollFile);
                if (cfg is null || string.IsNullOrWhiteSpace(cfg.HubUrl) ||
                    string.IsNullOrWhiteSpace(cfg.EnrollToken) || string.IsNullOrWhiteSpace(cfg.HubAuthKey))
                    return null;
                return cfg;
            }
            catch
            {
                return null;
            }
        }
    }

    public static void SecureDelete()
    {
        lock (IoLock)
        {
            if (!File.Exists(FilePath)) return;
            try
            {
                var len = (int)Math.Min(new FileInfo(FilePath).Length, 65536);
                if (len > 0)
                {
                    var wipe = RandomNumberGenerator.GetBytes(len);
                    File.WriteAllBytes(FilePath, wipe);
                }
            }
            catch { }
            try { File.Delete(FilePath); } catch { }
        }
    }
}

internal enum EnrollAttemptOutcome
{
    Success,
    TransientFailure,
    TerminalRejected
}

internal static class HubRegistrar
{
    private static readonly int[] RetryBackoffSeconds = [5, 10, 20, 30, 60];

    public static async Task RunBackgroundEnrollmentLoopAsync(AgentOptions options, string fingerprint, CancellationToken ct)
    {
        var failureStreak = 0;
        DateTime? lastFileWriteUtc = null;

        // Brief initial pause so TCP/TLS listener is already bound when hub triggers immediate snapshot
        try { await Task.Delay(TimeSpan.FromMilliseconds(800), ct).ConfigureAwait(false); }
        catch (OperationCanceledException) { return; }

        while (!ct.IsCancellationRequested)
        {
            var pending = PendingEnrollStore.TryLoad();
            if (pending is null)
            {
                failureStreak = 0;
                lastFileWriteUtc = null;
                try { await Task.Delay(TimeSpan.FromSeconds(15), ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { return; }
                continue;
            }

            try
            {
                var mtime = File.GetLastWriteTimeUtc(PendingEnrollStore.FilePath);
                if (lastFileWriteUtc.HasValue && mtime != lastFileWriteUtc.Value)
                    failureStreak = 0; // Admin wrote a fresh pending-enroll.json; retry promptly
                lastFileWriteUtc = mtime;
            }
            catch { }

            var outcome = await TryRegisterOnceAsync(options, fingerprint, pending, ct).ConfigureAwait(false);
            if (outcome == EnrollAttemptOutcome.Success)
            {
                PendingEnrollStore.SecureDelete();
                failureStreak = 0;
                Console.WriteLine("[Enroll] 双向认证认领完成，已安全清除根目录 pending-enroll.json。");
                continue;
            }

            int delaySec;
            if (outcome == EnrollAttemptOutcome.TerminalRejected)
            {
                delaySec = 300; // Back off 5 minutes to avoid triggering hub IP ban when ticket is expired/revoked
                Console.WriteLine($"[Enroll] 服务端明确拒绝该票据（可能已过期或被吊销），{delaySec} 秒后再次检查或等待更新 pending-enroll.json。");
            }
            else
            {
                var baseDelay = RetryBackoffSeconds[Math.Min(failureStreak, RetryBackoffSeconds.Length - 1)];
                var jitter = RandomNumberGenerator.GetInt32(0, 4);
                delaySec = baseDelay + jitter;
                failureStreak++;
                Console.WriteLine($"[Enroll] 服务端暂不可达或未完成认领，将在 {delaySec} 秒后自动重试（重启不丢失）...");
            }

            try { await Task.Delay(TimeSpan.FromSeconds(delaySec), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
        }
    }

    public static async Task<EnrollAttemptOutcome> TryRegisterOnceAsync(
        AgentOptions options,
        string fingerprint,
        PendingEnrollFile pending,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(pending.HubUrl) ||
            string.IsNullOrWhiteSpace(pending.EnrollToken) ||
            string.IsNullOrWhiteSpace(pending.HubAuthKey))
        {
            Console.WriteLine("[Enroll] Error: pending-enroll.json is missing HubUrl, EnrollToken, or HubAuthKey.");
            return EnrollAttemptOutcome.TerminalRejected;
        }

        var hubBase = pending.HubUrl.TrimEnd('/');
        var registerUrl = $"{hubBase}/agent-bootstrap/register";
        var localIp = !string.IsNullOrWhiteSpace(pending.AnnounceHost)
            ? pending.AnnounceHost.Trim()
            : ResolveRouteIp(hubBase) ?? "";

        // Mutual authentication + encrypted random agent token transport
        var clientNonce = AgentEnrollmentCrypto.GenerateNonce();
        var encToken = AgentEnrollmentCrypto.EncryptAgentToken(pending.HubAuthKey, clientNonce, fingerprint, options.Token);
        var clientProof = AgentEnrollmentCrypto.ComputeClientProof(pending.HubAuthKey, clientNonce, fingerprint, encToken);

        var payload = new HubEnrollmentPayload
        {
            Name = !string.IsNullOrWhiteSpace(pending.NodeName) ? pending.NodeName.Trim() : Environment.MachineName,
            Host = localIp,
            Port = options.Port,
            HostFingerprint = fingerprint,
            MachineName = Environment.MachineName,
            OsName = RuntimeInformation.OSDescription.Trim(),
            AgentVersion = "1.0.0",
            Tags = pending.Tags ?? "",
            ClientNonce = clientNonce,
            EncryptedToken = encToken,
            ClientProof = clientProof
        };

        var json = JsonSerializer.Serialize(payload, AgentConfigJsonContext.Default.HubEnrollmentPayload);

        using var handler = new HttpClientHandler();
        if (pending.InsecureHub)
        {
            handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
        }
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", pending.EnrollToken);

        try
        {
            Console.WriteLine($"[Enroll] 正在向 {hubBase} 发起双向加密认证回传...");
            using var content = new StringContent(json, Encoding.UTF8, "application/json");
            using var resp = await http.PostAsync(registerUrl, content, ct).ConfigureAwait(false);
            var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            HubEnrollmentResponse? parsed = null;
            try { parsed = JsonSerializer.Deserialize(body, AgentConfigJsonContext.Default.HubEnrollmentResponse); } catch { }

            if (resp.IsSuccessStatusCode && parsed?.Ok == true && !string.IsNullOrWhiteSpace(parsed.ServerId))
            {
                // CRITICAL: Verify reverse HMAC-SHA256 proof from hub to prevent rogue/MITM hub claiming!
                if (!AgentEnrollmentCrypto.VerifyServerProof(
                    pending.HubAuthKey, clientNonce, fingerprint, options.Token, parsed.ServerId, parsed.ServerProof))
                {
                    Console.WriteLine("[Enroll] [SECURITY] 拒绝认领：服务端返回的双向认证签名 (serverProof) 校验失败！疑似非授权服务端或中间人劫持，将保留待认领状态并继续重试。");
                    return EnrollAttemptOutcome.TransientFailure;
                }

                Console.WriteLine($"[OK] 双向认证通过！已自动{(parsed.Updated ? "更新" : "添加")}到 ServerPilot：{parsed.ServerName} ({parsed.Host}:{parsed.Port})");
                if (!string.IsNullOrWhiteSpace(parsed.Message))
                    Console.WriteLine($"[OK] {parsed.Message}");
                return EnrollAttemptOutcome.Success;
            }

            var code = (int)resp.StatusCode;
            var errMsg = parsed?.Error ?? (!string.IsNullOrWhiteSpace(body) ? body.Trim() : $"HTTP {code}");
            Console.WriteLine($"[Enroll] 回传未通过 (HTTP {code}): {errMsg}");

            // 423 = Vault Sealed (retry!), 429 = Rate limit (retry!), 5xx = Server transient error (retry!)
            if (code is 423 or 429 or >= 500)
                return EnrollAttemptOutcome.TransientFailure;
            // 410 = Ticket explicitly expired/revoked/exhausted -> slow backoff
            if (code == 410)
                return EnrollAttemptOutcome.TerminalRejected;
            // 401/403 could be transient (e.g., hub DB syncing/misrouted) or revoked; treat 401/403 with slow backoff too
            if (code is 401 or 403)
                return EnrollAttemptOutcome.TerminalRejected;

            return EnrollAttemptOutcome.TransientFailure;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return EnrollAttemptOutcome.TransientFailure;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[Enroll] 网络连接暂不可达: {ex.Message}");
            return EnrollAttemptOutcome.TransientFailure;
        }
    }

    private static string? ResolveRouteIp(string hubUrl)
    {
        try
        {
            var uri = new Uri(hubUrl);
            using var udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            udp.Connect(uri.Host, uri.Port > 0 ? uri.Port : (uri.Scheme == "https" ? 443 : 80));
            if (udp.LocalEndPoint is IPEndPoint ep && !IPAddress.IsLoopback(ep.Address))
                return ep.Address.ToString();
        }
        catch { }

        return SystemMonitor.Collect().IpAddresses.FirstOrDefault();
    }
}

internal sealed class AgentOptions
{
    public const string ConfigFileName = "agent.json";

    public string Host { get; private set; } = "0.0.0.0";
    public int Port { get; private set; } = 9527;
    public string Token { get; private set; } = "";

    public bool RunAsService { get; private set; }
    public bool InstallService { get; private set; }
    public bool UninstallService { get; private set; }
    public bool ShowInfo { get; private set; }
    public bool RotateToken { get; private set; }
    public bool RotateCert { get; private set; }
    public bool ShowHelp { get; private set; }

    // Enrollment parameters (saved ONLY into temporary pending-enroll.json and securely wiped upon verified enrollment)
    public bool RegisterWithHub { get; private set; }
    public string? HubUrl { get; private set; }
    public string? EnrollToken { get; private set; }
    public string? HubAuthKey { get; private set; }
    public string? NodeName { get; private set; }
    public string? AnnounceHost { get; private set; }
    public string? Tags { get; private set; }
    public bool InsecureHub { get; private set; }

    public bool HasPendingEnrollArgs() =>
        !string.IsNullOrWhiteSpace(HubUrl) &&
        !string.IsNullOrWhiteSpace(EnrollToken) &&
        !string.IsNullOrWhiteSpace(HubAuthKey);

    public PendingEnrollFile ToPendingEnrollFile() => new()
    {
        HubUrl = HubUrl!.Trim(),
        EnrollToken = EnrollToken!.Trim(),
        HubAuthKey = HubAuthKey!.Trim(),
        NodeName = NodeName,
        AnnounceHost = AnnounceHost,
        Tags = Tags,
        InsecureHub = InsecureHub,
        CreatedAtUtc = DateTimeOffset.UtcNow
    };

    public static AgentOptions LoadAndParse(string[] args)
    {
        var opts = new AgentOptions();
        var configPath = Path.Combine(AppContext.BaseDirectory, ConfigFileName);
        if (File.Exists(configPath))
        {
            try
            {
                var cfg = JsonSerializer.Deserialize(File.ReadAllText(configPath), AgentConfigJsonContext.Default.AgentConfigFile);
                if (cfg is not null)
                {
                    if (!string.IsNullOrWhiteSpace(cfg.Host)) opts.Host = cfg.Host;
                    if (cfg.Port is > 0 and <= 65535) opts.Port = cfg.Port.Value;
                    if (!string.IsNullOrWhiteSpace(cfg.Token)) opts.Token = cfg.Token.Trim();
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[ServerPilot.Agent] Warning: Failed to read {configPath}: {ex.Message}");
            }
        }

        if (Environment.GetEnvironmentVariable("SERVERPILOT_AGENT_HOST") is { Length: > 0 } envHost) opts.Host = envHost;
        if (int.TryParse(Environment.GetEnvironmentVariable("SERVERPILOT_AGENT_PORT"), out var envPort) && envPort is > 0 and <= 65535) opts.Port = envPort;
        if (Environment.GetEnvironmentVariable("SERVERPILOT_AGENT_TOKEN") is { Length: > 0 } envToken) opts.Token = envToken.Trim();

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--host" when i + 1 < args.Length:
                    opts.Host = args[++i];
                    break;
                case "--port" when i + 1 < args.Length && int.TryParse(args[i + 1], out var p) && p is > 0 and <= 65535:
                    opts.Port = p;
                    i++;
                    break;
                case "--token" when i + 1 < args.Length:
                    opts.Token = args[++i].Trim();
                    break;
                case "--hub" when i + 1 < args.Length:
                    opts.HubUrl = args[++i].Trim();
                    break;
                case "--enroll-token" when i + 1 < args.Length:
                    opts.EnrollToken = args[++i].Trim();
                    break;
                case "--hub-key" when i + 1 < args.Length:
                    opts.HubAuthKey = args[++i].Trim();
                    break;
                case "--name" when i + 1 < args.Length:
                    opts.NodeName = args[++i].Trim();
                    break;
                case "--announce-host" when i + 1 < args.Length:
                    opts.AnnounceHost = args[++i].Trim();
                    break;
                case "--tags" when i + 1 < args.Length:
                    opts.Tags = args[++i].Trim();
                    break;
                case "--register": opts.RegisterWithHub = true; break;
                case "--insecure-hub": opts.InsecureHub = true; break;
                case "--service": opts.RunAsService = true; break;
                case "--install": opts.InstallService = true; break;
                case "--uninstall": opts.UninstallService = true; break;
                case "--info": opts.ShowInfo = true; break;
                case "--rotate-token": opts.RotateToken = true; break;
                case "--rotate-cert": opts.RotateCert = true; break;
                case "-h":
                case "--help": opts.ShowHelp = true; break;
            }
        }
        return opts;
    }

    public void EnsureAndPersistToken(bool forceRotate)
    {
        if (forceRotate || string.IsNullOrWhiteSpace(Token))
        {
            Token = TlsIdentity.GenerateSecureToken();
            SaveConfig();
        }
    }

    public void SaveConfig()
    {
        var configPath = Path.Combine(AppContext.BaseDirectory, ConfigFileName);
        var cfg = new AgentConfigFile { Host = Host, Port = Port, Token = Token };
        File.WriteAllText(configPath, JsonSerializer.Serialize(cfg, AgentConfigJsonContext.Default.AgentConfigFile));
    }

    public static void PrintHelp()
    {
        Console.WriteLine("""
            ServerPilot.Agent — Windows TLS Remote Agent

            Usage:
              ServerPilot.Agent [options]

            Options:
              --install               Install & start as an auto-start Windows Service (Admin required)
              --uninstall             Stop & remove the Windows Service (Admin required)
              --register              Persist pending-enroll.json and mutually authenticate with ServerPilot hub
              --hub <url>             ServerPilot base URL for enrollment
              --enroll-token <token>  Short-lived enrollment ticket (spen_...)
              --hub-key <secret>      Hub mutual-auth secret (sphk_...) to verify hub identity & encrypt token
              --name <name>           Optional server name override when enrolling
              --announce-host <ip>    Optional reachable IP override when enrolling
              --tags <tags>           Optional comma-separated tags when enrolling
              --insecure-hub          Allow self-signed HTTPS certificate on hub during enrollment
              --service               Run in Windows Service mode (used by SCM)
              --info                  Print current TLS SHA-256 fingerprint, port, and Agent token
              --rotate-token          Generate and save a new random per-node Agent token
              --rotate-cert           Regenerate the self-signed TLS certificate (changes fingerprint)
              --host <ip>             Bind IP address (default: 0.0.0.0)
              --port <port>           TLS listen port (default: 9527)
              --token <secret>        Override Agent authentication token
              -h, --help              Show this help
            """);
    }
}
