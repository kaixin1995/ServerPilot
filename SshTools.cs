using System.ComponentModel;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace ServerPilot;

public sealed record AuditAmbient(string? ClientIp, string? ClientName = null, string? BaseUrl = null);

public static class RequestAuditContext
{
    public static readonly AsyncLocal<AuditAmbient?> Current = new();
}

public sealed record McpAuthContext(string Actor, bool ReadOnly, HashSet<string> AllowedTags, HashSet<string> AllowedServerIds)
{
    public static readonly AsyncLocal<McpAuthContext?> Current = new();

    public bool IsScoped => AllowedTags.Count > 0 || AllowedServerIds.Count > 0;

    public static McpAuthContext Admin => new("mcp:admin", false, new(StringComparer.OrdinalIgnoreCase), new(StringComparer.OrdinalIgnoreCase));

    public static McpAuthContext FromToken(McpTokenView token) => new(
        "mcp:" + token.Name,
        token.ReadOnly,
        token.AllowedTags.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.OrdinalIgnoreCase),
        token.AllowedServerIds.ToHashSet(StringComparer.OrdinalIgnoreCase));

    public bool CanAccessServer(ServerView server)
    {
        var hasTagScope = AllowedTags.Count > 0;
        var hasIdScope = AllowedServerIds.Count > 0;
        if (!hasTagScope && !hasIdScope) return true;
        if (hasIdScope && AllowedServerIds.Contains(server.Id)) return true;
        if (hasTagScope)
        {
            var serverTags = server.Tags.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
            if (serverTags.Any(t => AllowedTags.Contains(t))) return true;
        }
        return false;
    }
}

[McpServerToolType]
public sealed class SshTools
{
    private static McpAuthContext Auth => McpAuthContext.Current.Value ?? McpAuthContext.Admin;

    private static void RequireWrite()
    {
        if (Auth.ReadOnly) throw new McpException("当前 MCP 令牌为只读权限，禁止执行写入或命令修改操作。");
    }

    private static ServerView RequireServer(ServerStore store, TierVaultManager tierVault, string serverIdOrName)
    {
        var view = store.List().FirstOrDefault(s =>
            string.Equals(s.Id, serverIdOrName, StringComparison.OrdinalIgnoreCase)
            || string.Equals(s.Name, serverIdOrName, StringComparison.OrdinalIgnoreCase))
            ?? throw new McpException("找不到指定服务器。请使用服务器 ID 或名称。");
        if (view.Disabled)
            throw new McpException("该服务器已被禁用，MCP 不可见且禁止操作。");
        if (view.SecurityTier == "core")
            throw new McpException("该服务器属于「核心资产域 (Tier 2)」，策略强制禁止通过 MCP 访问。");
        if (view.SecurityTier == "production" && !tierVault.CanMcpAccess("production"))
            throw new McpException("该服务器属于「生产安全域 (Tier 1)」，当前处于密封锁定状态或未开启临时解锁期间 MCP 访问。请管理员在 Web 面板临时解锁。");
        if (!Auth.CanAccessServer(view))
            throw new McpException("当前 MCP 令牌无权访问该服务器。");
        return view;
    }

    private static bool IsMcpVisible(ServerView s, TierVaultManager tierVault) =>
        !s.Disabled
        && s.SecurityTier != "core"
        && (s.SecurityTier != "production" || tierVault.CanMcpAccess("production"))
        && Auth.CanAccessServer(s);

    [McpServerTool(Name = "list_servers", ReadOnly = true), Description("List configured servers visible to the current MCP token. SSH credentials are never returned.")]
    public static List<ServerView> ListServers(ServerStore store, TierVaultManager tierVault) =>
        store.List().Where(s => IsMcpVisible(s, tierVault)).ToList();

    [McpServerTool(Name = "test_connection", ReadOnly = true), Description("Check connectivity, latency and pinned SHA-256 host/TLS fingerprint for a configured Linux SSH or Windows Agent server.")]
    public static Task<ConnectionTestResult> TestConnection(ServerStore store, TierVaultManager tierVault, SshOperations ssh, [Description("Server ID or name from list_servers")] string server)
        => Guard(() => { var s = RequireServer(store, tierVault, server); return ssh.Test(s.Id, Auth.Actor); });

    [McpServerTool(Name = "server_snapshot", ReadOnly = true), Description("Collect structured health metrics for a Linux SSH or Windows Agent server: OS, kernel, uptime, CPU, memory, swap, multi-mount disks, real-time network speed/traffic, listening TCP ports, Docker (Linux) and services summary.")]
    public static Task<ServerSnapshot> ServerSnapshot(ServerStore store, TierVaultManager tierVault, SshOperations ssh, [Description("Server ID or name")] string server, CancellationToken cancellationToken = default)
        => Guard(() => { var s = RequireServer(store, tierVault, server); return ssh.GetSnapshot(s.Id, Auth.Actor, cancellationToken); });

    [McpServerTool(Name = "tail_log", ReadOnly = true), Description("Read the last N lines of a remote UTF-8/GBK text log file (respects allowedRemotePaths). Safe for read-only inspection on both Linux and Windows.")]
    public static Task<TailLogResult> TailLog(ServerStore store, TierVaultManager tierVault, SshOperations ssh, [Description("Server ID or name")] string server, [Description("Absolute path to the remote log file (e.g. /var/log/syslog or C:\\Logs\\app.log)")] string remotePath, [Description("Number of trailing lines, 1 to 2000")] int lines = 100)
        => Guard(() => { var s = RequireServer(store, tierVault, server); return ssh.TailLog(s.Id, remotePath, lines, Auth.Actor); });

    [McpServerTool(Name = "docker_status", ReadOnly = true), Description("List Docker containers (id, name, image, state, status, ports) in structured form without shell injection.")]
    public static Task<DockerStatusResult> DockerStatus(ServerStore store, TierVaultManager tierVault, SshOperations ssh, [Description("Server ID or name")] string server, [Description("Include stopped containers")] bool includeStopped = true, [Description("Optional container name filter")] string? filterName = null, CancellationToken cancellationToken = default)
        => Guard(() => { var s = RequireServer(store, tierVault, server); return ssh.GetDockerStatus(s.Id, includeStopped, filterName, Auth.Actor, cancellationToken); });

    [McpServerTool(Name = "docker_logs", ReadOnly = true), Description("Fetch trailing logs of a specific Docker container without arbitrary shell execution.")]
    public static Task<DockerLogsResult> DockerLogs(ServerStore store, TierVaultManager tierVault, SshOperations ssh, [Description("Server ID or name")] string server, [Description("Container name or ID")] string container, [Description("Trailing lines, 1 to 2000")] int lines = 100, [Description("Optional relative duration like 10m, 2h, 1d")] string? since = null, CancellationToken cancellationToken = default)
        => Guard(() => { var s = RequireServer(store, tierVault, server); return ssh.GetDockerLogs(s.Id, container, lines, since, Auth.Actor, cancellationToken); });

    [McpServerTool(Name = "service_status", ReadOnly = true), Description("List systemd service units on Linux or Windows Services on Windows Agent (optionally filtered by name/unit) in structured form.")]
    public static Task<ServiceStatusResult> ServiceStatus(ServerStore store, TierVaultManager tierVault, SshOperations ssh, [Description("Server ID or name")] string server, [Description("Only return failed (Linux) or stopped-auto (Windows) units when unit is omitted")] bool failedOnly = false, [Description("Optional service/unit name filter, e.g. nginx or Spooler")] string? unit = null, CancellationToken cancellationToken = default)
        => Guard(() => { var s = RequireServer(store, tierVault, server); return ssh.GetServiceStatus(s.Id, failedOnly, unit, Auth.Actor, cancellationToken); });

    [McpServerTool(Name = "control_service"), Description("Start, stop, or restart a Windows Service (on Windows Agent) or systemd service (on Linux SSH).")]
    public static Task<HostActionResult> ControlService(ServerStore store, TierVaultManager tierVault, SshOperations ssh,
        [Description("Server ID or name")] string server,
        [Description("Service or systemd unit name")] string serviceName,
        [Description("Action: start, stop, or restart")] string action,
        CancellationToken cancellationToken = default)
        => Guard(() => { RequireWrite(); var s = RequireServer(store, tierVault, server); return ssh.ControlService(s.Id, serviceName, action, Auth.Actor, confirmDangerous: false, cancellationToken); });

    [McpServerTool(Name = "service_logs", ReadOnly = true), Description("Read recent journalctl logs (Linux) or Windows System Event Logs for a specific service/provider.")]
    public static Task<ServiceLogsResult> ServiceLogs(ServerStore store, TierVaultManager tierVault, SshOperations ssh, [Description("Server ID or name")] string server, [Description("Systemd unit name (Linux) or Event Log provider/service name (Windows)")] string unit, [Description("Trailing lines/events, 1 to 2000")] int lines = 100, [Description("Optional relative duration like 30m, 2h, 1d (Linux)")] string? since = null, CancellationToken cancellationToken = default)
        => Guard(() => { var s = RequireServer(store, tierVault, server); return ssh.GetServiceLogs(s.Id, unit, lines, since, Auth.Actor, cancellationToken); });

    [McpServerTool(Name = "list_processes", ReadOnly = true), Description("List running processes sorted by memory usage on a Windows Agent host.")]
    public static Task<ProcessListResult> ListProcesses(ServerStore store, TierVaultManager tierVault, SshOperations ssh,
        [Description("Server ID or name")] string server,
        [Description("Optional process name or PID filter")] string? filter = null,
        [Description("Maximum processes to return, 1 to 300 (default 60)")] int limit = 60,
        CancellationToken cancellationToken = default)
        => Guard(() => { var s = RequireServer(store, tierVault, server); return ssh.ListProcesses(s.Id, filter, limit, Auth.Actor, cancellationToken); });

    [McpServerTool(Name = "kill_process"), Description("Terminate a process by PID or name on a Windows Agent host (subject to Command Guard).")]
    public static Task<HostActionResult> KillProcess(ServerStore store, TierVaultManager tierVault, SshOperations ssh,
        [Description("Server ID or name")] string server,
        [Description("Process ID to terminate")] int? pid = null,
        [Description("Process name to terminate (if pid omitted)")] string? name = null,
        CancellationToken cancellationToken = default)
        => Guard(() => { RequireWrite(); var s = RequireServer(store, tierVault, server); return ssh.KillProcess(s.Id, pid, name, Auth.Actor, confirmDangerous: false, cancellationToken); });

    [McpServerTool(Name = "start_process"), Description("Launch a specified executable/program directly on a Windows Agent host (detached or waiting up to waitSeconds).")]
    public static Task<StartProcessResult> StartProcess(ServerStore store, TierVaultManager tierVault, SshOperations ssh,
        [Description("Server ID or name")] string server,
        [Description("Executable path or command, e.g. C:\\App\\tool.exe")] string filePath,
        [Description("Optional command-line arguments")] string? arguments = null,
        [Description("Optional working directory")] string? workingDirectory = null,
        [Description("Run hidden without console/window")] bool hidden = false,
        [Description("Optional seconds to wait for exit (0 returns immediately with PID)")] int waitSeconds = 0,
        CancellationToken cancellationToken = default)
        => Guard(() => { RequireWrite(); var s = RequireServer(store, tierVault, server); return ssh.StartProcess(s.Id, new StartProcessInput(filePath, arguments, workingDirectory, hidden, waitSeconds), Auth.Actor, cancellationToken); });

    [McpServerTool(Name = "list_ports", ReadOnly = true), Description("List active TCP/UDP ports with owning PID, process name, and executable path on a Windows Agent host.")]
    public static Task<NetworkPortsResult> ListPorts(ServerStore store, TierVaultManager tierVault, SshOperations ssh,
        [Description("Server ID or name")] string server,
        [Description("Optional port number, IP, state, or process name filter")] string? filter = null,
        CancellationToken cancellationToken = default)
        => Guard(() => { var s = RequireServer(store, tierVault, server); return ssh.ListPorts(s.Id, filter, Auth.Actor, cancellationToken); });

    [McpServerTool(Name = "get_event_logs", ReadOnly = true), Description("Query Windows Event Logs (System, Application, Security, etc.) on a Windows Agent host.")]
    public static Task<EventLogsResult> GetEventLogs(ServerStore store, TierVaultManager tierVault, SshOperations ssh,
        [Description("Server ID or name")] string server,
        [Description("Event log channel name, default System")] string logName = "System",
        [Description("Maximum events to return, 1 to 200 (default 40)")] int maxCount = 40,
        [Description("Optional severity level: 1=Critical, 2=Error, 3=Warning, 4=Info")] int? level = null,
        [Description("Optional event source/provider filter")] string? provider = null,
        CancellationToken cancellationToken = default)
        => Guard(() => { var s = RequireServer(store, tierVault, server); return ssh.GetEventLogs(s.Id, logName, maxCount, level, provider, Auth.Actor, cancellationToken); });

    [McpServerTool(Name = "list_tasks", ReadOnly = true), Description("List Windows Scheduled Tasks on a Windows Agent host.")]
    public static Task<TaskListResult> ListTasks(ServerStore store, TierVaultManager tierVault, SshOperations ssh,
        [Description("Server ID or name")] string server,
        [Description("Optional task name, status, or command filter")] string? filter = null,
        CancellationToken cancellationToken = default)
        => Guard(() => { var s = RequireServer(store, tierVault, server); return ssh.ListTasks(s.Id, filter, Auth.Actor, cancellationToken); });

    [McpServerTool(Name = "control_task"), Description("Run, end, enable, or disable a Windows Scheduled Task on a Windows Agent host.")]
    public static Task<HostActionResult> ControlTask(ServerStore store, TierVaultManager tierVault, SshOperations ssh,
        [Description("Server ID or name")] string server,
        [Description("Scheduled task full name (from list_tasks)")] string taskName,
        [Description("Action: run, end, enable, or disable")] string action,
        CancellationToken cancellationToken = default)
        => Guard(() => { RequireWrite(); var s = RequireServer(store, tierVault, server); return ssh.ControlTask(s.Id, taskName, action, Auth.Actor, confirmDangerous: false, cancellationToken); });

    [McpServerTool(Name = "execute_command"), Description("Execute a non-interactive command on Linux SSH or Windows Agent. On Windows, pass shell='cmd' (default) or shell='powershell' (supports multi-line scripts). Maximum timeout is 1800 seconds.")]
    public static Task<CommandResult> ExecuteCommand(ServerStore store, TierVaultManager tierVault, SshOperations ssh,
        [Description("Server ID or name")] string server,
        [Description("Remote shell command or PowerShell script")] string command,
        [Description("Timeout in seconds, 1 to 1800")] int timeoutSeconds = 60,
        [Description("Optional shell for Windows Agent: 'cmd' (default) or 'powershell'")] string? shell = null,
        [Description("Optional working directory (Windows Agent)")] string? workingDirectory = null,
        CancellationToken cancellationToken = default)
        => Guard(() => { RequireWrite(); var s = RequireServer(store, tierVault, server); return ssh.Execute(s.Id, command, timeoutSeconds, Auth.Actor, cancellationToken, confirmDangerous: false, shell: shell, workingDirectory: workingDirectory); });

    [McpServerTool(Name = "batch_execute"), Description("Execute one non-interactive command in parallel across multiple servers filtered by tag or server IDs/names.")]
    public static Task<BatchExecuteResult> BatchExecute(ServerStore store, TierVaultManager tierVault, SshOperations ssh,
        [Description("Remote shell command")] string command,
        [Description("Optional tag filter (matches servers having this tag)")] string? tag = null,
        [Description("Optional comma-separated server names or IDs")] string? servers = null,
        [Description("Timeout in seconds, 1 to 1800")] int timeoutSeconds = 60,
        [Description("Optional shell for Windows Agent targets: 'cmd' or 'powershell'")] string? shell = null,
        CancellationToken cancellationToken = default)
        => Guard(() =>
        {
            RequireWrite();
            var visible = store.List().Where(s => IsMcpVisible(s, tierVault)).ToList();
            var targets = visible;
            if (!string.IsNullOrWhiteSpace(servers))
            {
                var wanted = servers.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.OrdinalIgnoreCase);
                targets = targets.Where(s => wanted.Contains(s.Id) || wanted.Contains(s.Name)).ToList();
            }
            if (!string.IsNullOrWhiteSpace(tag))
            {
                var t = tag.Trim();
                targets = targets.Where(s => s.Tags.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Any(x => x.Equals(t, StringComparison.OrdinalIgnoreCase))).ToList();
            }
            return ssh.BatchExecute(targets, command, timeoutSeconds, Auth.Actor, cancellationToken, confirmDangerous: false, shell: shell);
        });

    [McpServerTool(Name = "start_job"), Description("Start a long-running command in the background on the remote host and return a job id. State and output live under ~/.serverpilot-jobs.")]
    public static Task<JobStartResult> StartJob(ServerStore store, TierVaultManager tierVault, JobService jobs, [Description("Server ID or name")] string server, [Description("Remote command")] string command, [Description("Timeout in seconds, 1 to 86400")] int timeoutSeconds = 600, CancellationToken cancellationToken = default)
        => Guard(() => { RequireWrite(); var s = RequireServer(store, tierVault, server); return jobs.StartAsync(s.Id, command, timeoutSeconds, Auth.Actor, confirmDangerous: false, cancellationToken); });

    [McpServerTool(Name = "job_status", ReadOnly = true), Description("Show status (running/exited/killed/lost), exit code, total output size and output of a background job.")]
    public static JobStatusResult JobStatus(ServerStore store, TierVaultManager tierVault, JobService jobs, [Description("Server ID or name")] string server, [Description("Job id returned by start_job")] string jobId,
        [Description("Byte offset to read from; omit for the tail")] long? offset = null,
        [Description("Tail bytes when offset is omitted")] int tailBytes = 8192,
        [Description("Maximum bytes to return when offset is set")] int maxBytes = 65536)
        => GuardSync(() => { var s = RequireServer(store, tierVault, server); return jobs.Status(s.Id, jobId, offset, tailBytes, maxBytes, Auth.Actor); });

    [McpServerTool(Name = "job_kill"), Description("Terminate a running background job safely by verifying process identity and signaling its process group.")]
    public static JobKillResult JobKill(ServerStore store, TierVaultManager tierVault, JobService jobs, [Description("Server ID or name")] string server, [Description("Job id")] string jobId)
        => GuardSync(() => { RequireWrite(); var s = RequireServer(store, tierVault, server); return jobs.Kill(s.Id, jobId, Auth.Actor); });

    [McpServerTool(Name = "job_list", ReadOnly = true), Description("List recent background jobs stored on a remote server.")]
    public static JobListResult JobList(ServerStore store, TierVaultManager tierVault, JobService jobs, [Description("Server ID or name")] string server, [Description("Maximum jobs, 1-100")] int limit = 20)
        => GuardSync(() => { var s = RequireServer(store, tierVault, server); return jobs.List(s.Id, limit, Auth.Actor); });

    [McpServerTool(Name = "job_cleanup"), Description("Remove completed background job directories older than the specified hours from ~/.serverpilot-jobs.")]
    public static JobCleanupResult JobCleanup(ServerStore store, TierVaultManager tierVault, JobService jobs, [Description("Server ID or name")] string server, [Description("Remove finished jobs older than N hours (0 = all finished)")] int olderThanHours = 24)
        => GuardSync(() => { RequireWrite(); var s = RequireServer(store, tierVault, server); return jobs.Cleanup(s.Id, olderThanHours, Auth.Actor); });

    [McpServerTool(Name = "list_directory", ReadOnly = true), Description("List files and subdirectories in a remote directory (Linux SFTP or Windows Agent), respecting allowedRemotePaths. On Windows Agent, pass '' to list drives.")]
    public static Task<DirectoryListResult> ListDirectory(ServerStore store, TierVaultManager tierVault, SshOperations ssh, [Description("Server ID or name")] string server, [Description("Absolute remote path (e.g. /etc/nginx on Linux, C:\\App or '' for drives on Windows)")] string remotePath = "")
        => Guard(() => { var s = RequireServer(store, tierVault, server); return ssh.ListDirectory(s.Id, remotePath, Auth.Actor); });

    [McpServerTool(Name = "list_staged_files", ReadOnly = true), Description("List files in the server-side staging area; these files are on the MCP host, not the AI client's computer.")]
    public static List<StagedFileInfo> ListStagedFiles(SshOperations ssh) => ssh.ListStaging();

    [McpServerTool(Name = "upload_file"), Description("Upload one existing file from the MCP host's staging area to an absolute remote Linux path. Files up to 512 MiB. Does not overwrite by default.")]
    public static Task<UploadResult> UploadFile(ServerStore store, TierVaultManager tierVault, SshOperations ssh, string server, [Description("Plain filename in staging, without any directory")] string stagingFile, [Description("Absolute destination path on the SSH server")] string remotePath, [Description("Set true to explicitly permit overwriting the remote file")] bool overwrite = false)
        => Guard(() => { RequireWrite(); var s = RequireServer(store, tierVault, server); return ssh.Upload(s.Id, stagingFile, remotePath, Auth.Actor, overwrite); });

    [McpServerTool(Name = "download_file"), Description("Download a remote file into the MCP host's staging area. Existing staging files are never overwritten. Files up to 512 MiB.")]
    public static Task<DownloadResult> DownloadFile(ServerStore store, TierVaultManager tierVault, SshOperations ssh, string server, [Description("Absolute path on the SSH server")] string remotePath, [Description("New plain filename in staging")] string stagingFile)
        => Guard(() => { RequireWrite(); var s = RequireServer(store, tierVault, server); return ssh.Download(s.Id, remotePath, stagingFile, Auth.Actor); });

    [McpServerTool(Name = "create_staged_download_link", ReadOnly = true), Description("Create a short-lived HTTP download URL for a file in the ServerPilot staging area so the AI client can download it directly to the local machine (e.g. via curl) without logging into the Web UI or exposing the MCP token. Default TTL is 300s (max 900s), single-use by default.")]
    public static StagingDownloadLinkResult CreateStagedDownloadLink(
        SshOperations ssh,
        [Description("Plain filename in staging (from list_staged_files or download_file)")] string stagingFile,
        [Description("Link lifetime in seconds, 30 to 900 (default 300 = 5 minutes)")] int ttlSeconds = 300,
        [Description("Invalidate link immediately after first successful download (default true; false allows up to 5 downloads within TTL)")] bool singleUse = true)
        => GuardSync(() => ssh.CreateStagedDownloadLink(stagingFile, ttlSeconds, singleUse, Auth.Actor, RequestAuditContext.Current.Value?.BaseUrl, Auth));

    [McpServerTool(Name = "read_file", ReadOnly = true), Description("Read a UTF-8 text file over SFTP, paged by byte offset. Binary content is rejected; use download_file instead. Maximum 1 MiB per call.")]
    public static Task<TextReadResult> ReadFile(ServerStore store, TierVaultManager tierVault, SshOperations ssh, [Description("Server ID or name")] string server, [Description("Absolute path on the SSH server")] string remotePath,
        [Description("Byte offset, default 0")] long offset = 0, [Description("Maximum bytes to return, default 65536")] int length = 65536)
        => Guard(() => { var s = RequireServer(store, tierVault, server); return ssh.ReadFile(s.Id, remotePath, offset, length, Auth.Actor); });

    [McpServerTool(Name = "write_file"), Description("Write UTF-8 text to a remote file over SFTP without shell quoting. Overwrites by default; append=true appends. Maximum 2 MiB per call.")]
    public static Task<WriteFileResult> WriteFile(ServerStore store, TierVaultManager tierVault, SshOperations ssh, [Description("Server ID or name")] string server, [Description("Absolute path on the SSH server")] string remotePath,
        [Description("Text content")] string content, [Description("Append instead of overwrite")] bool append = false, [Description("Optional POSIX mode for a newly created file, e.g. 420 for 0644")] int? mode = null)
        => Guard(() => { RequireWrite(); var s = RequireServer(store, tierVault, server); return ssh.WriteFile(s.Id, remotePath, content, append, mode, Auth.Actor); });

    [McpServerTool(Name = "patch_file"), Description("Replace exact text inside a remote UTF-8 text file over SFTP without rewriting the entire file. Fails if oldText is not found, matches multiple locations unless replaceAll=true, or expectedSha256 mismatches.")]
    public static Task<PatchFileResult> PatchFile(ServerStore store, TierVaultManager tierVault, SshOperations ssh, [Description("Server ID or name")] string server, [Description("Absolute path on the SSH server")] string remotePath,
        [Description("Exact existing text to replace")] string oldText, [Description("Replacement text")] string newText, [Description("Replace all occurrences instead of requiring a unique match")] bool replaceAll = false, [Description("Optional SHA-256 hex from read_file to guard against concurrent edits")] string? expectedSha256 = null)
        => Guard(() => { RequireWrite(); var s = RequireServer(store, tierVault, server); return ssh.PatchFile(s.Id, remotePath, oldText, newText, replaceAll, Auth.Actor, expectedSha256); });

    private static async Task<T> Guard<T>(Func<Task<T>> call) { try { return await call(); } catch (McpException) { throw; } catch (Exception e) { throw new McpException(Errors.Public(e)); } }
    private static T GuardSync<T>(Func<T> call) { try { return call(); } catch (McpException) { throw; } catch (Exception e) { throw new McpException(Errors.Public(e)); } }
}
