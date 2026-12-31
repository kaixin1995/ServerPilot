using System.Text.Json.Serialization;

namespace ServerPilot.AgentProtocol;

public static class AgentMessageTypes
{
    public const string Auth = "auth";
    public const string AuthOk = "auth_ok";
    public const string AuthFail = "auth_fail";
    public const string Ping = "ping";
    public const string Pong = "pong";

    public const string Exec = "exec";
    public const string ExecResult = "exec_result";
    public const string ExecStream = "exec_stream";
    public const string StreamOutput = "stream_output";
    public const string CancelExec = "cancel_exec";

    public const string GetMetrics = "get_metrics";
    public const string MetricsResult = "metrics_result";

    public const string StartProcess = "start_process";
    public const string StartProcessResult = "start_process_result";
    public const string ListProcesses = "list_processes";
    public const string ListProcessesResult = "list_processes_result";
    public const string KillProcess = "kill_process";
    public const string KillProcessResult = "kill_process_result";

    public const string ListServices = "list_services";
    public const string ListServicesResult = "list_services_result";
    public const string ControlService = "control_service";
    public const string ControlServiceResult = "control_service_result";

    public const string ListFiles = "list_files";
    public const string ListFilesResult = "list_files_result";
    public const string ReadFile = "read_file";
    public const string ReadFileResult = "read_file_result";
    public const string WriteFile = "write_file";
    public const string WriteFileResult = "write_file_result";
    public const string PatchFile = "patch_file";
    public const string PatchFileResult = "patch_file_result";
    public const string TailLog = "tail_log";
    public const string TailLogResult = "tail_log_result";
    public const string CreateDirectory = "create_directory";
    public const string CreateDirectoryResult = "create_directory_result";
    public const string RenamePath = "rename_path";
    public const string RenamePathResult = "rename_path_result";
    public const string DeletePath = "delete_path";
    public const string DeletePathResult = "delete_path_result";
    public const string TouchFile = "touch_file";
    public const string TouchFileResult = "touch_file_result";

    public const string FileUploadStream = "file_upload_stream";
    public const string FileDownloadStream = "file_download_stream";
    public const string StreamReady = "stream_ready";
    public const string StreamError = "stream_error";
    public const string StreamResult = "stream_result";

    public const string GetNetworkPorts = "get_network_ports";
    public const string NetworkPortsResult = "network_ports_result";

    public const string GetEventLogs = "get_event_logs";
    public const string EventLogsResult = "event_logs_result";

    public const string ListTasks = "list_tasks";
    public const string TasksResult = "tasks_result";
    public const string ControlTask = "control_task";
    public const string ControlTaskResult = "control_task_result";

    // Interactive ConPTY terminal over a dedicated TLS stream
    public const string PtyStart = "pty_start";
    public const string PtyReady = "pty_ready";
    public const string PtyData = "pty_data";
    public const string PtyResize = "pty_resize";
    public const string PtyExit = "pty_exit";
}

public sealed class AgentMessage
{
    public string Type { get; set; } = "";
    public string? RequestId { get; set; }
    public string? Token { get; set; }
    public AgentSystemInfo? SystemInfo { get; set; }
    public string? Message { get; set; }

    public AgentExecRequest? Exec { get; set; }
    public AgentExecResult? ExecResult { get; set; }
    public AgentStreamOutputChunk? OutputChunk { get; set; }

    public AgentSystemMetrics? Metrics { get; set; }

    public AgentStartProcessRequest? StartProcess { get; set; }
    public AgentStartProcessResponse? StartProcessResult { get; set; }
    public AgentListProcessesRequest? ListProcesses { get; set; }
    public AgentProcessListResponse? ProcessesResult { get; set; }
    public AgentKillProcessRequest? KillProcess { get; set; }
    public AgentActionResponse? ActionResult { get; set; }

    public AgentListServicesRequest? ListServices { get; set; }
    public AgentServiceListResponse? ServicesResult { get; set; }
    public AgentControlServiceRequest? ControlService { get; set; }

    public AgentListFilesRequest? ListFiles { get; set; }
    public AgentFileListResponse? FilesResult { get; set; }
    public AgentReadFileRequest? ReadFile { get; set; }
    public AgentReadFileResponse? ReadFileResult { get; set; }
    public AgentWriteFileRequest? WriteFile { get; set; }
    public AgentWriteFileResponse? WriteFileResult { get; set; }
    public AgentPatchFileRequest? PatchFile { get; set; }
    public AgentPatchFileResponse? PatchFileResult { get; set; }
    public AgentTailLogRequest? TailLog { get; set; }
    public AgentTailLogResponse? TailLogResult { get; set; }
    public AgentPathRequest? PathOp { get; set; }
    public AgentRenamePathRequest? RenameOp { get; set; }
    public AgentFileStreamHeader? FileStream { get; set; }

    public AgentNetworkPortsRequest? NetworkPorts { get; set; }
    public AgentNetworkPortsResponse? NetworkPortsResult { get; set; }

    public AgentEventLogsRequest? EventLogs { get; set; }
    public AgentEventLogsResponse? EventLogsResult { get; set; }

    public AgentListTasksRequest? ListTasks { get; set; }
    public AgentTaskListResponse? TasksResult { get; set; }
    public AgentControlTaskRequest? ControlTask { get; set; }

    public AgentPtyStartRequest? PtyStart { get; set; }
    public AgentPtyResizeRequest? PtyResize { get; set; }
    public string? PtyDataBase64 { get; set; }
    public int? PtyExitCode { get; set; }
}

public sealed class AgentSystemInfo
{
    public string MachineName { get; set; } = "";
    public string OsName { get; set; } = "";
    public string OsVersion { get; set; } = "";
    public string Architecture { get; set; } = "";
    public string UserName { get; set; } = "";
    public bool IsAdmin { get; set; }
    public string WorkingDirectory { get; set; } = "";
    public string AgentVersion { get; set; } = "1.0.0";
    public bool SupportsPty { get; set; }
}

public sealed class AgentExecRequest
{
    public string Command { get; set; } = "";
    public string? Shell { get; set; } // "cmd" | "powershell"
    public string? WorkingDirectory { get; set; }
    public int TimeoutSeconds { get; set; } = 60;
}

public sealed class AgentExecResult
{
    public int ExitCode { get; set; }
    public string Stdout { get; set; } = "";
    public string Stderr { get; set; } = "";
    public long DurationMs { get; set; }
    public bool TimedOut { get; set; }
    public bool OutputTruncated { get; set; }
    public string? Error { get; set; }
}

public sealed class AgentStreamOutputChunk
{
    public bool IsStderr { get; set; }
    public string Data { get; set; } = "";
}

public sealed class AgentSystemMetrics
{
    public string MachineName { get; set; } = "";
    public string OsName { get; set; } = "";
    public string KernelVersion { get; set; } = "";
    public double CpuUsagePercent { get; set; }
    public int LogicalCpuCount { get; set; }
    public double TotalMemoryMb { get; set; }
    public double AvailableMemoryMb { get; set; }
    public double UsedMemoryPercent { get; set; }
    public double SwapTotalMb { get; set; }
    public double SwapUsedMb { get; set; }
    public long UptimeSeconds { get; set; }
    public double NetRxBytesPerSec { get; set; }
    public double NetTxBytesPerSec { get; set; }
    public long NetRxTotalBytes { get; set; }
    public long NetTxTotalBytes { get; set; }
    public AgentDiskMetric[] Disks { get; set; } = [];
    public AgentNicMetric[] Nics { get; set; } = [];
    public string[] IpAddresses { get; set; } = [];
    public DateTimeOffset CollectedAt { get; set; }
    public string? Error { get; set; }
}

public sealed class AgentDiskMetric
{
    public string Name { get; set; } = "";
    public string Label { get; set; } = "";
    public string FileSystem { get; set; } = "";
    public long TotalMb { get; set; }
    public long UsedMb { get; set; }
    public long AvailMb { get; set; }
    public double UsedPercent { get; set; }
}

public sealed class AgentNicMetric
{
    public string Name { get; set; } = "";
    public string Status { get; set; } = "";
    public long SpeedMbps { get; set; }
    public string[] IpAddresses { get; set; } = [];
    public double RxBytesPerSec { get; set; }
    public double TxBytesPerSec { get; set; }
    public long RxErrors { get; set; }
    public long TxErrors { get; set; }
    public long RxDiscards { get; set; }
}

public sealed class AgentStartProcessRequest
{
    public string FilePath { get; set; } = "";
    public string? Arguments { get; set; }
    public string? WorkingDirectory { get; set; }
    public bool Hidden { get; set; }
    public int WaitSeconds { get; set; }
}

public sealed class AgentStartProcessResponse
{
    public bool Success { get; set; }
    public int Pid { get; set; }
    public string? ProcessName { get; set; }
    public int? ExitCode { get; set; }
    public string? Message { get; set; }
    public string? Error { get; set; }
}

public sealed class AgentListProcessesRequest
{
    public string? Filter { get; set; }
    public int Limit { get; set; } = 100;
}

public sealed class AgentProcessListResponse
{
    public AgentProcessItem[] Processes { get; set; } = [];
    public string? Error { get; set; }
}

public sealed class AgentProcessItem
{
    public int Pid { get; set; }
    public string Name { get; set; } = "";
    public double MemoryMb { get; set; }
    public double CpuSeconds { get; set; }
    public string? WindowTitle { get; set; }
    public string? Path { get; set; }
}

public sealed class AgentKillProcessRequest
{
    public int? Pid { get; set; }
    public string? Name { get; set; }
}

public sealed class AgentActionResponse
{
    public bool Success { get; set; }
    public string? Message { get; set; }
    public string? Error { get; set; }
}

public sealed class AgentListServicesRequest
{
    public string? Filter { get; set; }
}

public sealed class AgentServiceListResponse
{
    public AgentServiceItem[] Services { get; set; } = [];
    public string? Error { get; set; }
}

public sealed class AgentServiceItem
{
    public string Name { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public string Status { get; set; } = "";
    public string StartType { get; set; } = "";
}

public sealed class AgentControlServiceRequest
{
    public string ServiceName { get; set; } = "";
    public string Action { get; set; } = ""; // start | stop | restart
}

public sealed class AgentListFilesRequest
{
    public string? Path { get; set; }
}

public sealed class AgentFileListResponse
{
    public string CurrentPath { get; set; } = "";
    public string? ParentPath { get; set; }
    public AgentFileEntryItem[] Entries { get; set; } = [];
    public string? Error { get; set; }
}

public sealed class AgentFileEntryItem
{
    public string Name { get; set; } = "";
    public string FullPath { get; set; } = "";
    public bool IsDirectory { get; set; }
    public bool IsSymlink { get; set; }
    public long SizeBytes { get; set; }
    public string Attributes { get; set; } = "";
    public DateTimeOffset LastModified { get; set; }
}

public sealed class AgentReadFileRequest
{
    public string Path { get; set; } = "";
    public long Offset { get; set; }
    public int Length { get; set; } = 65536;
}

public sealed class AgentReadFileResponse
{
    public string Path { get; set; } = "";
    public string Content { get; set; } = "";
    public long SizeBytes { get; set; }
    public long Offset { get; set; }
    public long BytesRead { get; set; }
    public long? NextOffset { get; set; }
    public bool IsBinary { get; set; }
    public string? Sha256 { get; set; }
    public string? Error { get; set; }
}

public sealed class AgentWriteFileRequest
{
    public string Path { get; set; } = "";
    public string Content { get; set; } = "";
    public bool Append { get; set; }
}

public sealed class AgentWriteFileResponse
{
    public bool Written { get; set; }
    public string Path { get; set; } = "";
    public int Bytes { get; set; }
    public bool Appended { get; set; }
    public bool Created { get; set; }
    public string? Error { get; set; }
}

public sealed class AgentPatchFileRequest
{
    public string Path { get; set; } = "";
    public string OldText { get; set; } = "";
    public string NewText { get; set; } = "";
    public bool ReplaceAll { get; set; }
    public string? ExpectedSha256 { get; set; }
}

public sealed class AgentPatchFileResponse
{
    public bool Patched { get; set; }
    public string Path { get; set; } = "";
    public int Replacements { get; set; }
    public int Bytes { get; set; }
    public string? Error { get; set; }
}

public sealed class AgentTailLogRequest
{
    public string Path { get; set; } = "";
    public int Lines { get; set; } = 100;
}

public sealed class AgentTailLogResponse
{
    public string Path { get; set; } = "";
    public int RequestedLines { get; set; }
    public int ReturnedLines { get; set; }
    public long FileSize { get; set; }
    public string Content { get; set; } = "";
    public bool Truncated { get; set; }
    public string? Error { get; set; }
}

public sealed class AgentPathRequest
{
    public string Path { get; set; } = "";
}

public sealed class AgentRenamePathRequest
{
    public string OldPath { get; set; } = "";
    public string NewPath { get; set; } = "";
}

public sealed class AgentFileStreamHeader
{
    public string Path { get; set; } = "";
    public long FileSize { get; set; }
    public bool Overwrite { get; set; } = true;
}

public sealed class AgentNetworkPortsRequest
{
    public string? Filter { get; set; }
}

public sealed class AgentNetworkPortsResponse
{
    public AgentPortBindingItem[] Ports { get; set; } = [];
    public string? Error { get; set; }
}

public sealed class AgentPortBindingItem
{
    public string Protocol { get; set; } = "";
    public string LocalAddress { get; set; } = "";
    public int LocalPort { get; set; }
    public string RemoteAddress { get; set; } = "";
    public int RemotePort { get; set; }
    public string State { get; set; } = "";
    public int Pid { get; set; }
    public string ProcessName { get; set; } = "";
    public string? ExecutablePath { get; set; }
}

public sealed class AgentEventLogsRequest
{
    public string LogName { get; set; } = "System";
    public int MaxCount { get; set; } = 60;
    public int? Level { get; set; } // 1=Critical, 2=Error, 3=Warning, 4=Info
    public string? Provider { get; set; }
}

public sealed class AgentEventLogsResponse
{
    public AgentEventLogItem[] Events { get; set; } = [];
    public string? Error { get; set; }
}

public sealed class AgentEventLogItem
{
    public string TimeCreated { get; set; } = "";
    public int EventId { get; set; }
    public string Level { get; set; } = "";
    public string Provider { get; set; } = "";
    public string Message { get; set; } = "";
}

public sealed class AgentListTasksRequest
{
    public string? Filter { get; set; }
}

public sealed class AgentTaskListResponse
{
    public AgentScheduledTaskItem[] Tasks { get; set; } = [];
    public string? Error { get; set; }
}

public sealed class AgentScheduledTaskItem
{
    public string Name { get; set; } = "";
    public string Status { get; set; } = "";
    public string NextRunTime { get; set; } = "";
    public string LastRunTime { get; set; } = "";
    public string LastResult { get; set; } = "";
    public string TaskToRun { get; set; } = "";
}

public sealed class AgentControlTaskRequest
{
    public string TaskName { get; set; } = "";
    public string Action { get; set; } = ""; // run | end | enable | disable
}

public sealed class AgentPtyStartRequest
{
    public string? Shell { get; set; } // "powershell" | "cmd"
    public int Cols { get; set; } = 120;
    public int Rows { get; set; } = 32;
    public string? WorkingDirectory { get; set; }
}

public sealed class AgentPtyResizeRequest
{
    public int Cols { get; set; }
    public int Rows { get; set; }
}

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(AgentMessage))]
[JsonSerializable(typeof(AgentSystemInfo))]
[JsonSerializable(typeof(AgentExecRequest))]
[JsonSerializable(typeof(AgentExecResult))]
[JsonSerializable(typeof(AgentStreamOutputChunk))]
[JsonSerializable(typeof(AgentSystemMetrics))]
[JsonSerializable(typeof(AgentDiskMetric))]
[JsonSerializable(typeof(AgentNicMetric))]
[JsonSerializable(typeof(AgentStartProcessRequest))]
[JsonSerializable(typeof(AgentStartProcessResponse))]
[JsonSerializable(typeof(AgentListProcessesRequest))]
[JsonSerializable(typeof(AgentProcessListResponse))]
[JsonSerializable(typeof(AgentProcessItem))]
[JsonSerializable(typeof(AgentKillProcessRequest))]
[JsonSerializable(typeof(AgentActionResponse))]
[JsonSerializable(typeof(AgentListServicesRequest))]
[JsonSerializable(typeof(AgentServiceListResponse))]
[JsonSerializable(typeof(AgentServiceItem))]
[JsonSerializable(typeof(AgentControlServiceRequest))]
[JsonSerializable(typeof(AgentListFilesRequest))]
[JsonSerializable(typeof(AgentFileListResponse))]
[JsonSerializable(typeof(AgentFileEntryItem))]
[JsonSerializable(typeof(AgentReadFileRequest))]
[JsonSerializable(typeof(AgentReadFileResponse))]
[JsonSerializable(typeof(AgentWriteFileRequest))]
[JsonSerializable(typeof(AgentWriteFileResponse))]
[JsonSerializable(typeof(AgentPatchFileRequest))]
[JsonSerializable(typeof(AgentPatchFileResponse))]
[JsonSerializable(typeof(AgentTailLogRequest))]
[JsonSerializable(typeof(AgentTailLogResponse))]
[JsonSerializable(typeof(AgentPathRequest))]
[JsonSerializable(typeof(AgentRenamePathRequest))]
[JsonSerializable(typeof(AgentFileStreamHeader))]
[JsonSerializable(typeof(AgentNetworkPortsRequest))]
[JsonSerializable(typeof(AgentNetworkPortsResponse))]
[JsonSerializable(typeof(AgentPortBindingItem))]
[JsonSerializable(typeof(AgentEventLogsRequest))]
[JsonSerializable(typeof(AgentEventLogsResponse))]
[JsonSerializable(typeof(AgentEventLogItem))]
[JsonSerializable(typeof(AgentListTasksRequest))]
[JsonSerializable(typeof(AgentTaskListResponse))]
[JsonSerializable(typeof(AgentScheduledTaskItem))]
[JsonSerializable(typeof(AgentControlTaskRequest))]
[JsonSerializable(typeof(AgentPtyStartRequest))]
[JsonSerializable(typeof(AgentPtyResizeRequest))]
public sealed partial class AgentProtocolJsonContext : JsonSerializerContext;
