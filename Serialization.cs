using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.WebUtilities;

namespace ServerPilot;

// --- Auth & Account Inputs/Outputs ---
public sealed record LoginInput(string? Password);
public sealed record PasswordSetupInput(string? NewPassword, string? ConfirmPassword);
public sealed record PasswordChangeInput(string? CurrentPassword, string? NewPassword, string? ConfirmPassword);
public sealed record OkResponse(bool Ok);
public sealed record LoginResponse(bool Ok, bool MfaRequired = false, string? MfaToken = null, bool TotpEnabled = false, bool PasskeyEnabled = false, bool PushApproveEnabled = false, List<string>? PushApproveChannels = null, bool TrustedDeviceUsed = false);
public sealed record AppVersionResponse(string Version, string BuildTimeUtc);
public sealed record SessionResponse(bool Authenticated, bool NeedsSetup, bool VaultSealed = false, string KeyMode = "local_key_file", bool VaultSealedEnabled = false, bool MfaEnabled = false, bool TotpEnabled = false, int PasskeyCount = 0, bool PushApproveEnabled = false, List<string>? PushApproveChannels = null, bool DeviceTrusted = false, int TrustedDeviceDays = 7, bool ExternalAuthEnabled = false, string ExternalAuthName = "", bool ExternalAuthApprovals = false, bool OfflineEmergencyReady = false, bool OfflineEmergencyHasKms = false, string Version = "", string BuildTimeUtc = "");
public sealed record OfflineEmergencyChallengeResult(bool Ok, string ChallengeId, string QrUri, string Action, string Host, bool IncludesKms, int ExpiresIn, string Message = "");
public sealed record OfflineEmergencyProofInput(int V, string Cid, string Did, string Act, long Exp, string Sig, string? Rd = null);
public sealed record OfflineEmergencySubmitResult(bool Ok, bool KmsUnsealed, string Message = "", string? Error = null);
public sealed record OfflineEmergencyStatusResult(string Status, bool KmsUnsealed = false, string? DeviceName = null, int RemainingSeconds = 0, int TtlMinutes = 0, string? Message = null);
public sealed record OfflineEmergencyVerifyInput(string Token);
public sealed record PasswordChangedResponse(bool Changed);
public sealed record ErrorResponse(string Error, bool RequiresConfirmation = false, string? GuardLevel = null, string? GuardRule = null, string? GuardSummary = null, string? GuardImpact = null, bool VaultSealed = false, string? LockedTier = null, bool MfaRequired = false);

// --- Server & SSH / Windows Agent Inputs/Outputs ---
public sealed record CommandInput(string Command, int TimeoutSeconds = 60, bool ConfirmDangerous = false, string? Shell = null, string? WorkingDirectory = null);
public sealed record TransferInput(string StagingFile, string RemotePath);
public sealed record ProbeInput(string Host, int Port, string? Transport = null);
public sealed record JobInput(string Command, int TimeoutSeconds = 600, bool ConfirmDangerous = false);
public sealed record ReadFileInput(string RemotePath, long Offset = 0, int Length = 65536);
public sealed record WriteFileInput(string RemotePath, string Content, bool Append = false, int? Mode = null);
public sealed record PatchFileInput(string RemotePath, string OldText, string NewText, bool ReplaceAll = false, string? ExpectedSha256 = null);
public sealed record RemotePathInput(string RemotePath);
public sealed record RenameRemoteInput(string OldPath, string NewPath);
public sealed record JobCleanupInput(int OlderThanHours = 24);
public sealed record BatchExecuteInput(List<string>? ServerIds, string? Tag, string Command, int TimeoutSeconds = 60, bool ConfirmDangerous = false, string? Shell = null);
public sealed record SshConfigImportInput(string ConfigText);
public sealed record ServerToggleDisabledInput(bool Disabled);

// --- Windows / Native Host Operations DTOs ---
public sealed record ProcessItemInfo(int Pid, string Name, double MemoryMb, double CpuSeconds, string? WindowTitle, string? Path);
public sealed record ProcessListResult(string Server, List<ProcessItemInfo> Processes);
public sealed record StartProcessInput(string FilePath, string? Arguments = null, string? WorkingDirectory = null, bool Hidden = false, int WaitSeconds = 0, bool ConfirmDangerous = false);
public sealed record StartProcessResult(bool Success, string Server, int Pid, string? ProcessName, int? ExitCode, string Message);
public sealed record KillProcessInput(int? Pid = null, string? Name = null, bool ConfirmDangerous = false);
public sealed record ControlServiceInput(string ServiceName, string Action, bool ConfirmDangerous = false);
public sealed record HostActionResult(bool Success, string Server, string Message);
public sealed record PortBindingInfo(string Protocol, string LocalAddress, int LocalPort, string RemoteAddress, int RemotePort, string State, int Pid, string ProcessName, string? ExecutablePath);
public sealed record NetworkPortsResult(string Server, List<PortBindingInfo> Ports);
public sealed record EventLogEntryInfo(string TimeCreated, int EventId, string Level, string Provider, string Message);
public sealed record EventLogsResult(string Server, string LogName, List<EventLogEntryInfo> Events);
public sealed record ScheduledTaskInfo(string Name, string Status, string NextRunTime, string LastRunTime, string LastResult, string TaskToRun);
public sealed record TaskListResult(string Server, List<ScheduledTaskInfo> Tasks);
public sealed record ControlTaskInput(string TaskName, string Action, bool ConfirmDangerous = false);

// --- Windows Agent Binary Hosting & One-Click Mutual-Auth Enrollment ---
public sealed record AgentBinaryInfoView(bool Available, string Version, long SizeBytes, string Sha256, string UpdatedAt, string Source);
public sealed record AgentEnrollCreateInput(string? Name = null, string? Tags = null, int Port = 9527, int TtlSeconds = 1800, int MaxUses = 1, bool AllowOverwrite = true, string? BaseUrl = null, bool InsecureHub = false);
public sealed record AgentEnrollCreateResult(string Id, string InstallUrl, string Command, string ExpiresAt, int TtlSeconds, int MaxUses, int Port, AgentBinaryInfoView Binary);
public sealed record AgentEnrolledServerItem(string ServerId, string ServerName, string Host, int Port, bool Updated, string EnrolledAt);
public sealed record AgentEnrollStatusView(string Id, bool Active, bool Revoked, bool Expired, int Uses, int MaxUses, string ExpiresAt, int RemainingSeconds, List<AgentEnrolledServerItem> Registered, string DefaultName = "", string DefaultTags = "", int DefaultPort = 9527, string CreatedAt = "");
public sealed record AgentRegisterPayload(string? Name, string? Host, int Port, string? Token, string? HostFingerprint, string? MachineName, string? OsName, string? AgentVersion, string? Tags, string? ClientNonce = null, string? EncryptedToken = null, string? ClientProof = null);
public sealed record AgentRegisterResult(bool Ok, string ServerId, string ServerName, string Host, int Port, bool Updated, string Message, string? ServerProof = null);

public sealed record ConnectionTestResult(bool Connected, string Server, long LatencyMs = 0);
public sealed record ProbeResult(string Fingerprint, string Algorithm, string Warning);
public sealed record StagedFileInfo(string Name, long Size, DateTime UpdatedAt, DateTime? ExpiresAt = null);
public sealed record StagedFileResult(string Name, long Size);
public sealed record StagingCleanupResult(int Removed, long FreedBytes, int RetentionHours);
public sealed record StagingDownloadLinkInput(int TtlSeconds = 300, bool SingleUse = true);
public sealed record StagingDownloadLinkResult(
    string FileName,
    long Size,
    string DownloadUrl,
    string RelativePath,
    DateTime ExpiresAt,
    int TtlSeconds,
    bool SingleUse,
    int MaxDownloads,
    string SuggestedCommand);
public sealed record StagingFileMeta(string FileName, string OwnerActor, string SourceServerId, string CreatedAt);
public sealed record UploadResult(bool Uploaded, string StagingFile, string RemotePath, long Bytes);
public sealed record DownloadResult(bool Downloaded, string StagingFile, string RemotePath, long Bytes);
public sealed record WriteFileResult(bool Written, string RemotePath, int Bytes, bool Appended, bool Created, string? Permissions);
public sealed record PatchFileResult(bool Patched, string RemotePath, int Replacements, int Bytes);
public sealed record RemoteFileEntry(string Name, string FullPath, bool IsDirectory, bool IsSymlink, long Size, string Permissions, string ModifiedAt);
public sealed record DirectoryListResult(string Path, string? ParentPath, List<RemoteFileEntry> Entries);
public sealed record JobStartResult(string JobId, string Server, string Directory, string Status, string Note);
public sealed record JobStatusResult(string JobId, string Server, string Status, int? ExitCode, string? StartedAt, string? Command, string Output, long Offset, long TotalBytes, long? NextOffset);
public sealed record JobListItem(string JobId, string State, int? ExitCode, string StartedAt, string Command);
public sealed record JobListResult(string Server, List<JobListItem> Jobs);
public sealed record JobKillResult(bool Killed, string JobId, string Server, string Message);
public sealed record JobCleanupResult(string Server, int Removed, string Message);

public sealed record DiskMountInfo(string MountPoint, string Filesystem, long TotalMb, long UsedMb, long AvailMb, double Percent);

public sealed record TailLogResult(string Server, string Path, int RequestedLines, int ReturnedLines, long FileSize, string Content, bool Truncated);
public sealed record DockerContainerInfo(string Id, string Name, string Image, string State, string Status, string Ports);
public sealed record DockerStatusResult(string Server, bool Available, int Running, int Total, List<DockerContainerInfo> Containers, string? Message = null);
public sealed record DockerLogsResult(string Server, string Container, int Lines, string Output, bool Truncated);
public sealed record ServiceUnitInfo(string Unit, string Load, string Active, string Sub, string Description);
public sealed record ServiceStatusResult(string Server, bool Available, int FailedCount, List<ServiceUnitInfo> Units, string? Message = null);
public sealed record ServiceLogsResult(string Server, string Unit, int Lines, string Output, bool Truncated);

// --- Ephemeral Direct Connection Leases (Burn-after-connect) ---
public sealed record DirectLeaseInput(int TtlSeconds = 60, string? Note = null, bool ConfirmRisk = false);
public sealed record DirectLeaseCreatedResult(
    string Id,
    string ServerId,
    string ServerName,
    string Host,
    int Port,
    string Username,
    string HostFingerprint,
    string PrivateKey,
    string PublicKey,
    string CommentTag,
    string ConsumeToken,
    int TtlSeconds,
    string ExpiresAt,
    string CreatedAt,
    bool ExpiryOptionSupported,
    string Status,
    string Note);
public sealed record DirectLeaseView(
    string Id,
    string ServerId,
    string ServerName,
    string Host,
    int Port,
    string Username,
    string CommentTag,
    string Status,
    string CreatedAt,
    string ExpiresAt,
    string? ConsumedAt,
    string? RevokedAt,
    string? CleanedAt,
    string Note);

public sealed record ServerSnapshot(
    string ServerId,
    string ServerName,
    bool Online,
    long LatencyMs,
    string CheckedAt,
    string? Hostname,
    string? OsName,
    string? Kernel,
    string? Uptime,
    int? CpuCores,
    double? CpuPercent,
    long? MemTotalMb,
    long? MemUsedMb,
    double? MemPercent,
    long? DiskTotalGb,
    long? DiskUsedGb,
    double? DiskPercent,
    string? LoadAverage,
    int? ListeningPortsCount,
    string? ListeningPorts,
    int? DockerRunning,
    int? DockerTotal,
    int? FailedServices,
    string? Error,
    long? DiskTotalMb = null,
    long? DiskUsedMb = null,
    long? SwapTotalMb = null,
    long? SwapUsedMb = null,
    double? SwapPercent = null,
    List<DiskMountInfo>? Disks = null,
    long? NetRxBytesPerSec = null,
    long? NetTxBytesPerSec = null,
    long? NetRxTotalBytes = null,
    long? NetTxTotalBytes = null,
    string? NetTrafficSource = null);

public sealed record BatchItemResult(string ServerId, string ServerName, bool Success, int? ExitCode, string? ExitSignal, string Stdout, string Stderr, bool OutputTruncated, long DurationMs, string? Error);
public sealed record BatchExecuteResult(string Command, int Total, int Succeeded, int Failed, List<BatchItemResult> Results);

public sealed record ParsedSshHost(string Name, string Host, int Port, string Username, string? IdentityFile, string? ProxyJump, bool AlreadyExists);
public sealed record SshConfigParseResult(List<ParsedSshHost> Hosts);

// --- Audit, Keys, Snippets, Tokens, Settings, Notifications, Backup ---
public sealed record AuditItem(string At, string Actor, string Server, string Action, string Result, string Detail, int? ExitCode, long? DurationMs, string ClientIp, string ClientName = "");
public sealed record AuditPageResult(List<AuditItem> Items, int Page, int PageSize, long Total, long TotalPages);
public sealed record SharedKeySummary(string Id, string Name, string Algorithm, string Fingerprint, string PublicKey, bool HasPassphrase, string Notes, string CreatedAt, string UpdatedAt, List<string> ServerNames);
public sealed record SharedKeyUpdateInput(string? Name, string? PrivateKey, string? Passphrase, string? Notes);
public sealed record GenerateKeyInput(string? Name, string? Algorithm = "ed25519", string? Notes = null, string? Passphrase = null);
public sealed record DeployKeyInput(List<string>? ServerIds, bool BindAfterDeploy = false, string? RestrictFromIp = null, bool DisableForwarding = false);
public sealed record DeployKeyItemResult(string ServerId, string ServerName, bool Success, bool AlreadyInstalled, bool Bound, string Message, bool Verified = false);
public sealed record DeployKeyResult(string KeyId, string KeyName, int Total, int Succeeded, int Failed, List<DeployKeyItemResult> Results);
public sealed record SharedKeyHistoryView(string Id, string OriginalKeyId, string Name, string Algorithm, string Fingerprint, string PublicKey, bool HasPassphrase, string Notes, string Reason, string ArchivedAt);
public sealed record ServerCredentialHistoryView(string Id, string ServerId, string ServerName, string AuthType, string SharedKeyId, string SharedKeyName, string Summary, string Reason, string ArchivedAt);
public sealed record KeyBackupStatusView(int AutoBackupCount, string? LatestBackupAt, string DirectoryHint, int ActiveKeyCount, int HistoryKeyCount);
public sealed record KeyExportZipInput(string? Passphrase, List<string>? KeyIds = null, bool IncludeHistory = true, string? Mode = "zip_aes256");
public sealed record KeyDownloadInput(string? AdminPassword, string? Format = "key", bool FromHistory = false, string? ZipPassphrase = null);
public sealed record KeyRestoreResult(int KeysImported, int KeysSkipped, int HistoryImported);
public sealed record KeyHistoryRestoreInput(string? Name = null);

public sealed record SnippetInput(string? Name, string? Category, string? Command, string? Description);
public sealed record SnippetView(string Id, string Name, string Category, string Command, string Description, string UpdatedAt);

public sealed record McpTokenInput(string? Name, bool ReadOnly = false, string? AllowedTags = null, List<string>? AllowedServerIds = null, int? ExpiresInDays = null);
public sealed record McpTokenView(string Id, string Name, string Prefix, bool ReadOnly, string AllowedTags, List<string> AllowedServerIds, string? ExpiresAt, string? LastUsedAt, string CreatedAt, bool Revoked);
public sealed record McpTokenCreatedResult(McpTokenView Token, string PlainToken);
public sealed record McpClientView(
    string Id,
    string AuthKind,
    string TokenId,
    string TokenName,
    string TokenPrefix,
    string ClientName,
    string ClientVersion,
    string UserAgent,
    string ClientIp,
    long InitCount,
    long ListCount,
    long ToolCount,
    long FailCount,
    string LastMethod,
    string LastTool,
    string FirstSeenAt,
    string LastSeenAt,
    bool TokenRevoked = false,
    bool MultiIpWarning = false,
    bool MultiClientWarning = false);

public sealed record NotificationConfig(
    bool Enabled,
    string Channel, // generic | feishu | dingtalk | wecom | telegram | gotify
    string WebhookUrl,
    string TelegramBotToken,
    string TelegramChatId,
    bool NotifyOnLogin,
    bool NotifyOnPasswordChange,
    bool NotifyOnServerAlert,
    bool NotifyOnJobEvent,
    string GotifyUrl = "",
    string GotifyToken = "",
    int GotifyPriority = 5,
    bool NotifyOnSecurity = true,
    bool NotifyOnResourceAlert = false);

public sealed record NotificationConfigView(
    bool Enabled,
    string Channel,
    string WebhookUrlMasked,
    bool HasWebhookUrl,
    bool HasTelegramToken,
    string TelegramChatId,
    bool NotifyOnLogin,
    bool NotifyOnPasswordChange,
    bool NotifyOnServerAlert,
    bool NotifyOnJobEvent,
    string GotifyUrl = "",
    bool HasGotifyToken = false,
    int GotifyPriority = 5,
    bool NotifyOnSecurity = true,
    bool NotifyOnResourceAlert = false);

public sealed record SystemSettingsView(
    bool AuditRecordDetails,
    bool AllowAdminPasswordForMcp,
    NotificationConfigView Notifications,
    bool CommandGuardEnabled = true,
    bool CommandGuardBlockMcpHighRisk = true,
    string CommandGuardCustomRules = "",
    bool AllowDirectConnect = false,
    int StagingRetentionHours = 24,
    bool AnomalyAutoSealTiers = true,
    int AnomalyThresholdPerMin = 15,
    bool CanaryAutoSealTiers = true,
    string PushApproveChannel = "auto",
    string PushApproveBaseUrl = "",
    int TrustedDeviceDays = 7);
public sealed record SystemSettingsInput(
    bool AuditRecordDetails,
    bool AllowAdminPasswordForMcp,
    NotificationConfigInput? Notifications,
    bool CommandGuardEnabled = true,
    bool CommandGuardBlockMcpHighRisk = true,
    string? CommandGuardCustomRules = null,
    bool AllowDirectConnect = false,
    int? StagingRetentionHours = null,
    bool? AnomalyAutoSealTiers = null,
    int? AnomalyThresholdPerMin = null,
    bool? CanaryAutoSealTiers = null,
    string? PushApproveChannel = null,
    string? PushApproveBaseUrl = null,
    int? TrustedDeviceDays = null);
public sealed record NotificationConfigInput(
    bool Enabled,
    string? Channel,
    string? WebhookUrl,
    string? TelegramBotToken,
    string? TelegramChatId,
    bool NotifyOnLogin,
    bool NotifyOnPasswordChange,
    bool NotifyOnServerAlert,
    bool NotifyOnJobEvent,
    string? GotifyUrl = null,
    string? GotifyToken = null,
    int? GotifyPriority = null,
    bool? NotifyOnSecurity = null,
    bool? NotifyOnResourceAlert = null);
public sealed record NotificationTestResult(bool Sent, string Message);
public sealed record BlockedIpView(string Ip, int FailCount, int LockStrikes, string LastSource, string UserAgent, string LockedUntil, int RemainingSeconds, string Scope = "web");
public sealed record PanelSecurityStatusView(List<BlockedIpView> BlockedIps, List<string> KnownLoginIps, int RecentFailures10m, int WarnThreshold, int LockThreshold, int LockMinutes);
public sealed record UnblockIpInput(string? Ip, string? Scope = null);

public sealed record BackupExportInput(string? Passphrase);
public sealed record BackupImportInput(string? Passphrase, string? Payload, bool OverwriteExisting = false);
public sealed record BackupEnvelope(
    int Version,
    string CreatedAt,
    string Salt,
    string Nonce,
    string Tag,
    string Ciphertext,
    string? WrappedDek = null,
    SealedKeySlot? WrappedPrivKey = null,
    string? KeyHint = null);
internal sealed record AutoBackupKeyPairFile(
    int Version,
    string PublicKeySpkiB64,
    SealedKeySlot WrappedPrivKey,
    string PasswordVersion,
    string CreatedAt,
    string UpdatedAt);
public sealed record AutoBackupConfig(bool Enabled, int IntervalHours, int MaxRetention, bool SendToTelegram, string ExtraDirectory, string? LastRunAt, string LastResult);
public sealed record AutoBackupConfigInput(bool Enabled, int IntervalHours = 24, int MaxRetention = 14, bool SendToTelegram = true, string? ExtraDirectory = null);
public sealed record AutoBackupFileView(string FileName, long Size, string CreatedAt);
public sealed record AutoBackupStatusView(
    bool Enabled,
    bool Armed,
    int IntervalHours,
    int MaxRetention,
    bool SendToTelegram,
    bool TelegramReady,
    string ExtraDirectory,
    string? LastRunAt,
    string LastResult,
    string? NextRunAt,
    int BackupCount,
    List<AutoBackupFileView> Files);
public sealed record AutoBackupRunResult(
    bool Ok,
    string FileName,
    long Size,
    int ServerCount,
    int SharedKeyCount,
    int SnippetCount,
    bool TelegramSent,
    bool ExtraCopied,
    List<string> SkippedLockedTiers,
    string Summary,
    AutoBackupStatusView Status);
public sealed record AutoBackupRestoreInput(string? Passphrase, bool OverwriteExisting = false);
public sealed record BackupServerRecord(ServerView View, Credential Credential);
public sealed record BackupSharedKeyRecord(string Id, string Name, Credential Credential, string CreatedAt, string Algorithm = "", string Fingerprint = "", string PublicKey = "", bool HasPassphrase = false, string Notes = "", string UpdatedAt = "");
public sealed record BackupBundle(
    int Version,
    string ExportedAt,
    List<BackupServerRecord> Servers,
    List<BackupSharedKeyRecord> SharedKeys,
    List<SnippetView> Snippets,
    bool AuditRecordDetails,
    bool AllowAdminPasswordForMcp,
    bool? CommandGuardEnabled = null,
    bool? CommandGuardBlockMcpHighRisk = null,
    string? CommandGuardCustomRules = null,
    bool? AllowDirectConnect = null,
    int? StagingRetentionHours = null);
public sealed record BackupImportResult(int ServersImported, int ServersSkipped, int SharedKeysImported, int SnippetsImported);

// --- WebSSH Control & Workspace Session Models ---
public sealed record TerminalControlMessage(string? Type, int Cols = 120, int Rows = 32);
public sealed record TerminalSessionEvent(string Type, string? SessionId = null, bool Resumed = false, string? ServerName = null, string? Title = null);
public sealed record ManagedTerminalSessionView(
    string SessionId,
    string ServerId,
    string ServerName,
    string Title,
    string Host,
    int Port,
    string Username,
    string State,
    bool IsAttached,
    DateTimeOffset CreatedAt,
    DateTimeOffset LastActiveAt,
    long BufferBytes);
public sealed record TerminalSessionRenameInput(string Title);
public sealed record SftpChmodInput(string RemotePath, string Mode);
public sealed record SftpArchiveInput(string OutputPath, List<string> Paths, string Format = "tar.gz");
public sealed record SftpExtractInput(string ArchivePath, string TargetDirectory);
public sealed record DockerActionInput(string Action);
public sealed record DockerActionResult(bool Ok, string Container, string Action, string Message);
public sealed record CommandGuardCheckInput(string Command, string? OsType = null);
public sealed record CommandGuardCheckResult(bool Blocked, bool RequiresConfirmation, string? Level, string? Rule, string? Reason, string? Summary = null, string? Impact = null);
public sealed record CommandApprovalView(
    string Id,
    string Actor,
    string ClientName,
    string ClientIp,
    string Server,
    string Level,
    string Rule,
    string Reason,
    string Command,
    string Status,
    string CreatedAt,
    string ExpiresAt,
    string? DecidedAt,
    string Summary = "",
    string Impact = "");
public sealed record CommandApprovalDecideInput(bool Approve);

// --- Webhook Payloads (AOT-safe) ---
public sealed record GenericWebhookPayload(string Source, string Event, string Title, string Message, string Timestamp);
public sealed record FeishuWebhookPayload(string MsgType, FeishuWebhookContent Content);
public sealed record FeishuWebhookContent(string Text);
public sealed record DingTalkWebhookPayload(string Msgtype, DingTalkTextContent Text);
public sealed record DingTalkTextContent(string Content);
public sealed record WeComWebhookPayload(string Msgtype, WeComTextContent Text);
public sealed record WeComTextContent(string Content);
public sealed record TelegramSendPayload(string ChatId, string Text);
public sealed record TelegramInlineButton(string Text, string CallbackData);
public sealed record TelegramInlineKeyboardMarkup(List<List<TelegramInlineButton>> InlineKeyboard);
public sealed record TelegramInlineMessagePayload(string ChatId, string Text, TelegramInlineKeyboardMarkup ReplyMarkup);
public sealed record TelegramAnswerCallbackPayload(string CallbackQueryId, string Text);
public sealed record TelegramEditMessagePayload(string ChatId, long MessageId, string Text);
public sealed record GotifyPayload(string Title, string Message, int Priority);

// --- Push Approve (Telegram Inline Buttons / Gotify Clickable Link) ---
public sealed record PushApproveCapabilityView(bool Enabled, string PreferredChannel, List<string> ActiveChannels, bool TelegramConfigured, bool GotifyConfigured, string BaseUrl);
public sealed record PushApproveStartInput(string? Purpose = null, string? ActionTitle = null, string? ActionDetail = null, string? MfaToken = null, string? Channel = null);
public sealed record PushApproveStartResult(string TicketId, List<string> SentChannels, int ExpiresInSeconds, string ExpiresAt);
public sealed record PushApproveStatusView(string TicketId, string Status, List<string> SentChannels, string DecidedBy, string? StepUpToken, int RemainingSeconds);
public sealed record PushApproveDecideInput(string? Token, bool Approve);
public sealed record PushApproveDecideResult(bool Ok, string Status, string Message);
public sealed record PushApproveCompleteLoginInput(string? MfaToken, string? TicketId, bool TrustDevice = false);

// --- External Zero-Trust OIDC & Approval Center (ZeroGate) ---
public sealed record ExternalAuthConfig(bool Enabled, string DisplayName, string IssuerUrl, string ClientId, string ClientSecret, string AllowedSubjects, bool UseForApprovals)
{
    public static readonly ExternalAuthConfig Disabled = new(false, "ZeroGate 零信任中心", "", "", "", "", true);
}
public sealed record ExternalAuthConfigView(bool Enabled, string DisplayName, string IssuerUrl, string ClientId, bool HasClientSecret, string AllowedSubjects, bool UseForApprovals);
public sealed record ExternalAuthConfigInput(bool Enabled, string? DisplayName, string? IssuerUrl, string? ClientId, string? ClientSecret, string? AllowedSubjects, bool UseForApprovals = true);
public sealed record ExternalAuthTestResult(bool Ok, string Message, string? Issuer = null, string? AuthorizationEndpoint = null, string? TokenEndpoint = null, string? JwksUri = null, int JwksKeyCount = 0);
public sealed record ExternalStepUpStartInput(string? ActionTitle = null, string? ActionDetail = null);
public sealed record ExternalStepUpStartResult(string TicketId, List<string> ChannelsSent, string ApprovePageUrl, int ExpiresInSeconds, string ExpiresAt);
public sealed record ExternalStepUpStatusView(string TicketId, string Status, List<string> ChannelsSent, string DecidedBy, string DecidedVia, string? StepUpToken, int RemainingSeconds, string ApprovePageUrl);
internal sealed record ZeroGateApprovalCreatePayload(string ActionTitle, string ActionDetail, string RiskLevel, string SourceIp, string Actor, string TargetResource, int TtlSeconds, string Channel);

// --- Internal Storage Records ---
internal sealed record PasswordFile(string Salt, string Hash, int Iterations = 150_000);
public sealed record SealedKeySlot(string Salt, string Nonce, string Tag, string Ciphertext, int Iterations);
internal sealed record SealedVaultFile(
    int Version,
    string CreatedAt,
    string UpdatedAt,
    string KeyId,
    int KdfIterations,
    SealedKeySlot PrimarySlot,
    SealedKeySlot RecoverySlot,
    string Mode = "passphrase",
    string? ZeroGateIssuerUrl = null,
    string? ZeroGateClientId = null,
    string? ZeroGateClientSecret = null,
    string? ZeroGateKeyId = null,
    string? ZeroGateWrappedDek = null);
public sealed record VaultStatusView(
    string KeyMode,
    string KeyModeLabel,
    string RiskLevel,
    string RiskSummary,
    bool SealEnabled,
    bool IsSealed,
    string KeyId,
    int KdfIterations,
    int EncryptedCredentialCount,
    int EncryptedNotesCount,
    int EncryptedSnapshotCount,
    int LegacyPlaintextCount,
    string? UpdatedAt,
    string? UnsealedAt,
    string? LastAutoBackupAt,
    bool ExternalKeyConfigured,
    bool ZeroGateKmsEnabled = false,
    string? ZeroGateKmsKeyId = null,
    string? ZeroGateKmsLeaseId = null,
    bool EnvKeyStillPresent = false);
public sealed record VaultEnableSealInput(string? MasterPassphrase, string? ConfirmPassphrase);
public sealed record VaultEnableSealResult(string RecoveryKey, VaultStatusView Status);
public sealed record VaultUnsealInput(string? Secret, bool UseRecoveryKey = false);
public sealed record VaultChangePassphraseInput(string? CurrentPassphrase, string? NewPassphrase, string? ConfirmPassphrase);
public sealed record VaultRekeyResult(int UpgradedOrRekeyedRows, VaultStatusView Status, string? NewRecoveryKey = null);
public sealed record VaultDisableSealInput(string? MasterPassphrase);

// --- Plan A (ZeroGate Remote KMS) & Plan B (ZeroGate OpenSSH User CA) ---
public sealed record ZeroGateKmsEnableInput(string? EmergencyPassphrase, string? ConfirmPassphrase, bool RequireApproval = true);
public sealed record ZeroGateKmsEnableResult(string RecoveryKey, string KmsKeyId, string LeaseId, bool EnvKeyStillPresent, VaultStatusView Status);
public sealed record ZeroGateKmsStatusView(bool LocalKmsEnabled, bool IsSealed, string? KmsKeyId, string? LeaseId, bool EnvKeyStillPresent, bool ZeroGateConfigured, bool RemoteProvisioned, bool RemoteFrozen, bool RemoteRequireApproval, string? LastUnsealAt, string? LastUnsealIp, string? RemoteError = null);
public sealed record ZeroGateKmsUnsealStartResult(string Status, string? TicketId = null, string? ApprovePageUrl = null, string? ChallengeCode = null, List<string>? ChannelsSent = null, int ExpiresIn = 0, string? Message = null);
public sealed record ZeroGateKmsUnsealCompleteInput(string? TicketId);
public sealed record LegacyEnvCleanupResult(bool Cleaned, int FilesCleaned, List<string> CleanedFiles, string? BackupFile, string Message);
internal sealed record LegacyEnvBackupPayload(string CreatedAt, string KeyId, string? EnvKey, List<string> SourceFiles, List<string> RemovedLines);
internal sealed record LegacyEnvBackupEnvelope(int Version, string CreatedAt, string Mode, string Cipher, string Kdf, int Iterations, string? Salt, string Ciphertext);
public sealed record ZeroGateSshCaStatusView(bool ZeroGateConfigured, bool AppEnabled, string? PublicKey = null, string? Fingerprint = null, List<string>? AllowedPrincipals = null, int MaxTtlSeconds = 0, bool RequireApproval = false, int SshCertServerCount = 0, string? Error = null);
public sealed record EnableSshCaServerInput(bool ClearOldCredentialHistory = false, string? StepUpToken = null);
public sealed record EnableSshCaServerResult(bool Success, string ServerId, string ServerName, string CaFingerprint, string CertValidBefore, string Message);
public sealed record BatchEnableSshCaInput(List<string>? ServerIds, bool ClearOldCredentialHistory = false, string? StepUpToken = null);
public sealed record BatchEnableSshCaResult(int Succeeded, int Failed, List<EnableSshCaServerResult> Results);

// --- Zero-Trust Multi-Tier Vault, MFA (TOTP + WebAuthn Passkey) & Per-Server Unique Key ---
public sealed record MfaLoginVerifyInput(string? MfaToken, string? Code, bool TrustDevice = false);
internal sealed record StoredPasskeyCredential(string Id, string Name, string CredentialIdB64Url, string PublicKeySpkiB64, int Algorithm, uint SignCount, string CreatedAt, string? LastUsedAt);
internal sealed record MfaConfigFile(int Version, bool TotpEnabled, string? TotpSecretEnc, string? TotpEnabledAt, List<string> RecoveryCodeHashes, List<StoredPasskeyCredential> Passkeys);
public sealed record PasskeyView(string Id, string Name, int Algorithm, string CreatedAt, string? LastUsedAt);
public sealed record MfaStatusView(bool MfaEnabled, bool TotpEnabled, string? TotpEnabledAt, int RecoveryCodesRemaining, List<PasskeyView> Passkeys);
public sealed record MfaTotpSetupResult(string SecretBase32, string OtpAuthUri);
public sealed record MfaTotpEnableInput(string? Code, string? AdminPassword);
public sealed record MfaTotpEnableResult(List<string> RecoveryCodes, MfaStatusView Status);
public sealed record MfaDisableInput(string? AdminPassword, string? Code);
public sealed record WebAuthnBeginResult(string ChallengeId, string Challenge, string RpId, string RpName, List<string> AllowCredentialIds);
public sealed record WebAuthnLoginOptionsInput(string? MfaToken);
public sealed record WebAuthnRegisterFinishInput(string? ChallengeId, string? Name, string? ClientDataJson, string? AttestationObject, string? AdminPassword);
public sealed record WebAuthnAssertFinishInput(string? ChallengeId, string? CredentialId, string? ClientDataJson, string? AuthenticatorData, string? Signature, string? MfaToken = null, bool TrustDevice = false);
public sealed record MfaStepUpInput(string? Code);
public sealed record MfaStepUpResult(string StepUpToken, int ExpiresInSeconds);

internal sealed record SealedTierVaultFile(int Version, string Tier, string CreatedAt, string UpdatedAt, string KeyId, int KdfIterations, int DefaultTtlMinutes, bool AllowMcpWhenUnlocked, string KeyCheckMac, SealedKeySlot PrimarySlot, SealedKeySlot RecoverySlot);
public sealed record TierVaultStatusView(string Tier, string Label, bool Initialized, bool IsLocked, string KeyId, int DefaultTtlMinutes, bool AllowMcpWhenUnlocked, bool McpEffectiveAllowed, int ServerCount, string? UnlockedAt, string? ExpiresAt, int RemainingSeconds, string? UpdatedAt);
public sealed record TierInitInput(string? Passphrase, string? ConfirmPassphrase, int DefaultTtlMinutes = 60, bool AllowMcpWhenUnlocked = false, string? StepUpToken = null);
public sealed record TierInitResult(string RecoveryKey, TierVaultStatusView Status);
public sealed record TierUnlockInput(string? Secret, bool UseRecoveryKey = false, int? TtlMinutes = null, string? StepUpToken = null);
public sealed record TierExtendInput(int? TtlMinutes = null, string? StepUpToken = null);
public sealed record TierChangePassphraseInput(string? CurrentPassphrase, string? NewPassphrase, string? ConfirmPassphrase, string? StepUpToken = null);
public sealed record TierSettingsInput(int DefaultTtlMinutes, bool AllowMcpWhenUnlocked, string? StepUpToken = null);
public sealed record ZeroTrustPostureView(int Score, string Level, VaultStatusView MainVault, List<TierVaultStatusView> Tiers, MfaStatusView Mfa, int TotalServers, int StandardServerCount, int ProductionServerCount, int CoreServerCount, int CanaryServerCount, int SharedKeyServerCount, int UniqueKeyServerCount, int PasswordServerCount, bool AnomalyAutoSealTiers, int AnomalyThresholdPerMin, bool CanaryAutoSealTiers, List<string> Recommendations, bool ExternalAuthEnabled = false, bool ExternalApprovalsEnabled = false, int SshCertServerCount = 0);

public sealed record RotateUniqueKeyInput(string? Passphrase = null, bool AutoGeneratePassphrase = false, string? RestrictFromIp = null, bool DisableForwarding = false, bool RemovePreviousKey = false, string? StepUpToken = null);
public sealed record RotateUniqueKeyResult(bool Success, string ServerId, string ServerName, string Fingerprint, bool HasPassphrase, bool RestrictedFromIp, bool RemovedPreviousKey, string Message);
public sealed record BatchRotateUniqueKeyInput(List<string>? ServerIds, bool AutoGeneratePassphrase = true, string? RestrictFromIp = null, bool DisableForwarding = true, bool RemovePreviousKey = false, string? StepUpToken = null);
public sealed record BatchRotateUniqueKeyItemResult(bool Success, string ServerId, string ServerName, string Fingerprint, string Message);
public sealed record BatchRotateUniqueKeyResult(int Succeeded, int Failed, List<BatchRotateUniqueKeyItemResult> Results);

public sealed record BackupKeyHistoryRecord(string Id, string OriginalKeyId, string Name, string Algorithm, string Fingerprint, string PublicKey, bool HasPassphrase, string Notes, Credential Credential, string Reason, string ArchivedAt);
public sealed record KeyVaultBackupBundle(int Version, string ExportedAt, List<BackupSharedKeyRecord> Keys, List<BackupKeyHistoryRecord> History);
public sealed record KeyVaultManifestItem(string Name, string Algorithm, string Fingerprint, string PublicKeyFile, string EncryptedPrivateKeyFile, bool HasPassphrase, bool IsHistory, string ArchivedAt, List<string> BoundServers);
public sealed record KeyVaultManifest(int Version, string ExportedAt, string Cipher, string Kdf, int Iterations, List<KeyVaultManifestItem> Items);

[JsonSourceGenerationOptions(PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(PasswordFile))]
[JsonSerializable(typeof(SealedKeySlot))]
[JsonSerializable(typeof(SealedVaultFile))]
[JsonSerializable(typeof(SealedTierVaultFile))]
[JsonSerializable(typeof(StoredPasskeyCredential))]
[JsonSerializable(typeof(MfaConfigFile))]
[JsonSerializable(typeof(Credential))]
[JsonSerializable(typeof(NotificationConfig))]
[JsonSerializable(typeof(ExternalAuthConfig))]
[JsonSerializable(typeof(BackupBundle))]
[JsonSerializable(typeof(BackupEnvelope))]
[JsonSerializable(typeof(AutoBackupKeyPairFile))]
[JsonSerializable(typeof(KeyVaultBackupBundle))]
[JsonSerializable(typeof(KeyVaultManifest))]
[JsonSerializable(typeof(LegacyEnvBackupPayload))]
[JsonSerializable(typeof(LegacyEnvBackupEnvelope))]
internal sealed partial class StorageJsonContext : JsonSerializerContext;

[JsonSourceGenerationOptions(JsonSerializerDefaults.Web)]
[JsonSerializable(typeof(string))]
[JsonSerializable(typeof(int))]
[JsonSerializable(typeof(int?))]
[JsonSerializable(typeof(long))]
[JsonSerializable(typeof(long?))]
[JsonSerializable(typeof(bool))]
[JsonSerializable(typeof(List<string>))]
[JsonSerializable(typeof(LoginInput))]
[JsonSerializable(typeof(PasswordSetupInput))]
[JsonSerializable(typeof(PasswordChangeInput))]
[JsonSerializable(typeof(CommandInput))]
[JsonSerializable(typeof(TransferInput))]
[JsonSerializable(typeof(ProbeInput))]
[JsonSerializable(typeof(JobInput))]
[JsonSerializable(typeof(ReadFileInput))]
[JsonSerializable(typeof(WriteFileInput))]
[JsonSerializable(typeof(PatchFileInput))]
[JsonSerializable(typeof(RemotePathInput))]
[JsonSerializable(typeof(RenameRemoteInput))]
[JsonSerializable(typeof(JobCleanupInput))]
[JsonSerializable(typeof(BatchExecuteInput))]
[JsonSerializable(typeof(SshConfigImportInput))]
[JsonSerializable(typeof(ServerToggleDisabledInput))]
[JsonSerializable(typeof(ServerInput))]
[JsonSerializable(typeof(SharedKeyInput))]
[JsonSerializable(typeof(SharedKeyUpdateInput))]
[JsonSerializable(typeof(GenerateKeyInput))]
[JsonSerializable(typeof(DeployKeyInput))]
[JsonSerializable(typeof(DeployKeyItemResult))]
[JsonSerializable(typeof(DeployKeyResult))]
[JsonSerializable(typeof(SnippetInput))]
[JsonSerializable(typeof(McpTokenInput))]
[JsonSerializable(typeof(SystemSettingsInput))]
[JsonSerializable(typeof(StagingCleanupResult))]
[JsonSerializable(typeof(NotificationConfigInput))]
[JsonSerializable(typeof(BackupExportInput))]
[JsonSerializable(typeof(BackupImportInput))]
[JsonSerializable(typeof(OkResponse))]
[JsonSerializable(typeof(AppVersionResponse))]
[JsonSerializable(typeof(SessionResponse))]
[JsonSerializable(typeof(PasswordChangedResponse))]
[JsonSerializable(typeof(ErrorResponse))]
[JsonSerializable(typeof(ServerView))]
[JsonSerializable(typeof(List<ServerView>))]
[JsonSerializable(typeof(AuditItem))]
[JsonSerializable(typeof(List<AuditItem>))]
[JsonSerializable(typeof(AuditPageResult))]
[JsonSerializable(typeof(SharedKeySummary))]
[JsonSerializable(typeof(List<SharedKeySummary>))]
[JsonSerializable(typeof(SharedKeyHistoryView))]
[JsonSerializable(typeof(List<SharedKeyHistoryView>))]
[JsonSerializable(typeof(ServerCredentialHistoryView))]
[JsonSerializable(typeof(List<ServerCredentialHistoryView>))]
[JsonSerializable(typeof(KeyBackupStatusView))]
[JsonSerializable(typeof(KeyExportZipInput))]
[JsonSerializable(typeof(KeyDownloadInput))]
[JsonSerializable(typeof(KeyRestoreResult))]
[JsonSerializable(typeof(KeyHistoryRestoreInput))]
[JsonSerializable(typeof(SnippetView))]
[JsonSerializable(typeof(List<SnippetView>))]
[JsonSerializable(typeof(McpTokenView))]
[JsonSerializable(typeof(List<McpTokenView>))]
[JsonSerializable(typeof(McpTokenCreatedResult))]
[JsonSerializable(typeof(McpClientView))]
[JsonSerializable(typeof(List<McpClientView>))]
[JsonSerializable(typeof(SystemSettingsView))]
[JsonSerializable(typeof(NotificationConfigView))]
[JsonSerializable(typeof(NotificationTestResult))]
[JsonSerializable(typeof(BlockedIpView))]
[JsonSerializable(typeof(List<BlockedIpView>))]
[JsonSerializable(typeof(PanelSecurityStatusView))]
[JsonSerializable(typeof(UnblockIpInput))]
[JsonSerializable(typeof(BackupEnvelope))]
[JsonSerializable(typeof(BackupImportResult))]
[JsonSerializable(typeof(ConnectionTestResult))]
[JsonSerializable(typeof(ProbeResult))]
[JsonSerializable(typeof(CommandResult))]
[JsonSerializable(typeof(TextReadResult))]
[JsonSerializable(typeof(StagedFileInfo))]
[JsonSerializable(typeof(List<StagedFileInfo>))]
[JsonSerializable(typeof(StagedFileResult))]
[JsonSerializable(typeof(StagingDownloadLinkInput))]
[JsonSerializable(typeof(StagingDownloadLinkResult))]
[JsonSerializable(typeof(UploadResult))]
[JsonSerializable(typeof(DownloadResult))]
[JsonSerializable(typeof(WriteFileResult))]
[JsonSerializable(typeof(PatchFileResult))]
[JsonSerializable(typeof(RemoteFileEntry))]
[JsonSerializable(typeof(DirectoryListResult))]
[JsonSerializable(typeof(JobStartResult))]
[JsonSerializable(typeof(JobStatusResult))]
[JsonSerializable(typeof(JobListItem))]
[JsonSerializable(typeof(JobListResult))]
[JsonSerializable(typeof(JobKillResult))]
[JsonSerializable(typeof(JobCleanupResult))]
[JsonSerializable(typeof(ServerSnapshot))]
[JsonSerializable(typeof(List<ServerSnapshot>))]
[JsonSerializable(typeof(DiskMountInfo))]
[JsonSerializable(typeof(List<DiskMountInfo>))]
[JsonSerializable(typeof(TailLogResult))]
[JsonSerializable(typeof(DockerContainerInfo))]
[JsonSerializable(typeof(List<DockerContainerInfo>))]
[JsonSerializable(typeof(DockerStatusResult))]
[JsonSerializable(typeof(DockerLogsResult))]
[JsonSerializable(typeof(ServiceUnitInfo))]
[JsonSerializable(typeof(List<ServiceUnitInfo>))]
[JsonSerializable(typeof(ServiceStatusResult))]
[JsonSerializable(typeof(ServiceLogsResult))]
[JsonSerializable(typeof(DirectLeaseInput))]
[JsonSerializable(typeof(DirectLeaseCreatedResult))]
[JsonSerializable(typeof(DirectLeaseView))]
[JsonSerializable(typeof(List<DirectLeaseView>))]
[JsonSerializable(typeof(BatchItemResult))]
[JsonSerializable(typeof(BatchExecuteResult))]
[JsonSerializable(typeof(ParsedSshHost))]
[JsonSerializable(typeof(SshConfigParseResult))]
[JsonSerializable(typeof(TerminalControlMessage))]
[JsonSerializable(typeof(TerminalSessionEvent))]
[JsonSerializable(typeof(ManagedTerminalSessionView))]
[JsonSerializable(typeof(List<ManagedTerminalSessionView>))]
[JsonSerializable(typeof(TerminalSessionRenameInput))]
[JsonSerializable(typeof(SftpChmodInput))]
[JsonSerializable(typeof(SftpArchiveInput))]
[JsonSerializable(typeof(SftpExtractInput))]
[JsonSerializable(typeof(DockerActionInput))]
[JsonSerializable(typeof(DockerActionResult))]
[JsonSerializable(typeof(CommandGuardCheckInput))]
[JsonSerializable(typeof(CommandGuardCheckResult))]
[JsonSerializable(typeof(CommandApprovalView))]
[JsonSerializable(typeof(List<CommandApprovalView>))]
[JsonSerializable(typeof(CommandApprovalDecideInput))]
[JsonSerializable(typeof(GenericWebhookPayload))]
[JsonSerializable(typeof(FeishuWebhookPayload))]
[JsonSerializable(typeof(DingTalkWebhookPayload))]
[JsonSerializable(typeof(WeComWebhookPayload))]
[JsonSerializable(typeof(TelegramSendPayload))]
[JsonSerializable(typeof(GotifyPayload))]
[JsonSerializable(typeof(VaultStatusView))]
[JsonSerializable(typeof(VaultEnableSealInput))]
[JsonSerializable(typeof(VaultEnableSealResult))]
[JsonSerializable(typeof(VaultUnsealInput))]
[JsonSerializable(typeof(VaultChangePassphraseInput))]
[JsonSerializable(typeof(VaultRekeyResult))]
[JsonSerializable(typeof(VaultDisableSealInput))]
[JsonSerializable(typeof(LoginResponse))]
[JsonSerializable(typeof(MfaLoginVerifyInput))]
[JsonSerializable(typeof(PasskeyView))]
[JsonSerializable(typeof(List<PasskeyView>))]
[JsonSerializable(typeof(MfaStatusView))]
[JsonSerializable(typeof(MfaTotpSetupResult))]
[JsonSerializable(typeof(MfaTotpEnableInput))]
[JsonSerializable(typeof(MfaTotpEnableResult))]
[JsonSerializable(typeof(MfaDisableInput))]
[JsonSerializable(typeof(WebAuthnBeginResult))]
[JsonSerializable(typeof(WebAuthnLoginOptionsInput))]
[JsonSerializable(typeof(WebAuthnRegisterFinishInput))]
[JsonSerializable(typeof(WebAuthnAssertFinishInput))]
[JsonSerializable(typeof(MfaStepUpInput))]
[JsonSerializable(typeof(MfaStepUpResult))]
[JsonSerializable(typeof(TierVaultStatusView))]
[JsonSerializable(typeof(List<TierVaultStatusView>))]
[JsonSerializable(typeof(TierInitInput))]
[JsonSerializable(typeof(TierInitResult))]
[JsonSerializable(typeof(TierUnlockInput))]
[JsonSerializable(typeof(TierExtendInput))]
[JsonSerializable(typeof(TierChangePassphraseInput))]
[JsonSerializable(typeof(TierSettingsInput))]
[JsonSerializable(typeof(ZeroTrustPostureView))]
[JsonSerializable(typeof(RotateUniqueKeyInput))]
[JsonSerializable(typeof(RotateUniqueKeyResult))]
[JsonSerializable(typeof(BatchRotateUniqueKeyInput))]
[JsonSerializable(typeof(BatchRotateUniqueKeyItemResult))]
[JsonSerializable(typeof(BatchRotateUniqueKeyResult))]
[JsonSerializable(typeof(PushApproveCapabilityView))]
[JsonSerializable(typeof(PushApproveStartInput))]
[JsonSerializable(typeof(PushApproveStartResult))]
[JsonSerializable(typeof(PushApproveStatusView))]
[JsonSerializable(typeof(PushApproveDecideInput))]
[JsonSerializable(typeof(PushApproveDecideResult))]
[JsonSerializable(typeof(PushApproveCompleteLoginInput))]
[JsonSerializable(typeof(AutoBackupConfigInput))]
[JsonSerializable(typeof(AutoBackupFileView))]
[JsonSerializable(typeof(List<AutoBackupFileView>))]
[JsonSerializable(typeof(AutoBackupStatusView))]
[JsonSerializable(typeof(AutoBackupRunResult))]
[JsonSerializable(typeof(AutoBackupRestoreInput))]
[JsonSerializable(typeof(ExternalAuthConfigView))]
[JsonSerializable(typeof(ExternalAuthConfigInput))]
[JsonSerializable(typeof(ExternalAuthTestResult))]
[JsonSerializable(typeof(ExternalStepUpStartInput))]
[JsonSerializable(typeof(ExternalStepUpStartResult))]
[JsonSerializable(typeof(ExternalStepUpStatusView))]
[JsonSerializable(typeof(ZeroGateApprovalCreatePayload))]
[JsonSerializable(typeof(ZeroGateKmsEnableInput))]
[JsonSerializable(typeof(ZeroGateKmsEnableResult))]
[JsonSerializable(typeof(ZeroGateKmsStatusView))]
[JsonSerializable(typeof(ZeroGateKmsUnsealStartResult))]
[JsonSerializable(typeof(ZeroGateKmsUnsealCompleteInput))]
[JsonSerializable(typeof(LegacyEnvCleanupResult))]
[JsonSerializable(typeof(ZeroGateSshCaStatusView))]
[JsonSerializable(typeof(EnableSshCaServerInput))]
[JsonSerializable(typeof(EnableSshCaServerResult))]
[JsonSerializable(typeof(BatchEnableSshCaInput))]
[JsonSerializable(typeof(BatchEnableSshCaResult))]
[JsonSerializable(typeof(ProcessItemInfo))]
[JsonSerializable(typeof(List<ProcessItemInfo>))]
[JsonSerializable(typeof(ProcessListResult))]
[JsonSerializable(typeof(StartProcessInput))]
[JsonSerializable(typeof(StartProcessResult))]
[JsonSerializable(typeof(KillProcessInput))]
[JsonSerializable(typeof(ControlServiceInput))]
[JsonSerializable(typeof(HostActionResult))]
[JsonSerializable(typeof(PortBindingInfo))]
[JsonSerializable(typeof(List<PortBindingInfo>))]
[JsonSerializable(typeof(NetworkPortsResult))]
[JsonSerializable(typeof(EventLogEntryInfo))]
[JsonSerializable(typeof(List<EventLogEntryInfo>))]
[JsonSerializable(typeof(EventLogsResult))]
[JsonSerializable(typeof(ScheduledTaskInfo))]
[JsonSerializable(typeof(List<ScheduledTaskInfo>))]
[JsonSerializable(typeof(TaskListResult))]
[JsonSerializable(typeof(ControlTaskInput))]
[JsonSerializable(typeof(OfflineEmergencyChallengeResult))]
[JsonSerializable(typeof(OfflineEmergencyProofInput))]
[JsonSerializable(typeof(OfflineEmergencySubmitResult))]
[JsonSerializable(typeof(OfflineEmergencyStatusResult))]
[JsonSerializable(typeof(OfflineEmergencyVerifyInput))]
[JsonSerializable(typeof(AgentBinaryInfoView))]
[JsonSerializable(typeof(AgentEnrollCreateInput))]
[JsonSerializable(typeof(AgentEnrollCreateResult))]
[JsonSerializable(typeof(AgentEnrolledServerItem))]
[JsonSerializable(typeof(List<AgentEnrolledServerItem>))]
[JsonSerializable(typeof(AgentEnrollStatusView))]
[JsonSerializable(typeof(List<AgentEnrollStatusView>))]
[JsonSerializable(typeof(AgentRegisterPayload))]
[JsonSerializable(typeof(AgentRegisterResult))]
internal sealed partial class ApiJsonContext : JsonSerializerContext;

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower)]
[JsonSerializable(typeof(FeishuWebhookPayload))]
[JsonSerializable(typeof(TelegramSendPayload))]
[JsonSerializable(typeof(TelegramInlineButton))]
[JsonSerializable(typeof(TelegramInlineKeyboardMarkup))]
[JsonSerializable(typeof(TelegramInlineMessagePayload))]
[JsonSerializable(typeof(TelegramAnswerCallbackPayload))]
[JsonSerializable(typeof(TelegramEditMessagePayload))]
internal sealed partial class SnakeCaseJsonContext : JsonSerializerContext;

public sealed class AesGcmTicketDataFormat : ISecureDataFormat<AuthenticationTicket>
{
    private static readonly byte[] AssociatedData = "serverpilot.session.v1"u8.ToArray();
    private readonly byte[] key;

    public AesGcmTicketDataFormat(byte[] masterEncryptionKey)
    {
        key = HMACSHA256.HashData(masterEncryptionKey, "ServerPilot-cookie-ticket-v1"u8);
    }

    public string Protect(AuthenticationTicket data) => Protect(data, null);

    public string Protect(AuthenticationTicket data, string? purpose)
    {
        var plain = TicketSerializer.Default.Serialize(data);
        var payload = new byte[12 + 16 + plain.Length];
        var nonce = payload.AsSpan(0, 12);
        var tag = payload.AsSpan(12, 16);
        var cipher = payload.AsSpan(28);
        RandomNumberGenerator.Fill(nonce);
        try
        {
            using var aes = new AesGcm(key, 16);
            aes.Encrypt(nonce, plain, cipher, tag, AssociatedData);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
        return WebEncoders.Base64UrlEncode(payload);
    }

    public AuthenticationTicket? Unprotect(string? protectedText) => Unprotect(protectedText, null);

    public AuthenticationTicket? Unprotect(string? protectedText, string? purpose)
    {
        if (string.IsNullOrEmpty(protectedText)) return null;
        try
        {
            var payload = WebEncoders.Base64UrlDecode(protectedText);
            if (payload.Length < 29) return null;
            var plain = new byte[payload.Length - 28];
            try
            {
                using var aes = new AesGcm(key, 16);
                aes.Decrypt(payload.AsSpan(0, 12), payload.AsSpan(28), payload.AsSpan(12, 16), plain, AssociatedData);
                return TicketSerializer.Default.Deserialize(plain);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plain);
            }
        }
        catch
        {
            return null;
        }
    }
}
