using System.Diagnostics;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text;
using ServerPilot.AgentProtocol;

namespace ServerPilot.Agent;

public static class NodeOperations
{
    private const int MaxReadBytes = 1024 * 1024;
    private const int MaxWriteBytes = 2 * 1024 * 1024;
    private const int MaxTailBytes = 512 * 1024;
    private static readonly string ProtectedDir = NormalizeForCompare(AppContext.BaseDirectory);

    private static string NormalizeForCompare(string path)
    {
        try { return Path.GetFullPath(path).TrimEnd('\\', '/'); }
        catch { return path.TrimEnd('\\', '/'); }
    }

    private static bool IsProtectedAgentSecretPath(string fullPath)
    {
        var norm = NormalizeForCompare(fullPath);
        var name = Path.GetFileName(norm);
        if (string.Equals(Path.GetDirectoryName(norm)?.TrimEnd('\\', '/'), ProtectedDir, StringComparison.OrdinalIgnoreCase))
        {
            if (name.Equals("agent.json", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("pending-enroll.json", StringComparison.OrdinalIgnoreCase) ||
                name.Equals(TlsIdentity.CertFileName, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static void RejectProtectedPath(string path)
    {
        var full = Path.GetFullPath(path);
        if (IsProtectedAgentSecretPath(full))
            throw new UnauthorizedAccessException("Access to ServerPilot Agent credential/certificate files is prohibited.");
    }

    public static async Task<AgentStartProcessResponse> StartProcessAsync(
        AgentStartProcessRequest req,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(req.FilePath))
            return new AgentStartProcessResponse { Success = false, Error = "FilePath is required." };

        try
        {
            var workingDir = req.WorkingDirectory;
            if (string.IsNullOrWhiteSpace(workingDir) && Path.IsPathRooted(req.FilePath))
            {
                var parent = Path.GetDirectoryName(req.FilePath);
                if (!string.IsNullOrEmpty(parent) && Directory.Exists(parent))
                    workingDir = parent;
            }
            if (string.IsNullOrWhiteSpace(workingDir) || !Directory.Exists(workingDir))
                workingDir = Environment.CurrentDirectory;

            var psi = new ProcessStartInfo
            {
                FileName = req.FilePath,
                Arguments = req.Arguments ?? string.Empty,
                WorkingDirectory = workingDir,
                UseShellExecute = !req.Hidden,
                CreateNoWindow = req.Hidden,
                WindowStyle = req.Hidden ? ProcessWindowStyle.Hidden : ProcessWindowStyle.Normal
            };

            var process = Process.Start(psi);
            if (process is null)
                return new AgentStartProcessResponse { Success = false, Error = "Process.Start returned null." };

            using (process)
            {
                var pid = process.Id;
                string? procName = null;
                try { procName = process.ProcessName; } catch { }

                if (req.WaitSeconds > 0)
                {
                    using var waitCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    waitCts.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(req.WaitSeconds, 1, 300)));
                    try
                    {
                        await process.WaitForExitAsync(waitCts.Token).ConfigureAwait(false);
                        return new AgentStartProcessResponse
                        {
                            Success = true,
                            Pid = pid,
                            ProcessName = procName,
                            ExitCode = process.ExitCode,
                            Message = $"Process exited with code {process.ExitCode}."
                        };
                    }
                    catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                    {
                        return new AgentStartProcessResponse
                        {
                            Success = true,
                            Pid = pid,
                            ProcessName = procName,
                            Message = $"Process started (PID {pid}) and is still running after {req.WaitSeconds}s."
                        };
                    }
                }

                return new AgentStartProcessResponse
                {
                    Success = true,
                    Pid = pid,
                    ProcessName = procName,
                    Message = $"Started '{req.FilePath}' (PID {pid})."
                };
            }
        }
        catch (Exception ex)
        {
            return new AgentStartProcessResponse { Success = false, Error = ex.Message };
        }
    }

    public static AgentProcessListResponse ListProcesses(AgentListProcessesRequest req)
    {
        try
        {
            var limit = Math.Clamp(req.Limit <= 0 ? 60 : req.Limit, 1, 300);
            var filter = req.Filter?.Trim();
            var items = new List<AgentProcessItem>();

            foreach (var p in Process.GetProcesses())
            {
                try
                {
                    var name = p.ProcessName;
                    var pid = p.Id;
                    if (!string.IsNullOrEmpty(filter) &&
                        !name.Contains(filter, StringComparison.OrdinalIgnoreCase) &&
                        !pid.ToString().Contains(filter, StringComparison.OrdinalIgnoreCase))
                        continue;

                    double memMb = 0;
                    try { memMb = Math.Round(p.WorkingSet64 / (1024.0 * 1024.0), 1); } catch { }
                    double cpuSec = 0;
                    try { cpuSec = Math.Round(p.TotalProcessorTime.TotalSeconds, 1); } catch { }
                    string? title = null;
                    try { if (!string.IsNullOrWhiteSpace(p.MainWindowTitle)) title = p.MainWindowTitle; } catch { }
                    string? procPath = null;
                    try { procPath = p.MainModule?.FileName; } catch { }

                    items.Add(new AgentProcessItem
                    {
                        Pid = pid,
                        Name = name,
                        MemoryMb = memMb,
                        CpuSeconds = cpuSec,
                        WindowTitle = title,
                        Path = procPath
                    });
                }
                catch { }
                finally { p.Dispose(); }
            }

            return new AgentProcessListResponse
            {
                Processes = items.OrderByDescending(i => i.MemoryMb).Take(limit).ToArray()
            };
        }
        catch (Exception ex)
        {
            return new AgentProcessListResponse { Error = ex.Message };
        }
    }

    public static AgentActionResponse KillProcess(AgentKillProcessRequest req)
    {
        try
        {
            var selfPid = Environment.ProcessId;
            if (req.Pid is > 0)
            {
                if (req.Pid.Value == selfPid || req.Pid.Value is 0 or 4)
                    return new AgentActionResponse { Success = false, Error = "Refusing to terminate protected system/agent process." };

                using var proc = Process.GetProcessById(req.Pid.Value);
                var name = proc.ProcessName;
                proc.Kill(entireProcessTree: true);
                return new AgentActionResponse { Success = true, Message = $"Killed process {name} (PID {req.Pid.Value})." };
            }

            if (!string.IsNullOrWhiteSpace(req.Name))
            {
                var targetName = req.Name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                    ? req.Name[..^4]
                    : req.Name;

                var procs = Process.GetProcessesByName(targetName);
                if (procs.Length == 0)
                    return new AgentActionResponse { Success = false, Error = $"No process found with name '{req.Name}'." };

                var killed = 0;
                foreach (var p in procs)
                {
                    using (p)
                    {
                        if (p.Id == selfPid || p.Id is 0 or 4) continue;
                        p.Kill(entireProcessTree: true);
                        killed++;
                    }
                }
                return new AgentActionResponse { Success = true, Message = $"Killed {killed} instance(s) of '{targetName}'." };
            }

            return new AgentActionResponse { Success = false, Error = "Either 'pid' or 'name' is required." };
        }
        catch (Exception ex)
        {
            return new AgentActionResponse { Success = false, Error = ex.Message };
        }
    }

    public static AgentServiceListResponse ListServices(AgentListServicesRequest req)
    {
        if (!OperatingSystem.IsWindows())
            return new AgentServiceListResponse { Error = "Windows services are only supported on Windows." };

        try
        {
            var filter = req.Filter?.Trim();
            var list = new List<AgentServiceItem>();
            foreach (var svc in ServiceController.GetServices())
            {
                using (svc)
                {
                    if (!string.IsNullOrEmpty(filter) &&
                        !svc.ServiceName.Contains(filter, StringComparison.OrdinalIgnoreCase) &&
                        !svc.DisplayName.Contains(filter, StringComparison.OrdinalIgnoreCase))
                        continue;

                    var startType = "";
                    try { startType = svc.StartType.ToString(); } catch { }

                    list.Add(new AgentServiceItem
                    {
                        Name = svc.ServiceName,
                        DisplayName = svc.DisplayName,
                        Status = svc.Status.ToString(),
                        StartType = startType
                    });
                }
            }

            return new AgentServiceListResponse
            {
                Services = list.OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase).ToArray()
            };
        }
        catch (Exception ex)
        {
            return new AgentServiceListResponse { Error = ex.Message };
        }
    }

    public static AgentActionResponse ControlService(AgentControlServiceRequest req)
    {
        if (!OperatingSystem.IsWindows())
            return new AgentActionResponse { Success = false, Error = "Windows services are only supported on Windows." };

        if (string.IsNullOrWhiteSpace(req.ServiceName) || string.IsNullOrWhiteSpace(req.Action))
            return new AgentActionResponse { Success = false, Error = "ServiceName and Action are required." };

        if (req.ServiceName.Equals(ServiceInstaller.ServiceName, StringComparison.OrdinalIgnoreCase) &&
            req.Action.Equals("stop", StringComparison.OrdinalIgnoreCase))
            return new AgentActionResponse { Success = false, Error = "Refusing to stop ServerPilotAgent remotely." };

        try
        {
            using var svc = new ServiceController(req.ServiceName);
            var timeout = TimeSpan.FromSeconds(25);
            switch (req.Action.Trim().ToLowerInvariant())
            {
                case "start":
                    if (svc.Status != ServiceControllerStatus.Running)
                    {
                        svc.Start();
                        svc.WaitForStatus(ServiceControllerStatus.Running, timeout);
                    }
                    return new AgentActionResponse { Success = true, Message = $"Service '{req.ServiceName}' is Running." };

                case "stop":
                    if (svc.Status != ServiceControllerStatus.Stopped)
                    {
                        svc.Stop();
                        svc.WaitForStatus(ServiceControllerStatus.Stopped, timeout);
                    }
                    return new AgentActionResponse { Success = true, Message = $"Service '{req.ServiceName}' is Stopped." };

                case "restart":
                    if (svc.Status != ServiceControllerStatus.Stopped)
                    {
                        svc.Stop();
                        svc.WaitForStatus(ServiceControllerStatus.Stopped, timeout);
                    }
                    svc.Start();
                    svc.WaitForStatus(ServiceControllerStatus.Running, timeout);
                    return new AgentActionResponse { Success = true, Message = $"Service '{req.ServiceName}' restarted." };

                default:
                    return new AgentActionResponse { Success = false, Error = $"Unknown action '{req.Action}'. Use start, stop, or restart." };
            }
        }
        catch (Exception ex)
        {
            return new AgentActionResponse { Success = false, Error = ex.Message };
        }
    }

    public static AgentFileListResponse ListFiles(AgentListFilesRequest req)
    {
        try
        {
            var raw = (req.Path ?? "").Trim();
            if (string.IsNullOrWhiteSpace(raw) || raw is "/" or "\\")
            {
                var drives = new List<AgentFileEntryItem>();
                foreach (var d in DriveInfo.GetDrives())
                {
                    try
                    {
                        if (!d.IsReady) continue;
                        var label = string.IsNullOrWhiteSpace(d.VolumeLabel) ? d.DriveFormat : d.VolumeLabel;
                        drives.Add(new AgentFileEntryItem
                        {
                            Name = string.IsNullOrWhiteSpace(label) ? d.Name : $"{d.Name} ({label})",
                            FullPath = d.Name,
                            IsDirectory = true,
                            SizeBytes = d.TotalSize,
                            Attributes = d.DriveType.ToString()
                        });
                    }
                    catch { }
                }
                return new AgentFileListResponse
                {
                    CurrentPath = "",
                    ParentPath = null,
                    Entries = drives.ToArray()
                };
            }

            var fullPath = Path.GetFullPath(raw);
            if (!Directory.Exists(fullPath))
                return new AgentFileListResponse { CurrentPath = raw, Error = $"Directory not found: {raw}" };

            var di = new DirectoryInfo(fullPath);
            var entries = new List<AgentFileEntryItem>();

            foreach (var dir in di.EnumerateDirectories())
            {
                try
                {
                    entries.Add(new AgentFileEntryItem
                    {
                        Name = dir.Name,
                        FullPath = dir.FullName,
                        IsDirectory = true,
                        IsSymlink = dir.Attributes.HasFlag(FileAttributes.ReparsePoint),
                        Attributes = FormatAttributes(dir.Attributes, isDir: true),
                        LastModified = dir.LastWriteTimeUtc
                    });
                }
                catch { }
            }

            foreach (var file in di.EnumerateFiles())
            {
                try
                {
                    if (IsProtectedAgentSecretPath(file.FullName)) continue;
                    entries.Add(new AgentFileEntryItem
                    {
                        Name = file.Name,
                        FullPath = file.FullName,
                        IsDirectory = false,
                        IsSymlink = file.Attributes.HasFlag(FileAttributes.ReparsePoint),
                        SizeBytes = file.Length,
                        Attributes = FormatAttributes(file.Attributes, isDir: false),
                        LastModified = file.LastWriteTimeUtc
                    });
                }
                catch { }
            }

            var sorted = entries
                .OrderByDescending(e => e.IsDirectory)
                .ThenBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
                .ToArray();

            return new AgentFileListResponse
            {
                CurrentPath = fullPath,
                ParentPath = di.Parent?.FullName ?? "",
                Entries = sorted
            };
        }
        catch (Exception ex)
        {
            return new AgentFileListResponse { CurrentPath = req.Path ?? "", Error = ex.Message };
        }
    }

    private static string FormatAttributes(FileAttributes attr, bool isDir)
    {
        var sb = new StringBuilder(5);
        sb.Append(isDir ? 'd' : '-');
        sb.Append(attr.HasFlag(FileAttributes.ReadOnly) ? 'r' : 'w');
        sb.Append(attr.HasFlag(FileAttributes.Hidden) ? 'h' : '-');
        sb.Append(attr.HasFlag(FileAttributes.System) ? 's' : '-');
        sb.Append(attr.HasFlag(FileAttributes.ReparsePoint) ? 'l' : '-');
        return sb.ToString();
    }

    public static AgentReadFileResponse ReadFile(AgentReadFileRequest req)
    {
        if (string.IsNullOrWhiteSpace(req.Path))
            return new AgentReadFileResponse { Error = "Path is required." };

        try
        {
            RejectProtectedPath(req.Path);
            var fullPath = Path.GetFullPath(req.Path);
            if (!File.Exists(fullPath))
                return new AgentReadFileResponse { Path = fullPath, Error = $"File not found: {fullPath}" };

            var length = Math.Clamp(req.Length <= 0 ? 65536 : req.Length, 1, MaxReadBytes);
            var offset = Math.Max(0, req.Offset);

            using var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            var totalSize = fs.Length;
            if (offset > totalSize) offset = totalSize;
            fs.Seek(offset, SeekOrigin.Begin);

            var toRead = (int)Math.Min(length, Math.Max(0, totalSize - offset));
            var raw = new byte[toRead];
            var read = 0;
            while (read < toRead)
            {
                var n = fs.Read(raw, read, toRead - read);
                if (n <= 0) break;
                read += n;
            }
            if (read < raw.Length) Array.Resize(ref raw, read);

            var isBinary = raw.AsSpan().IndexOf((byte)0) >= 0;
            if (isBinary)
            {
                return new AgentReadFileResponse
                {
                    Path = fullPath,
                    Content = "",
                    SizeBytes = totalSize,
                    Offset = offset,
                    BytesRead = read,
                    NextOffset = offset + read < totalSize ? offset + read : null,
                    IsBinary = true
                };
            }

            var text = DecodeTextSmart(raw);
            long? next = offset + read < totalSize ? offset + read : null;
            string? sha256 = offset == 0 && next is null
                ? Convert.ToHexString(SHA256.HashData(raw)).ToLowerInvariant()
                : null;

            return new AgentReadFileResponse
            {
                Path = fullPath,
                Content = text,
                SizeBytes = totalSize,
                Offset = offset,
                BytesRead = read,
                NextOffset = next,
                IsBinary = false,
                Sha256 = sha256
            };
        }
        catch (Exception ex)
        {
            return new AgentReadFileResponse { Path = req.Path, Error = ex.Message };
        }
    }

    public static AgentWriteFileResponse WriteFile(AgentWriteFileRequest req)
    {
        if (string.IsNullOrWhiteSpace(req.Path))
            return new AgentWriteFileResponse { Written = false, Error = "Path is required." };

        try
        {
            RejectProtectedPath(req.Path);
            var fullPath = Path.GetFullPath(req.Path);
            var bytes = Encoding.UTF8.GetBytes(req.Content ?? string.Empty);
            if (bytes.Length > MaxWriteBytes)
                return new AgentWriteFileResponse { Written = false, Path = fullPath, Error = "Content exceeds 2 MiB limit." };

            var dir = Path.GetDirectoryName(fullPath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

            var existed = File.Exists(fullPath);
            using (var fs = new FileStream(fullPath, req.Append ? FileMode.Append : FileMode.Create, FileAccess.Write, FileShare.Read))
            {
                fs.Write(bytes, 0, bytes.Length);
            }

            return new AgentWriteFileResponse
            {
                Written = true,
                Path = fullPath,
                Bytes = bytes.Length,
                Appended = req.Append,
                Created = !existed
            };
        }
        catch (Exception ex)
        {
            return new AgentWriteFileResponse { Written = false, Path = req.Path, Error = ex.Message };
        }
    }

    public static AgentPatchFileResponse PatchFile(AgentPatchFileRequest req)
    {
        if (string.IsNullOrWhiteSpace(req.Path) || string.IsNullOrEmpty(req.OldText))
            return new AgentPatchFileResponse { Patched = false, Error = "Path and OldText are required." };

        try
        {
            RejectProtectedPath(req.Path);
            var fullPath = Path.GetFullPath(req.Path);
            if (!File.Exists(fullPath))
                return new AgentPatchFileResponse { Patched = false, Path = fullPath, Error = $"File not found: {fullPath}" };

            var fi = new FileInfo(fullPath);
            if (fi.Length > MaxWriteBytes)
                return new AgentPatchFileResponse { Patched = false, Path = fullPath, Error = "patch_file supports files up to 2 MiB." };

            var raw = File.ReadAllBytes(fullPath);
            if (!string.IsNullOrWhiteSpace(req.ExpectedSha256))
            {
                var actual = Convert.ToHexString(SHA256.HashData(raw)).ToLowerInvariant();
                if (!string.Equals(actual, req.ExpectedSha256.Trim(), StringComparison.OrdinalIgnoreCase))
                    return new AgentPatchFileResponse { Patched = false, Path = fullPath, Error = $"SHA-256 mismatch (expected {req.ExpectedSha256.Trim()[..Math.Min(12, req.ExpectedSha256.Trim().Length)]}, actual {actual[..12]})." };
            }

            if (raw.AsSpan().IndexOf((byte)0) >= 0)
                return new AgentPatchFileResponse { Patched = false, Path = fullPath, Error = "Binary file detected; refusing text patch." };

            var hasBom = raw.Length >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF;
            var content = DecodeTextSmart(hasBom ? raw[3..] : raw);

            var count = 0;
            var pos = 0;
            while ((pos = content.IndexOf(req.OldText, pos, StringComparison.Ordinal)) >= 0)
            {
                count++;
                pos += req.OldText.Length;
            }
            if (count == 0)
                return new AgentPatchFileResponse { Patched = false, Path = fullPath, Error = "Specified oldText not found in file." };
            if (!req.ReplaceAll && count > 1)
                return new AgentPatchFileResponse { Patched = false, Path = fullPath, Error = $"Found {count} matches; provide more context or set replaceAll=true." };

            string updated;
            if (req.ReplaceAll)
                updated = content.Replace(req.OldText, req.NewText, StringComparison.Ordinal);
            else
            {
                var ix = content.IndexOf(req.OldText, StringComparison.Ordinal);
                updated = string.Concat(content.AsSpan(0, ix), req.NewText, content.AsSpan(ix + req.OldText.Length));
            }

            var outBytes = new UTF8Encoding(encoderShouldEmitUTF8Identifier: hasBom).GetBytes(updated);
            if (outBytes.Length > MaxWriteBytes)
                return new AgentPatchFileResponse { Patched = false, Path = fullPath, Error = "Result exceeds 2 MiB limit." };

            File.WriteAllBytes(fullPath, outBytes);
            return new AgentPatchFileResponse
            {
                Patched = true,
                Path = fullPath,
                Replacements = req.ReplaceAll ? count : 1,
                Bytes = outBytes.Length
            };
        }
        catch (Exception ex)
        {
            return new AgentPatchFileResponse { Patched = false, Path = req.Path, Error = ex.Message };
        }
    }

    public static AgentTailLogResponse TailLog(AgentTailLogRequest req)
    {
        if (string.IsNullOrWhiteSpace(req.Path))
            return new AgentTailLogResponse { Error = "Path is required." };

        try
        {
            RejectProtectedPath(req.Path);
            var fullPath = Path.GetFullPath(req.Path);
            if (!File.Exists(fullPath))
                return new AgentTailLogResponse { Path = fullPath, Error = $"File not found: {fullPath}" };

            var lines = Math.Clamp(req.Lines <= 0 ? 100 : req.Lines, 1, 2000);
            using var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var size = fs.Length;
            var offset = Math.Max(0, size - MaxTailBytes);
            var truncatedByBytes = offset > 0;
            if (offset > 0) fs.Seek(offset, SeekOrigin.Begin);

            var want = (int)(size - offset);
            var buf = new byte[want];
            var read = 0;
            while (read < want)
            {
                var n = fs.Read(buf, read, want - read);
                if (n <= 0) break;
                read += n;
            }
            var span = buf.AsSpan(0, read);
            if (span.IndexOf((byte)0) >= 0)
                return new AgentTailLogResponse { Path = fullPath, Error = "Binary file detected; refusing tail_log." };

            var startIx = 0;
            if (truncatedByBytes)
            {
                var nl = span.IndexOf((byte)'\n');
                if (nl >= 0) startIx = nl + 1;
            }
            var text = DecodeTextSmart(span[startIx..].ToArray());
            var allLines = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
            var count = allLines.Length;
            if (count > 0 && allLines[^1] == "") count--;
            var skip = Math.Max(0, count - lines);
            var slice = allLines.Skip(skip).Take(count - skip).ToArray();

            return new AgentTailLogResponse
            {
                Path = fullPath,
                RequestedLines = lines,
                ReturnedLines = slice.Length,
                FileSize = size,
                Content = string.Join('\n', slice),
                Truncated = truncatedByBytes && skip == 0
            };
        }
        catch (Exception ex)
        {
            return new AgentTailLogResponse { Path = req.Path, Error = ex.Message };
        }
    }

    public static AgentActionResponse CreateDirectory(AgentPathRequest req)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(req.Path))
                return new AgentActionResponse { Success = false, Error = "Path is required." };
            var full = Path.GetFullPath(req.Path);
            Directory.CreateDirectory(full);
            return new AgentActionResponse { Success = true, Message = $"Created directory '{full}'." };
        }
        catch (Exception ex)
        {
            return new AgentActionResponse { Success = false, Error = ex.Message };
        }
    }

    public static AgentActionResponse RenamePath(AgentRenamePathRequest req)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(req.OldPath) || string.IsNullOrWhiteSpace(req.NewPath))
                return new AgentActionResponse { Success = false, Error = "OldPath and NewPath are required." };
            RejectProtectedPath(req.OldPath);
            RejectProtectedPath(req.NewPath);
            var oldFull = Path.GetFullPath(req.OldPath);
            var newFull = Path.GetFullPath(req.NewPath);
            if (Directory.Exists(oldFull))
                Directory.Move(oldFull, newFull);
            else if (File.Exists(oldFull))
                File.Move(oldFull, newFull);
            else
                return new AgentActionResponse { Success = false, Error = $"Path not found: {oldFull}" };
            return new AgentActionResponse { Success = true, Message = $"Renamed '{oldFull}' to '{newFull}'." };
        }
        catch (Exception ex)
        {
            return new AgentActionResponse { Success = false, Error = ex.Message };
        }
    }

    public static AgentActionResponse DeletePath(AgentPathRequest req)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(req.Path))
                return new AgentActionResponse { Success = false, Error = "Path is required." };
            RejectProtectedPath(req.Path);
            var full = Path.GetFullPath(req.Path);
            var root = Path.GetPathRoot(full);
            if (string.Equals(full.TrimEnd('\\'), root?.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                return new AgentActionResponse { Success = false, Error = "Cannot delete drive root." };
            if (Directory.Exists(full))
                Directory.Delete(full, recursive: false);
            else if (File.Exists(full))
                File.Delete(full);
            else
                return new AgentActionResponse { Success = false, Error = $"Path not found: {full}" };
            return new AgentActionResponse { Success = true, Message = $"Deleted '{full}'." };
        }
        catch (Exception ex)
        {
            return new AgentActionResponse { Success = false, Error = ex.Message };
        }
    }

    public static AgentActionResponse TouchFile(AgentPathRequest req)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(req.Path))
                return new AgentActionResponse { Success = false, Error = "Path is required." };
            RejectProtectedPath(req.Path);
            var full = Path.GetFullPath(req.Path);
            var dir = Path.GetDirectoryName(full);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            if (File.Exists(full))
                File.SetLastWriteTimeUtc(full, DateTime.UtcNow);
            else
                using (File.Create(full)) { }
            return new AgentActionResponse { Success = true, Message = $"Touched '{full}'." };
        }
        catch (Exception ex)
        {
            return new AgentActionResponse { Success = false, Error = ex.Message };
        }
    }

    public static async Task HandleFileUploadStreamAsync(
        Stream netStream,
        SemaphoreSlim sendLock,
        AgentFileStreamHeader header,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(header.Path) || header.FileSize < 0)
        {
            await AgentFraming.SendAsync(netStream, new AgentMessage
            {
                Type = AgentMessageTypes.StreamError,
                Message = "Invalid upload path or file size."
            }, sendLock, ct).ConfigureAwait(false);
            return;
        }

        try
        {
            RejectProtectedPath(header.Path);
            var fullPath = Path.GetFullPath(header.Path);
            var dir = Path.GetDirectoryName(fullPath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

            if (!header.Overwrite && File.Exists(fullPath))
            {
                await AgentFraming.SendAsync(netStream, new AgentMessage
                {
                    Type = AgentMessageTypes.StreamError,
                    Message = $"File already exists: {fullPath}"
                }, sendLock, ct).ConfigureAwait(false);
                return;
            }

            var mode = header.Overwrite ? FileMode.Create : FileMode.CreateNew;
            await using (var fs = new FileStream(fullPath, mode, FileAccess.Write, FileShare.None, 262144, useAsync: true))
            {
                await AgentFraming.SendAsync(netStream, new AgentMessage
                {
                    Type = AgentMessageTypes.StreamReady
                }, sendLock, ct).ConfigureAwait(false);

                await AgentFraming.CopyExactAsync(netStream, fs, header.FileSize, ct).ConfigureAwait(false);
            }

            await AgentFraming.SendAsync(netStream, new AgentMessage
            {
                Type = AgentMessageTypes.StreamResult,
                ActionResult = new AgentActionResponse
                {
                    Success = true,
                    Message = $"Uploaded '{fullPath}' ({header.FileSize} bytes)."
                }
            }, sendLock, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            try
            {
                await AgentFraming.SendAsync(netStream, new AgentMessage
                {
                    Type = AgentMessageTypes.StreamError,
                    Message = ex.Message
                }, sendLock, ct).ConfigureAwait(false);
            }
            catch { }
        }
    }

    public static async Task HandleFileDownloadStreamAsync(
        Stream netStream,
        SemaphoreSlim sendLock,
        AgentFileStreamHeader header,
        CancellationToken ct)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(header.Path))
                throw new ArgumentException("Path is required.");
            RejectProtectedPath(header.Path);
            var fullPath = Path.GetFullPath(header.Path);
            if (!File.Exists(fullPath))
                throw new FileNotFoundException($"File not found: {fullPath}");

            await using var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 262144, useAsync: true);
            var size = fs.Length;
            await AgentFraming.SendAsync(netStream, new AgentMessage
            {
                Type = AgentMessageTypes.StreamReady,
                FileStream = new AgentFileStreamHeader { Path = fullPath, FileSize = size }
            }, sendLock, ct).ConfigureAwait(false);

            await AgentFraming.CopyExactAsync(fs, netStream, size, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            try
            {
                await AgentFraming.SendAsync(netStream, new AgentMessage
                {
                    Type = AgentMessageTypes.StreamError,
                    Message = ex.Message
                }, sendLock, ct).ConfigureAwait(false);
            }
            catch { }
        }
    }

    public static string DecodeTextSmart(byte[] bytes)
    {
        try
        {
            var utf8Strict = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
            return utf8Strict.GetString(bytes);
        }
        catch
        {
            Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
            return Encoding.GetEncoding(936).GetString(bytes);
        }
    }
}
