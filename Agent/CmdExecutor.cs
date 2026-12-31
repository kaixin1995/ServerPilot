using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using ServerPilot.AgentProtocol;

namespace ServerPilot.Agent;

public static partial class CmdExecutor
{
    private const int MaxOutputChars = 512 * 1024;
    private static readonly Encoding OutputEncoding = ResolveOutputEncoding();

    [LibraryImport("kernel32.dll")]
    private static partial uint GetOEMCP();

    private static Encoding ResolveOutputEncoding()
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        if (OperatingSystem.IsWindows())
        {
            try
            {
                var cp = (int)GetOEMCP();
                if (cp > 0) return Encoding.GetEncoding(cp);
            }
            catch { }
        }
        return Encoding.UTF8;
    }

    private static (ProcessStartInfo Psi, string? TempScriptPath) BuildStartInfo(AgentExecRequest request)
    {
        var workingDir = !string.IsNullOrWhiteSpace(request.WorkingDirectory) && Directory.Exists(request.WorkingDirectory)
            ? request.WorkingDirectory
            : Environment.CurrentDirectory;

        var isPowerShell = string.Equals(request.Shell, "powershell", StringComparison.OrdinalIgnoreCase) ||
                           string.Equals(request.Shell, "pwsh", StringComparison.OrdinalIgnoreCase);

        if (isPowerShell)
        {
            var tempScript = Path.Combine(Path.GetTempPath(), $"sp_agent_ps_{Guid.NewGuid():N}.ps1");
            var wrapped = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\r\n" +
                          "$OutputEncoding = [System.Text.Encoding]::UTF8\r\n" +
                          request.Command;
            File.WriteAllText(tempScript, wrapped, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));

            var psPsi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{tempScript}\"",
                WorkingDirectory = workingDir,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                RedirectStandardInput = true,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };
            return (psPsi, tempScript);
        }

        var cmdPsi = new ProcessStartInfo
        {
            FileName = "cmd.exe",
            Arguments = $"/d /s /c \"{request.Command}\"",
            WorkingDirectory = workingDir,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            CreateNoWindow = true,
            StandardOutputEncoding = OutputEncoding,
            StandardErrorEncoding = OutputEncoding
        };
        return (cmdPsi, null);
    }

    public static async Task<AgentExecResult> ExecuteAsync(
        AgentExecRequest request,
        CancellationToken cancellationToken)
    {
        var sw = Stopwatch.StartNew();
        var timeoutSeconds = Math.Clamp(request.TimeoutSeconds, 1, 1800);
        string? tempScript = null;

        try
        {
            var (psi, tmp) = BuildStartInfo(request);
            tempScript = tmp;

            using var process = new Process { StartInfo = psi };
            if (!process.Start())
            {
                return new AgentExecResult
                {
                    ExitCode = -1,
                    DurationMs = sw.ElapsedMilliseconds,
                    Error = "Failed to start shell process."
                };
            }

            process.StandardInput.Close();

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));
            var linkedCt = timeoutCts.Token;

            var stdoutTask = ReadBoundedAsync(process.StandardOutput, MaxOutputChars, linkedCt);
            var stderrTask = ReadBoundedAsync(process.StandardError, MaxOutputChars, linkedCt);

            var timedOut = false;
            try
            {
                await process.WaitForExitAsync(linkedCt).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                timedOut = true;
                TryKillTree(process);
            }
            catch (OperationCanceledException)
            {
                TryKillTree(process);
                throw;
            }

            var (stdout, outTrunc) = await SafeReadTupleAsync(stdoutTask).ConfigureAwait(false);
            var (stderr, errTrunc) = await SafeReadTupleAsync(stderrTask).ConfigureAwait(false);
            sw.Stop();

            return new AgentExecResult
            {
                ExitCode = timedOut ? -1 : process.ExitCode,
                Stdout = stdout,
                Stderr = stderr,
                DurationMs = sw.ElapsedMilliseconds,
                TimedOut = timedOut,
                OutputTruncated = outTrunc || errTrunc,
                Error = timedOut ? $"Command timed out after {timeoutSeconds}s." : null
            };
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            sw.Stop();
            return new AgentExecResult
            {
                ExitCode = -1,
                DurationMs = sw.ElapsedMilliseconds,
                Error = ex.Message
            };
        }
        finally
        {
            if (tempScript is not null)
            {
                try { File.Delete(tempScript); } catch { }
            }
        }
    }

    public static async Task<AgentExecResult> ExecuteStreamingAsync(
        AgentExecRequest request,
        Func<bool, string, Task> onChunk,
        CancellationToken cancellationToken)
    {
        var sw = Stopwatch.StartNew();
        var timeoutSeconds = Math.Clamp(request.TimeoutSeconds, 1, 1800);
        string? tempScript = null;

        try
        {
            var (psi, tmp) = BuildStartInfo(request);
            tempScript = tmp;

            using var process = new Process { StartInfo = psi };
            if (!process.Start())
            {
                return new AgentExecResult
                {
                    ExitCode = -1,
                    DurationMs = sw.ElapsedMilliseconds,
                    Error = "Failed to start shell process."
                };
            }

            process.StandardInput.Close();

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));
            var linkedCt = timeoutCts.Token;

            var stdoutTask = PumpStreamAsync(process.StandardOutput, isStderr: false, onChunk, linkedCt);
            var stderrTask = PumpStreamAsync(process.StandardError, isStderr: true, onChunk, linkedCt);

            var timedOut = false;
            var cancelled = false;
            try
            {
                await process.WaitForExitAsync(linkedCt).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                if (cancellationToken.IsCancellationRequested) cancelled = true;
                else timedOut = true;
                TryKillTree(process);
            }

            try { await Task.WhenAll(stdoutTask, stderrTask).ConfigureAwait(false); } catch { }
            sw.Stop();

            return new AgentExecResult
            {
                ExitCode = (timedOut || cancelled) ? -1 : process.ExitCode,
                DurationMs = sw.ElapsedMilliseconds,
                TimedOut = timedOut,
                Error = cancelled
                    ? "Command cancelled."
                    : (timedOut ? $"Command timed out after {timeoutSeconds}s." : null)
            };
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new AgentExecResult
            {
                ExitCode = -1,
                DurationMs = sw.ElapsedMilliseconds,
                Error = ex.Message
            };
        }
        finally
        {
            if (tempScript is not null)
            {
                try { File.Delete(tempScript); } catch { }
            }
        }
    }

    private static async Task<(string Text, bool Truncated)> ReadBoundedAsync(StreamReader reader, int maxChars, CancellationToken ct)
    {
        var sb = new StringBuilder();
        var buf = new char[4096];
        var truncated = false;
        while (true)
        {
            int n;
            try { n = await reader.ReadAsync(buf.AsMemory(), ct).ConfigureAwait(false); }
            catch { break; }
            if (n <= 0) break;
            var remaining = maxChars - sb.Length;
            if (remaining > 0)
            {
                var take = Math.Min(n, remaining);
                sb.Append(buf, 0, take);
                if (take < n) truncated = true;
            }
            else
            {
                truncated = true;
            }
        }
        return (sb.ToString(), truncated);
    }

    private static async Task PumpStreamAsync(
        StreamReader reader,
        bool isStderr,
        Func<bool, string, Task> onChunk,
        CancellationToken ct)
    {
        var buffer = new char[4096];
        try
        {
            while (!ct.IsCancellationRequested)
            {
                var read = await reader.ReadAsync(buffer.AsMemory(), ct).ConfigureAwait(false);
                if (read <= 0) break;
                await onChunk(isStderr, new string(buffer, 0, read)).ConfigureAwait(false);
            }
        }
        catch { }
    }

    private static void TryKillTree(Process process)
    {
        try { process.Kill(entireProcessTree: true); } catch { }
    }

    private static async Task<(string Text, bool Truncated)> SafeReadTupleAsync(Task<(string Text, bool Truncated)> task)
    {
        try { return await task.ConfigureAwait(false); }
        catch { return (string.Empty, false); }
    }
}
