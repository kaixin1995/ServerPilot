using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using ServerPilot.AgentProtocol;

namespace ServerPilot.Agent;

public static partial class ConPtyTerminal
{
    private const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
    private static readonly IntPtr PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE = (IntPtr)0x00020016;

    [StructLayout(LayoutKind.Sequential)]
    private struct COORD
    {
        public short X;
        public short Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct STARTUPINFOW
    {
        public int cb;
        public IntPtr lpReserved;
        public IntPtr lpDesktop;
        public IntPtr lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct STARTUPINFOEXW
    {
        public STARTUPINFOW StartupInfo;
        public IntPtr lpAttributeList;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreatePipe(out IntPtr hReadPipe, out IntPtr hWritePipe, IntPtr lpPipeAttributes, int nSize);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial int CreatePseudoConsole(COORD size, IntPtr hInput, IntPtr hOutput, uint dwFlags, out IntPtr phPC);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial int ResizePseudoConsole(IntPtr hPC, COORD size);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial void ClosePseudoConsole(IntPtr hPC);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool InitializeProcThreadAttributeList(IntPtr lpAttributeList, int dwAttributeCount, int dwFlags, ref IntPtr lpSize);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool UpdateProcThreadAttribute(IntPtr lpAttributeList, uint dwFlags, IntPtr attribute, IntPtr lpValue, IntPtr cbSize, IntPtr lpPreviousValue, IntPtr lpReturnSize);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial void DeleteProcThreadAttributeList(IntPtr lpAttributeList);

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreateProcessW(
        string? lpApplicationName,
        char[] lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string? lpCurrentDirectory,
        ref STARTUPINFOEXW lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(IntPtr hObject);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetExitCodeProcess(IntPtr hProcess, out int lpExitCode);

    public static async Task RunSessionAsync(
        Stream netStream,
        SemaphoreSlim sendLock,
        AgentPtyStartRequest req,
        CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows())
        {
            await AgentFraming.SendAsync(netStream, new AgentMessage
            {
                Type = AgentMessageTypes.StreamError,
                Message = "ConPTY is only available on Windows."
            }, sendLock, ct).ConfigureAwait(false);
            return;
        }

        var cols = (short)Math.Clamp(req.Cols <= 0 ? 120 : req.Cols, 20, 400);
        var rows = (short)Math.Clamp(req.Rows <= 0 ? 32 : req.Rows, 5, 200);
        var shellCmd = string.Equals(req.Shell, "cmd", StringComparison.OrdinalIgnoreCase)
            ? "cmd.exe"
            : "powershell.exe -NoLogo";
        var workDir = !string.IsNullOrWhiteSpace(req.WorkingDirectory) && Directory.Exists(req.WorkingDirectory)
            ? req.WorkingDirectory
            : Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrWhiteSpace(workDir) || !Directory.Exists(workDir))
            workDir = Environment.CurrentDirectory;

        IntPtr hPipeInRead = IntPtr.Zero, hPipeInWrite = IntPtr.Zero;
        IntPtr hPipeOutRead = IntPtr.Zero, hPipeOutWrite = IntPtr.Zero;
        IntPtr hPC = IntPtr.Zero;
        IntPtr attrList = IntPtr.Zero;
        var procInfo = new PROCESS_INFORMATION();

        try
        {
            if (!CreatePipe(out hPipeInRead, out hPipeInWrite, IntPtr.Zero, 0))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "CreatePipe (stdin) failed.");
            if (!CreatePipe(out hPipeOutRead, out hPipeOutWrite, IntPtr.Zero, 0))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "CreatePipe (stdout) failed.");

            var hr = CreatePseudoConsole(new COORD { X = cols, Y = rows }, hPipeInRead, hPipeOutWrite, 0, out hPC);
            if (hr != 0 || hPC == IntPtr.Zero)
                throw new Win32Exception(hr, $"CreatePseudoConsole failed (HRESULT 0x{hr:X8}).");

            // ConPTY duplicates these handles internally; close our copies now.
            CloseHandle(hPipeInRead); hPipeInRead = IntPtr.Zero;
            CloseHandle(hPipeOutWrite); hPipeOutWrite = IntPtr.Zero;

            var lpSize = IntPtr.Zero;
            InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref lpSize);
            attrList = Marshal.AllocHGlobal(lpSize);
            if (!InitializeProcThreadAttributeList(attrList, 1, 0, ref lpSize))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "InitializeProcThreadAttributeList failed.");

            if (!UpdateProcThreadAttribute(attrList, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, hPC, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "UpdateProcThreadAttribute failed.");

            var startupInfo = new STARTUPINFOEXW
            {
                StartupInfo = new STARTUPINFOW { cb = Marshal.SizeOf<STARTUPINFOEXW>() },
                lpAttributeList = attrList
            };

            var cmdChars = (shellCmd + "\0").ToCharArray();
            if (!CreateProcessW(
                null,
                cmdChars,
                IntPtr.Zero,
                IntPtr.Zero,
                false,
                EXTENDED_STARTUPINFO_PRESENT,
                IntPtr.Zero,
                workDir,
                ref startupInfo,
                out procInfo))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), $"CreateProcessW('{shellCmd}') failed.");
            }

            if (procInfo.hThread != IntPtr.Zero) { CloseHandle(procInfo.hThread); procInfo.hThread = IntPtr.Zero; }

            await AgentFraming.SendAsync(netStream, new AgentMessage
            {
                Type = AgentMessageTypes.PtyReady
            }, sendLock, ct).ConfigureAwait(false);

            using var sessionCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            using var inStream = new FileStream(new SafeFileHandle(hPipeInWrite, ownsHandle: true), FileAccess.Write, 4096, isAsync: false);
            using var outStream = new FileStream(new SafeFileHandle(hPipeOutRead, ownsHandle: true), FileAccess.Read, 8192, isAsync: false);
            hPipeInWrite = IntPtr.Zero;
            hPipeOutRead = IntPtr.Zero;

            var ptyOutTask = Task.Run(async () =>
            {
                var buf = new byte[8192];
                try
                {
                    while (!sessionCts.IsCancellationRequested)
                    {
                        var n = outStream.Read(buf, 0, buf.Length);
                        if (n <= 0) break;
                        var b64 = Convert.ToBase64String(buf, 0, n);
                        await AgentFraming.SendAsync(netStream, new AgentMessage
                        {
                            Type = AgentMessageTypes.PtyData,
                            PtyDataBase64 = b64
                        }, sendLock, sessionCts.Token).ConfigureAwait(false);
                    }
                }
                catch { }
                finally
                {
                    var exitCode = 0;
                    try { if (procInfo.hProcess != IntPtr.Zero) GetExitCodeProcess(procInfo.hProcess, out exitCode); } catch { }
                    try
                    {
                        await AgentFraming.SendAsync(netStream, new AgentMessage
                        {
                            Type = AgentMessageTypes.PtyExit,
                            PtyExitCode = exitCode
                        }, sendLock, CancellationToken.None).ConfigureAwait(false);
                    }
                    catch { }
                    try { sessionCts.Cancel(); } catch { }
                }
            }, sessionCts.Token);

            var netInTask = Task.Run(async () =>
            {
                try
                {
                    while (!sessionCts.IsCancellationRequested)
                    {
                        var msg = await AgentFraming.ReceiveAsync(netStream, sessionCts.Token).ConfigureAwait(false);
                        if (msg is null) break;
                        if (msg.Type == AgentMessageTypes.PtyData && !string.IsNullOrEmpty(msg.PtyDataBase64))
                        {
                            var bytes = Convert.FromBase64String(msg.PtyDataBase64);
                            inStream.Write(bytes, 0, bytes.Length);
                            inStream.Flush();
                        }
                        else if (msg.Type == AgentMessageTypes.PtyResize && msg.PtyResize is not null)
                        {
                            var c = (short)Math.Clamp(msg.PtyResize.Cols, 20, 400);
                            var r = (short)Math.Clamp(msg.PtyResize.Rows, 5, 200);
                            ResizePseudoConsole(hPC, new COORD { X = c, Y = r });
                        }
                        else if (msg.Type == AgentMessageTypes.PtyExit)
                        {
                            break;
                        }
                    }
                }
                catch { }
                finally
                {
                    try { sessionCts.Cancel(); } catch { }
                }
            }, sessionCts.Token);

            await Task.WhenAny(ptyOutTask, netInTask).ConfigureAwait(false);
            try { sessionCts.Cancel(); } catch { }

            if (procInfo.dwProcessId > 0)
            {
                try
                {
                    using var p = Process.GetProcessById(procInfo.dwProcessId);
                    if (!p.HasExited) p.Kill(entireProcessTree: true);
                }
                catch { }
            }
            if (hPC != IntPtr.Zero) { ClosePseudoConsole(hPC); hPC = IntPtr.Zero; }
            try { await Task.WhenAll(ptyOutTask, netInTask).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
        }
        catch (Exception ex)
        {
            try
            {
                await AgentFraming.SendAsync(netStream, new AgentMessage
                {
                    Type = AgentMessageTypes.StreamError,
                    Message = ex.Message
                }, sendLock, CancellationToken.None).ConfigureAwait(false);
            }
            catch { }
        }
        finally
        {
            if (hPC != IntPtr.Zero) ClosePseudoConsole(hPC);
            if (procInfo.hThread != IntPtr.Zero) CloseHandle(procInfo.hThread);
            if (procInfo.hProcess != IntPtr.Zero) CloseHandle(procInfo.hProcess);
            if (attrList != IntPtr.Zero)
            {
                DeleteProcThreadAttributeList(attrList);
                Marshal.FreeHGlobal(attrList);
            }
            if (hPipeInRead != IntPtr.Zero) CloseHandle(hPipeInRead);
            if (hPipeInWrite != IntPtr.Zero) CloseHandle(hPipeInWrite);
            if (hPipeOutRead != IntPtr.Zero) CloseHandle(hPipeOutRead);
            if (hPipeOutWrite != IntPtr.Zero) CloseHandle(hPipeOutWrite);
        }
    }
}
