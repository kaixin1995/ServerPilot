using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Xml.Linq;
using ServerPilot.AgentProtocol;

namespace ServerPilot.Agent;

public static partial class AdvancedOperations
{
    private const int AF_INET = 2;
    private const int TCP_TABLE_OWNER_PID_ALL = 5;
    private const int UDP_TABLE_OWNER_PID = 1;

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint State;
        public uint LocalAddr;
        public uint LocalPort;
        public uint RemoteAddr;
        public uint RemotePort;
        public uint OwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_UDPROW_OWNER_PID
    {
        public uint LocalAddr;
        public uint LocalPort;
        public uint OwningPid;
    }

    [LibraryImport("iphlpapi.dll")]
    private static partial uint GetExtendedTcpTable(
        IntPtr pTcpTable,
        ref int pdwSize,
        [MarshalAs(UnmanagedType.Bool)] bool bOrder,
        int ulAf,
        int tableClass,
        uint reserved);

    [LibraryImport("iphlpapi.dll")]
    private static partial uint GetExtendedUdpTable(
        IntPtr pUdpTable,
        ref int pdwSize,
        [MarshalAs(UnmanagedType.Bool)] bool bOrder,
        int ulAf,
        int tableClass,
        uint reserved);

    public static unsafe AgentNetworkPortsResponse GetNetworkPorts(AgentNetworkPortsRequest req)
    {
        if (!OperatingSystem.IsWindows())
            return new AgentNetworkPortsResponse { Error = "Windows port inspection requires Windows." };

        try
        {
            var filter = req.Filter?.Trim();
            var procCache = new Dictionary<int, (string Name, string? Path)>();
            foreach (var p in Process.GetProcesses())
            {
                try
                {
                    string? path = null;
                    try { path = p.MainModule?.FileName; } catch { }
                    procCache[p.Id] = (p.ProcessName, path);
                }
                catch { }
                finally { p.Dispose(); }
            }

            var items = new List<AgentPortBindingItem>();

            int tcpSize = 0;
            _ = GetExtendedTcpTable(IntPtr.Zero, ref tcpSize, true, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
            if (tcpSize > 0)
            {
                var buf = Marshal.AllocHGlobal(tcpSize);
                try
                {
                    if (GetExtendedTcpTable(buf, ref tcpSize, true, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == 0)
                    {
                        var count = Marshal.ReadInt32(buf);
                        var rowPtr = IntPtr.Add(buf, 4);
                        var rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();
                        for (int i = 0; i < count; i++)
                        {
                            var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(IntPtr.Add(rowPtr, i * rowSize));
                            var state = MapTcpState(row.State);
                            var localIp = new IPAddress(row.LocalAddr).ToString();
                            var localPort = ConvertPort(row.LocalPort);
                            var remoteIp = row.State == 2 ? "0.0.0.0" : new IPAddress(row.RemoteAddr).ToString();
                            var remotePort = row.State == 2 ? 0 : ConvertPort(row.RemotePort);
                            var pid = (int)row.OwningPid;
                            var (pName, pPath) = procCache.TryGetValue(pid, out var info)
                                ? info
                                : (pid == 0 ? "Idle" : pid == 4 ? "System" : $"PID-{pid}", null);

                            var item = new AgentPortBindingItem
                            {
                                Protocol = "TCP",
                                LocalAddress = localIp,
                                LocalPort = localPort,
                                RemoteAddress = remoteIp,
                                RemotePort = remotePort,
                                State = state,
                                Pid = pid,
                                ProcessName = pName,
                                ExecutablePath = pPath
                            };
                            if (MatchesPortFilter(item, filter)) items.Add(item);
                        }
                    }
                }
                finally { Marshal.FreeHGlobal(buf); }
            }

            int udpSize = 0;
            _ = GetExtendedUdpTable(IntPtr.Zero, ref udpSize, true, AF_INET, UDP_TABLE_OWNER_PID, 0);
            if (udpSize > 0)
            {
                var buf = Marshal.AllocHGlobal(udpSize);
                try
                {
                    if (GetExtendedUdpTable(buf, ref udpSize, true, AF_INET, UDP_TABLE_OWNER_PID, 0) == 0)
                    {
                        var count = Marshal.ReadInt32(buf);
                        var rowPtr = IntPtr.Add(buf, 4);
                        var rowSize = Marshal.SizeOf<MIB_UDPROW_OWNER_PID>();
                        for (int i = 0; i < count; i++)
                        {
                            var row = Marshal.PtrToStructure<MIB_UDPROW_OWNER_PID>(IntPtr.Add(rowPtr, i * rowSize));
                            var localIp = new IPAddress(row.LocalAddr).ToString();
                            var localPort = ConvertPort(row.LocalPort);
                            var pid = (int)row.OwningPid;
                            var (pName, pPath) = procCache.TryGetValue(pid, out var info)
                                ? info
                                : (pid == 0 ? "Idle" : pid == 4 ? "System" : $"PID-{pid}", null);

                            var item = new AgentPortBindingItem
                            {
                                Protocol = "UDP",
                                LocalAddress = localIp,
                                LocalPort = localPort,
                                RemoteAddress = "*",
                                RemotePort = 0,
                                State = "UDP",
                                Pid = pid,
                                ProcessName = pName,
                                ExecutablePath = pPath
                            };
                            if (MatchesPortFilter(item, filter)) items.Add(item);
                        }
                    }
                }
                finally { Marshal.FreeHGlobal(buf); }
            }

            var ordered = items
                .OrderBy(p => p.State == "Listen" ? 0 : p.Protocol == "UDP" ? 1 : 2)
                .ThenBy(p => p.LocalPort)
                .Take(1000)
                .ToArray();

            return new AgentNetworkPortsResponse { Ports = ordered };
        }
        catch (Exception ex)
        {
            return new AgentNetworkPortsResponse { Error = ex.Message };
        }
    }

    private static bool MatchesPortFilter(AgentPortBindingItem item, string? filter)
    {
        if (string.IsNullOrEmpty(filter)) return true;
        return item.LocalPort.ToString().Contains(filter, StringComparison.OrdinalIgnoreCase) ||
               item.RemotePort.ToString().Contains(filter, StringComparison.OrdinalIgnoreCase) ||
               item.ProcessName.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
               item.Pid.ToString().Contains(filter, StringComparison.OrdinalIgnoreCase) ||
               item.LocalAddress.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
               item.RemoteAddress.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
               item.State.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
               item.Protocol.Equals(filter, StringComparison.OrdinalIgnoreCase);
    }

    private static int ConvertPort(uint networkOrderPort)
        => (int)(((networkOrderPort & 0xFF) << 8) | ((networkOrderPort & 0xFF00) >> 8));

    private static string MapTcpState(uint state) => state switch
    {
        1 => "Closed",
        2 => "Listen",
        3 => "SynSent",
        4 => "SynReceived",
        5 => "Established",
        6 => "FinWait1",
        7 => "FinWait2",
        8 => "CloseWait",
        9 => "Closing",
        10 => "LastAck",
        11 => "TimeWait",
        12 => "DeleteTcb",
        _ => state.ToString()
    };

    public static async Task<AgentEventLogsResponse> GetEventLogsAsync(AgentEventLogsRequest req, CancellationToken ct)
    {
        try
        {
            var logName = string.IsNullOrWhiteSpace(req.LogName) ? "System" : req.LogName.Trim();
            var maxCount = Math.Clamp(req.MaxCount <= 0 ? 50 : req.MaxCount, 1, 200);

            var conditions = new List<string>();
            if (req.Level is >= 1 and <= 4)
                conditions.Add(req.Level == 2 ? "(Level=1 or Level=2)" : $"Level={req.Level}");
            if (!string.IsNullOrWhiteSpace(req.Provider))
            {
                var safeProv = req.Provider.Trim().Replace("'", "");
                conditions.Add($"Provider[@Name='{safeProv}']");
            }

            var psi = new ProcessStartInfo
            {
                FileName = "wevtutil.exe",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            psi.ArgumentList.Add("qe");
            psi.ArgumentList.Add(logName);
            psi.ArgumentList.Add("/f:RenderedXml");
            psi.ArgumentList.Add("/rd:true");
            psi.ArgumentList.Add($"/c:{maxCount}");
            if (conditions.Count > 0)
                psi.ArgumentList.Add($"/q:*[System[{string.Join(" and ", conditions)}]]");

            using var proc = Process.Start(psi);
            if (proc is null)
                return new AgentEventLogsResponse { Error = "Failed to start wevtutil.exe." };

            static async Task<byte[]> ReadAllBytesAsync(Stream s, CancellationToken token)
            {
                using var ms = new MemoryStream();
                await s.CopyToAsync(ms, token).ConfigureAwait(false);
                return ms.ToArray();
            }

            var outTask = ReadAllBytesAsync(proc.StandardOutput.BaseStream, ct);
            var errTask = ReadAllBytesAsync(proc.StandardError.BaseStream, ct);
            await proc.WaitForExitAsync(ct).ConfigureAwait(false);
            var xmlRaw = SanitizeXmlText(NodeOperations.DecodeTextSmart(await outTask.ConfigureAwait(false)));
            var errRaw = NodeOperations.DecodeTextSmart(await errTask.ConfigureAwait(false));

            if (proc.ExitCode != 0 && string.IsNullOrWhiteSpace(xmlRaw))
                return new AgentEventLogsResponse { Error = string.IsNullOrWhiteSpace(errRaw) ? $"wevtutil exit {proc.ExitCode}" : errRaw.Trim() };

            var events = new List<AgentEventLogItem>();
            if (!string.IsNullOrWhiteSpace(xmlRaw))
            {
                var doc = XDocument.Parse($"<Events>{xmlRaw}</Events>");
                XNamespace ns = "http://schemas.microsoft.com/win/2004/08/events/event";
                foreach (var ev in doc.Root?.Elements() ?? [])
                {
                    var sys = ev.Element(ns + "System");
                    var render = ev.Element(ns + "RenderingInfo");
                    if (sys is null) continue;

                    var provider = sys.Element(ns + "Provider")?.Attribute("Name")?.Value ?? "";
                    var evId = int.TryParse(sys.Element(ns + "EventID")?.Value, out var idVal) ? idVal : 0;
                    var levelNum = sys.Element(ns + "Level")?.Value ?? "";
                    var levelText = render?.Element(ns + "Level")?.Value ?? levelNum switch
                    {
                        "1" => "Critical",
                        "2" => "Error",
                        "3" => "Warning",
                        "4" => "Information",
                        _ => levelNum
                    };

                    var timeRaw = sys.Element(ns + "TimeCreated")?.Attribute("SystemTime")?.Value ?? "";
                    if (DateTimeOffset.TryParse(timeRaw, out var dto))
                        timeRaw = dto.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss");

                    var msg = render?.Element(ns + "Message")?.Value?.Trim() ?? "";
                    if (msg.Length > 600) msg = msg[..600] + "...";

                    events.Add(new AgentEventLogItem
                    {
                        TimeCreated = timeRaw,
                        EventId = evId,
                        Level = levelText,
                        Provider = provider,
                        Message = msg
                    });
                }
            }

            return new AgentEventLogsResponse { Events = events.ToArray() };
        }
        catch (Exception ex)
        {
            return new AgentEventLogsResponse { Error = ex.Message };
        }
    }

    public static async Task<AgentTaskListResponse> ListTasksAsync(AgentListTasksRequest req, CancellationToken ct)
    {
        try
        {
            Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
            var oemEnc = Encoding.GetEncoding(936);
            try { oemEnc = Encoding.GetEncoding(System.Globalization.CultureInfo.CurrentCulture.TextInfo.OEMCodePage); } catch { }

            var psi = new ProcessStartInfo
            {
                FileName = "schtasks.exe",
                Arguments = "/query /fo CSV /v /nh",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                StandardOutputEncoding = oemEnc,
                StandardErrorEncoding = oemEnc
            };

            using var proc = Process.Start(psi);
            if (proc is null)
                return new AgentTaskListResponse { Error = "Failed to launch schtasks.exe." };

            var outTask = proc.StandardOutput.ReadToEndAsync(ct);
            var errTask = proc.StandardError.ReadToEndAsync(ct);
            await proc.WaitForExitAsync(ct).ConfigureAwait(false);
            var csv = await outTask.ConfigureAwait(false);
            _ = await errTask.ConfigureAwait(false);

            var filter = req.Filter?.Trim();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var list = new List<AgentScheduledTaskItem>();

            foreach (var fields in ParseCsvLines(csv))
            {
                if (fields.Count < 9) continue;
                var name = fields[1];
                if (string.IsNullOrWhiteSpace(name) ||
                    name.Equals("TaskName", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("任务名", StringComparison.OrdinalIgnoreCase))
                    continue;

                if (string.IsNullOrEmpty(filter) && name.StartsWith("\\Microsoft\\", StringComparison.OrdinalIgnoreCase))
                    continue;

                if (!seen.Add(name)) continue;

                var item = new AgentScheduledTaskItem
                {
                    Name = name,
                    NextRunTime = fields[2],
                    Status = fields[3],
                    LastRunTime = fields[5],
                    LastResult = fields[6],
                    TaskToRun = fields[8]
                };

                if (string.IsNullOrEmpty(filter) ||
                    item.Name.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                    item.TaskToRun.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                    item.Status.Contains(filter, StringComparison.OrdinalIgnoreCase))
                    list.Add(item);
            }

            return new AgentTaskListResponse
            {
                Tasks = list.OrderBy(t => t.Name, StringComparer.OrdinalIgnoreCase).Take(300).ToArray()
            };
        }
        catch (Exception ex)
        {
            return new AgentTaskListResponse { Error = ex.Message };
        }
    }

    public static async Task<AgentActionResponse> ControlTaskAsync(AgentControlTaskRequest req, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(req.TaskName) || string.IsNullOrWhiteSpace(req.Action))
            return new AgentActionResponse { Success = false, Error = "TaskName and Action are required." };

        var action = req.Action.Trim().ToLowerInvariant();
        if (action is not ("run" or "end" or "enable" or "disable"))
            return new AgentActionResponse { Success = false, Error = $"Unsupported action '{req.Action}'." };

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "schtasks.exe",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            switch (action)
            {
                case "run":
                    psi.ArgumentList.Add("/run"); psi.ArgumentList.Add("/tn"); psi.ArgumentList.Add(req.TaskName);
                    break;
                case "end":
                    psi.ArgumentList.Add("/end"); psi.ArgumentList.Add("/tn"); psi.ArgumentList.Add(req.TaskName);
                    break;
                case "enable":
                    psi.ArgumentList.Add("/change"); psi.ArgumentList.Add("/tn"); psi.ArgumentList.Add(req.TaskName); psi.ArgumentList.Add("/enable");
                    break;
                case "disable":
                    psi.ArgumentList.Add("/change"); psi.ArgumentList.Add("/tn"); psi.ArgumentList.Add(req.TaskName); psi.ArgumentList.Add("/disable");
                    break;
            }

            using var proc = Process.Start(psi);
            if (proc is null)
                return new AgentActionResponse { Success = false, Error = "Failed to launch schtasks.exe." };

            static async Task<byte[]> ReadStreamBytesAsync(Stream s, CancellationToken token)
            {
                using var ms = new MemoryStream();
                await s.CopyToAsync(ms, token).ConfigureAwait(false);
                return ms.ToArray();
            }

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(15));
            var outTask = ReadStreamBytesAsync(proc.StandardOutput.BaseStream, timeoutCts.Token);
            var errTask = ReadStreamBytesAsync(proc.StandardError.BaseStream, timeoutCts.Token);
            await proc.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
            var stdout = NodeOperations.DecodeTextSmart(await outTask.ConfigureAwait(false));
            var stderr = NodeOperations.DecodeTextSmart(await errTask.ConfigureAwait(false));

            return new AgentActionResponse
            {
                Success = proc.ExitCode == 0,
                Message = proc.ExitCode == 0 ? $"Task '{req.TaskName}' {req.Action} succeeded." : null,
                Error = proc.ExitCode == 0 ? null : (!string.IsNullOrWhiteSpace(stderr) ? stderr.Trim() : stdout.Trim())
            };
        }
        catch (Exception ex)
        {
            return new AgentActionResponse { Success = false, Error = ex.Message };
        }
    }

    private static List<List<string>> ParseCsvLines(string csv)
    {
        var rows = new List<List<string>>();
        var row = new List<string>();
        var field = new StringBuilder();
        var inQuotes = false;

        for (int i = 0; i < csv.Length; i++)
        {
            var c = csv[i];
            if (inQuotes)
            {
                if (c == '"')
                {
                    if (i + 1 < csv.Length && csv[i + 1] == '"') { field.Append('"'); i++; }
                    else inQuotes = false;
                }
                else field.Append(c);
            }
            else
            {
                if (c == '"') inQuotes = true;
                else if (c == ',') { row.Add(field.ToString()); field.Clear(); }
                else if (c == '\r') { }
                else if (c == '\n')
                {
                    row.Add(field.ToString());
                    field.Clear();
                    if (row.Count > 1 || (row.Count == 1 && !string.IsNullOrEmpty(row[0])))
                        rows.Add(row);
                    row = new List<string>();
                }
                else field.Append(c);
            }
        }
        if (field.Length > 0 || row.Count > 0) { row.Add(field.ToString()); rows.Add(row); }
        return rows;
    }

    private static string SanitizeXmlText(string raw)
    {
        if (string.IsNullOrEmpty(raw)) return raw;
        var sb = new StringBuilder(raw.Length);
        foreach (var c in raw)
            if (c == '\t' || c == '\r' || c == '\n' || c >= 0x20) sb.Append(c);
        return sb.ToString();
    }
}
