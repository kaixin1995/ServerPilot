using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using ServerPilot.AgentProtocol;

namespace ServerPilot.Agent;

public static partial class SystemMonitor
{
    [StructLayout(LayoutKind.Sequential)]
    private struct FileTime
    {
        public uint LowDateTime;
        public uint HighDateTime;
        public ulong ToUInt64() => ((ulong)HighDateTime << 32) | LowDateTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryStatusEx
    {
        public uint DwLength;
        public uint DwMemoryLoad;
        public ulong UllTotalPhys;
        public ulong UllAvailPhys;
        public ulong UllTotalPageFile;
        public ulong UllAvailPageFile;
        public ulong UllTotalVirtual;
        public ulong UllAvailVirtual;
        public ulong UllAvailExtendedVirtual;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetSystemTimes(
        out FileTime idleTime,
        out FileTime kernelTime,
        out FileTime userTime);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GlobalMemoryStatusEx(ref MemoryStatusEx lpBuffer);

    private static double _latestCpuPercent;
    private static double _latestNetRxBps;
    private static double _latestNetTxBps;
    private static long _latestNetRxTotal;
    private static long _latestNetTxTotal;
    private static AgentNicMetric[] _latestNics = [];
    private static int _samplerStarted;

    private readonly record struct NicSample(long RxBytes, long TxBytes, long TimestampTicks);

    public static void StartBackgroundSampler(CancellationToken ct)
    {
        if (Interlocked.Exchange(ref _samplerStarted, 1) == 1) return;
        if (!OperatingSystem.IsWindows()) return;

        _ = Task.Run(async () =>
        {
            GetSystemTimes(out var prevIdle, out var prevKernel, out var prevUser);
            var prevNics = new Dictionary<string, NicSample>(StringComparer.OrdinalIgnoreCase);

            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
            try
            {
                while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
                {
                    if (GetSystemTimes(out var idle, out var kernel, out var user))
                    {
                        var idleDiff = idle.ToUInt64() - prevIdle.ToUInt64();
                        var kernelDiff = kernel.ToUInt64() - prevKernel.ToUInt64();
                        var userDiff = user.ToUInt64() - prevUser.ToUInt64();
                        var total = kernelDiff + userDiff;
                        if (total > 0)
                        {
                            var usage = (double)(total - idleDiff) / total * 100.0;
                            Volatile.Write(ref _latestCpuPercent, Math.Round(Math.Clamp(usage, 0, 100), 1));
                        }
                        prevIdle = idle;
                        prevKernel = kernel;
                        prevUser = user;
                    }
                    SampleNics(prevNics);
                }
            }
            catch (OperationCanceledException) { }
        }, ct);
    }

    private static void SampleNics(Dictionary<string, NicSample> prevNics)
    {
        try
        {
            var nowTicks = Environment.TickCount64;
            var nicList = new List<AgentNicMetric>();
            double totalRxRate = 0, totalTxRate = 0;
            long totalRxBytes = 0, totalTxBytes = 0;

            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)
                    continue;
                if (nic.OperationalStatus != OperationalStatus.Up)
                    continue;

                var ips = new List<string>();
                try
                {
                    foreach (var ua in nic.GetIPProperties().UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily == AddressFamily.InterNetwork)
                        {
                            var ipStr = ua.Address.ToString();
                            if (!ipStr.StartsWith("169.254.", StringComparison.Ordinal))
                                ips.Add(ipStr);
                        }
                    }
                }
                catch { }

                double rxBps = 0, txBps = 0;
                long curRx = 0, curTx = 0, rxErr = 0, txErr = 0, rxDrop = 0;
                try
                {
                    var stats = nic.GetIPStatistics();
                    curRx = stats.BytesReceived;
                    curTx = stats.BytesSent;
                    rxErr = stats.IncomingPacketsWithErrors;
                    txErr = stats.OutgoingPacketsWithErrors;
                    rxDrop = stats.IncomingPacketsDiscarded;

                    if (prevNics.TryGetValue(nic.Id, out var prev))
                    {
                        var dt = (nowTicks - prev.TimestampTicks) / 1000.0;
                        if (dt > 0.1)
                        {
                            rxBps = Math.Max(0, (curRx - prev.RxBytes) / dt);
                            txBps = Math.Max(0, (curTx - prev.TxBytes) / dt);
                        }
                    }
                    prevNics[nic.Id] = new NicSample(curRx, curTx, nowTicks);
                }
                catch { }

                if (ips.Count == 0 && rxBps == 0 && txBps == 0 && curRx == 0 && curTx == 0)
                    continue;

                totalRxRate += rxBps;
                totalTxRate += txBps;
                totalRxBytes += Math.Max(0, curRx);
                totalTxBytes += Math.Max(0, curTx);

                nicList.Add(new AgentNicMetric
                {
                    Name = nic.Name,
                    Status = nic.OperationalStatus.ToString(),
                    SpeedMbps = nic.Speed > 0 ? nic.Speed / 1_000_000 : 0,
                    IpAddresses = ips.ToArray(),
                    RxBytesPerSec = Math.Round(rxBps, 1),
                    TxBytesPerSec = Math.Round(txBps, 1),
                    RxErrors = rxErr,
                    TxErrors = txErr,
                    RxDiscards = rxDrop
                });
            }

            Volatile.Write(ref _latestNetRxBps, Math.Round(totalRxRate, 1));
            Volatile.Write(ref _latestNetTxBps, Math.Round(totalTxRate, 1));
            Volatile.Write(ref _latestNetRxTotal, totalRxBytes);
            Volatile.Write(ref _latestNetTxTotal, totalTxBytes);
            Volatile.Write(ref _latestNics, nicList.ToArray());
        }
        catch { }
    }

    public static AgentSystemMetrics Collect()
    {
        var nics = Volatile.Read(ref _latestNics);
        var metrics = new AgentSystemMetrics
        {
            MachineName = Environment.MachineName,
            OsName = RuntimeInformation.OSDescription.Trim(),
            KernelVersion = Environment.OSVersion.Version.ToString(),
            CpuUsagePercent = Volatile.Read(ref _latestCpuPercent),
            LogicalCpuCount = Environment.ProcessorCount,
            UptimeSeconds = Environment.TickCount64 / 1000,
            NetRxBytesPerSec = Volatile.Read(ref _latestNetRxBps),
            NetTxBytesPerSec = Volatile.Read(ref _latestNetTxBps),
            NetRxTotalBytes = Volatile.Read(ref _latestNetRxTotal),
            NetTxTotalBytes = Volatile.Read(ref _latestNetTxTotal),
            Nics = nics,
            CollectedAt = DateTimeOffset.UtcNow
        };

        if (OperatingSystem.IsWindows())
        {
            var mem = new MemoryStatusEx { DwLength = (uint)Marshal.SizeOf<MemoryStatusEx>() };
            if (GlobalMemoryStatusEx(ref mem))
            {
                const double mb = 1024.0 * 1024.0;
                metrics.TotalMemoryMb = Math.Round(mem.UllTotalPhys / mb, 1);
                metrics.AvailableMemoryMb = Math.Round(mem.UllAvailPhys / mb, 1);
                metrics.UsedMemoryPercent = mem.UllTotalPhys > 0
                    ? Math.Round((double)(mem.UllTotalPhys - mem.UllAvailPhys) / mem.UllTotalPhys * 100.0, 1)
                    : mem.DwMemoryLoad;

                // Estimate pagefile (commit minus physical)
                var pageTotal = mem.UllTotalPageFile > mem.UllTotalPhys ? mem.UllTotalPageFile - mem.UllTotalPhys : 0;
                var pageUsedRaw = mem.UllTotalPageFile > mem.UllAvailPageFile ? mem.UllTotalPageFile - mem.UllAvailPageFile : 0;
                var physUsedRaw = mem.UllTotalPhys > mem.UllAvailPhys ? mem.UllTotalPhys - mem.UllAvailPhys : 0;
                var pageUsed = pageUsedRaw > physUsedRaw ? pageUsedRaw - physUsedRaw : 0;
                metrics.SwapTotalMb = Math.Round(pageTotal / mb, 1);
                metrics.SwapUsedMb = Math.Round(Math.Min(pageUsed, pageTotal) / mb, 1);
            }
        }

        var disks = new List<AgentDiskMetric>();
        try
        {
            foreach (var d in DriveInfo.GetDrives())
            {
                try
                {
                    if (!d.IsReady || (d.DriveType != DriveType.Fixed && d.DriveType != DriveType.Network))
                        continue;

                    const long mb = 1024L * 1024L;
                    var totalMb = d.TotalSize / mb;
                    var availMb = d.AvailableFreeSpace / mb;
                    var usedMb = Math.Max(0, totalMb - availMb);
                    var usedPct = totalMb > 0 ? Math.Round(usedMb * 100.0 / totalMb, 1) : 0;

                    disks.Add(new AgentDiskMetric
                    {
                        Name = d.Name,
                        Label = d.VolumeLabel,
                        FileSystem = d.DriveFormat,
                        TotalMb = totalMb,
                        UsedMb = usedMb,
                        AvailMb = availMb,
                        UsedPercent = usedPct
                    });
                }
                catch { }
            }
        }
        catch { }
        metrics.Disks = disks.ToArray();

        var ips = new List<string>();
        foreach (var n in nics) ips.AddRange(n.IpAddresses);
        if (ips.Count == 0)
        {
            try
            {
                foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (nic.OperationalStatus != OperationalStatus.Up ||
                        nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    foreach (var ua in nic.GetIPProperties().UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily == AddressFamily.InterNetwork)
                        {
                            var ipStr = ua.Address.ToString();
                            if (!ipStr.StartsWith("169.254.", StringComparison.Ordinal))
                                ips.Add(ipStr);
                        }
                    }
                }
            }
            catch { }
        }
        metrics.IpAddresses = ips.Distinct().ToArray();
        return metrics;
    }
}
