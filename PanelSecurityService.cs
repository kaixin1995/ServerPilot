using System.Collections.Concurrent;

namespace ServerPilot;

/// <summary>
/// Per-IP brute-force lockout, progressive ban escalation, and unfamiliar/suspicious login detector
/// protecting Web login (/api/login), MCP authentication (/mcp), and sensitive re-auth endpoints.
/// </summary>
public sealed class PanelSecurityService
{
    public sealed record LockCheckResult(bool IsLocked, int RetryAfterSeconds, string Reason, int FailCount);
    public sealed record FailureOutcome(bool JustWarned, bool JustLocked, int FailCount, int LockSeconds, bool Escalated);
    public sealed record LoginSuccessOutcome(bool IsNewIp, bool HadRecentFailures, int RecentFailuresFromIp, int RecentGlobalFailures);
    public sealed record CredentialBurstOutcome(bool Triggered, int DistinctServersInMinute, int Threshold);

    private sealed class IpState
    {
        public readonly List<DateTimeOffset> Failures = [];
        public DateTimeOffset? LockedUntil;
        public int LockStrikes;
        public string LastSource = "";
        public string LastUserAgent = "";
        public DateTimeOffset LastFailAt;
        public bool WarnedInCurrentBurst;
    }

    private readonly ConcurrentDictionary<string, IpState> _states = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<DateTimeOffset> _globalRecentFailures = [];
    private readonly ConcurrentDictionary<string, List<(string ServerId, DateTimeOffset At)>> _credAccessLog = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _credBurstCooldown = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _gate = new();

    public const int WarnThreshold = 3;
    public const int LockThreshold = 5;
    public static readonly TimeSpan FailureWindow = TimeSpan.FromMinutes(10);
    public static readonly TimeSpan FirstLockDuration = TimeSpan.FromMinutes(15);
    public static readonly TimeSpan EscalatedLockDuration = TimeSpan.FromMinutes(60);

    private static string NormIp(string? ip) => string.IsNullOrWhiteSpace(ip) ? "unknown" : ip.Trim();

    public LockCheckResult CheckLocked(string? ip)
    {
        var key = NormIp(ip);
        var now = DateTimeOffset.UtcNow;
        lock (_gate)
        {
            if (_states.TryGetValue(key, out var st) && st.LockedUntil is DateTimeOffset until && until > now)
            {
                var remain = Math.Max(1, (int)Math.Ceiling((until - now).TotalSeconds));
                return new(true, remain, $"来源 IP ({key}) 因连续鉴权失败已被临时封禁，请在 {Math.Ceiling(remain / 60.0)} 分钟后重试。", st.Failures.Count);
            }
            return new(false, 0, "", 0);
        }
    }

    public FailureOutcome RecordFailure(string? ip, string source, string? userAgent = null)
    {
        var key = NormIp(ip);
        var now = DateTimeOffset.UtcNow;
        var cutoff = now - FailureWindow;

        lock (_gate)
        {
            _globalRecentFailures.RemoveAll(t => t < cutoff);
            _globalRecentFailures.Add(now);

            var st = _states.GetOrAdd(key, _ => new IpState());
            st.Failures.RemoveAll(t => t < cutoff);
            st.Failures.Add(now);
            st.LastSource = source;
            st.LastUserAgent = (userAgent ?? "").Trim();
            if (st.LastUserAgent.Length > 200) st.LastUserAgent = st.LastUserAgent[..200];
            st.LastFailAt = now;

            var count = st.Failures.Count;
            var alreadyLocked = st.LockedUntil is DateTimeOffset u && u > now;
            if (!alreadyLocked && count >= LockThreshold)
            {
                st.LockStrikes++;
                var escalated = st.LockStrikes >= 2 || count >= LockThreshold * 2;
                var dur = escalated ? EscalatedLockDuration : FirstLockDuration;
                st.LockedUntil = now.Add(dur);
                st.WarnedInCurrentBurst = true;
                return new(false, true, count, (int)dur.TotalSeconds, escalated);
            }

            if (!alreadyLocked && count >= WarnThreshold && !st.WarnedInCurrentBurst)
            {
                st.WarnedInCurrentBurst = true;
                return new(true, false, count, 0, false);
            }

            return new(false, false, count, 0, false);
        }
    }

    public LoginSuccessOutcome RecordWebLoginSuccess(string? ip, ServerStore store)
    {
        var key = NormIp(ip);
        var now = DateTimeOffset.UtcNow;
        var cutoff = now - FailureWindow;
        int ipFails = 0;
        int globalFails = 0;

        lock (_gate)
        {
            _globalRecentFailures.RemoveAll(t => t < cutoff);
            globalFails = _globalRecentFailures.Count;
            if (_states.TryGetValue(key, out var st))
            {
                st.Failures.RemoveAll(t => t < cutoff);
                ipFails = st.Failures.Count;
                st.Failures.Clear();
                st.LockedUntil = null;
                st.WarnedInCurrentBurst = false;
            }
        }

        var isNewIp = store.RecordKnownLoginIp(key);
        var hadRecentFailures = ipFails >= 2 || globalFails >= WarnThreshold;
        return new(isNewIp, hadRecentFailures, ipFails, globalFails);
    }

    public void RecordAuthSuccess(string? ip)
    {
        var key = NormIp(ip);
        lock (_gate)
        {
            if (_states.TryGetValue(key, out var st))
            {
                st.Failures.Clear();
                st.LockedUntil = null;
                st.WarnedInCurrentBurst = false;
            }
        }
    }

    public bool UnblockIp(string ip)
    {
        var key = NormIp(ip);
        lock (_gate)
        {
            if (_states.TryGetValue(key, out var st))
            {
                var wasLocked = st.LockedUntil is DateTimeOffset u && u > DateTimeOffset.UtcNow;
                st.Failures.Clear();
                st.LockedUntil = null;
                st.LockStrikes = 0;
                st.WarnedInCurrentBurst = false;
                return wasLocked;
            }
            return false;
        }
    }

    public PanelSecurityStatusView GetStatus(ServerStore store)
    {
        var now = DateTimeOffset.UtcNow;
        var cutoff = now - FailureWindow;
        var blocked = new List<BlockedIpView>();
        int recentFails;
        lock (_gate)
        {
            _globalRecentFailures.RemoveAll(t => t < cutoff);
            recentFails = _globalRecentFailures.Count;
            foreach (var (ip, st) in _states)
            {
                st.Failures.RemoveAll(t => t < cutoff);
                if (st.LockedUntil is DateTimeOffset until && until > now)
                {
                    var remain = Math.Max(1, (int)Math.Ceiling((until - now).TotalSeconds));
                    blocked.Add(new(ip, st.Failures.Count, st.LockStrikes, st.LastSource, st.LastUserAgent, until.ToString("O"), remain));
                }
            }
        }
        blocked.Sort((a, b) => b.RemainingSeconds.CompareTo(a.RemainingSeconds));
        var knownIps = store.GetKnownLoginIps();
        return new(blocked, knownIps, recentFails, WarnThreshold, LockThreshold, (int)FirstLockDuration.TotalMinutes);
    }

    public CredentialBurstOutcome RecordCredentialAccess(string actor, string serverId, int thresholdPerMin)
    {
        var effThreshold = Math.Clamp(thresholdPerMin, 5, 200);
        var key = string.IsNullOrWhiteSpace(actor) ? "unknown" : actor.Trim();
        var now = DateTimeOffset.UtcNow;
        var cutoff = now - TimeSpan.FromMinutes(1);
        lock (_gate)
        {
            var list = _credAccessLog.GetOrAdd(key, _ => []);
            list.RemoveAll(x => x.At < cutoff);
            list.Add((serverId, now));
            var distinct = list.Select(x => x.ServerId).Distinct(StringComparer.OrdinalIgnoreCase).Count();
            if (distinct >= effThreshold)
            {
                if (_credBurstCooldown.TryGetValue(key, out var lastAlert) && now - lastAlert < TimeSpan.FromMinutes(2))
                    return new(false, distinct, effThreshold);
                _credBurstCooldown[key] = now;
                return new(true, distinct, effThreshold);
            }
            return new(false, distinct, effThreshold);
        }
    }
}
