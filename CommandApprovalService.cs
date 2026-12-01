using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace ServerPilot;

/// <summary>
/// Manages human-in-the-loop approval tickets for MCP L2 high-risk commands.
/// When an AI agent attempts an L2 command over MCP, the call pauses and waits for
/// an administrator to click Approve or Reject in the ServerPilot Web UI.
/// Also preserves a short-lived one-time grant if the user approves after the MCP HTTP call timed out.
/// </summary>
public sealed class CommandApprovalService
{
    public enum Decision { Pending, Approved, Rejected, Expired, Consumed }

    private sealed class Entry
    {
        public required string Id { get; init; }
        public required string Actor { get; init; }
        public required string ClientName { get; init; }
        public required string ClientIp { get; init; }
        public required string ServerLabel { get; init; }
        public required string Level { get; init; }
        public required string Rule { get; init; }
        public required string Reason { get; init; }
        public required string Summary { get; init; }
        public required string Impact { get; init; }
        public required string Command { get; init; }
        public required string FingerKey { get; init; }
        public required DateTimeOffset CreatedAt { get; init; }
        public required DateTimeOffset ExpiresAt { get; init; }
        public DateTimeOffset? DecidedAt { get; set; }
        public Decision Status { get; set; } = Decision.Pending;
        public TaskCompletionSource<Decision> Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private sealed record OneTimeGrant(string ApprovalId, DateTimeOffset ExpiresAt);

    private readonly ConcurrentDictionary<string, Entry> _entries = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, OneTimeGrant> _grants = new(StringComparer.Ordinal);
    private readonly object _gate = new();

    public static readonly TimeSpan WaitTimeout = TimeSpan.FromSeconds(90);
    public static readonly TimeSpan TicketTtl = TimeSpan.FromSeconds(180);
    public static readonly TimeSpan GrantTtl = TimeSpan.FromMinutes(5);

    private static string MakeFingerKey(string actor, string serverLabel, string command)
    {
        var raw = $"{actor.Trim().ToLowerInvariant()}\n{serverLabel.Trim().ToLowerInvariant()}\n{command.Trim()}";
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(raw)));
    }

    public bool TryConsumePreApproved(string actor, string serverLabel, string command, out string? approvalId)
    {
        Prune();
        var key = MakeFingerKey(actor, serverLabel, command);
        lock (_gate)
        {
            if (_grants.TryRemove(key, out var grant) && grant.ExpiresAt > DateTimeOffset.UtcNow)
            {
                approvalId = grant.ApprovalId;
                if (_entries.TryGetValue(grant.ApprovalId, out var e) && e.Status == Decision.Approved)
                    e.Status = Decision.Consumed;
                return true;
            }
        }
        approvalId = null;
        return false;
    }

    public (string Id, Task<Decision> WaitTask, DateTimeOffset ExpiresAt) CreateOrAttachPending(
        string actor,
        string clientName,
        string clientIp,
        string serverLabel,
        string level,
        string rule,
        string reason,
        string summary,
        string impact,
        string command)
    {
        Prune();
        var fingerKey = MakeFingerKey(actor, serverLabel, command);
        var now = DateTimeOffset.UtcNow;

        lock (_gate)
        {
            // Reuse an identical active pending ticket if the same client retried the same command
            foreach (var existing in _entries.Values)
            {
                if (existing.Status == Decision.Pending && existing.FingerKey == fingerKey && existing.ExpiresAt > now)
                    return (existing.Id, existing.Completion.Task, existing.ExpiresAt);
            }

            var id = Guid.NewGuid().ToString("N")[..12];
            var entry = new Entry
            {
                Id = id,
                Actor = actor,
                ClientName = clientName,
                ClientIp = clientIp,
                ServerLabel = serverLabel,
                Level = level,
                Rule = rule,
                Reason = reason,
                Summary = summary,
                Impact = impact,
                Command = command,
                FingerKey = fingerKey,
                CreatedAt = now,
                ExpiresAt = now.Add(TicketTtl)
            };
            _entries[id] = entry;
            return (id, entry.Completion.Task, entry.ExpiresAt);
        }
    }

    public async Task<(Decision Outcome, string ApprovalId)> WaitForApprovalAsync(
        string actor,
        string clientName,
        string clientIp,
        string serverLabel,
        string level,
        string rule,
        string reason,
        string summary,
        string impact,
        string command,
        CancellationToken ct)
    {
        if (TryConsumePreApproved(actor, serverLabel, command, out var existingId))
            return (Decision.Approved, existingId!);

        var (id, task, _) = CreateOrAttachPending(actor, clientName, clientIp, serverLabel, level, rule, reason, summary, impact, command);

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(WaitTimeout);
        try
        {
            var decision = await task.WaitAsync(timeoutCts.Token);
            if (decision == Decision.Approved)
            {
                // Consume the one-time grant immediately since this live call is taking it
                lock (_gate)
                {
                    if (_entries.TryGetValue(id, out var e))
                    {
                        _grants.TryRemove(e.FingerKey, out _);
                        e.Status = Decision.Consumed;
                    }
                }
            }
            return (decision, id);
        }
        catch (OperationCanceledException)
        {
            // Keep ticket pending up to TicketTtl so user can still approve and allow immediate retry
            return (Decision.Expired, id);
        }
    }

    public CommandApprovalView Decide(string id, bool approve)
    {
        Prune();
        var now = DateTimeOffset.UtcNow;
        Entry entry;
        lock (_gate)
        {
            if (!_entries.TryGetValue(id.Trim(), out entry!))
                throw new ArgumentException("审批单不存在或已过期。");
            if (entry.Status != Decision.Pending)
                throw new ArgumentException("该审批单已被处理或已过期。");
            if (entry.ExpiresAt <= now)
            {
                entry.Status = Decision.Expired;
                entry.Completion.TrySetResult(Decision.Expired);
                throw new ArgumentException("该审批单已超时过期。");
            }

            entry.DecidedAt = now;
            if (approve)
            {
                entry.Status = Decision.Approved;
                // Also record a 5-minute one-time grant in case the MCP call already timed out before approval
                _grants[entry.FingerKey] = new OneTimeGrant(entry.Id, now.Add(GrantTtl));
                entry.Completion.TrySetResult(Decision.Approved);
            }
            else
            {
                entry.Status = Decision.Rejected;
                entry.Completion.TrySetResult(Decision.Rejected);
            }
        }
        return ToView(entry);
    }

    public List<CommandApprovalView> ListPending()
    {
        Prune();
        var now = DateTimeOffset.UtcNow;
        lock (_gate)
        {
            return _entries.Values
                .Where(e => e.Status == Decision.Pending && e.ExpiresAt > now)
                .OrderBy(e => e.CreatedAt)
                .Select(ToView)
                .ToList();
        }
    }

    public List<CommandApprovalView> ListRecent(int limit = 30)
    {
        Prune();
        lock (_gate)
        {
            return _entries.Values
                .OrderByDescending(e => e.CreatedAt)
                .Take(Math.Clamp(limit, 1, 100))
                .Select(ToView)
                .ToList();
        }
    }

    private void Prune()
    {
        var now = DateTimeOffset.UtcNow;
        var retentionCutoff = now.AddHours(-2);
        lock (_gate)
        {
            foreach (var (id, e) in _entries)
            {
                if (e.Status == Decision.Pending && e.ExpiresAt <= now)
                {
                    e.Status = Decision.Expired;
                    e.Completion.TrySetResult(Decision.Expired);
                }
                if (e.CreatedAt < retentionCutoff && e.Status != Decision.Pending)
                    _entries.TryRemove(id, out _);
            }
            foreach (var (k, g) in _grants)
            {
                if (g.ExpiresAt <= now)
                    _grants.TryRemove(k, out _);
            }
        }
    }

    private static CommandApprovalView ToView(Entry e) => new(
        e.Id,
        e.Actor,
        e.ClientName,
        e.ClientIp,
        e.ServerLabel,
        e.Level,
        e.Rule,
        e.Reason,
        e.Command,
        e.Status.ToString().ToLowerInvariant(),
        e.CreatedAt.ToString("O"),
        e.ExpiresAt.ToString("O"),
        e.DecidedAt?.ToString("O"),
        e.Summary,
        e.Impact);
}
