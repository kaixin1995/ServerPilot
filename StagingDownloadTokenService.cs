using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;

namespace ServerPilot;

public sealed record ConsumedStagingTicket(
    string FileName,
    string IssuedBy,
    bool SingleUse,
    int Downloads,
    int MaxDownloads);

public sealed class StagingDownloadTokenService
{
    public const int DefaultTtlSeconds = 300;
    public const int MinTtlSeconds = 30;
    public const int MaxTtlSeconds = 900;
    public const int MultiUseMaxDownloads = 5;

    private sealed class TicketEntry
    {
        public required string TokenHash { get; init; }
        public required string FileName { get; init; }
        public required string IssuedBy { get; init; }
        public required DateTime CreatedAt { get; init; }
        public required DateTime ExpiresAt { get; init; }
        public required bool SingleUse { get; init; }
        public required int MaxDownloads { get; init; }
        public int Downloads { get; set; }
    }

    private readonly object _gate = new();
    private readonly Dictionary<string, TicketEntry> _tickets = new(StringComparer.Ordinal);

    public (string Token, DateTime ExpiresAt, int MaxDownloads) CreateTicket(string fileName, string issuedBy, int ttlSeconds, bool singleUse)
    {
        if (ttlSeconds < MinTtlSeconds || ttlSeconds > MaxTtlSeconds)
            throw new ArgumentException($"下载链接有效期必须在 {MinTtlSeconds} 至 {MaxTtlSeconds} 秒（15 分钟）之间。");

        var now = DateTime.UtcNow;
        var expiresAt = now.AddSeconds(ttlSeconds);
        var maxDownloads = singleUse ? 1 : MultiUseMaxDownloads;
        var rawToken = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        var tokenHash = HashToken(rawToken);

        lock (_gate)
        {
            PruneExpiredLocked(now);
            _tickets[tokenHash] = new TicketEntry
            {
                TokenHash = tokenHash,
                FileName = fileName,
                IssuedBy = issuedBy,
                CreatedAt = now,
                ExpiresAt = expiresAt,
                SingleUse = singleUse,
                MaxDownloads = maxDownloads,
                Downloads = 0
            };
        }

        return (rawToken, expiresAt, maxDownloads);
    }

    public bool TryConsume(string token, string requestedFileName, out ConsumedStagingTicket ticket, out string failReason)
    {
        ticket = null!;
        if (string.IsNullOrWhiteSpace(token) || token.Length > 128)
        {
            failReason = "missing_or_malformed";
            return false;
        }

        var tokenHash = HashToken(token.Trim());
        var now = DateTime.UtcNow;

        lock (_gate)
        {
            PruneExpiredLocked(now);
            if (!_tickets.TryGetValue(tokenHash, out var entry))
            {
                failReason = "not_found_or_expired";
                return false;
            }

            if (!string.Equals(entry.FileName, requestedFileName, StringComparison.Ordinal))
            {
                failReason = "filename_mismatch";
                return false;
            }

            if (entry.Downloads >= entry.MaxDownloads)
            {
                _tickets.Remove(tokenHash);
                failReason = "exhausted";
                return false;
            }

            entry.Downloads++;
            if (entry.Downloads >= entry.MaxDownloads)
                _tickets.Remove(tokenHash);

            ticket = new ConsumedStagingTicket(entry.FileName, entry.IssuedBy, entry.SingleUse, entry.Downloads, entry.MaxDownloads);
            failReason = "";
            return true;
        }
    }

    public void RevokeForFile(string fileName)
    {
        if (string.IsNullOrEmpty(fileName)) return;
        lock (_gate)
        {
            var keys = _tickets.Where(kv => string.Equals(kv.Value.FileName, fileName, StringComparison.Ordinal))
                .Select(kv => kv.Key)
                .ToList();
            foreach (var k in keys) _tickets.Remove(k);
        }
    }

    public void RevokeAll()
    {
        lock (_gate) _tickets.Clear();
    }

    private void PruneExpiredLocked(DateTime now)
    {
        if (_tickets.Count == 0) return;
        var expired = _tickets.Where(kv => kv.Value.ExpiresAt <= now || kv.Value.Downloads >= kv.Value.MaxDownloads)
            .Select(kv => kv.Key)
            .ToList();
        foreach (var k in expired) _tickets.Remove(k);
    }

    private static string HashToken(string token) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
}
