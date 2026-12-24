using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;

namespace ServerPilot;

/// <summary>
/// Dual-channel one-click Push Approval service supporting:
/// 1. Telegram Bot inline buttons (✅ 批准 / ❌ 拒绝) via on-demand getUpdates long-polling (zero webhook / works on LAN).
/// 2. Gotify high-priority popup (for GotifyWindowsClient) with a signed single-use confirmation link (/approve/{id}?t=...).
/// Used for Web login MFA confirmation, sensitive step-up (Tier unlock / batch unique-key rotation),
/// and MCP L2 high-risk command approvals.
/// </summary>
public sealed class PushApprovalService : IDisposable
{
    public enum TicketStatus { Pending, Approved, Rejected, Expired, Consumed }

    public sealed class PushTicket
    {
        public required string Id { get; init; }
        public required string Purpose { get; init; } // "login" | "step_up" | "command"
        public required string ActionTitle { get; init; }
        public required string ActionDetail { get; init; }
        public required string ClientIp { get; init; }
        public required string SecretToken { get; init; }
        public string? BoundMfaToken { get; init; }
        public string? CommandApprovalId { get; init; }
        public required DateTimeOffset CreatedAt { get; init; }
        public required DateTimeOffset ExpiresAt { get; init; }
        public List<string> SentChannels { get; } = [];
        public string? TelegramChatId { get; set; }
        public long? TelegramMessageId { get; set; }
        public string? TelegramBotToken { get; set; }
        public TicketStatus Status { get; set; } = TicketStatus.Pending;
        public string DecidedBy { get; set; } = "";
        public DateTimeOffset? DecidedAt { get; set; }
        public string? IssuedStepUpToken { get; set; }
    }

    private readonly ServerStore _store;
    private readonly MfaSecurityService _mfa;
    private readonly CommandApprovalService _commandApprovals;
    private readonly ILogger<PushApprovalService> _logger;
    private readonly HttpClient _http;
    private readonly HttpClient _pollHttp;
    private readonly string _telegramApiBase;

    private readonly ConcurrentDictionary<string, PushTicket> _tickets = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _gate = new();
    private readonly object _pollGate = new();
    private long _telegramOffset;
    private bool _pollerRunning;
    private CancellationTokenSource _disposeCts = new();

    public static readonly TimeSpan DefaultTtl = TimeSpan.FromSeconds(120);
    public static readonly TimeSpan CommandTtl = TimeSpan.FromSeconds(180);

    public PushApprovalService(
        ServerStore store,
        MfaSecurityService mfa,
        CommandApprovalService commandApprovals,
        ILogger<PushApprovalService> logger)
    {
        _store = store;
        _mfa = mfa;
        _commandApprovals = commandApprovals;
        _logger = logger;
        _http = new HttpClient { Timeout = TimeSpan.FromSeconds(12) };
        _pollHttp = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
        var customTgBase = (Environment.GetEnvironmentVariable("SERVERPILOT_TELEGRAM_API_BASE") ?? "").Trim().TrimEnd('/');
        _telegramApiBase = string.IsNullOrEmpty(customTgBase) ? "https://api.telegram.org" : customTgBase;
    }

    public PushApproveCapabilityView GetCapability()
    {
        var pref = _store.GetPushApproveChannel();
        var baseUrl = _store.GetPushApproveBaseUrl();
        NotificationConfig cfg;
        try { cfg = _store.GetNotificationConfig(); }
        catch { return new(false, pref, [], false, false, baseUrl); }

        var hasTg = !string.IsNullOrWhiteSpace(cfg.TelegramBotToken) && !string.IsNullOrWhiteSpace(cfg.TelegramChatId);
        var hasGotify = !string.IsNullOrWhiteSpace(cfg.GotifyUrl) && !string.IsNullOrWhiteSpace(cfg.GotifyToken);
        var active = ResolveActiveChannels(pref, hasTg, hasGotify);
        return new(active.Count > 0, pref, active, hasTg, hasGotify, baseUrl);
    }

    private static List<string> ResolveActiveChannels(string pref, bool hasTg, bool hasGotify)
    {
        var list = new List<string>(2);
        switch (pref)
        {
            case "off":
                return list;
            case "telegram":
                if (hasTg) list.Add("telegram");
                return list;
            case "gotify":
                if (hasGotify) list.Add("gotify");
                return list;
            case "both":
                if (hasTg) list.Add("telegram");
                if (hasGotify) list.Add("gotify");
                return list;
            default: // "auto"
                if (hasTg) list.Add("telegram");
                else if (hasGotify) list.Add("gotify");
                return list;
        }
    }

    public async Task<PushApproveStartResult> StartApprovalAsync(
        string purpose,
        string actionTitle,
        string actionDetail,
        string clientIp,
        string requestBaseUrl,
        string? boundMfaToken = null,
        string? commandApprovalId = null,
        string? channelOverride = null,
        CancellationToken ct = default)
    {
        Prune();
        var cfg = _store.GetNotificationConfig();
        var hasTg = !string.IsNullOrWhiteSpace(cfg.TelegramBotToken) && !string.IsNullOrWhiteSpace(cfg.TelegramChatId);
        var hasGotify = !string.IsNullOrWhiteSpace(cfg.GotifyUrl) && !string.IsNullOrWhiteSpace(cfg.GotifyToken);
        var pref = string.IsNullOrWhiteSpace(channelOverride)
            ? _store.GetPushApproveChannel()
            : NormalizeChannelPref(channelOverride);
        var channels = ResolveActiveChannels(pref, hasTg, hasGotify);
        if (channels.Count == 0)
            throw new InvalidOperationException("尚未配置可用的推送审批通道：请先在「事件通知推送」中填写 Telegram Bot 或 Gotify 配置，并在「推送一键审批」中选择通道。");

        var ttl = purpose == "command" ? CommandTtl : DefaultTtl;
        var id = Convert.ToHexString(RandomNumberGenerator.GetBytes(6)).ToLowerInvariant();
        var secretToken = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(24));
        var now = DateTimeOffset.UtcNow;

        var ticket = new PushTicket
        {
            Id = id,
            Purpose = purpose,
            ActionTitle = actionTitle,
            ActionDetail = actionDetail,
            ClientIp = clientIp,
            SecretToken = secretToken,
            BoundMfaToken = boundMfaToken,
            CommandApprovalId = commandApprovalId,
            CreatedAt = now,
            ExpiresAt = now.Add(ttl)
        };
        _tickets[id] = ticket;

        var effectiveBase = ResolveEffectiveBaseUrl(requestBaseUrl);
        var approveUrl = $"{effectiveBase}/approve/{id}?t={Uri.EscapeDataString(secretToken)}";
        var errors = new List<string>();

        if (channels.Contains("telegram"))
        {
            try
            {
                var msgId = await SendTelegramApprovalAsync(cfg.TelegramBotToken!, cfg.TelegramChatId!, ticket, ct);
                ticket.SentChannels.Add("telegram");
                ticket.TelegramChatId = cfg.TelegramChatId!.Trim();
                ticket.TelegramBotToken = cfg.TelegramBotToken!.Trim();
                ticket.TelegramMessageId = msgId;
                EnsureTelegramPollerRunning(cfg.TelegramBotToken!.Trim());
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Telegram 一键审批推送失败");
                errors.Add($"Telegram 推送失败（{ex.Message}）");
            }
        }

        if (channels.Contains("gotify"))
        {
            try
            {
                await SendGotifyApprovalAsync(cfg.GotifyUrl!, cfg.GotifyToken!, ticket, approveUrl, ct);
                ticket.SentChannels.Add("gotify");
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Gotify 一键审批推送失败");
                errors.Add($"Gotify 推送失败（{ex.Message}）");
            }
        }

        if (ticket.SentChannels.Count == 0)
        {
            _tickets.TryRemove(id, out _);
            throw new InvalidOperationException("一键审批推送发送失败：" + string.Join("；", errors));
        }

        _store.Audit("web", "-", "mfa.push_start", "success",
            $"已发起一键推送审批（#{id} · {actionTitle} · 通道：{string.Join("+", ticket.SentChannels)}）",
            clientIp: clientIp, alwaysRecordDetail: true);

        return new PushApproveStartResult(
            id,
            ticket.SentChannels.ToList(),
            (int)ttl.TotalSeconds,
            ticket.ExpiresAt.ToString("O"));
    }

    public void TryFireForCommandApproval(
        string approvalId,
        string serverLabel,
        string actor,
        string clientName,
        string clientIp,
        string rule,
        string summary,
        string impact,
        string command,
        string? requestBaseUrl)
    {
        var cap = GetCapability();
        if (!cap.Enabled) return;
        _ = Task.Run(async () =>
        {
            try
            {
                var who = string.IsNullOrEmpty(clientName) ? actor : clientName;
                var detail = $"目标主机：{serverLabel}\n来源：{who} ({clientIp})\n规则：{rule}\n含义：{summary}\n影响：{impact}\n命令：{ServerStore.RedactDetail(command)}";
                await StartApprovalAsync(
                    "command",
                    $"AI 高危命令审批（{serverLabel}）",
                    detail,
                    clientIp,
                    requestBaseUrl ?? "",
                    commandApprovalId: approvalId,
                    ct: _disposeCts.Token);
            }
            catch (Exception ex)
            {
                _logger.LogWarning("为 MCP 高危命令 #{Id} 发送一键审批推送失败：{Msg}", approvalId, ex.Message);
            }
        });
    }

    public PushApproveStatusView GetStatusForRequester(string id, string clientIp, string? mfaToken = null)
    {
        Prune();
        if (!_tickets.TryGetValue(id.Trim(), out var t))
            return new(id, "expired", [], "", null, 0);

        lock (_gate)
        {
            if (t.Status == TicketStatus.Pending && t.ExpiresAt <= DateTimeOffset.UtcNow)
                t.Status = TicketStatus.Expired;

            // Verify caller matches original requester IP (and mfaToken for login purpose)
            if (!string.Equals(t.ClientIp, clientIp, StringComparison.OrdinalIgnoreCase))
                throw new UnauthorizedAccessException("无权查询该审批单状态。");
            if (t.Purpose == "login" && !string.IsNullOrEmpty(t.BoundMfaToken) && !Secrets.Equal(t.BoundMfaToken, mfaToken ?? ""))
                throw new UnauthorizedAccessException("MFA 会话不匹配。");

            var remain = Math.Max(0, (int)Math.Ceiling((t.ExpiresAt - DateTimeOffset.UtcNow).TotalSeconds));
            string? stepUpToken = null;
            if (t.Status == TicketStatus.Approved && t.Purpose == "step_up")
            {
                t.IssuedStepUpToken ??= _mfa.IssueStepUpToken(clientIp);
                stepUpToken = t.IssuedStepUpToken;
                t.Status = TicketStatus.Consumed;
            }
            var statusStr = t.Status switch
            {
                TicketStatus.Approved or TicketStatus.Consumed => "approved",
                TicketStatus.Rejected => "rejected",
                TicketStatus.Expired => "expired",
                _ => "pending"
            };
            return new(t.Id, statusStr, t.SentChannels.ToList(), t.DecidedBy, stepUpToken, remain);
        }
    }

    public bool TryConsumeApprovedLogin(string id, string clientIp, string mfaToken, out string decidedBy)
    {
        Prune();
        decidedBy = "";
        if (!_tickets.TryGetValue(id.Trim(), out var t)) return false;
        lock (_gate)
        {
            if (t.Purpose != "login") return false;
            if (t.Status != TicketStatus.Approved) return false;
            if (t.ExpiresAt <= DateTimeOffset.UtcNow) { t.Status = TicketStatus.Expired; return false; }
            if (!string.Equals(t.ClientIp, clientIp, StringComparison.OrdinalIgnoreCase)) return false;
            if (string.IsNullOrEmpty(t.BoundMfaToken) || !Secrets.Equal(t.BoundMfaToken, mfaToken)) return false;
            t.Status = TicketStatus.Consumed;
            decidedBy = t.DecidedBy;
            return true;
        }
    }

    public PushTicket? PeekForConfirmPage(string id, string token)
    {
        Prune();
        if (string.IsNullOrWhiteSpace(id) || string.IsNullOrWhiteSpace(token)) return null;
        if (!_tickets.TryGetValue(id.Trim(), out var t)) return null;
        if (!Secrets.Equal(t.SecretToken, token.Trim())) return null;
        lock (_gate)
        {
            if (t.Status == TicketStatus.Pending && t.ExpiresAt <= DateTimeOffset.UtcNow)
                t.Status = TicketStatus.Expired;
        }
        return t;
    }

    public (bool Ok, string Status, string Message) DecideByToken(string id, string token, bool approve, string via = "Gotify 链接")
    {
        Prune();
        if (!_tickets.TryGetValue(id.Trim(), out var t) || !Secrets.Equal(t.SecretToken, token.Trim()))
            return (false, "invalid", "审批链接无效或已过期。");
        return ApplyDecision(t, approve, via);
    }

    private (bool Ok, string Status, string Message) ApplyDecision(PushTicket t, bool approve, string via)
    {
        bool shouldNotifyCommand = false;
        string? cmdId = null;
        string? tgToken = null;
        string? tgChat = null;
        long? tgMsgId = null;
        string title = "";
        string detail = "";

        lock (_gate)
        {
            if (t.Status == TicketStatus.Pending && t.ExpiresAt <= DateTimeOffset.UtcNow)
                t.Status = TicketStatus.Expired;
            if (t.Status != TicketStatus.Pending)
            {
                var stText = t.Status switch
                {
                    TicketStatus.Approved or TicketStatus.Consumed => "该审批单已批准，无需重复操作。",
                    TicketStatus.Rejected => "该审批单已被拒绝。",
                    _ => "该审批单已超时过期。"
                };
                return (false, t.Status.ToString().ToLowerInvariant(), stText);
            }

            t.Status = approve ? TicketStatus.Approved : TicketStatus.Rejected;
            t.DecidedBy = via;
            t.DecidedAt = DateTimeOffset.UtcNow;
            if (t.Purpose == "command" && !string.IsNullOrEmpty(t.CommandApprovalId))
            {
                shouldNotifyCommand = true;
                cmdId = t.CommandApprovalId;
            }
            tgToken = t.TelegramBotToken;
            tgChat = t.TelegramChatId;
            tgMsgId = t.TelegramMessageId;
            title = t.ActionTitle;
            detail = t.ActionDetail;
        }

        if (shouldNotifyCommand && cmdId is not null)
        {
            try { _commandApprovals.Decide(cmdId, approve); }
            catch { /* Already decided in Web UI or expired */ }
        }

        _store.Audit("web", "-", approve ? "mfa.push_approve" : "mfa.push_reject", approve ? "success" : "blocked",
            $"{(approve ? "已批准" : "已拒绝")}一键审批（#{t.Id} · {title} · 方式：{via}）",
            clientIp: t.ClientIp, alwaysRecordDetail: true);

        if (!string.IsNullOrEmpty(tgToken) && !string.IsNullOrEmpty(tgChat) && tgMsgId is long mid)
        {
            var stamp = DateTimeOffset.Now.ToString("HH:mm:ss");
            var prefix = approve ? $"✅ 已批准（{via} · {stamp}）" : $"❌ 已拒绝（{via} · {stamp}）";
            _ = EditTelegramMessageSafeAsync(tgToken, tgChat, mid, $"{prefix}\n\n{title}\n{detail}");
        }

        return (true, approve ? "approved" : "rejected", approve ? "✅ 已批准！原页面将自动继续，现在可关闭此窗口。" : "❌ 已拒绝本次请求，现在可关闭此窗口。");
    }

    public static string NormalizeChannelPref(string? raw) => (raw ?? "auto").Trim().ToLowerInvariant() switch
    {
        "telegram" or "tg" => "telegram",
        "gotify" => "gotify",
        "both" => "both",
        "off" or "none" or "disabled" => "off",
        _ => "auto"
    };

    private string ResolveEffectiveBaseUrl(string requestBaseUrl)
    {
        var configured = _store.GetPushApproveBaseUrl();
        if (!string.IsNullOrWhiteSpace(configured))
            return configured.TrimEnd('/');
        if (!string.IsNullOrWhiteSpace(requestBaseUrl))
            return requestBaseUrl.TrimEnd('/');
        return "http://127.0.0.1:18081";
    }

    private async Task<long?> SendTelegramApprovalAsync(string botToken, string chatId, PushTicket ticket, CancellationToken ct)
    {
        var url = $"{_telegramApiBase}/bot{botToken.Trim()}/sendMessage";
        var text = $"🔐 ServerPilot 一键审批请求\n" +
                   $"操作：{ticket.ActionTitle}\n" +
                   $"{ticket.ActionDetail}\n" +
                   $"单号：#{ticket.Id} · 有效期 {(int)Math.Ceiling((ticket.ExpiresAt - ticket.CreatedAt).TotalSeconds)} 秒";
        var payload = new TelegramInlineMessagePayload(
            chatId.Trim(),
            text,
            new TelegramInlineKeyboardMarkup([[
                new TelegramInlineButton("✅ 批准", $"sp:a:{ticket.Id}"),
                new TelegramInlineButton("❌ 拒绝", $"sp:r:{ticket.Id}")
            ]]));
        var json = JsonSerializer.Serialize(payload, SnakeCaseJsonContext.Default.TelegramInlineMessagePayload);
        using var req = new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        };
        using var resp = await _http.SendAsync(req, ct);
        var body = await resp.Content.ReadAsStringAsync(ct);
        if (!resp.IsSuccessStatusCode)
            throw new InvalidOperationException($"HTTP {(int)resp.StatusCode}");
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.TryGetProperty("result", out var res) && res.TryGetProperty("message_id", out var mid))
                return mid.GetInt64();
        }
        catch { }
        return null;
    }

    private async Task SendGotifyApprovalAsync(string gotifyUrl, string gotifyToken, PushTicket ticket, string approveUrl, CancellationToken ct)
    {
        var baseUrl = gotifyUrl.Trim().TrimEnd('/');
        var url = baseUrl.EndsWith("/message", StringComparison.OrdinalIgnoreCase) ? baseUrl : baseUrl + "/message";
        var title = $"🔐 一键审批：{ticket.ActionTitle}";
        var message = $"{ticket.ActionDetail}\n\n" +
                      $"👉 点击下方链接一键批准或拒绝（{(int)Math.Ceiling((ticket.ExpiresAt - ticket.CreatedAt).TotalSeconds)} 秒内有效）：\n" +
                      $"{approveUrl}";
        var json = JsonSerializer.Serialize(new GotifyPayload(title, message, 9), ApiJsonContext.Default.GotifyPayload);
        using var req = new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        };
        req.Headers.TryAddWithoutValidation("X-Gotify-Key", gotifyToken.Trim());
        using var resp = await _http.SendAsync(req, ct);
        if (!resp.IsSuccessStatusCode)
            throw new InvalidOperationException($"HTTP {(int)resp.StatusCode}");
    }

    private void EnsureTelegramPollerRunning(string botToken)
    {
        lock (_pollGate)
        {
            if (_pollerRunning) return;
            _pollerRunning = true;
            _ = Task.Run(() => PollTelegramLoopAsync(botToken, _disposeCts.Token));
        }
    }

    private bool HasPendingTelegramTickets()
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var t in _tickets.Values)
        {
            if (t.Status == TicketStatus.Pending && t.ExpiresAt > now && !string.IsNullOrEmpty(t.TelegramBotToken))
                return true;
        }
        return false;
    }

    private async Task PollTelegramLoopAsync(string initialToken, CancellationToken ct)
    {
        var idleSince = (DateTimeOffset?)null;
        var token = initialToken;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                Prune();
                if (!HasPendingTelegramTickets())
                {
                    idleSince ??= DateTimeOffset.UtcNow;
                    if (DateTimeOffset.UtcNow - idleSince.Value > TimeSpan.FromSeconds(15))
                        break;
                    await Task.Delay(1000, ct);
                    continue;
                }
                idleSince = null;

                // Refresh active token in case user updated bot token
                var activeTicket = _tickets.Values.FirstOrDefault(t => t.Status == TicketStatus.Pending && !string.IsNullOrEmpty(t.TelegramBotToken));
                if (activeTicket?.TelegramBotToken is string fresh && fresh.Length > 0)
                    token = fresh;

                try
                {
                    var offsetParam = _telegramOffset > 0 ? $"&offset={_telegramOffset}" : "";
                    var pollUrl = $"{_telegramApiBase}/bot{token}/getUpdates?timeout=15&allowed_updates=%5B%22callback_query%22%5D{offsetParam}";
                    using var resp = await _pollHttp.GetAsync(pollUrl, ct);
                    if (!resp.IsSuccessStatusCode)
                    {
                        await Task.Delay(2000, ct);
                        continue;
                    }
                    var body = await resp.Content.ReadAsStringAsync(ct);
                    using var doc = JsonDocument.Parse(body);
                    if (!doc.RootElement.TryGetProperty("result", out var results) || results.ValueKind != JsonValueKind.Array)
                        continue;

                    foreach (var upd in results.EnumerateArray())
                    {
                        if (upd.TryGetProperty("update_id", out var uidEl) && uidEl.TryGetInt64(out var uid))
                        {
                            if (uid >= _telegramOffset) _telegramOffset = uid + 1;
                        }
                        if (!upd.TryGetProperty("callback_query", out var cq) || cq.ValueKind != JsonValueKind.Object)
                            continue;

                        var cqId = cq.TryGetProperty("id", out var idEl) ? idEl.GetString() ?? "" : "";
                        var data = cq.TryGetProperty("data", out var dEl) ? dEl.GetString() ?? "" : "";
                        var chatId = "";
                        if (cq.TryGetProperty("message", out var msg) && msg.TryGetProperty("chat", out var chat) && chat.TryGetProperty("id", out var cidEl))
                            chatId = cidEl.ToString();
                        var fromId = cq.TryGetProperty("from", out var from) && from.TryGetProperty("id", out var fidEl) ? fidEl.ToString() : "";

                        if (!data.StartsWith("sp:a:", StringComparison.Ordinal) && !data.StartsWith("sp:r:", StringComparison.Ordinal))
                            continue;
                        var approve = data.StartsWith("sp:a:", StringComparison.Ordinal);
                        var ticketId = data[5..];

                        if (!_tickets.TryGetValue(ticketId, out var ticket))
                        {
                            if (!string.IsNullOrEmpty(cqId))
                                _ = AnswerTelegramCallbackSafeAsync(token, cqId, "该审批单已过期或不存在");
                            continue;
                        }

                        // Strictly verify callback came from the configured Telegram Chat ID
                        var expectedChat = ticket.TelegramChatId ?? "";
                        if (string.IsNullOrEmpty(expectedChat) ||
                            (!string.Equals(chatId, expectedChat, StringComparison.Ordinal) &&
                             !string.Equals(fromId, expectedChat, StringComparison.Ordinal)))
                        {
                            if (!string.IsNullOrEmpty(cqId))
                                _ = AnswerTelegramCallbackSafeAsync(token, cqId, "无权操作此审批单");
                            continue;
                        }

                        var (ok, _, feedback) = ApplyDecision(ticket, approve, "Telegram 一键确认");
                        if (!string.IsNullOrEmpty(cqId))
                            _ = AnswerTelegramCallbackSafeAsync(token, cqId, ok ? (approve ? "✅ 已批准" : "❌ 已拒绝") : feedback);
                    }
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    _logger.LogDebug("Telegram getUpdates 轮询异常：{Msg}", ex.Message);
                    await Task.Delay(2000, ct);
                }
            }
        }
        finally
        {
            lock (_pollGate) _pollerRunning = false;
            if (!ct.IsCancellationRequested && HasPendingTelegramTickets())
                EnsureTelegramPollerRunning(token);
        }
    }

    private async Task AnswerTelegramCallbackSafeAsync(string botToken, string callbackQueryId, string text)
    {
        try
        {
            var url = $"{_telegramApiBase}/bot{botToken}/answerCallbackQuery";
            var json = JsonSerializer.Serialize(new TelegramAnswerCallbackPayload(callbackQueryId, text), SnakeCaseJsonContext.Default.TelegramAnswerCallbackPayload);
            using var req = new HttpRequestMessage(HttpMethod.Post, url)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json")
            };
            using var _ = await _http.SendAsync(req, _disposeCts.Token);
        }
        catch { }
    }

    private async Task EditTelegramMessageSafeAsync(string botToken, string chatId, long messageId, string text)
    {
        try
        {
            var url = $"{_telegramApiBase}/bot{botToken}/editMessageText";
            var json = JsonSerializer.Serialize(new TelegramEditMessagePayload(chatId, messageId, text), SnakeCaseJsonContext.Default.TelegramEditMessagePayload);
            using var req = new HttpRequestMessage(HttpMethod.Post, url)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json")
            };
            using var _ = await _http.SendAsync(req, _disposeCts.Token);
        }
        catch { }
    }

    private void Prune()
    {
        var cutoff = DateTimeOffset.UtcNow - TimeSpan.FromMinutes(15);
        foreach (var (k, v) in _tickets)
        {
            if (v.ExpiresAt < cutoff) _tickets.TryRemove(k, out _);
        }
    }

    public static string RenderConfirmPageHtml(string id, string token, PushTicket? ticket, string? overrideBannerHtml = null)
    {
        static string Esc(string? s) => System.Net.WebUtility.HtmlEncode(s ?? "");
        if (ticket is null)
        {
            return """
                <!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ServerPilot 一键审批</title>
                <style>body{font-family:system-ui,-apple-system,sans-serif;background:#f1f5f9;color:#0f172a;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:16px}.card{background:#fff;border-radius:14px;padding:24px;max-width:440px;width:100%;box-shadow:0 10px 30px rgba(15,23,42,.08);text-align:center}h2{margin:0 0 8px;color:#dc2626}</style></head>
                <body><div class="card"><h2>审批链接无效或已过期</h2><p style="color:#64748b">请返回 ServerPilot 重新发起审批请求。</p></div></body></html>
                """;
        }

        var isPending = string.IsNullOrEmpty(overrideBannerHtml) && ticket.Status == TicketStatus.Pending && ticket.ExpiresAt > DateTimeOffset.UtcNow;
        var statusBanner = !string.IsNullOrEmpty(overrideBannerHtml)
            ? overrideBannerHtml
            : ticket.Status switch
            {
                TicketStatus.Approved or TicketStatus.Consumed => "<div class=\"banner ok\">✅ 该审批单已批准，原页面将自动继续，可直接关闭本页。</div>",
                TicketStatus.Rejected => "<div class=\"banner err\">❌ 该审批单已被拒绝，可直接关闭本页。</div>",
                TicketStatus.Expired => "<div class=\"banner err\">⏱️ 该审批单已超时过期。</div>",
                _ => ""
            };
        var remainSec = Math.Max(0, (int)Math.Ceiling((ticket.ExpiresAt - DateTimeOffset.UtcNow).TotalSeconds));

        return $$"""
            <!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ServerPilot 一键审批</title>
            <style>
            *{box-sizing:border-box}body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#f1f5f9;color:#0f172a;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:16px}
            .card{background:#fff;border-radius:16px;padding:24px;max-width:480px;width:100%;box-shadow:0 12px 36px rgba(15,23,42,.1);border:1px solid #e2e8f0}
            .kicker{font-size:12px;font-weight:700;letter-spacing:.08em;color:#2563eb;text-transform:uppercase;margin-bottom:4px}
            h1{font-size:20px;margin:0 0 12px}.meta{font-size:13px;color:#475569;margin-bottom:12px}
            pre{white-space:pre-wrap;word-break:break-word;background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;padding:12px;font-size:13px;line-height:1.6;margin:0 0 18px;font-family:ui-monospace,Consolas,monospace}
            .actions{display:grid;grid-template-columns:1fr 1fr;gap:12px}
            button{border:0;border-radius:10px;padding:12px 16px;font-size:15px;font-weight:600;cursor:pointer}
            .approve{background:#16a34a;color:#fff}.reject{background:#dc2626;color:#fff}
            .banner{padding:12px 14px;border-radius:10px;font-size:14px;font-weight:600;margin-top:12px}
            .ok{background:#dcfce7;color:#166534}.err{background:#fee2e2;color:#991b1b}
            </style></head><body><div class="card">
            <div class="kicker">SERVERPILOT ZERO-TRUST APPROVAL</div>
            <h1>🔐 {{Esc(ticket.ActionTitle)}}</h1>
            <div class="meta">单号 <code>#{{Esc(ticket.Id)}}</code> · 来源 IP <code>{{Esc(ticket.ClientIp)}}</code> · 剩余约 {{remainSec}} 秒</div>
            <pre>{{Esc(ticket.ActionDetail)}}</pre>
            {{(isPending ? $"""
            <form method="post" action="/approve/{Esc(id)}" class="actions">
              <input type="hidden" name="t" value="{Esc(token)}">
              <button class="approve" type="submit" name="decision" value="approve">✅ 一键批准</button>
              <button class="reject" type="submit" name="decision" value="reject">❌ 拒绝</button>
            </form>
            """ : "")}}
            <div id="result">{{statusBanner}}</div>
            </div></body></html>
            """;
    }

    public void Dispose()
    {
        try { _disposeCts.Cancel(); } catch { }
        _disposeCts.Dispose();
        _http.Dispose();
        _pollHttp.Dispose();
    }
}
