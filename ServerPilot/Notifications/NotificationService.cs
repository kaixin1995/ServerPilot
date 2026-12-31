using System.Text;
using System.Text.Json;

namespace ServerPilot;

public sealed class NotificationService(ServerStore store, ILogger<NotificationService> logger) : IDisposable
{
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(10) };

    public void Fire(string eventType, string title, string message, bool highPriority = false)
    {
        NotificationConfig cfg;
        try { cfg = store.GetNotificationConfig(); }
        catch (VaultSealedException) { return; }
        catch { return; }
        if (!cfg.Enabled) return;
        _ = Task.Run(async () =>
        {
            try { await SendWithConfigAsync(cfg, eventType, title, message, highPriority); }
            catch (Exception ex) { logger.LogWarning("发送通知失败 ({Event}): {Type}", eventType, ex.GetType().Name); }
        });
    }

    public async Task<NotificationTestResult> SendTestAsync(CancellationToken ct = default)
    {
        var cfg = store.GetNotificationConfig();
        if (cfg.Channel == "telegram")
        {
            if (string.IsNullOrWhiteSpace(cfg.TelegramBotToken) || string.IsNullOrWhiteSpace(cfg.TelegramChatId))
                throw new ArgumentException("请先填写 Telegram Bot Token 和 Chat ID 并保存。");
        }
        else if (cfg.Channel == "gotify")
        {
            if (string.IsNullOrWhiteSpace(cfg.GotifyUrl) || string.IsNullOrWhiteSpace(cfg.GotifyToken))
                throw new ArgumentException("请先填写 Gotify 服务地址和 App Token 并保存。");
        }
        else if (string.IsNullOrWhiteSpace(cfg.WebhookUrl))
        {
            throw new ArgumentException("请先填写 Webhook 地址并保存。");
        }
        await DispatchAsync(cfg, "test", "ServerPilot 通知测试", $"这是一条来自 ServerPilot 的测试通知（{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss}）。", false, ct);
        return new(true, "测试通知已发送。");
    }

    private Task SendWithConfigAsync(NotificationConfig cfg, string eventType, string title, string message, bool highPriority)
    {
        if (!cfg.Enabled) return Task.CompletedTask;
        var shouldSend = eventType switch
        {
            "login" => cfg.NotifyOnLogin,
            "password" or "sensitive" or "guard" => cfg.NotifyOnPasswordChange,
            "security" => cfg.NotifyOnSecurity,
            "alert" => cfg.NotifyOnServerAlert,
            "resource" => cfg.NotifyOnResourceAlert,
            "job" => cfg.NotifyOnJobEvent,
            _ => true
        };
        if (!shouldSend) return Task.CompletedTask;
        return DispatchAsync(cfg, eventType, title, message, highPriority, CancellationToken.None);
    }

    private async Task DispatchAsync(NotificationConfig cfg, string eventType, string title, string message, bool highPriority, CancellationToken ct)
    {
        string url;
        string json;
        var combined = $"[{title}]\n{message}";

        string? gotifyKey = null;

        switch (cfg.Channel)
        {
            case "feishu":
                url = cfg.WebhookUrl;
                json = JsonSerializer.Serialize(new FeishuWebhookPayload("text", new FeishuWebhookContent(combined)), SnakeCaseJsonContext.Default.FeishuWebhookPayload);
                break;
            case "dingtalk":
                url = cfg.WebhookUrl;
                json = JsonSerializer.Serialize(new DingTalkWebhookPayload("text", new DingTalkTextContent(combined)), ApiJsonContext.Default.DingTalkWebhookPayload);
                break;
            case "wecom":
                url = cfg.WebhookUrl;
                json = JsonSerializer.Serialize(new WeComWebhookPayload("text", new WeComTextContent(combined)), ApiJsonContext.Default.WeComWebhookPayload);
                break;
            case "telegram":
                url = $"https://api.telegram.org/bot{cfg.TelegramBotToken}/sendMessage";
                json = JsonSerializer.Serialize(new TelegramSendPayload(cfg.TelegramChatId, combined), SnakeCaseJsonContext.Default.TelegramSendPayload);
                break;
            case "gotify":
                var baseUrl = (cfg.GotifyUrl ?? "").Trim().TrimEnd('/');
                if (string.IsNullOrWhiteSpace(baseUrl) || string.IsNullOrWhiteSpace(cfg.GotifyToken)) return;
                url = baseUrl.EndsWith("/message", StringComparison.OrdinalIgnoreCase) ? baseUrl : baseUrl + "/message";
                gotifyKey = cfg.GotifyToken.Trim();
                var basePrio = Math.Clamp(cfg.GotifyPriority, 0, 10);
                var effectivePrio = highPriority ? Math.Max(basePrio, 8) : basePrio;
                json = JsonSerializer.Serialize(new GotifyPayload(title, message, effectivePrio), ApiJsonContext.Default.GotifyPayload);
                break;
            default:
                url = cfg.WebhookUrl;
                json = JsonSerializer.Serialize(new GenericWebhookPayload("ServerPilot", eventType, title, message, DateTimeOffset.UtcNow.ToString("O")), ApiJsonContext.Default.GenericWebhookPayload);
                break;
        }

        if (string.IsNullOrWhiteSpace(url)) return;
        using var req = new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        };
        if (!string.IsNullOrEmpty(gotifyKey))
            req.Headers.TryAddWithoutValidation("X-Gotify-Key", gotifyKey);
        using var resp = await _http.SendAsync(req, ct);
        if (!resp.IsSuccessStatusCode)
        {
            if (cfg.Channel == "gotify" && (int)resp.StatusCode == 400 && !string.IsNullOrEmpty(gotifyKey) && gotifyKey.StartsWith('C'))
                throw new InvalidOperationException("Gotify 返回 HTTP 400：您填写的是 C 开头的 Client Token（仅用于接收消息），请在 Gotify「Apps / 应用」中改用 A 开头的 Application Token。");
            throw new InvalidOperationException($"通知服务返回 HTTP {(int)resp.StatusCode}。");
        }
    }

    public void Dispose() => _http.Dispose();
}
