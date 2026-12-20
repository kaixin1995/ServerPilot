using System.Collections.Concurrent;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;

namespace ServerPilot;

public sealed class TerminalSessionManager : IDisposable
{
    private const int MaxSessions = 32;
    private const int RingCapacity = 512 * 1024;
    private const int CoalesceMaxChunk = 32 * 1024;
    private static readonly TimeSpan SuspendedTtl = TimeSpan.FromHours(24);

    private readonly SshOperations _ssh;
    private readonly ServerStore _store;
    private readonly ILogger<TerminalSessionManager> _logger;
    private readonly ConcurrentDictionary<string, ManagedTerminalSession> _sessions = new(StringComparer.Ordinal);
    private readonly Timer _pruneTimer;
    private int _disposed;

    public TerminalSessionManager(SshOperations ssh, ServerStore store, ILogger<TerminalSessionManager> logger)
    {
        _ssh = ssh;
        _store = store;
        _logger = logger;
        _pruneTimer = new Timer(_ => { try { PruneExpired(); } catch { } }, null, TimeSpan.FromMinutes(10), TimeSpan.FromMinutes(10));
    }

    public List<ManagedTerminalSessionView> List()
    {
        PruneExpired();
        return _sessions.Values
            .Where(s => !s.IsDisposed)
            .OrderByDescending(s => s.LastActiveAt)
            .Select(s => s.ToView())
            .ToList();
    }

    public ManagedTerminalSessionView Rename(string sessionId, string title)
    {
        if (!_sessions.TryGetValue(sessionId, out var session) || session.IsDisposed)
            throw new ArgumentException("终端会话不存在或已关闭。");
        var clean = (title ?? "").Trim();
        if (clean.Length is < 1 or > 80) throw new ArgumentException("会话名称长度应在 1–80 个字符之间。");
        session.Title = clean;
        return session.ToView();
    }

    public string ExportBufferText(string sessionId)
    {
        if (!_sessions.TryGetValue(sessionId, out var session) || session.IsDisposed)
            throw new ArgumentException("终端会话不存在或已关闭。");
        return Encoding.UTF8.GetString(session.GetReplaySnapshot());
    }

    public bool CloseSession(string sessionId)
    {
        if (!_sessions.TryRemove(sessionId, out var session)) return false;
        session.Dispose();
        return true;
    }

    public int CloseAll()
    {
        var count = 0;
        foreach (var k in _sessions.Keys.ToList())
        {
            if (_sessions.TryRemove(k, out var session))
            {
                try { session.Dispose(); } catch { }
                count++;
            }
        }
        return count;
    }

    public int CloseSessionsForServers(HashSet<string> serverIds)
    {
        if (serverIds.Count == 0) return 0;
        var count = 0;
        foreach (var kv in _sessions.ToList())
        {
            if (!serverIds.Contains(kv.Value.ServerId)) continue;
            if (_sessions.TryRemove(kv.Key, out var session))
            {
                try { session.Dispose(); } catch { }
                count++;
            }
        }
        return count;
    }

    public void PruneExpired()
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var kv in _sessions)
        {
            var s = kv.Value;
            if (s.IsDisposed || (!s.IsAttached && now - s.LastActiveAt > SuspendedTtl))
            {
                if (_sessions.TryRemove(kv.Key, out var removed)) removed.Dispose();
            }
        }
    }

    public async Task HandleWebSocketAsync(string serverId, int cols, int rows, string? requestedSessionId, HttpContext ctx)
    {
        if (!ctx.WebSockets.IsWebSocketRequest)
        {
            ctx.Response.StatusCode = 400;
            await ctx.Response.WriteAsync("WebSocket request required.");
            return;
        }

        using var ws = await ctx.WebSockets.AcceptWebSocketAsync();
        ManagedTerminalSession? managed = null;
        var resumed = false;

        try
        {
            var stored = _store.Get(serverId);
            if (!string.IsNullOrWhiteSpace(requestedSessionId)
                && _sessions.TryGetValue(requestedSessionId.Trim(), out var existing)
                && !existing.IsDisposed
                && existing.ServerId == stored.View.Id)
            {
                managed = existing;
                resumed = true;
            }
            else
            {
                PruneExpired();
                EnsureCapacity();
                var rawSession = await Task.Run(() => _ssh.OpenTerminal(stored.View.Id, cols, rows, "web"), ctx.RequestAborted);
                var sid = Guid.NewGuid().ToString("N");
                managed = new ManagedTerminalSession(sid, stored.View, rawSession, Math.Clamp(cols, 20, 400), Math.Clamp(rows, 5, 200), OnSessionEnded, _logger);
                _sessions[sid] = managed;
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Terminal WebSocket SSH connect failed for server {ServerId}", serverId);
            var msg = Encoding.UTF8.GetBytes($"\r\n\x1b[31m[连接失败] {Errors.Public(ex)}\x1b[0m\r\n");
            if (ws.State == WebSocketState.Open)
            {
                await ws.SendAsync(msg, WebSocketMessageType.Binary, true, CancellationToken.None);
                await ws.CloseAsync(WebSocketCloseStatus.NormalClosure, "Connect failed", CancellationToken.None);
            }
            return;
        }

        await managed.AttachWebSocketAsync(ws, cols, rows, resumed, ctx.RequestAborted, CloseSession);
    }

    private void OnSessionEnded(string sessionId)
    {
        if (_sessions.TryRemove(sessionId, out var session))
            session.Dispose();
    }

    private void EnsureCapacity()
    {
        if (_sessions.Count < MaxSessions) return;
        var victim = _sessions.Values
            .Where(s => !s.IsAttached)
            .OrderBy(s => s.LastActiveAt)
            .FirstOrDefault()
            ?? _sessions.Values.OrderBy(s => s.LastActiveAt).FirstOrDefault();
        if (victim is not null)
            CloseSession(victim.SessionId);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _pruneTimer.Dispose();
        foreach (var kv in _sessions)
        {
            if (_sessions.TryRemove(kv.Key, out var s)) s.Dispose();
        }
    }

    private sealed class ManagedTerminalSession : IDisposable
    {
        private readonly TerminalSession _raw;
        private readonly Action<string> _onEnded;
        private readonly ILogger<TerminalSessionManager> _logger;
        private readonly CancellationTokenSource _sessionCts = new();
        private readonly SemaphoreSlim _writeLock = new(1, 1);
        private readonly object _stateLock = new();
        private readonly byte[] _ring = new byte[RingCapacity];
        private int _ringHead;
        private int _ringCount;
        private MemoryStream _livePending = new();
        private SemaphoreSlim _liveWake = new(0, 1);
        private WebSocket? _attachedWs;
        private CancellationTokenSource? _attachedCts;
        private long _attachGeneration;
        private int _readerStarted;
        private volatile bool _disposedFlag;

        public ManagedTerminalSession(string sessionId, ServerView server, TerminalSession raw, int cols, int rows, Action<string> onEnded, ILogger<TerminalSessionManager> logger)
        {
            SessionId = sessionId;
            ServerId = server.Id;
            ServerName = server.Name;
            Title = server.Name;
            Host = server.Host;
            Port = server.Port;
            Username = server.Username;
            _raw = raw;
            _onEnded = onEnded;
            _logger = logger;
            Cols = cols;
            Rows = rows;
            CreatedAt = DateTimeOffset.UtcNow;
            LastActiveAt = CreatedAt;
        }

        public string SessionId { get; }
        public string ServerId { get; }
        public string ServerName { get; }
        public string Title { get; set; }
        public string Host { get; }
        public int Port { get; }
        public string Username { get; }
        public int Cols { get; private set; }
        public int Rows { get; private set; }
        public DateTimeOffset CreatedAt { get; }
        public DateTimeOffset LastActiveAt { get; private set; }
        public bool IsDisposed => _disposedFlag;
        public bool IsAttached { get { lock (_stateLock) return _attachedWs is not null; } }

        public ManagedTerminalSessionView ToView()
        {
            lock (_stateLock)
            {
                return new ManagedTerminalSessionView(
                    SessionId, ServerId, ServerName, Title, Host, Port, Username,
                    _disposedFlag ? "closed" : (_attachedWs is not null ? "active" : "suspended"),
                    _attachedWs is not null, CreatedAt, LastActiveAt, _ringCount);
            }
        }

        public void EnsureReaderStarted()
        {
            if (Interlocked.Exchange(ref _readerStarted, 1) != 0) return;
            _ = Task.Factory.StartNew(() =>
            {
                var buf = new byte[8192];
                try
                {
                    while (!_sessionCts.IsCancellationRequested && !_disposedFlag)
                    {
                        var n = _raw.Stream.Read(buf, 0, buf.Length);
                        if (n <= 0) break;
                        AppendBytes(buf.AsSpan(0, n));
                    }
                }
                catch (Exception ex) when (_disposedFlag || _sessionCts.IsCancellationRequested || ex is ObjectDisposedException or OperationCanceledException)
                {
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Terminal SSH reader ended with error for session {SessionId} ({Host})", SessionId, Host);
                }
                finally
                {
                    _onEnded(SessionId);
                }
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }

        private void AppendBytes(ReadOnlySpan<byte> data)
        {
            lock (_stateLock)
            {
                if (_disposedFlag) return;
                LastActiveAt = DateTimeOffset.UtcNow;

                if (data.Length >= RingCapacity)
                {
                    data[^RingCapacity..].CopyTo(_ring);
                    _ringHead = 0;
                    _ringCount = RingCapacity;
                }
                else
                {
                    var first = Math.Min(data.Length, RingCapacity - _ringHead);
                    data[..first].CopyTo(_ring.AsSpan(_ringHead));
                    if (first < data.Length)
                        data[first..].CopyTo(_ring.AsSpan(0));
                    _ringHead = (_ringHead + data.Length) % RingCapacity;
                    _ringCount = Math.Min(RingCapacity, _ringCount + data.Length);
                }

                if (_attachedWs is not null)
                {
                    if (_livePending.Length + data.Length > 2 * 1024 * 1024)
                        _livePending.SetLength(0);
                    var wasEmpty = _livePending.Length == 0;
                    _livePending.Write(data);
                    if (wasEmpty && _liveWake.CurrentCount == 0)
                        _liveWake.Release();
                }
            }
        }

        public byte[] GetReplaySnapshot()
        {
            lock (_stateLock) return CopyRingUnsafe();
        }

        private byte[] CopyRingUnsafe()
        {
            if (_ringCount == 0) return [];
            var outBuf = new byte[_ringCount];
            var startPos = (_ringHead - _ringCount + RingCapacity) % RingCapacity;
            var first = Math.Min(_ringCount, RingCapacity - startPos);
            Buffer.BlockCopy(_ring, startPos, outBuf, 0, first);
            if (first < _ringCount)
                Buffer.BlockCopy(_ring, 0, outBuf, first, _ringCount - first);

            var skip = 0;
            if (_ringCount == RingCapacity)
            {
                while (skip < 3 && skip < outBuf.Length && (outBuf[skip] & 0xC0) == 0x80)
                    skip++;
            }
            return skip > 0 ? outBuf[skip..] : outBuf;
        }

        public async Task AttachWebSocketAsync(
            WebSocket ws, int cols, int rows, bool resumed, CancellationToken requestAborted, Func<string, bool> closeSession)
        {
            CancellationTokenSource? prevCts;
            long myGen;
            byte[] replay;
            CancellationTokenSource myCts;
            SemaphoreSlim myWake;

            lock (_stateLock)
            {
                if (_disposedFlag) return;
                prevCts = _attachedCts;
                myGen = ++_attachGeneration;
                _attachedWs = ws;
                _attachedCts = CancellationTokenSource.CreateLinkedTokenSource(requestAborted, _sessionCts.Token);
                myCts = _attachedCts;
                _livePending.SetLength(0);
                _liveWake.Dispose();
                _liveWake = new SemaphoreSlim(0, 1);
                myWake = _liveWake;
                LastActiveAt = DateTimeOffset.UtcNow;
                replay = _ringCount > 0 ? CopyRingUnsafe() : [];
            }

            // Start the SSH stream reader only after _attachedWs is registered so initial banner/prompt is never missed
            EnsureReaderStarted();

            if (prevCts is not null)
            {
                try { await prevCts.CancelAsync(); } catch { }
            }

            var clCols = Math.Clamp(cols, 20, 400);
            var clRows = Math.Clamp(rows, 5, 200);
            if (clCols != Cols || clRows != Rows)
            {
                Cols = clCols;
                Rows = clRows;
                _raw.Resize(Cols, Rows);
            }

            var explicitClose = false;
            try
            {
                var hello = JsonSerializer.SerializeToUtf8Bytes(
                    new TerminalSessionEvent("session", SessionId, resumed, ServerName, Title),
                    ApiJsonContext.Default.TerminalSessionEvent);
                await ws.SendAsync(hello, WebSocketMessageType.Text, true, myCts.Token);

                if (replay.Length > 0)
                {
                    for (var off = 0; off < replay.Length; off += CoalesceMaxChunk)
                    {
                        var len = Math.Min(CoalesceMaxChunk, replay.Length - off);
                        await ws.SendAsync(replay.AsMemory(off, len), WebSocketMessageType.Binary, true, myCts.Token);
                    }
                }
                if (resumed)
                {
                    var doneMsg = JsonSerializer.SerializeToUtf8Bytes(
                        new TerminalSessionEvent("replay_end", SessionId, true, ServerName, Title),
                        ApiJsonContext.Default.TerminalSessionEvent);
                    await ws.SendAsync(doneMsg, WebSocketMessageType.Text, true, myCts.Token);
                }

                var senderTask = RunCoalescedSenderAsync(ws, myWake, myCts.Token);
                var receiverTask = Task.Run(async () =>
                {
                    var buf = new byte[8192];
                    using var msgStream = new MemoryStream();
                    try
                    {
                        while (!myCts.IsCancellationRequested && ws.State == WebSocketState.Open)
                        {
                            msgStream.SetLength(0);
                            WebSocketReceiveResult result;
                            do
                            {
                                result = await ws.ReceiveAsync(buf, myCts.Token);
                                if (result.MessageType == WebSocketMessageType.Close) return;
                                if (result.Count > 0) msgStream.Write(buf, 0, result.Count);
                            } while (!result.EndOfMessage && msgStream.Length < 256 * 1024);

                            var data = msgStream.ToArray();
                            if (result.MessageType == WebSocketMessageType.Text)
                            {
                                TerminalControlMessage? ctrl = null;
                                try { ctrl = JsonSerializer.Deserialize(data, ApiJsonContext.Default.TerminalControlMessage); } catch { }
                                if (ctrl?.Type == "resize")
                                {
                                    var nc = Math.Clamp(ctrl.Cols, 20, 400);
                                    var nr = Math.Clamp(ctrl.Rows, 5, 200);
                                    if (nc != Cols || nr != Rows)
                                    {
                                        Cols = nc;
                                        Rows = nr;
                                        _raw.Resize(Cols, Rows);
                                    }
                                }
                                else if (ctrl?.Type == "close")
                                {
                                    explicitClose = true;
                                    return;
                                }
                                else if (ctrl?.Type == "suspend")
                                {
                                    explicitClose = false;
                                    return;
                                }
                            }
                            else if (data.Length > 0)
                            {
                                lock (_stateLock) LastActiveAt = DateTimeOffset.UtcNow;
                                await WriteToShellAsync(data, myCts.Token);
                            }
                        }
                    }
                    catch (Exception ex) when (ex is OperationCanceledException or WebSocketException or ObjectDisposedException)
                    {
                    }
                    catch (Exception ex)
                    {
                        _logger.LogWarning(ex, "Terminal WS receiver failed for session {SessionId}", SessionId);
                    }
                    finally { try { myCts.Cancel(); } catch { } }
                }, myCts.Token);

                await Task.WhenAny(senderTask, receiverTask);
            }
            catch (Exception ex) when (ex is OperationCanceledException or WebSocketException) { }
            catch (Exception ex) { _logger.LogWarning(ex, "Terminal session WS ended with error for {SessionId}", SessionId); }
            finally
            {
                try { myCts.Cancel(); } catch { }
                lock (_stateLock)
                {
                    if (_attachGeneration == myGen)
                    {
                        _attachedWs = null;
                        _attachedCts = null;
                        _livePending.SetLength(0);
                    }
                }
                if (ws.State == WebSocketState.Open)
                {
                    var closeReason = explicitClose ? "Session closed" : (_attachGeneration != myGen ? "Reattached elsewhere" : "Detached");
                    try { await ws.CloseAsync(WebSocketCloseStatus.NormalClosure, closeReason, CancellationToken.None); } catch { }
                }
                myCts.Dispose();
                if (explicitClose || _sessionCts.IsCancellationRequested)
                    closeSession(SessionId);
            }
        }

        private async Task RunCoalescedSenderAsync(WebSocket ws, SemaphoreSlim wake, CancellationToken ct)
        {
            while (!ct.IsCancellationRequested && ws.State == WebSocketState.Open)
            {
                await wake.WaitAsync(ct);

                while (!ct.IsCancellationRequested && ws.State == WebSocketState.Open)
                {
                    byte[] chunk;
                    int remaining;
                    lock (_stateLock)
                    {
                        var len = (int)_livePending.Length;
                        if (len == 0) break;
                        var buf = _livePending.GetBuffer();
                        var take = Math.Min(len, CoalesceMaxChunk);
                        chunk = buf.AsSpan(0, take).ToArray();
                        remaining = len - take;
                        if (remaining > 0)
                        {
                            Buffer.BlockCopy(buf, take, buf, 0, remaining);
                            _livePending.SetLength(remaining);
                        }
                        else
                        {
                            _livePending.SetLength(0);
                        }
                    }

                    await ws.SendAsync(chunk, WebSocketMessageType.Binary, true, ct);
                    if (remaining == 0) break;
                    if (remaining < 4096)
                        await Task.Delay(6, ct);
                }
            }
        }

        private async Task WriteToShellAsync(byte[] data, CancellationToken ct)
        {
            await _writeLock.WaitAsync(ct);
            try
            {
                await Task.Run(() =>
                {
                    if (_disposedFlag || _sessionCts.IsCancellationRequested) return;
                    _raw.Stream.Write(data, 0, data.Length);
                    _raw.Stream.Flush();
                }, ct);
            }
            finally
            {
                _writeLock.Release();
            }
        }

        public void Dispose()
        {
            lock (_stateLock)
            {
                if (_disposedFlag) return;
                _disposedFlag = true;
                _attachedWs = null;
            }
            try { _sessionCts.Cancel(); } catch { }
            try { _attachedCts?.Cancel(); } catch { }
            _sessionCts.Dispose();
            try { _raw.Dispose(); } catch { }
            _livePending.Dispose();
        }
    }
}
