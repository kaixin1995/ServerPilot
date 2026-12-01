using System.Text.RegularExpressions;

namespace ServerPilot;

public sealed record CommandGuardMatch(string Level, string Rule, string Reason);

public sealed class CommandGuardException(string message, string level, string rule, string? summary = null, string? impact = null)
    : InvalidOperationException(message)
{
    public string Level { get; } = level;
    public string Rule { get; } = rule;
    public string? Summary { get; } = summary;
    public string? Impact { get; } = impact;
}

public static class CommandGuard
{
    private static readonly TimeSpan RxTimeout = TimeSpan.FromMilliseconds(150);
    private static readonly RegexOptions RxOpts = RegexOptions.CultureInvariant | RegexOptions.IgnoreCase;

    private static readonly HashSet<string> ProtectedSystemRoots = new(StringComparer.Ordinal)
    {
        "/", "/etc", "/usr", "/var", "/boot", "/lib", "/lib64", "/lib32",
        "/bin", "/sbin", "/root", "/home", "/proc", "/sys", "/dev",
        "/opt", "/srv", "/mnt", "/media", "/run",
        "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/local", "/var/lib"
    };

    private static readonly (string Rule, string Reason, Regex Pattern)[] L1Patterns =
    [
        ("Fork 炸弹", "检测到疑似 Fork 炸弹模式，可能导致服务器进程耗尽瘫痪。",
            new(@":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;?\s*:|\bfork\s+while\s+fork\b", RxOpts, RxTimeout)),

        ("磁盘格式化命令", "检测到 mkfs / wipefs / blkdiscard 等磁盘擦除或格式化命令。",
            new(@"(?:^|[;&|\s\(\)'""`])(?:command\s+|sudo\s+|env\s+)?(?:\\|/(?:usr/)?s?bin/)?(?:mkfs(?:\.[a-z0-9_+]+)?|mke2fs|blkdiscard)\b|(?:^|[;&|\s\(\)'""`])(?:command\s+|sudo\s+|env\s+)?(?:\\|/(?:usr/)?s?bin/)?wipefs\b(?![^;&|\n]*(?:\s-[a-zA-Z]*n|\s--no-act\b))[^;&|\n]*(?:\s-[a-zA-Z]*[aof][a-zA-Z]*\b|\s--(?:all|offset|force)\b)", RxOpts, RxTimeout)),

        ("磁盘分区写入命令", "检测到可能修改磁盘分区的命令（只读查看模式除外）。",
            new(@"(?:^|[;&|\s\(\)'""`])(?:command\s+|sudo\s+|env\s+)?(?:\\|/(?:usr/)?s?bin/)(?:sfdisk|cfdisk)\b|(?:^|[;&|\s\(\)'""`])(?:command\s+|sudo\s+|env\s+)?(?:\\|/(?:usr/)?s?bin/)?fdisk\b(?![^;&|\n]*(?:\s-l\b|\s--list\b))|(?:^|[;&|\s\(\)'""`])(?:command\s+|sudo\s+|env\s+)?(?:\\|/(?:usr/)?s?bin/)?parted\b(?![^;&|\n]*(?:\s-l\b|\s--list\b|\sprint\b))", RxOpts, RxTimeout)),

        ("dd 直写块设备", "检测到 dd 直接写入 /dev/* 块设备，可能造成整盘数据毁灭。",
            new(@"\bdd\b[^;&|\n]*\bof\s*=\s*[""']?/dev/(?:sd|vd|xvd|hd|nvme|mmcblk|loop|dm-|md|nbd|mapper/)", RxOpts, RxTimeout)),

        ("重定向覆盖块设备", "检测到直接通过重定向覆写 /dev/* 块设备。",
            new(@"(?:^|[^0-9&])>{1,2}\s*[""']?/dev/(?:sd|vd|xvd|hd|nvme|mmcblk|loop|dm-|md|nbd|mapper/)[a-z0-9_\-/]*", RxOpts, RxTimeout)),

        ("shred 粉碎块设备", "检测到 shred 直接对块设备执行覆盖擦除。",
            new(@"\bshred\b[^;&|\n]*/dev/(?:sd|vd|xvd|hd|nvme|mmcblk|loop|dm-|md|nbd|mapper/)", RxOpts, RxTimeout)),

        ("根目录递归改权", "检测到对根目录 / 执行递归权限或属主修改。",
            new(@"(?:^|[;&|\s\(\)'""`])(?:sudo\s+)?(?:chmod|chown)\b[^;&|\n]*\s-(?:[a-zA-Z]*R[a-zA-Z]*|-recursive)\b[^;&|\n]*\s/(?:\*)?(?:\s|$|[;&|\)'""`])", RegexOptions.CultureInvariant, RxTimeout)),
    ];

    private static readonly (string Rule, string Reason, Regex Pattern)[] L2Patterns =
    [
        ("find 批量删除", "检测到非 /tmp 路径下的 find -delete 或 -exec rm 批量删除操作。",
            new(@"\bfind\b(?!(?:\s+(?:-[HLPO]\s+)?(?:""|')?/(?:var/)?tmp/(?!.*\.\.)[a-z0-9_./*\-]+)(?:\s+[""']?/(?:var/)?tmp/(?!.*\.\.)[a-z0-9_./*\-]+)*\s+-)\s*[^;&|\n]*(?:\s-delete\b|\s-exec\s+(?:rm|rmdir|shred)\b)", RxOpts, RxTimeout)),

        ("系统关机与重启", "检测到可能导致实例离线或中断服务的关机/重启指令。",
            new(@"(?:^|[;&|\s\(\)'""`])(?:command\s+|sudo\s+)?(?:reboot|shutdown|poweroff|halt|telinit)\b|(?:^|[;&|\s\(\)'""`])(?:sudo\s+)?init\s+[016]\b|(?:^|[;&|\s\(\)'""`])(?:sudo\s+)?systemctl\s+(?:reboot|poweroff|halt|isolate\s+rescue)\b", RxOpts, RxTimeout)),

        ("高危网络与 SSH 断连操作", "检测到清空防火墙规则、设默认策略为 DROP 或停止 SSH/网络服务，可能导致失联。",
            new(@"(?:^|[;&|\s\(\)'""`])(?:sudo\s+)?(?:(?:iptables|ip6tables)\s+(?:-[FXZ]\b|--flush\b|--delete-chain\b|-P\s+\S+\s+DROP\b)|ufw\s+(?:disable|reset)\b|nft\s+flush\s+ruleset\b|systemctl\s+(?:stop|disable|mask)\s+(?:sshd?|network(?:ing|Manager)?|firewalld|ufw)(?:\.service)?\b)", RxOpts, RxTimeout)),

        ("关键进程强杀操作", "检测到强杀 PID 1 或 sshd/systemd 等关键系统进程，可能导致服务中断或失联。",
            new(@"(?:^|[;&|\s\(\)'""`])(?:sudo\s+)?(?:kill\s+-9\s+1(?:\s|$|[;&|])|(?:pkill|killall)\b[^;&|\n]*\bsshd?\b)", RxOpts, RxTimeout)),

        ("批量删除或清理容器与卷", "检测到高危批量删除容器/镜像/数据卷命令，可能丢失持久化数据。",
            new(@"\b(?:docker|podman)\s+(?:system\s+prune\b[^;&|\n]*(?:-a\b|--all\b|--volumes\b)|volume\s+prune\b|(?:rm|rmi)\b[^;&|\n]*-f[^;&|\n]*\$\()", RxOpts, RxTimeout)),

        ("文件粉碎命令", "检测到不可逆的 shred 文件覆写命令。",
            new(@"(?:^|[;&|\s\(\)'""`])(?:sudo\s+)?shred\b", RxOpts, RxTimeout)),
    ];

    public static void ValidateCustomRules(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return;
        if (raw.Length > 8192)
            throw new ArgumentException("自定义敏感命令规则总长度不能超过 8192 字符。");
        var rules = ParseCustomRules(raw, validateRegex: true);
        if (rules.Count > 100)
            throw new ArgumentException("自定义敏感命令规则最多支持 100 条。");
    }

    public static CommandGuardMatch? Evaluate(string command, bool enabled, string? customRules)
    {
        if (!enabled || string.IsNullOrWhiteSpace(command)) return null;
        var normalized = Regex.Replace(command, @"\\\r?\n", " ", RegexOptions.CultureInvariant, RxTimeout);

        // Evaluate all rules across L1 first so catastrophic matches always take priority over L2.
        CommandGuardMatch? bestL2 = null;

        var rmMatch = AnalyzeRmCommands(normalized);
        if (rmMatch is { Level: "L1" }) return rmMatch;
        if (rmMatch is not null) bestL2 ??= rmMatch;

        foreach (var (rule, reason, pattern) in L1Patterns)
        {
            if (IsMatch(pattern, normalized))
                return new("L1", rule, reason);
        }

        // Check custom L1 rules before built-in L2 rules.
        var parsedCustom = ParseCustomRules(customRules, validateRegex: false);
        foreach (var custom in parsedCustom)
        {
            if (custom.Level != "L1") continue;
            if (MatchesCustom(custom, normalized))
                return new("L1", custom.DisplayName, "命中管理员配置的 L1 强制拦截规则。");
        }

        if (bestL2 is not null) return bestL2;

        foreach (var (rule, reason, pattern) in L2Patterns)
        {
            if (IsMatch(pattern, normalized))
                return new("L2", rule, reason);
        }

        foreach (var custom in parsedCustom)
        {
            if (custom.Level != "L2") continue;
            if (MatchesCustom(custom, normalized))
                return new("L2", custom.DisplayName, "命中管理员配置的自定义高危命令规则。");
        }

        return null;
    }

    private static bool IsMatch(Regex rx, string input)
    {
        try { return rx.IsMatch(input); }
        catch (RegexMatchTimeoutException) { return false; }
    }

    private sealed record CustomRule(string Level, string DisplayName, string? Literal, Regex? Regex);

    private static List<CustomRule> ParseCustomRules(string? raw, bool validateRegex)
    {
        var list = new List<CustomRule>();
        if (string.IsNullOrWhiteSpace(raw)) return list;

        var lines = raw.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');
        for (var i = 0; i < lines.Length; i++)
        {
            var trimmed = lines[i].Trim();
            if (string.IsNullOrEmpty(trimmed) || trimmed.StartsWith('#')) continue;

            var level = "L2";
            var expr = trimmed;
            if (trimmed.StartsWith("L1:", StringComparison.OrdinalIgnoreCase))
            {
                level = "L1";
                expr = trimmed[3..].Trim();
            }
            else if (trimmed.StartsWith("L2:", StringComparison.OrdinalIgnoreCase))
            {
                level = "L2";
                expr = trimmed[3..].Trim();
            }
            if (string.IsNullOrEmpty(expr)) continue;

            if (expr.Length >= 2 && expr.StartsWith('/'))
            {
                var lastSlash = expr.LastIndexOf('/');
                if (lastSlash > 0)
                {
                    var body = expr[1..lastSlash];
                    var flags = expr[(lastSlash + 1)..];
                    var opts = RegexOptions.CultureInvariant;
                    if (flags.Length == 0 || flags.Contains('i', StringComparison.OrdinalIgnoreCase))
                        opts |= RegexOptions.IgnoreCase;
                    try
                    {
                        var rx = new Regex(body, opts, RxTimeout);
                        list.Add(new(level, $"自定义正则({expr})", null, rx));
                        continue;
                    }
                    catch (ArgumentException ex)
                    {
                        if (validateRegex)
                            throw new ArgumentException($"自定义拦截规则第 {i + 1} 行正则表达式无效：{ex.Message}");
                        continue;
                    }
                }
            }

            list.Add(new(level, $"自定义关键词({expr})", expr, null));
        }
        return list;
    }

    private static bool MatchesCustom(CustomRule rule, string input)
    {
        if (rule.Regex is not null) return IsMatch(rule.Regex, input);
        return rule.Literal is not null && input.Contains(rule.Literal, StringComparison.OrdinalIgnoreCase);
    }

    private static CommandGuardMatch? AnalyzeRmCommands(string normalized)
    {
        CommandGuardMatch? bestL2 = null;
        foreach (var segment in ExtractCommandSegments(normalized))
        {
            var match = AnalyzeSingleRmSegment(segment);
            if (match is { Level: "L1" }) return match;
            if (match is not null) bestL2 ??= match;
        }
        return bestL2;
    }

    private static IEnumerable<string> ExtractCommandSegments(string input)
    {
        var stack = new Stack<string>();
        var visited = new HashSet<string>(StringComparer.Ordinal);
        stack.Push(input);

        while (stack.Count > 0)
        {
            var cur = stack.Pop();
            if (!visited.Add(cur)) continue;

            foreach (var rawSeg in Regex.Split(cur, @"(?:&&|\|\||[;\r\n|&()])", RegexOptions.CultureInvariant, RxTimeout))
            {
                var seg = rawSeg.Trim();
                if (string.IsNullOrEmpty(seg)) continue;
                yield return seg;

                // Unwrap nested quoted shell commands such as: sh -c "rm -rf /"
                foreach (Match m in Regex.Matches(seg, @"""([^""]+)""|'([^']+)'|`([^`]+)`", RegexOptions.CultureInvariant, RxTimeout))
                {
                    var inner = m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Success ? m.Groups[2].Value : m.Groups[3].Value;
                    if (!string.IsNullOrWhiteSpace(inner) && inner.Contains("rm", StringComparison.OrdinalIgnoreCase))
                        stack.Push(inner);
                }
            }
        }
    }

    private static CommandGuardMatch? AnalyzeSingleRmSegment(string segment)
    {
        var tokens = TokenizeShellSegment(segment);
        if (tokens.Count == 0) return null;

        // Skip common command prefixes like sudo, env, command, nice, xargs, etc.
        var idx = 0;
        var viaXargs = false;
        while (idx < tokens.Count)
        {
            var cmdToken = UnquoteToken(tokens[idx]);
            if (cmdToken is "sudo" or "env" or "command" or "nice" or "ionice" or "nohup" or "timeout" or "xargs")
            {
                if (cmdToken == "xargs") viaXargs = true;
                idx++;
                // Skip wrapper flags and common parameterized wrapper options
                while (idx < tokens.Count && (tokens[idx].StartsWith('-') || int.TryParse(tokens[idx], out _)))
                {
                    var opt = tokens[idx];
                    idx++;
                    if (opt is "-u" or "-g" or "-s" or "-n" or "-P" or "-I" or "-d" or "-L" && idx < tokens.Count) idx++;
                }
                continue;
            }
            if (cmdToken.Contains('=') && !cmdToken.StartsWith('/') && !cmdToken.StartsWith('-'))
            {
                idx++;
                continue;
            }
            break;
        }

        if (idx >= tokens.Count) return null;
        var exe = UnquoteToken(tokens[idx]);
        if (!IsRmExecutable(exe)) return null;

        bool hasRecursive = false, hasForce = false, hasNoPreserveRoot = false, endOfOptions = false;
        var targets = new List<string>();
        for (var i = idx + 1; i < tokens.Count; i++)
        {
            var tok = tokens[i];
            var unquoted = UnquoteToken(tok);
            if (!endOfOptions && unquoted == "--")
            {
                endOfOptions = true;
                continue;
            }
            if (!endOfOptions && unquoted.StartsWith("--", StringComparison.Ordinal))
            {
                if (unquoted.Equals("--recursive", StringComparison.OrdinalIgnoreCase)) hasRecursive = true;
                else if (unquoted.Equals("--force", StringComparison.OrdinalIgnoreCase)) hasForce = true;
                else if (unquoted.Equals("--no-preserve-root", StringComparison.OrdinalIgnoreCase)) hasNoPreserveRoot = true;
                continue;
            }
            if (!endOfOptions && unquoted.Length > 1 && unquoted[0] == '-')
            {
                for (var c = 1; c < unquoted.Length; c++)
                {
                    if (unquoted[c] is 'r' or 'R') hasRecursive = true;
                    else if (unquoted[c] == 'f') hasForce = true;
                }
                continue;
            }
            if (!string.IsNullOrEmpty(unquoted)) targets.Add(unquoted);
        }

        if (hasNoPreserveRoot)
            return new("L1", "根目录强制删除选项", "检测到 rm --no-preserve-root 参数。");

        if (!hasRecursive && !hasForce) return null;
        if (viaXargs && targets.Count == 0)
            return new("L2", "管道批量删除命令", "检测到通过 xargs 批量调用 rm -r/-f，可能触发范围外文件删除。");
        if (targets.Count == 0) return null;

        CommandGuardMatch? bestL2 = null;
        foreach (var rawTarget in targets)
        {
            var resolved = NormalizePosixPath(rawTarget);
            var baseTarget = StripGlobSuffix(resolved);

            if (IsCatastrophicTarget(rawTarget, resolved, baseTarget))
                return new("L1", "根目录或系统关键目录删除", $"禁止递归或强制删除关键系统路径：{rawTarget}");

            if (IsSafeTempPath(rawTarget, resolved))
                continue;

            if (rawTarget.Contains('$'))
                bestL2 ??= new("L2", "高危变量路径删除", $"删除路径「{rawTarget}」包含 Shell 变量，若变量为空或异常可能扩大删除范围。");
            else if (hasRecursive)
                bestL2 ??= new("L2", "非临时目录递归删除", $"正在对非 /tmp 路径「{rawTarget}」执行递归删除操作。");
            else if (IsHighRiskForceTarget(rawTarget, baseTarget))
                bestL2 ??= new("L2", "高危强制删除操作", $"正在对「{rawTarget}」执行强制删除操作。");
        }

        return bestL2;
    }

    private static bool IsRmExecutable(string token)
    {
        if (string.IsNullOrEmpty(token)) return false;
        var clean = token.StartsWith('\\') ? token[1..] : token;
        return clean.Equals("rm", StringComparison.Ordinal)
            || clean.Equals("/bin/rm", StringComparison.Ordinal)
            || clean.Equals("/usr/bin/rm", StringComparison.Ordinal);
    }

    private static bool IsCatastrophicTarget(string raw, string resolved, string baseTarget)
    {
        if (raw is "/" or "/*" or "/.") return true;
        if (raw is "~" or "~/" or "~/*" or "$HOME" or "${HOME}" or "$HOME/*" or "${HOME}/*") return true;
        if (ProtectedSystemRoots.Contains(baseTarget)) return true;
        if (resolved == "/" || resolved == "/*") return true;
        return false;
    }

    private static bool IsSafeTempPath(string raw, string resolved)
    {
        if (raw.Contains('$') || raw.Contains('`')) return false;
        if (!raw.StartsWith("/tmp/", StringComparison.Ordinal) && !raw.StartsWith("/var/tmp/", StringComparison.Ordinal))
            return false;
        if (resolved.StartsWith("/tmp/", StringComparison.Ordinal))
            return resolved.Length > "/tmp/".Length;
        if (resolved.StartsWith("/var/tmp/", StringComparison.Ordinal))
            return resolved.Length > "/var/tmp/".Length;
        return false;
    }

    private static bool IsHighRiskForceTarget(string raw, string baseTarget)
    {
        if (raw.Contains('*') || raw.Contains('?') || raw.Contains('{')) return true;
        return baseTarget.StartsWith("/etc", StringComparison.Ordinal)
            || baseTarget.StartsWith("/boot", StringComparison.Ordinal)
            || baseTarget.StartsWith("/usr", StringComparison.Ordinal)
            || baseTarget.StartsWith("/bin", StringComparison.Ordinal)
            || baseTarget.StartsWith("/sbin", StringComparison.Ordinal)
            || baseTarget.StartsWith("/lib", StringComparison.Ordinal);
    }

    private static string NormalizePosixPath(string raw)
    {
        var collapsed = Regex.Replace(raw.Trim(), @"/+", "/", RegexOptions.CultureInvariant, RxTimeout);
        if (!collapsed.StartsWith('/')) return collapsed;

        var stack = new List<string>();
        foreach (var part in collapsed.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (part == ".") continue;
            if (part == "..")
            {
                if (stack.Count > 0) stack.RemoveAt(stack.Count - 1);
                continue;
            }
            stack.Add(part);
        }
        return stack.Count == 0 ? "/" : "/" + string.Join('/', stack);
    }

    private static string StripGlobSuffix(string normalized)
    {
        var s = normalized.TrimEnd('/');
        if (s.EndsWith("/*", StringComparison.Ordinal)) s = s[..^2];
        if (s.EndsWith("/.", StringComparison.Ordinal)) s = s[..^2];
        return string.IsNullOrEmpty(s) ? "/" : s;
    }

    private static List<string> TokenizeShellSegment(string seg)
    {
        var tokens = new List<string>();
        var sb = new System.Text.StringBuilder();
        char quote = '\0';

        for (var i = 0; i < seg.Length; i++)
        {
            var ch = seg[i];
            if (quote != '\0')
            {
                if (ch == '\\' && quote == '"' && i + 1 < seg.Length)
                {
                    sb.Append(seg[++i]);
                    continue;
                }
                if (ch == quote)
                {
                    quote = '\0';
                    continue;
                }
                sb.Append(ch);
            }
            else
            {
                if (ch is '"' or '\'')
                {
                    quote = ch;
                }
                else if (char.IsWhiteSpace(ch))
                {
                    if (sb.Length > 0) { tokens.Add(sb.ToString()); sb.Clear(); }
                }
                else
                {
                    sb.Append(ch);
                }
            }
        }
        if (sb.Length > 0) tokens.Add(sb.ToString());
        return tokens;
    }

    private static string UnquoteToken(string s)
    {
        if (s.Length >= 2 && ((s[0] == '"' && s[^1] == '"') || (s[0] == '\'' && s[^1] == '\'')))
            return s[1..^1];
        return s;
    }
}
