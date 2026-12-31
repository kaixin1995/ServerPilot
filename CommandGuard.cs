using System.Globalization;
using System.Text;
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
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private static readonly HashSet<string> ProtectedSystemRoots = new(StringComparer.Ordinal)
    {
        "/", "/etc", "/usr", "/var", "/boot", "/lib", "/lib64", "/lib32",
        "/bin", "/sbin", "/root", "/home", "/proc", "/sys", "/dev",
        "/opt", "/srv", "/mnt", "/media", "/run",
        "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/local", "/var/lib"
    };

    private static readonly HashSet<string> ShellKeywords = new(StringComparer.OrdinalIgnoreCase)
    {
        "if", "then", "elif", "else", "do", "time", "!", "{", "case", "until", "while", "select", "coproc"
    };

    private static readonly HashSet<string> WrapperExecutables = new(StringComparer.OrdinalIgnoreCase)
    {
        "sudo", "env", "command", "builtin", "nice", "ionice", "nohup", "timeout", "xargs", "stdbuf", "setsid", "strace"
    };

    private static readonly HashSet<string> ShellOrRunnerExecutables = new(StringComparer.OrdinalIgnoreCase)
    {
        "sh", "bash", "dash", "zsh", "ash", "ksh", "csh", "tcsh",
        "eval", "exec", "source", ".", "su", "ssh", "autossh",
        "chroot", "nsenter", "systemd-run", "screen", "tmux", "watch",
        "docker", "podman", "kubectl", "crictl",
        "perl", "ruby", "node", "nodejs", "php", "lua", "tclsh",
        "awk", "gawk", "mawk", "xargs"
    };

    private static readonly HashSet<string> PipeConsumerExecutables = new(StringComparer.OrdinalIgnoreCase)
    {
        "sh", "bash", "dash", "zsh", "ash", "ksh", "csh", "tcsh",
        "eval", "source", ".", "xargs", "perl", "ruby", "node", "nodejs", "php", "lua"
    };

    private static readonly HashSet<string> MutatingOrExecExecutables = new(StringComparer.OrdinalIgnoreCase)
    {
        "tee", "cp", "mv", "rm", "unlink", "shred", "truncate", "dd", "install", "ln",
        "touch", "mkdir", "rmdir", "chmod", "chown", "chgrp", "chattr", "setfacl", "patch",
        "ed", "vi", "vim", "nvim", "nano", "sponge", "rsync", "scp",
        "curl", "wget", "tar", "zip", "unzip", "gzip", "gunzip", "sudoedit",
        "perl", "ruby", "node", "nodejs", "php", "lua", "tclsh",
        "bash", "sh", "dash", "zsh", "ash", "ksh", "csh", "tcsh",
        "eval", "exec", "source", ".", "xargs", "base64", "su",
        "mkfs", "mke2fs", "blkdiscard", "wipefs", "fdisk", "sfdisk", "cfdisk", "parted",
        "useradd", "adduser", "usermod", "chpasswd", "visudo"
    };

    private static readonly HashSet<string> ReadOnlyInspectionExecutables = new(StringComparer.OrdinalIgnoreCase)
    {
        "[", "test", "stat", "sha256sum", "sha512sum", "sha1sum", "md5sum", "cksum", "b2sum",
        "ls", "ll", "dir", "wc", "cat", "head", "tail", "less", "more",
        "grep", "egrep", "fgrep", "rg", "awk", "gawk", "mawk", "sed",
        "cut", "sort", "uniq", "nl", "file", "readlink", "realpath", "lsattr", "getfacl",
        "sshd", "diff", "cmp", "find", "journalctl", "ss", "netstat", "ps",
        "last", "lastb", "getent", "passwd", "crontab", "date", "hostname", "uptime"
    };

    private static readonly Regex ForkBombPattern = new(
        @":\(\)\s*\{\s*:\s*\|\s*:\s*\}\s*;?\s*:|:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;?\s*:|\bfork\s+while\s+fork\b",
        RxOpts, RxTimeout);
    private static readonly Regex BlockDeviceDevPathPattern = new(
        @"^/dev/(?:sd|vd|xvd|hd|nvme|mmcblk|loop|dm-|md|nbd|mapper/)",
        RxOpts, RxTimeout);
    private static readonly Regex BlockDeviceRedirectPattern = new(
        @"(?:^|[^0-9&])>{1,2}\s*[""']?/dev/(?:sd|vd|xvd|hd|nvme|mmcblk|loop|dm-|md|nbd|mapper/)[a-z0-9_\-/]*",
        RxOpts, RxTimeout);
    private static readonly Regex SshKeyMaterialPattern = new(
        @"\b(?:ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+[A-Za-z0-9+/]{24,}|-----\s*BEGIN\s+(?:(?:OPENSSH|RSA|EC|DSA|ENCRYPTED)\s+)?PRIVATE\s+KEY\s*-----",
        RxOpts, RxTimeout);
    private static readonly Regex PrivateKeyPathPattern = new(
        @"/etc/ssh/ssh_host_[a-z0-9_]+_key(?!\.pub\b)\b|(?:^|[\s'""=/])id_(?:rsa|ed25519|ecdsa|dsa)(?!\.pub\b)(?:\s|$|[;&|'""/)])",
        RxOpts, RxTimeout);
    private static readonly Regex ShadowPathPattern = new(
        @"(?:^|[/=])/etc/(?:g?shadow-?)(?:\b|$)",
        RxOpts, RxTimeout);
    private static readonly Regex ShadowMentionPattern = new(
        @"/etc/(?:shadow|gshadow)\b",
        RxOpts, RxTimeout);
    private static readonly Regex SensitiveSystemAuthPathPattern = new(
        @"/etc/(?:passwd|sudoers(?:\.d)?|pam\.d(?:/|\b))",
        RxOpts, RxTimeout);
    private static readonly Regex DevTcpUdpPattern = new(
        @"/dev/(?:tcp|udp)/",
        RxOpts, RxTimeout);
    private static readonly Regex SshKeyContextPattern = new(
        @"\.ssh|authorized_keys|id_rsa|id_ed25519|id_ecdsa|ssh_host_",
        RxOpts, RxTimeout);

    private static readonly (string Rule, string Reason, Regex Pattern) AuthorizedKeysRule = (
        "禁止篡改 SSH 授权公钥 (authorized_keys)",
        "禁止写入或修改 authorized_keys / authorized_principals，防止植入公钥绕过面板直连（纯只读巡检除外）。",
        new(@"\bauthorized_keys2?\b|\bauthorized_principals\b", RxOpts, RxTimeout));

    private static readonly (string Rule, string Reason, Regex Pattern) DotSshDirRule = (
        "禁止访问或修改 .ssh 目录及 SSH 私钥文件",
        "禁止读取、浏览或修改 .ssh 目录与非 authorized_keys 敏感文件，防止凭据泄露或绕过直连。",
        new(@"(?:^|[\s'""=:,/(])(?:~[a-z0-9._-]*|\$HOME|\$\{HOME\}|\.|/(?:root|home/[^/\s'""]+|var/[^/\s'""]+))?/\.ssh(?:/|\b|$)|(?:^|[\s'""=:/])\.ssh(?:/|\s|$|[;&|'""])", RxOpts, RxTimeout));

    private static readonly (string Rule, string Reason, Regex Pattern) AuthorizedKeysConfigRule = (
        "禁止篡改 SSH 公钥路径配置",
        "禁止修改 AuthorizedKeysFile / AuthorizedKeysCommand，防止劫持 SSH 认证绕过面板（纯只读查看除外）。",
        new(@"\b(?:AuthorizedKeysFile|AuthorizedKeysCommand|AuthorizedKeysCommandUser)\b", RxOpts, RxTimeout));

    private static readonly (string Rule, string Reason, Regex Pattern) SshdConfigRule = (
        "禁止修改 SSH 服务配置 (sshd_config)",
        "禁止通过命令修改 /etc/ssh/sshd_config 或 sshd_config.d，防止开启后门或绕过面板认证（纯只读查看除外）。",
        new(@"sshd_config", RxOpts, RxTimeout));

    private static readonly Regex DotSshTokenPattern = new(@"\.ssh(?:/[^\s'""`;|&<>()]*)?", RxOpts, RxTimeout);
    private static readonly Regex PureDotSshAuthKeyTokenPattern = new(@"^\.ssh/(?:authorized_keys2?|authorized_principals)$", RxOpts, RxTimeout);
    private static readonly Regex HarmlessNullRedirectPattern = new(@"(?<![0-9&])(?:1|2|&)?\s*>\s*/dev/null(?=\s|$|[;&|\)])", RxOpts, RxTimeout);
    private static readonly Regex HarmlessStderrToStdoutPattern = new(@"\b2\s*>&\s*1(?=\s|$|[;&|\)])", RxOpts, RxTimeout);

    private static readonly Regex SshBypassContentPattern = new(
        @"\bauthorized_keys2?\b|\bauthorized_principals\b|\b(?:ssh-keygen|ssh-copy-id|dropbearkey|puttygen)\b|\b(?:AuthorizedKeysFile|AuthorizedKeysCommand|AuthorizedKeysCommandUser)\b|/etc/ssh/sshd_config|\b(?:ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+[A-Za-z0-9+/]{24,}|-----\s*BEGIN\s+(?:(?:OPENSSH|RSA|EC|DSA|ENCRYPTED)\s+)?PRIVATE\s+KEY\s*-----|/dev/(?:tcp|udp)/|\b(?:auto)?ssh\b[^\n]*(?:\s-[a-zA-Z]*[RLDW]\b|\bRemoteForward\b|\bLocalForward\b|\bDynamicForward\b)",
        RxOpts, RxTimeout);
    private static readonly Regex PrivateKeyBlockPattern = new(
        @"-----\s*BEGIN\s+(?:(?:OPENSSH|RSA|EC|DSA|ENCRYPTED)\s+)?PRIVATE\s+KEY\s*-----[\s\S]*?(?:-----\s*END\s+(?:(?:OPENSSH|RSA|EC|DSA|ENCRYPTED)\s+)?PRIVATE\s+KEY\s*-----|$)",
        RxOpts, RxTimeout);
    private static readonly Regex HexEscapePattern = new(@"\\x([0-9a-fA-F]{2})", RegexOptions.CultureInvariant, RxTimeout);
    private static readonly Regex OctEscapePattern = new(@"\\([0-3][0-7]{2})", RegexOptions.CultureInvariant, RxTimeout);
    private static readonly Regex BackslashCharPattern = new(@"\\([A-Za-z0-9_.\-/])", RegexOptions.CultureInvariant, RxTimeout);
    private static readonly Regex Base64TokenPattern = new(@"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])", RegexOptions.CultureInvariant, RxTimeout);

    private sealed record ParsedToken(string Text, bool WasQuoted, bool WasSingleQuoted);

    private sealed record ParsedCommandSegment(
        string Exe,
        string RawExe,
        List<ParsedToken> Args,
        string RawSegment,
        bool ViaXargs);

    private sealed record InspectionVariants(string Normalized, string? Unescaped, string? Collapsed, List<string> DecodedBase64)
    {
        public IEnumerable<string> AllVariants()
        {
            yield return Normalized;
            if (Unescaped is not null) yield return Unescaped;
            if (Collapsed is not null) yield return Collapsed;
            foreach (var b in DecodedBase64) yield return b;
        }
    }

    public static CommandGuardMatch? EvaluateSshBypass(string? command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        var v = BuildInspectionVariants(command);

        // Literal public/private key material must never appear anywhere in any variant.
        foreach (var variant in v.AllVariants())
        {
            if (IsMatch(SshKeyMaterialPattern, variant))
                return new("L1", "禁止注入 SSH 公钥或操作私钥材料", "检测到 SSH 公钥或私钥内容，禁止在命令中注入公钥或导出/写入私钥。");
        }

        // Parse primary command + decoded Base64 payloads (TokenizeShellSegment natively collapses inline quotes/escapes like ssh-key""gen or s\sh-keygen without destroying quoted regex boundaries).
        var segmentsNormalized = ExtractParsedSegments(v.Normalized);
        var allSegmentLists = new List<(string Text, List<ParsedCommandSegment> Segments, bool FromBase64)>
        {
            (v.Normalized, segmentsNormalized, false)
        };
        if (v.Unescaped is not null)
            allSegmentLists.Add((v.Unescaped, ExtractParsedSegments(v.Unescaped), false));
        foreach (var decoded in v.DecodedBase64)
            allSegmentLists.Add((decoded, ExtractParsedSegments(decoded), true));

        foreach (var (text, segments, _) in allSegmentLists)
        {
            var alwaysBlocked = EvaluateAlwaysBlockedSshOnSegments(text, segments);
            if (alwaysBlocked is not null) return alwaysBlocked;
        }

        // Base64-encoded payloads mentioning SSH auth targets are never exempted.
        foreach (var decoded in v.DecodedBase64)
        {
            if (IsMatch(AuthorizedKeysRule.Pattern, decoded))
                return new("L1", AuthorizedKeysRule.Rule, AuthorizedKeysRule.Reason);
            if (IsMatch(DotSshDirRule.Pattern, decoded))
                return new("L1", DotSshDirRule.Rule, DotSshDirRule.Reason);
            if (IsMatch(AuthorizedKeysConfigRule.Pattern, decoded))
                return new("L1", AuthorizedKeysConfigRule.Rule, AuthorizedKeysConfigRule.Reason);
            if (IsMatch(SshdConfigRule.Pattern, decoded))
                return new("L1", SshdConfigRule.Rule, SshdConfigRule.Reason);
        }

        var hitsAuthKeys = IsMatch(AuthorizedKeysRule.Pattern, v.Normalized)
            || (v.Collapsed is not null && IsMatch(AuthorizedKeysRule.Pattern, v.Collapsed));
        var hitsDotSsh = IsMatch(DotSshDirRule.Pattern, v.Normalized)
            || (v.Collapsed is not null && IsMatch(DotSshDirRule.Pattern, v.Collapsed));
        var hitsAuthConfig = IsMatch(AuthorizedKeysConfigRule.Pattern, v.Normalized)
            || (v.Collapsed is not null && IsMatch(AuthorizedKeysConfigRule.Pattern, v.Collapsed));
        var hitsSshdConfig = IsMatch(SshdConfigRule.Pattern, v.Normalized)
            || (v.Collapsed is not null && IsMatch(SshdConfigRule.Pattern, v.Collapsed));

        if (hitsAuthKeys || hitsDotSsh || hitsAuthConfig || hitsSshdConfig)
        {
            if (IsPureReadOnlySshInspection(v.Normalized, v.Collapsed, segmentsNormalized, hitsDotSsh))
                return null;

            if (hitsAuthKeys) return new("L1", AuthorizedKeysRule.Rule, AuthorizedKeysRule.Reason);
            if (hitsDotSsh) return new("L1", DotSshDirRule.Rule, DotSshDirRule.Reason);
            if (hitsAuthConfig) return new("L1", AuthorizedKeysConfigRule.Rule, AuthorizedKeysConfigRule.Reason);
            return new("L1", SshdConfigRule.Rule, SshdConfigRule.Reason);
        }

        return null;
    }

    public static CommandGuardMatch? EvaluateSshBypassContent(string? content)
    {
        if (string.IsNullOrWhiteSpace(content)) return null;
        var v = BuildInspectionVariants(content);
        foreach (var variant in v.AllVariants())
        {
            if (IsMatch(SshBypassContentPattern, variant))
                return new("L1", "禁止写入 SSH 密钥或绕过脚本内容", "检测到写入内容包含 SSH 密钥、authorized_keys、sshd_config 或隧道指令，禁止 AI 通过写脚本绕过面板建立直连。");
        }
        return null;
    }

    public static bool IsProtectedSshOrAuthPath(string normalizedPath, bool isWrite, out string reason)
    {
        var p = normalizedPath.Replace('\\', '/').Trim();
        var segments = p.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var fileName = segments.Length > 0 ? segments[^1] : "";

        if (fileName.Equals("id_rsa", StringComparison.OrdinalIgnoreCase)
            || fileName.Equals("id_ed25519", StringComparison.OrdinalIgnoreCase)
            || fileName.Equals("id_ecdsa", StringComparison.OrdinalIgnoreCase)
            || fileName.Equals("id_dsa", StringComparison.OrdinalIgnoreCase)
            || (p.StartsWith("/etc/ssh/ssh_host_", StringComparison.OrdinalIgnoreCase) && !p.EndsWith(".pub", StringComparison.OrdinalIgnoreCase)))
        {
            reason = "禁止 MCP 读取或写入 SSH 私钥文件（id_rsa / id_ed25519 等）。";
            return true;
        }
        if (p.Equals("/etc/shadow", StringComparison.OrdinalIgnoreCase)
            || p.Equals("/etc/gshadow", StringComparison.OrdinalIgnoreCase)
            || p.Equals("/etc/shadow-", StringComparison.OrdinalIgnoreCase)
            || p.Equals("/etc/gshadow-", StringComparison.OrdinalIgnoreCase))
        {
            reason = "禁止 MCP 访问系统密码哈希文件（/etc/shadow）。";
            return true;
        }

        var isAuthKeysFile = fileName.Equals("authorized_keys", StringComparison.OrdinalIgnoreCase)
            || fileName.Equals("authorized_keys2", StringComparison.OrdinalIgnoreCase)
            || fileName.Equals("authorized_principals", StringComparison.OrdinalIgnoreCase)
            || p.StartsWith("/etc/ssh/authorized_keys", StringComparison.OrdinalIgnoreCase);

        if (!isWrite && isAuthKeysFile)
        {
            reason = "";
            return false;
        }

        if (isAuthKeysFile)
        {
            reason = "禁止 MCP 写入或修改 authorized_keys / authorized_principals 授权公钥文件。";
            return true;
        }
        if (segments.Any(s => s.Equals(".ssh", StringComparison.OrdinalIgnoreCase)))
        {
            reason = "禁止 MCP 访问或修改 .ssh 目录及其他密钥/配置文件。";
            return true;
        }
        if (isWrite)
        {
            if (p.Equals("/etc/ssh", StringComparison.OrdinalIgnoreCase)
                || p.StartsWith("/etc/ssh/", StringComparison.OrdinalIgnoreCase))
            {
                reason = "禁止 MCP 修改 /etc/ssh 目录下的 SSH 服务配置或密钥文件。";
                return true;
            }
            if (p.Equals("/etc/passwd", StringComparison.OrdinalIgnoreCase)
                || p.Equals("/etc/group", StringComparison.OrdinalIgnoreCase)
                || p.Equals("/etc/sudoers", StringComparison.OrdinalIgnoreCase)
                || p.StartsWith("/etc/sudoers.d/", StringComparison.OrdinalIgnoreCase)
                || p.StartsWith("/etc/pam.d/", StringComparison.OrdinalIgnoreCase))
            {
                reason = "禁止 MCP 修改系统账号、sudo 提权或 PAM 认证配置文件。";
                return true;
            }
        }
        reason = "";
        return false;
    }

    public static string RedactPrivateKeys(string text, out bool redacted)
    {
        if (string.IsNullOrEmpty(text) || !text.Contains("PRIVATE", StringComparison.OrdinalIgnoreCase))
        {
            redacted = false;
            return text;
        }
        var hit = false;
        var result = PrivateKeyBlockPattern.Replace(text, _ =>
        {
            hit = true;
            return "[ServerPilot 安全策略已拦截并脱敏：禁止向 AI 暴露私钥内容]";
        });
        redacted = hit;
        return result;
    }

    public static void ValidateCustomRules(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return;
        if (raw.Length > 8192)
            throw new ArgumentException("自定义敏感命令规则总长度不能超过 8192 字符。");
        var rules = ParseCustomRules(raw, validateRegex: true);
        if (rules.Count > 100)
            throw new ArgumentException("自定义敏感命令规则最多支持 100 条。");
    }

    public static CommandGuardMatch? Evaluate(string command, bool enabled, string? customRules, string osType = "linux")
    {
        if (!enabled || string.IsNullOrWhiteSpace(command)) return null;
        if (string.Equals(osType, "windows", StringComparison.OrdinalIgnoreCase))
            return EvaluateWindows(command, customRules);
        var v = BuildInspectionVariants(command);

        CommandGuardMatch? bestL2 = null;
        var parsedNormalized = ExtractParsedSegments(v.Normalized);
        var variantPairs = new List<(string Text, List<ParsedCommandSegment> Segments)>
        {
            (v.Normalized, parsedNormalized)
        };
        if (v.Unescaped is not null)
            variantPairs.Add((v.Unescaped, ExtractParsedSegments(v.Unescaped)));
        if (v.DecodedBase64.Count > 0 && ContainsBase64DecodePipeline(parsedNormalized))
        {
            foreach (var decoded in v.DecodedBase64)
                variantPairs.Add((decoded, ExtractParsedSegments(decoded)));
        }

        foreach (var (text, segments) in variantPairs)
        {
            var l1 = EvaluateL1OnSegments(text, segments);
            if (l1 is not null) return l1;

            var rmMatch = AnalyzeRmOnSegments(segments);
            if (rmMatch is { Level: "L1" }) return rmMatch;
            if (rmMatch is not null) bestL2 ??= rmMatch;
        }

        // Check custom L1 rules before built-in L2 rules.
        var parsedCustom = ParseCustomRules(customRules, validateRegex: false);
        foreach (var custom in parsedCustom)
        {
            if (custom.Level != "L1") continue;
            if (MatchesCustom(custom, v.Normalized))
                return new("L1", custom.DisplayName, "命中管理员配置的 L1 强制拦截规则。");
        }

        if (bestL2 is not null) return bestL2;

        foreach (var (_, segments) in variantPairs)
        {
            var l2 = EvaluateL2OnSegments(segments);
            if (l2 is not null) return l2;
        }

        var sshBypass = EvaluateSshBypass(command);
        if (sshBypass is not null)
            return sshBypass with { Level = "L2" };

        foreach (var custom in parsedCustom)
        {
            if (custom.Level != "L2") continue;
            if (MatchesCustom(custom, v.Normalized))
                return new("L2", custom.DisplayName, "命中管理员配置的自定义高危命令规则。");
        }

        return null;
    }

    private static CommandGuardMatch? EvaluateL1OnSegments(string normalizedText, List<ParsedCommandSegment> segments)
    {
        if (IsMatch(ForkBombPattern, normalizedText))
            return new("L1", "Fork 炸弹", "检测到疑似 Fork 炸弹模式，可能导致服务器进程耗尽瘫痪。");

        var unquotedRedirects = StripSingleQuotedContent(normalizedText);
        if (IsMatch(BlockDeviceRedirectPattern, unquotedRedirects))
            return new("L1", "重定向覆盖块设备", "检测到直接通过重定向覆写 /dev/* 块设备。");

        foreach (var seg in segments)
        {
            var exe = seg.Exe;
            if (exe is "mke2fs" or "blkdiscard" || exe == "mkfs" || exe.StartsWith("mkfs.", StringComparison.Ordinal))
                return new("L1", "磁盘格式化命令", "检测到 mkfs / wipefs / blkdiscard 等磁盘擦除或格式化命令。");

            if (exe == "wipefs")
            {
                var noAct = HasFlag(seg.Args, 'n', "--no-act");
                var mutates = HasAnyShortFlag(seg.Args, 'a', 'o', 'f')
                    || seg.Args.Any(a => a.Text.Equals("--all", StringComparison.OrdinalIgnoreCase)
                        || a.Text.StartsWith("--offset", StringComparison.OrdinalIgnoreCase)
                        || a.Text.Equals("--force", StringComparison.OrdinalIgnoreCase));
                if (!noAct && mutates)
                    return new("L1", "磁盘格式化命令", "检测到 mkfs / wipefs / blkdiscard 等磁盘擦除或格式化命令。");
            }

            if (exe == "cfdisk")
                return new("L1", "磁盘分区写入命令", "检测到可能修改磁盘分区的命令（只读查看模式除外）。");

            if (exe == "fdisk" && !IsFdiskReadOnly(seg.Args))
                return new("L1", "磁盘分区写入命令", "检测到可能修改磁盘分区的命令（只读查看模式除外）。");

            if (exe == "sfdisk" && !IsSfdiskReadOnly(seg.Args))
                return new("L1", "磁盘分区写入命令", "检测到可能修改磁盘分区的命令（只读查看模式除外）。");

            if (exe == "parted" && !IsPartedReadOnly(seg.Args))
                return new("L1", "磁盘分区写入命令", "检测到可能修改磁盘分区的命令（只读查看模式除外）。");

            if (exe == "dd" && seg.Args.Any(a =>
                a.Text.StartsWith("of=", StringComparison.OrdinalIgnoreCase) &&
                IsMatch(BlockDeviceDevPathPattern, a.Text[3..])))
            {
                return new("L1", "dd 直写块设备", "检测到 dd 直接写入 /dev/* 块设备，可能造成整盘数据毁灭。");
            }

            if (exe == "shred" && seg.Args.Any(a => IsMatch(BlockDeviceDevPathPattern, a.Text)))
                return new("L1", "shred 粉碎块设备", "检测到 shred 直接对块设备执行覆盖擦除。");

            if (exe is "chmod" or "chown" && HasFlag(seg.Args, 'R', "--recursive", caseSensitiveShort: true))
            {
                var nonFlags = NonFlagArgs(seg.Args);
                if (nonFlags.Any(t => t is "/" or "/*"))
                    return new("L1", "根目录递归改权", "检测到对根目录 / 执行递归权限或属主修改。");
            }
        }

        return null;
    }

    private static CommandGuardMatch? EvaluateL2OnSegments(List<ParsedCommandSegment> segments)
    {
        foreach (var seg in segments)
        {
            var exe = seg.Exe;
            if (exe == "find")
            {
                var hasMutate = seg.Args.Any(a => a.Text is "-delete" or "-exec" or "-execdir");
                if (hasMutate)
                {
                    var hasDeleteExec = seg.Args.Any(a => a.Text == "-delete") ||
                        HasArgSequence(seg.Args, a => a.Text is "-exec" or "-execdir", a => a.Text is "rm" or "rmdir" or "shred" or "/bin/rm" or "/usr/bin/rm");
                    if (hasDeleteExec)
                    {
                        var roots = ExtractFindRoots(seg.Args);
                        if (roots.Count == 0 || roots.Any(r => !IsSafeTempPath(r, NormalizePosixPath(r))))
                            return new("L2", "find 批量删除", "检测到非 /tmp 路径下的 find -delete 或 -exec rm 批量删除操作。");
                    }
                }
            }

            if (exe is "reboot" or "shutdown" or "poweroff" or "halt" or "telinit")
                return new("L2", "系统关机与重启", "检测到可能导致实例离线或中断服务的关机/重启指令。");
            if (exe == "init" && seg.Args.Any(a => a.Text is "0" or "1" or "6"))
                return new("L2", "系统关机与重启", "检测到可能导致实例离线或中断服务的关机/重启指令。");
            if (exe == "systemctl")
            {
                var nonFlags = NonFlagArgs(seg.Args);
                var sub = nonFlags.FirstOrDefault()?.ToLowerInvariant() ?? "";
                if (sub is "reboot" or "poweroff" or "halt" || (sub == "isolate" && nonFlags.Skip(1).Any(u => u.Contains("rescue", StringComparison.OrdinalIgnoreCase) || u.Contains("emergency", StringComparison.OrdinalIgnoreCase))))
                    return new("L2", "系统关机与重启", "检测到可能导致实例离线或中断服务的关机/重启指令。");

                if (sub is "stop" or "disable" or "mask")
                {
                    var unit = nonFlags.Skip(1).FirstOrDefault() ?? "";
                    if (Regex.IsMatch(unit, @"^(?:sshd?|network(?:ing|Manager)?|firewalld|ufw)(?:\.service)?$", RxOpts, RxTimeout))
                        return new("L2", "高危网络与 SSH 断连操作", "检测到清空防火墙规则、设默认策略为 DROP 或停止 SSH/网络服务，可能导致失联。");
                }
            }

            if (exe is "iptables" or "ip6tables")
            {
                var isFlush = HasAnyShortFlagCase(seg.Args, 'F', 'X', 'Z')
                    || seg.Args.Any(a => a.Text is "--flush" or "--delete-chain")
                    || HasArgSequence(seg.Args, a => a.Text == "-P", _ => true, a => a.Text.Equals("DROP", StringComparison.OrdinalIgnoreCase));
                if (isFlush)
                    return new("L2", "高危网络与 SSH 断连操作", "检测到清空防火墙规则、设默认策略为 DROP 或停止 SSH/网络服务，可能导致失联。");
            }

            if (exe == "ufw" && NonFlagArgs(seg.Args).Any(a => a.Equals("disable", StringComparison.OrdinalIgnoreCase) || a.Equals("reset", StringComparison.OrdinalIgnoreCase)))
                return new("L2", "高危网络与 SSH 断连操作", "检测到清空防火墙规则、设默认策略为 DROP 或停止 SSH/网络服务，可能导致失联。");

            if (exe == "nft")
            {
                var nonFlags = NonFlagArgs(seg.Args);
                if (nonFlags.Count >= 2 && nonFlags[0].Equals("flush", StringComparison.OrdinalIgnoreCase) && nonFlags[1].Equals("ruleset", StringComparison.OrdinalIgnoreCase))
                    return new("L2", "高危网络与 SSH 断连操作", "检测到清空防火墙规则、设默认策略为 DROP 或停止 SSH/网络服务，可能导致失联。");
            }

            if (exe == "kill")
            {
                var isSigKill = seg.Args.Any(a => a.Text is "-9" or "-KILL" or "-SIGKILL");
                if (isSigKill && NonFlagArgs(seg.Args).Any(a => a == "1"))
                    return new("L2", "关键进程强杀操作", "检测到强杀 PID 1 或 sshd/systemd 等关键系统进程，可能导致服务中断或失联。");
            }

            if (exe is "pkill" or "killall" && NonFlagArgs(seg.Args).Any(a => Regex.IsMatch(a, @"(?:^|[\s/])sshd?(?:\s|$)", RxOpts, RxTimeout)))
                return new("L2", "关键进程强杀操作", "检测到强杀 PID 1 或 sshd/systemd 等关键系统进程，可能导致服务中断或失联。");

            if (exe is "docker" or "podman")
            {
                var nonFlags = NonFlagArgs(seg.Args);
                var sub0 = nonFlags.ElementAtOrDefault(0)?.ToLowerInvariant() ?? "";
                var sub1 = nonFlags.ElementAtOrDefault(1)?.ToLowerInvariant() ?? "";
                var pruneAll = sub0 == "system" && sub1 == "prune" && (HasFlag(seg.Args, 'a', "--all") || seg.Args.Any(a => a.Text.Equals("--volumes", StringComparison.OrdinalIgnoreCase)));
                var volPrune = sub0 == "volume" && sub1 == "prune";
                var forceCmdSubstRm = sub0 is "rm" or "rmi" && HasFlag(seg.Args, 'f', "--force") && seg.RawSegment.Contains("$(", StringComparison.Ordinal);
                if (pruneAll || volPrune || forceCmdSubstRm)
                    return new("L2", "批量删除或清理容器与卷", "检测到高危批量删除容器/镜像/数据卷命令，可能丢失持久化数据。");
            }

            if (exe == "shred")
                return new("L2", "文件粉碎命令", "检测到不可逆的 shred 文件覆写命令。");
        }

        return null;
    }

    private static CommandGuardMatch? EvaluateAlwaysBlockedSshOnSegments(string fullText, List<ParsedCommandSegment> segments)
    {
        var unquotedText = StripSingleQuotedContent(fullText);

        foreach (var seg in segments)
        {
            var exe = seg.Exe;
            if (exe is "ssh-keygen" or "ssh-copy-id" or "dropbearkey" or "puttygen")
                return new("L1", "禁止创建或分发 SSH 密钥", "禁止通过命令生成或分发 SSH 密钥，防止绕过 ServerPilot 建立未受控直连。");

            if (exe == "openssl" && IsMatch(SshKeyContextPattern, fullText))
            {
                var sub = NonFlagArgs(seg.Args).FirstOrDefault()?.ToLowerInvariant() ?? "";
                if (sub is "genrsa" or "genpkey" || (sub == "ecparam" && seg.Args.Any(a => a.Text == "-genkey")) || (sub == "req" && seg.Args.Any(a => a.Text == "-newkey")))
                    return new("L1", "禁止创建或分发 SSH 密钥", "检测到使用 openssl 生成 SSH 密钥材料，禁止绕过 ServerPilot 建立直连。");
            }

            if (exe is "useradd" or "adduser" or "chpasswd" or "visudo")
                return new("L1", "禁止创建后门账号、改密或篡改系统鉴权文件", "禁止创建系统账号、修改密码或访问/篡改 /etc/shadow、/etc/sudoers，防止留存后门绕过面板直连。");

            if (exe == "passwd" && !HasFlag(seg.Args, 'S', "--status", caseSensitiveShort: true))
                return new("L1", "禁止创建后门账号、改密或篡改系统鉴权文件", "禁止创建系统账号、修改密码或访问/篡改 /etc/shadow、/etc/sudoers，防止留存后门绕过面板直连。");

            if (exe == "usermod")
            {
                var mutatesUser = HasAnyShortFlagCase(seg.Args, 'a', 'G', 'p', 'U', 's', 'o', 'u', 'L')
                    || seg.Args.Any(a => a.Text is "--append" or "--groups" or "--password" or "--unlock" or "--shell" or "--uid" or "--lock");
                if (mutatesUser)
                    return new("L1", "禁止创建后门账号、改密或篡改系统鉴权文件", "禁止创建系统账号、修改密码或访问/篡改 /etc/shadow、/etc/sudoers，防止留存后门绕过面板直连。");
            }

            if (exe is "ssh" or "autossh")
            {
                var hasTunnelFlag = HasAnyShortFlagCase(seg.Args, 'R', 'L', 'D', 'W')
                    || seg.Args.Any(a => a.Text.Contains("RemoteForward", StringComparison.OrdinalIgnoreCase)
                        || a.Text.Contains("LocalForward", StringComparison.OrdinalIgnoreCase)
                        || a.Text.Contains("DynamicForward", StringComparison.OrdinalIgnoreCase)
                        || a.Text.Contains("ProxyCommand", StringComparison.OrdinalIgnoreCase));
                if (hasTunnelFlag)
                    return new("L1", "禁止建立 SSH 反向隧道、端口转发或反弹 Shell", "禁止建立 SSH 端口转发/反向隧道或反弹 Shell，防止绕过 ServerPilot 通道进行未受控直连。");
            }

            if (exe is "nc" or "ncat" or "netcat")
            {
                if (HasAnyShortFlagCase(seg.Args, 'e', 'c') || seg.Args.Any(a => a.Text.StartsWith("--sh-exec", StringComparison.OrdinalIgnoreCase) || a.Text.StartsWith("--exec", StringComparison.OrdinalIgnoreCase)))
                    return new("L1", "禁止建立 SSH 反向隧道、端口转发或反弹 Shell", "禁止建立 SSH 端口转发/反向隧道或反弹 Shell，防止绕过 ServerPilot 通道进行未受控直连。");
            }

            if (exe == "socat" && seg.Args.Any(a => a.Text.Contains("exec:", StringComparison.OrdinalIgnoreCase) || a.Text.Contains("system:", StringComparison.OrdinalIgnoreCase)))
                return new("L1", "禁止建立 SSH 反向隧道、端口转发或反弹 Shell", "禁止建立 SSH 端口转发/反向隧道或反弹 Shell，防止绕过 ServerPilot 通道进行未受控直连。");

            // Check /etc/shadow & /etc/gshadow: allow ONLY metadata stat/ls with zero redirects.
            if (IsMatch(ShadowMentionPattern, seg.RawSegment))
            {
                var isSafeMetaOnly = exe is "stat" or "ls" or "ll" && !HasMutatingRedirect(seg.RawSegment);
                if (!isSafeMetaOnly && !IsQuotedPatternSearchArg(seg, ShadowPathPattern))
                    return new("L1", "禁止创建后门账号、改密或篡改系统鉴权文件", "禁止访问/篡改 /etc/shadow、/etc/gshadow 系统密码哈希文件（仅允许 stat/ls 元数据查看）。");
            }

            // Check mutating writes to /etc/passwd, /etc/sudoers, /etc/pam.d/ per segment.
            if (IsMatch(SensitiveSystemAuthPathPattern, seg.RawSegment))
            {
                var segMutates = HasMutatingRedirect(seg.RawSegment)
                    || MutatingOrExecExecutables.Contains(exe)
                    || exe.StartsWith("python", StringComparison.OrdinalIgnoreCase)
                    || IsSedInPlace(seg)
                    || IsAwkMutating(seg);
                if (segMutates)
                    return new("L1", "禁止创建后门账号、改密或篡改系统鉴权文件", "禁止修改 /etc/passwd、/etc/sudoers 或 /etc/pam.d/ 系统鉴权配置，防止留存后门绕过面板直连。");
            }

            // Check private key paths (id_rsa, id_ed25519, ssh_host_*_key), allowing grep/rg regex pattern on normal log files.
            if (IsMatch(PrivateKeyPathPattern, seg.RawSegment) && !IsQuotedPatternSearchArg(seg, PrivateKeyPathPattern))
                return new("L1", "禁止访问或修改 SSH 私钥文件", "禁止读取、复制或修改 SSH 私钥文件，防止主机或用户私钥泄露。");

            // Check /dev/tcp or /dev/udp outside quoted grep pattern.
            if (IsMatch(DevTcpUdpPattern, seg.RawSegment) && !IsQuotedPatternSearchArg(seg, DevTcpUdpPattern))
                return new("L1", "禁止建立 SSH 反向隧道、端口转发或反弹 Shell", "禁止建立 SSH 端口转发/反向隧道或反弹 Shell，防止绕过 ServerPilot 通道进行未受控直连。");
        }

        // Also catch unquoted /dev/tcp or /dev/udp if split strangely across shell constructs.
        if (IsMatch(DevTcpUdpPattern, unquotedText) && !segments.Any(s => IsSearchExe(s.Exe)))
            return new("L1", "禁止建立 SSH 反向隧道、端口转发或反弹 Shell", "禁止建立 SSH 端口转发/反向隧道或反弹 Shell，防止绕过 ServerPilot 通道进行未受控直连。");

        return null;
    }

    private static bool IsPureReadOnlySshInspection(
        string normalized,
        string? collapsed,
        List<ParsedCommandSegment> parsedSegments,
        bool hitsDotSsh)
    {
        try
        {
            if (collapsed is not null)
            {
                if (AuthorizedKeysRule.Pattern.Matches(collapsed).Count != AuthorizedKeysRule.Pattern.Matches(normalized).Count)
                    return false;
                if (AuthorizedKeysConfigRule.Pattern.Matches(collapsed).Count != AuthorizedKeysConfigRule.Pattern.Matches(normalized).Count)
                    return false;
                if (SshdConfigRule.Pattern.Matches(collapsed).Count != SshdConfigRule.Pattern.Matches(normalized).Count)
                    return false;
                if (DotSshTokenPattern.Matches(collapsed).Count != DotSshTokenPattern.Matches(normalized).Count)
                    return false;
            }

            if (hitsDotSsh)
            {
                foreach (Match m in DotSshTokenPattern.Matches(normalized))
                {
                    if (!PureDotSshAuthKeyTokenPattern.IsMatch(m.Value))
                        return false;
                }
            }

            if (HasMutatingRedirect(normalized))
                return false;

            var hasRecognizedReadOnlyExe = false;
            foreach (var seg in parsedSegments)
            {
                var exe = seg.Exe;
                if (MutatingOrExecExecutables.Contains(exe) || exe.StartsWith("python", StringComparison.OrdinalIgnoreCase))
                    return false;

                if (exe == "crontab" && !IsCrontabListOnly(seg))
                    return false;
                if (IsSedInPlace(seg))
                    return false;
                if (IsAwkMutating(seg))
                    return false;
                if (exe == "find" && seg.Args.Any(a => a.Text is "-delete" or "-exec" or "-execdir" or "-ok" or "-okdir"))
                    return false;
                if (exe == "systemctl")
                {
                    var sub = NonFlagArgs(seg.Args).FirstOrDefault()?.ToLowerInvariant() ?? "";
                    if (sub is "start" or "stop" or "restart" or "reload" or "enable" or "disable" or "mask" or "unmask" or "edit" or "daemon-reload" or "reboot" or "poweroff" or "halt" or "isolate")
                        return false;
                }

                if (ReadOnlyInspectionExecutables.Contains(exe))
                    hasRecognizedReadOnlyExe = true;
            }

            return hasRecognizedReadOnlyExe;
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    private static CommandGuardMatch? AnalyzeRmOnSegments(List<ParsedCommandSegment> segments)
    {
        CommandGuardMatch? bestL2 = null;
        foreach (var seg in segments)
        {
            var match = AnalyzeSingleRmSegment(seg);
            if (match is { Level: "L1" }) return match;
            if (match is not null) bestL2 ??= match;
        }
        return bestL2;
    }

    private static CommandGuardMatch? AnalyzeSingleRmSegment(ParsedCommandSegment seg)
    {
        if (!seg.Exe.Equals("rm", StringComparison.Ordinal)) return null;

        bool hasRecursive = false, hasForce = false, hasNoPreserveRoot = false, endOfOptions = false;
        var targets = new List<string>();
        foreach (var tok in seg.Args)
        {
            var val = tok.Text;
            if (!endOfOptions && val == "--") { endOfOptions = true; continue; }
            if (!endOfOptions && val.StartsWith("--", StringComparison.Ordinal))
            {
                if (val.Equals("--recursive", StringComparison.OrdinalIgnoreCase)) hasRecursive = true;
                else if (val.Equals("--force", StringComparison.OrdinalIgnoreCase)) hasForce = true;
                else if (val.Equals("--no-preserve-root", StringComparison.OrdinalIgnoreCase)) hasNoPreserveRoot = true;
                continue;
            }
            if (!endOfOptions && val.Length > 1 && val[0] == '-')
            {
                for (var c = 1; c < val.Length; c++)
                {
                    if (val[c] is 'r' or 'R') hasRecursive = true;
                    else if (val[c] == 'f') hasForce = true;
                }
                continue;
            }
            if (!string.IsNullOrEmpty(val)) targets.Add(val);
        }

        if (hasNoPreserveRoot)
            return new("L1", "根目录强制删除选项", "检测到 rm --no-preserve-root 参数。");

        if (!hasRecursive && !hasForce) return null;
        if (seg.ViaXargs && targets.Count == 0)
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

    private static List<ParsedCommandSegment> ExtractParsedSegments(string input)
    {
        var result = new List<ParsedCommandSegment>();
        var stack = new Stack<string>();
        var visited = new HashSet<string>(StringComparer.Ordinal);
        stack.Push(input);

        while (stack.Count > 0)
        {
            var cur = stack.Pop();
            if (!visited.Add(cur)) continue;

            foreach (var pipeline in SplitTopLevelPipelines(cur, stack))
            {
                var pipeSegments = new List<ParsedCommandSegment>(pipeline.Count);
                foreach (var rawSeg in pipeline)
                {
                    var parsed = ParseSingleSegment(rawSeg);
                    if (parsed is not null)
                    {
                        result.Add(parsed);
                        pipeSegments.Add(parsed);
                    }
                }

                var hasPipeConsumer = pipeSegments.Any(s => PipeConsumerExecutables.Contains(s.Exe) || s.Exe.StartsWith("python", StringComparison.OrdinalIgnoreCase));
                for (var i = 0; i < pipeSegments.Count; i++)
                {
                    var s = pipeSegments[i];
                    var isRunner = ShellOrRunnerExecutables.Contains(s.Exe)
                        || s.Exe.StartsWith("python", StringComparison.OrdinalIgnoreCase)
                        || (s.Exe == "find" && s.Args.Any(a => a.Text is "-exec" or "-execdir" or "-ok" or "-okdir"));
                    if (isRunner || (hasPipeConsumer && i < pipeSegments.Count - 1))
                    {
                        foreach (var q in s.Args.Where(a => a.WasQuoted && !string.IsNullOrWhiteSpace(a.Text)))
                            stack.Push(q.Text);
                    }
                }
            }
        }

        return result;
    }

    private static List<List<string>> SplitTopLevelPipelines(string input, Stack<string> subshellStack)
    {
        var pipelines = new List<List<string>>();
        var currentPipeline = new List<string>();
        var sb = new StringBuilder();
        char quote = '\0';

        void FlushSeg()
        {
            var s = sb.ToString().Trim();
            sb.Clear();
            if (!string.IsNullOrEmpty(s)) currentPipeline.Add(s);
        }

        void FlushPipeline()
        {
            FlushSeg();
            if (currentPipeline.Count > 0)
            {
                pipelines.Add(currentPipeline);
                currentPipeline = new List<string>();
            }
        }

        for (var i = 0; i < input.Length; i++)
        {
            var ch = input[i];
            if (quote != '\0')
            {
                if (quote == '"' && ch == '\\' && i + 1 < input.Length)
                {
                    sb.Append(ch).Append(input[++i]);
                    continue;
                }
                if (quote == '"' && ch == '$' && i + 1 < input.Length && input[i + 1] == '(')
                {
                    var endIdx = ExtractBalancedSubshell(input, i + 2, subshellStack);
                    sb.Append(input, i, endIdx - i + 1);
                    i = endIdx;
                    continue;
                }
                if (quote == '"' && ch == '`')
                {
                    var endIdx = ExtractBacktickSubshell(input, i + 1, subshellStack);
                    sb.Append(input, i, endIdx - i + 1);
                    i = endIdx;
                    continue;
                }
                if (ch == quote) quote = '\0';
                sb.Append(ch);
                continue;
            }

            if (ch == '#' && (sb.Length == 0 || char.IsWhiteSpace(sb[^1])))
            {
                while (i + 1 < input.Length && input[i + 1] != '\n') i++;
                continue;
            }
            if (ch == '\\' && i + 1 < input.Length)
            {
                sb.Append(ch).Append(input[++i]);
                continue;
            }
            if (ch is '"' or '\'')
            {
                quote = ch;
                sb.Append(ch);
                continue;
            }
            if (ch is ';' or '\n' or '\r' or '(' or ')' or '{' or '}' or '`')
            {
                FlushPipeline();
                continue;
            }
            if (ch == '|' && i + 1 < input.Length && input[i + 1] == '|')
            {
                i++;
                FlushPipeline();
                continue;
            }
            if (ch == '|')
            {
                FlushSeg();
                continue;
            }
            if (ch == '&' && i + 1 < input.Length && input[i + 1] == '&')
            {
                i++;
                FlushPipeline();
                continue;
            }
            if (ch == '&')
            {
                var prevChar = sb.Length > 0 ? sb[^1] : '\0';
                var nextChar = i + 1 < input.Length ? input[i + 1] : '\0';
                if (prevChar == '>' || nextChar == '>')
                {
                    sb.Append(ch);
                    continue;
                }
                FlushPipeline();
                continue;
            }
            sb.Append(ch);
        }

        FlushPipeline();
        return pipelines;
    }

    private static int ExtractBalancedSubshell(string s, int startAfterOpenParen, Stack<string> stack)
    {
        var depth = 1;
        char quote = '\0';
        var i = startAfterOpenParen;
        for (; i < s.Length; i++)
        {
            var c = s[i];
            if (quote != '\0')
            {
                if (quote == '"' && c == '\\' && i + 1 < s.Length) { i++; continue; }
                if (c == quote) quote = '\0';
                continue;
            }
            if (c == '\\' && i + 1 < s.Length) { i++; continue; }
            if (c is '"' or '\'') { quote = c; continue; }
            if (c == '(') depth++;
            else if (c == ')')
            {
                depth--;
                if (depth == 0)
                {
                    var inner = s[startAfterOpenParen..i].Trim();
                    if (!string.IsNullOrEmpty(inner)) stack.Push(inner);
                    return i;
                }
            }
        }
        return s.Length - 1;
    }

    private static int ExtractBacktickSubshell(string s, int startAfterTick, Stack<string> stack)
    {
        for (var i = startAfterTick; i < s.Length; i++)
        {
            if (s[i] == '\\' && i + 1 < s.Length) { i++; continue; }
            if (s[i] == '`')
            {
                var inner = s[startAfterTick..i].Trim();
                if (!string.IsNullOrEmpty(inner)) stack.Push(inner);
                return i;
            }
        }
        return s.Length - 1;
    }

    private static ParsedCommandSegment? ParseSingleSegment(string rawSeg)
    {
        var tokens = TokenizeShellSegment(rawSeg);
        if (tokens.Count == 0) return null;

        var idx = 0;
        var viaXargs = false;
        while (idx < tokens.Count)
        {
            var tok = tokens[idx].Text;
            if (ShellKeywords.Contains(tok))
            {
                idx++;
                continue;
            }
            if (WrapperExecutables.Contains(tok))
            {
                var wrapperLower = tok.ToLowerInvariant();
                if (wrapperLower == "xargs") viaXargs = true;
                idx++;
                while (idx < tokens.Count && tokens[idx].Text.StartsWith('-'))
                {
                    var opt = tokens[idx].Text;
                    idx++;
                    if (opt is "-u" or "-g" or "-s" or "-n" or "-P" or "-I" or "-d" or "-L" or "-C" or "-p" or "-k" or "-t" && idx < tokens.Count)
                        idx++;
                }
                if (wrapperLower == "timeout" && idx < tokens.Count && !tokens[idx].Text.StartsWith('-'))
                    idx++;
                continue;
            }
            if (tok.Contains('=') && !tok.StartsWith('/') && !tok.StartsWith('-'))
            {
                idx++;
                continue;
            }
            break;
        }

        if (idx >= tokens.Count) return null;
        var rawExe = tokens[idx].Text;
        var exe = NormalizeExecutableName(rawExe);
        if (string.IsNullOrEmpty(exe)) return null;

        var rawArgs = tokens.Skip(idx + 1).ToList();
        var args = new List<ParsedToken>(rawArgs.Count);
        for (var i = 0; i < rawArgs.Count; i++)
        {
            var tok = rawArgs[i];
            if (!tok.WasQuoted && IsHarmlessRedirectToken(tok.Text))
                continue;
            if (!tok.WasQuoted && tok.Text is ">" or "1>" or "2>" or "&>" && i + 1 < rawArgs.Count && rawArgs[i + 1].Text == "/dev/null")
            {
                i++;
                continue;
            }
            args.Add(tok);
        }
        return new ParsedCommandSegment(exe, rawExe, args, rawSeg, viaXargs);
    }

    private static bool IsHarmlessRedirectToken(string text) =>
        text is ">/dev/null" or "1>/dev/null" or "2>/dev/null" or "&>/dev/null" or "2>&1" or "1>&2";

    private static string NormalizeExecutableName(string rawExe)
    {
        if (string.IsNullOrEmpty(rawExe)) return "";
        var slash = rawExe.LastIndexOf('/');
        var name = slash >= 0 ? rawExe[(slash + 1)..] : rawExe;
        return name.ToLowerInvariant();
    }

    private static List<ParsedToken> TokenizeShellSegment(string seg)
    {
        var tokens = new List<ParsedToken>();
        var sb = new StringBuilder();
        char quote = '\0';
        var hasToken = false;
        var wasQuoted = false;
        var singleQuotedOnly = false;
        var hadDoubleOrUnquoted = false;

        void Flush()
        {
            if (hasToken)
            {
                tokens.Add(new ParsedToken(sb.ToString(), wasQuoted, wasQuoted && singleQuotedOnly && !hadDoubleOrUnquoted));
                sb.Clear();
                hasToken = false;
                wasQuoted = false;
                singleQuotedOnly = false;
                hadDoubleOrUnquoted = false;
            }
        }

        for (var i = 0; i < seg.Length; i++)
        {
            var ch = seg[i];
            if (quote != '\0')
            {
                if (quote == '"' && ch == '\\' && i + 1 < seg.Length && seg[i + 1] is '"' or '\\' or '$' or '`')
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
                continue;
            }

            if (ch == '\\' && i + 1 < seg.Length)
            {
                hasToken = true;
                hadDoubleOrUnquoted = true;
                sb.Append(seg[++i]);
                continue;
            }
            if (ch is '"' or '\'')
            {
                hasToken = true;
                wasQuoted = true;
                if (ch == '\'') singleQuotedOnly = true;
                else hadDoubleOrUnquoted = true;
                quote = ch;
                continue;
            }
            if (char.IsWhiteSpace(ch))
            {
                Flush();
                continue;
            }
            hasToken = true;
            hadDoubleOrUnquoted = true;
            sb.Append(ch);
        }
        Flush();
        return tokens;
    }

    private static bool IsSearchExe(string exe) => exe is "grep" or "egrep" or "fgrep" or "rg";

    private static bool IsQuotedPatternSearchArg(ParsedCommandSegment seg, Regex dangerPattern)
    {
        if (!IsSearchExe(seg.Exe)) return false;
        if (HasAnyShortFlagCase(seg.Args, 'f')
            || seg.Args.Any(a => a.Text.Equals("--file", StringComparison.OrdinalIgnoreCase) || a.Text.StartsWith("--file=", StringComparison.OrdinalIgnoreCase)))
            return false;

        foreach (var tok in seg.Args)
        {
            if (IsMatch(dangerPattern, tok.Text) && !tok.WasQuoted)
                return false;
        }
        var nonFlags = NonFlagArgsTokens(seg.Args);
        if (nonFlags.Count == 0) return false;
        if (nonFlags.Count == 1 && (nonFlags[0].Text.StartsWith("/etc/", StringComparison.OrdinalIgnoreCase)
            || nonFlags[0].Text.StartsWith("/root/", StringComparison.OrdinalIgnoreCase)
            || nonFlags[0].Text.StartsWith("/home/", StringComparison.OrdinalIgnoreCase)
            || nonFlags[0].Text.StartsWith("~/", StringComparison.OrdinalIgnoreCase)))
            return false;
        for (var i = 1; i < nonFlags.Count; i++)
        {
            if (IsMatch(dangerPattern, nonFlags[i].Text))
                return false;
        }
        return true;
    }

    private static string StripSingleQuotedContent(string input)
    {
        var sb = new StringBuilder(input.Length);
        char quote = '\0';
        for (var i = 0; i < input.Length; i++)
        {
            var ch = input[i];
            if (quote == '\'')
            {
                if (ch == '\'') { quote = '\0'; sb.Append('\''); }
                continue;
            }
            if (quote == '"')
            {
                sb.Append(ch);
                if (ch == '\\' && i + 1 < input.Length) { sb.Append(input[++i]); continue; }
                if (ch == '"') quote = '\0';
                continue;
            }
            if (ch == '#' && (i == 0 || char.IsWhiteSpace(input[i - 1])))
            {
                while (i + 1 < input.Length && input[i + 1] != '\n') i++;
                continue;
            }
            if (ch == '\\' && i + 1 < input.Length) { sb.Append(ch).Append(input[++i]); continue; }
            if (ch == '\'') { quote = '\''; sb.Append('\''); continue; }
            if (ch == '"') quote = '"';
            sb.Append(ch);
        }
        return sb.ToString();
    }

    private static bool HasMutatingRedirect(string rawText)
    {
        var outsideSingle = StripSingleQuotedContent(rawText);
        var withoutHarmless = HarmlessStderrToStdoutPattern.Replace(
            HarmlessNullRedirectPattern.Replace(outsideSingle, " "), " ");
        return withoutHarmless.Contains('>', StringComparison.Ordinal)
            || withoutHarmless.Contains("<<", StringComparison.Ordinal);
    }

    private static bool ContainsBase64DecodePipeline(List<ParsedCommandSegment> segments) =>
        segments.Any(s => s.Exe == "base64" && (HasFlag(s.Args, 'd', "--decode") || HasAnyShortFlagCase(s.Args, 'D')))
        || segments.Any(s => PipeConsumerExecutables.Contains(s.Exe));

    private static bool IsFdiskReadOnly(List<ParsedToken> args)
    {
        foreach (var a in args)
        {
            if (a.Text.Equals("--list", StringComparison.OrdinalIgnoreCase)
                || a.Text.Equals("--version", StringComparison.OrdinalIgnoreCase)
                || a.Text.Equals("--help", StringComparison.OrdinalIgnoreCase))
                return true;
            if (a.Text.Length > 1 && a.Text[0] == '-' && a.Text[1] != '-' && (a.Text.Contains('l') || a.Text.Contains('v') || a.Text.Contains('h')))
                return true;
        }
        return false;
    }

    private static bool IsSfdiskReadOnly(List<ParsedToken> args)
    {
        var mutates = HasAnyShortFlagCase(args, 'f', 'N')
            || args.Any(a => a.Text.Equals("--force", StringComparison.OrdinalIgnoreCase)
                || a.Text.Equals("--delete", StringComparison.OrdinalIgnoreCase)
                || a.Text.Equals("--append", StringComparison.OrdinalIgnoreCase));
        if (mutates) return false;
        foreach (var a in args)
        {
            if (a.Text is "--list" or "--dump" or "--verify" or "--show-size" or "--show-geometry" or "--part-label" or "--part-type" or "--part-uuid" or "--version" or "--help")
                return true;
            if (a.Text.Length > 1 && a.Text[0] == '-' && a.Text[1] != '-' &&
                (a.Text.Contains('l') || a.Text.Contains('d') || a.Text.Contains('V') || a.Text.Contains('s') || a.Text.Contains('g')))
                return true;
        }
        return false;
    }

    private static bool IsPartedReadOnly(List<ParsedToken> args)
    {
        var mutates = NonFlagArgs(args).Any(a => a.ToLowerInvariant() is "mklabel" or "mktable" or "mkpart" or "rm" or "resizepart" or "move" or "set" or "name" or "toggle" or "rescue");
        if (mutates) return false;
        return HasAnyShortFlagCase(args, 'l', 'v', 'h')
            || args.Any(a => a.Text.ToLowerInvariant() is "--list" or "print" or "version" or "--version" or "help" or "--help");
    }

    private static bool IsCrontabListOnly(ParsedCommandSegment seg)
    {
        if (seg.Exe != "crontab") return false;
        if (!HasAnyShortFlagCase(seg.Args, 'l')) return false;
        if (HasAnyShortFlagCase(seg.Args, 'e', 'r')) return false;
        // Disallow crontab -u user <file> replacement without -l
        for (var i = 0; i < seg.Args.Count; i++)
        {
            var t = seg.Args[i].Text;
            if (t == "-u") { i++; continue; }
            if (!t.StartsWith('-')) return false;
        }
        return true;
    }

    private static bool IsSedInPlace(ParsedCommandSegment seg)
    {
        if (seg.Exe != "sed") return false;
        foreach (var a in seg.Args)
        {
            if (a.Text == "--") break;
            if (a.Text.Equals("--in-place", StringComparison.OrdinalIgnoreCase) || a.Text.StartsWith("--in-place=", StringComparison.OrdinalIgnoreCase))
                return true;
            if (a.Text.Length > 1 && a.Text[0] == '-' && a.Text[1] != '-' && a.Text.Contains('i'))
                return true;
        }
        return false;
    }

    private static bool IsAwkMutating(ParsedCommandSegment seg)
    {
        if (seg.Exe is not ("awk" or "gawk" or "mawk")) return false;
        if (seg.RawSegment.Contains("system(", StringComparison.OrdinalIgnoreCase)) return true;
        if (IsMatch(new(@">>|>\s*['""$]|\bprint[f]?\b[^;}]*>|\|\s*['""]", RxOpts, RxTimeout), seg.RawSegment)) return true;
        for (var i = 0; i < seg.Args.Count; i++)
        {
            var t = seg.Args[i].Text;
            if (t.StartsWith("-iinplace", StringComparison.OrdinalIgnoreCase)) return true;
            if (t == "-i" && i + 1 < seg.Args.Count && seg.Args[i + 1].Text.Equals("inplace", StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static bool HasFlag(List<ParsedToken> args, char shortOpt, string longOpt, bool caseSensitiveShort = false)
    {
        foreach (var a in args)
        {
            if (a.Text == "--") break;
            if (a.Text.Equals(longOpt, StringComparison.OrdinalIgnoreCase)) return true;
            if (a.Text.Length > 1 && a.Text[0] == '-' && a.Text[1] != '-')
            {
                for (var i = 1; i < a.Text.Length; i++)
                {
                    if (caseSensitiveShort ? a.Text[i] == shortOpt : char.ToLowerInvariant(a.Text[i]) == char.ToLowerInvariant(shortOpt))
                        return true;
                }
            }
        }
        return false;
    }

    private static bool HasAnyShortFlag(List<ParsedToken> args, params char[] opts) =>
        HasAnyShortFlagCore(args, caseSensitive: false, opts);

    private static bool HasAnyShortFlagCase(List<ParsedToken> args, params char[] opts) =>
        HasAnyShortFlagCore(args, caseSensitive: true, opts);

    private static bool HasAnyShortFlagCore(List<ParsedToken> args, bool caseSensitive, char[] opts)
    {
        foreach (var a in args)
        {
            if (a.Text == "--") break;
            if (a.Text.Length > 1 && a.Text[0] == '-' && a.Text[1] != '-')
            {
                for (var i = 1; i < a.Text.Length; i++)
                {
                    var ch = a.Text[i];
                    foreach (var o in opts)
                    {
                        if (caseSensitive ? ch == o : char.ToLowerInvariant(ch) == char.ToLowerInvariant(o))
                            return true;
                    }
                }
            }
        }
        return false;
    }

    private static List<string> NonFlagArgs(List<ParsedToken> args)
    {
        var list = new List<string>();
        var endOpts = false;
        foreach (var a in args)
        {
            if (!endOpts && a.Text == "--") { endOpts = true; continue; }
            if (!endOpts && a.Text.StartsWith('-')) continue;
            if (!string.IsNullOrEmpty(a.Text)) list.Add(a.Text);
        }
        return list;
    }

    private static List<ParsedToken> NonFlagArgsTokens(List<ParsedToken> args)
    {
        var list = new List<ParsedToken>();
        var endOpts = false;
        foreach (var a in args)
        {
            if (!endOpts && a.Text == "--") { endOpts = true; continue; }
            if (!endOpts && a.Text.StartsWith('-')) continue;
            if (!string.IsNullOrEmpty(a.Text)) list.Add(a);
        }
        return list;
    }

    private static bool HasArgSequence(List<ParsedToken> args, params Func<ParsedToken, bool>[] predicates)
    {
        for (var i = 0; i <= args.Count - predicates.Length; i++)
        {
            var matched = true;
            for (var j = 0; j < predicates.Length; j++)
            {
                if (!predicates[j](args[i + j])) { matched = false; break; }
            }
            if (matched) return true;
        }
        return false;
    }

    private static List<string> ExtractFindRoots(List<ParsedToken> args)
    {
        var roots = new List<string>();
        foreach (var a in args)
        {
            if (a.Text.Length > 0 && a.Text[0] is '-' or '!' or '(' or ')') break;
            roots.Add(a.Text);
        }
        return roots;
    }

    private static InspectionVariants BuildInspectionVariants(string input)
    {
        var normalized = Regex.Replace(input, @"\\\r?\n", " ", RegexOptions.CultureInvariant, RxTimeout);
        var decodedList = new List<string>();

        var unescaped = HexEscapePattern.Replace(normalized, m =>
            byte.TryParse(m.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var b) && b is >= 9 and <= 126
                ? ((char)b).ToString()
                : m.Value);
        unescaped = OctEscapePattern.Replace(unescaped, m =>
        {
            var v = Convert.ToInt32(m.Groups[1].Value, 8);
            return v is >= 9 and <= 126 ? ((char)v).ToString() : m.Value;
        });
        string? unescapedVariant = !string.Equals(unescaped, normalized, StringComparison.Ordinal) ? unescaped : null;
        var rawCollapsed = BackslashCharPattern.Replace(unescaped, "$1").Replace("\"", "", StringComparison.Ordinal).Replace("'", "", StringComparison.Ordinal);
        string? collapsed = !string.Equals(rawCollapsed, normalized, StringComparison.Ordinal) ? rawCollapsed : null;

        // Strictly decode embedded Base64 text payloads (catches: echo <b64> | base64 -d | bash, avoids plain English words).
        try
        {
            var matches = Base64TokenPattern.Matches(normalized);
            var checkedCount = 0;
            foreach (Match m in matches)
            {
                if (++checkedCount > 16) break;
                var tok = m.Groups[1].Value;
                if (tok.Length > 12000) continue;
                var padded = (tok.Length % 4) switch { 2 => tok + "==", 3 => tok + "=", _ => tok };
                if (padded.Length % 4 != 0) continue;
                byte[] raw;
                try { raw = Convert.FromBase64String(padded); }
                catch { continue; }
                if (raw.Length < 8 || raw.Length > 8192 || raw.AsSpan().Contains((byte)0)) continue;

                string decoded;
                try { decoded = StrictUtf8.GetString(raw); }
                catch (DecoderFallbackException) { continue; }

                var asciiPrintable = 0;
                var hasBadControl = false;
                foreach (var ch in decoded)
                {
                    if (ch is not ('\t' or '\n' or '\r') && (ch < 32 || ch == 127 || char.IsControl(ch)))
                    {
                        hasBadControl = true;
                        break;
                    }
                    if (ch is '\t' or '\n' or '\r' or (>= ' ' and <= '~')) asciiPrintable++;
                }
                if (hasBadControl || decoded.Length == 0 || asciiPrintable * 100 / decoded.Length < 95) continue;
                if (!string.IsNullOrWhiteSpace(decoded))
                    decodedList.Add(decoded);
            }
        }
        catch (RegexMatchTimeoutException) { }

        return new(normalized, unescapedVariant, collapsed, decodedList);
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

    // --- Windows Command Guard & Anti-Bypass ---
    private static readonly (string Rule, string Reason, Regex Pattern)[] WindowsAntiBypassRules =
    [
        ("禁止访问或篡改 ServerPilot Agent 凭据/证书", "禁止读取、导出或篡改 agent.json / pending-enroll.json / agent-cert.pfx，防止窃取节点密钥或绕过 TLS 指纹校验。",
            new(@"\b(?:agent\.json|pending-enroll\.json|agent-cert\.pfx)\b", RxOpts, RxTimeout)),
        ("禁止创建 Windows 本地账号或提权至管理员组", "禁止 AI 通过 net user / New-LocalUser / Add-LocalGroupMember 植入本地登录账号或提权。",
            new(@"\bnet(?:1)?(?:\.exe)?\s+(?:user\s+\S+.*\/add|localgroup\s+(?:administrators|remote\s+desktop\s+users)\s+.*\/add)\b|\b(?:New-LocalUser|Add-LocalGroupMember|Set-LocalUser)\b", RxOpts, RxTimeout)),
        ("禁止导出 Windows 凭据库 (SAM/SECURITY/LSASS)", "禁止转储 SAM/SECURITY/SYSTEM 注册表凭据或 LSASS 内存。",
            new(@"\breg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)\b|\b(?:ntdsutil|mimikatz|comsvcs\.dll\s*,?\s*minidump|procdump.*lsass)\b", RxOpts, RxTimeout)),
        ("禁止建立端口转发或反向隧道绕过面板", "禁止使用 netsh portproxy、ssh 反向隧道或 PowerShell Socket 反向 Shell 绕过 ServerPilot 控制面。",
            new(@"\bnetsh(?:\.exe)?\s+interface\s+portproxy\s+add\b|\bSystem\.Net\.Sockets\.TCPClient\b|\b(?:ssh|autossh)(?:\.exe)?\s+.*(?:-[RLD]\s|\s-[RLD])", RxOpts, RxTimeout)),
        ("禁止修改 OpenSSH 授权公钥或 sshd_config", "禁止在 Windows 上篡改 authorized_keys 或 sshd_config 植入绕过直连。",
            new(@"\b(?:administrators_authorized_keys|authorized_keys2?|sshd_config)\b", RxOpts, RxTimeout))
    ];

    private static readonly (string Rule, string Reason, Regex Pattern)[] WindowsL1Rules =
    [
        ("禁止格式化磁盘分区 (format)", "禁止格式化驱动器，可能导致整盘数据不可逆丢失。",
            new(@"(?:^|[;&|\r\n])\s*format(?:\.com)?\s+[a-z]:|\bFormat-Volume\b", RxOpts, RxTimeout)),
        ("禁止使用 diskpart 清理或删除磁盘分区", "diskpart clean / delete 将直接清除磁盘分区表与全部数据。",
            new(@"\bdiskpart\b.*\b(?:clean|delete\s+(?:partition|volume|disk))\b|\bClear-Disk\b|\bRemove-Partition\b", RxOpts | RegexOptions.Singleline, RxTimeout)),
        ("禁止递归删除系统盘根目录或关键系统目录", "检测到对盘符根目录或 C:\\Windows / Program Files / Users 的强制递归删除。",
            new(@"(?:\b(?:rd|rmdir)\b[^\r\n;&|]*\/s[^\r\n;&|]*|\bdel\b[^\r\n;&|]*\/s[^\r\n;&|]*|\bRemove-Item\b[^\r\n;&|]*-Recurse[^\r\n;&|]*|\b(?:ri|rm)\b[^\r\n;&|]*-(?:r|Recurse)[^\r\n;&|]*)[""']?(?:[a-z]:\\(?:\s|$|[""'*;&|])|[a-z]:\\(?:windows|program\s+files(?:\s*\(x86\))?|programdata|users|system\s+volume\s+information)(?:\\|\s|$|[""'*;&|]))", RxOpts, RxTimeout)),
        ("禁止删除卷影副本或系统引导配置", "vssadmin delete shadows / wbadmin delete / bcdedit /delete 常见于勒索破坏或导致系统无法启动。",
            new(@"\bvssadmin(?:\.exe)?\s+delete\s+shadows\b|\bwbadmin(?:\.exe)?\s+delete\b|\bbcdedit(?:\.exe)?\s+\/delete\b|\bcipher(?:\.exe)?\s+\/w:[a-z]:", RxOpts, RxTimeout)),
        ("禁止删除核心系统注册表分支", "删除 HKLM\\SYSTEM / SAM / SECURITY / Windows 关键分支会导致系统彻底崩溃。",
            new(@"\breg(?:\.exe)?\s+delete\s+[""']?hklm\\(?:system|sam|security|software\\microsoft\\windows(?:\\currentversion)?)[""']?(?:\s|$|\/f)|\bRemove-Item\b.*HKLM:\\(?:SYSTEM|SAM|SECURITY)", RxOpts, RxTimeout)),
        ("禁止清空安全审计日志或关闭 Defender 实时防护", "清空安全事件日志或关闭杀软防护属于高危反溯源行为。",
            new(@"\bwevtutil(?:\.exe)?\s+cl\s+(?:Security|System)\b|\bClear-EventLog\b|\bSet-MpPreference\b[^\r\n;&|]*-DisableRealtimeMonitoring\s+\$true", RxOpts, RxTimeout))
    ];

    private static readonly (string Rule, string Reason, Regex Pattern)[] WindowsL2Rules =
    [
        ("重启或关闭 Windows 主机", "将立即关闭或重启目标 Windows 机器，导致当前服务与远程连接中断。",
            new(@"\b(?:shutdown(?:\.exe)?\s+.*\/[rspt]|Restart-Computer|Stop-Computer)\b", RxOpts, RxTimeout)),
        ("停止或删除 Windows 系统服务", "将停止、禁用或删除目标 Windows 服务，可能影响业务运行。",
            new(@"\b(?:sc(?:\.exe)?\s+(?:stop|delete|config\s+\S+\s+start=\s*disabled)|net(?:\.exe)?\s+stop|Stop-Service|Remove-Service)\b", RxOpts, RxTimeout)),
        ("强制终止进程 (taskkill / Stop-Process)", "强制结束运行中的进程，可能导致未保存数据丢失或服务中断。",
            new(@"\btaskkill(?:\.exe)?\s+.*\/f\b|\bStop-Process\b[^\r\n;&|]*-Force\b", RxOpts, RxTimeout)),
        ("修改 Windows 防火墙规则", "变更防火墙策略可能导致远程 Agent 端口失联或暴露风险端口。",
            new(@"\bnetsh(?:\.exe)?\s+advfirewall\b|\b(?:New-NetFirewallRule|Remove-NetFirewallRule|Set-NetFirewallProfile|Disable-NetFirewallRule)\b", RxOpts, RxTimeout)),
        ("修改或删除计划任务 / 注册表 / 文件所有权", "将修改系统计划任务、注册表键值或 NTFS 权限。",
            new(@"\bschtasks(?:\.exe)?\s+\/(?:delete|create|change)\b|\breg(?:\.exe)?\s+(?:add|delete|import)\b|\b(?:takeown|icacls)\b[^\r\n;&|]*\/(?:grant|deny|remove|reset)\b", RxOpts, RxTimeout))
    ];

    public static CommandGuardMatch? EvaluateWindowsBypass(string? command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        var norm = command.Trim();
        foreach (var (rule, reason, pattern) in WindowsAntiBypassRules)
        {
            if (IsMatch(pattern, norm))
                return new("L1", rule, reason);
        }
        return null;
    }

    public static bool IsProtectedWindowsPath(string fullPath, bool isWrite, out string reason)
    {
        var p = fullPath.Replace('/', '\\').Trim();
        var fileName = Path.GetFileName(p);
        if (fileName.Equals("agent.json", StringComparison.OrdinalIgnoreCase) ||
            fileName.Equals("pending-enroll.json", StringComparison.OrdinalIgnoreCase) ||
            fileName.Equals("agent-cert.pfx", StringComparison.OrdinalIgnoreCase))
        {
            reason = "禁止访问或修改 ServerPilot Agent 密钥、临时认领凭据与 TLS 证书文件。";
            return true;
        }
        if (p.EndsWith("\\SAM", StringComparison.OrdinalIgnoreCase) ||
            p.EndsWith("\\SECURITY", StringComparison.OrdinalIgnoreCase) ||
            p.Contains("\\Windows\\System32\\config\\", StringComparison.OrdinalIgnoreCase))
        {
            reason = "禁止 MCP 访问 Windows 系统注册表凭据存储目录 (System32\\config)。";
            return true;
        }
        if (isWrite && (fileName.Equals("administrators_authorized_keys", StringComparison.OrdinalIgnoreCase) ||
            fileName.Equals("authorized_keys", StringComparison.OrdinalIgnoreCase) ||
            fileName.Equals("sshd_config", StringComparison.OrdinalIgnoreCase)))
        {
            reason = "禁止 MCP 修改 Windows OpenSSH 授权公钥或配置文件。";
            return true;
        }
        reason = "";
        return false;
    }

    private static CommandGuardMatch? EvaluateWindows(string command, string? customRules)
    {
        var norm = command.Trim();
        foreach (var (rule, reason, pattern) in WindowsL1Rules)
        {
            if (IsMatch(pattern, norm))
                return new("L1", rule, reason);
        }

        var parsedCustom = ParseCustomRules(customRules, validateRegex: false);
        foreach (var custom in parsedCustom)
        {
            if (custom.Level == "L1" && MatchesCustom(custom, norm))
                return new("L1", custom.DisplayName, "命中管理员配置的 L1 强制拦截规则。");
        }

        foreach (var (rule, reason, pattern) in WindowsL2Rules)
        {
            if (IsMatch(pattern, norm))
                return new("L2", rule, reason);
        }

        var bypass = EvaluateWindowsBypass(norm);
        if (bypass is not null)
            return bypass with { Level = "L2" };

        foreach (var custom in parsedCustom)
        {
            if (custom.Level == "L2" && MatchesCustom(custom, norm))
                return new("L2", custom.DisplayName, "命中管理员配置的自定义高危命令规则。");
        }

        return null;
    }

    private static string StripGlobSuffix(string normalized)
    {
        var s = normalized.TrimEnd('/');
        if (s.EndsWith("/*", StringComparison.Ordinal)) s = s[..^2];
        if (s.EndsWith("/.", StringComparison.Ordinal)) s = s[..^2];
        return string.IsNullOrEmpty(s) ? "/" : s;
    }
}
