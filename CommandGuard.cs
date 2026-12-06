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

    private static readonly (string Rule, string Reason, Regex Pattern)[] AlwaysBlockedSshBypassPatterns =
    [
        ("禁止创建或分发 SSH 密钥", "禁止通过命令生成或分发 SSH 密钥，防止绕过 ServerPilot 建立未受控直连。",
            new(@"(?:^|[;&|\s\(\)'""`])(?:command\s+|sudo\s+|env\s+)?(?:\\|/(?:usr/)?s?bin/)?(?:ssh-keygen|ssh-copy-id|dropbearkey|puttygen)\b", RxOpts, RxTimeout)),

        ("禁止注入 SSH 公钥或操作私钥材料", "检测到 SSH 公钥或私钥内容，禁止在命令中注入公钥或导出/写入私钥。",
            new(@"\b(?:ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+[A-Za-z0-9+/]{24,}|-----\s*BEGIN\s+(?:(?:OPENSSH|RSA|EC|DSA|ENCRYPTED)\s+)?PRIVATE\s+KEY\s*-----", RxOpts, RxTimeout)),

        ("禁止访问或修改 SSH 私钥文件", "禁止读取、复制或修改 SSH 私钥文件，防止主机或用户私钥泄露。",
            new(@"/etc/ssh/ssh_host_[a-z0-9_]+_key(?!\.pub\b)\b|(?:^|[\s'""=/])id_(?:rsa|ed25519|ecdsa|dsa)(?!\.pub\b)(?:\s|$|[;&|'""/)])", RxOpts, RxTimeout)),

        ("禁止篡改 SSH 公钥路径配置", "禁止配置 AuthorizedKeysFile / AuthorizedKeysCommand，防止劫持 SSH 认证绕过面板。",
            new(@"\b(?:AuthorizedKeysFile|AuthorizedKeysCommand|AuthorizedKeysCommandUser)\b", RxOpts, RxTimeout)),

        ("禁止创建后门账号、改密或篡改系统鉴权文件", "禁止创建系统账号、修改密码或访问/篡改 /etc/shadow、/etc/sudoers，防止留存后门绕过面板直连。",
            new(@"(?:^|[;&|\s\(\)'""`])(?:command\s+|sudo\s+|env\s+)?(?:\\|/(?:usr/)?s?bin/)?(?:useradd|adduser|chpasswd|visudo)\b|(?:^|[;&|\s\(\)'""`])(?:command\s+|sudo\s+|env\s+)?(?:\\|/(?:usr/)?s?bin/)?passwd\b(?![^;&|\n]*(?:\s-S\b|\s--status\b))|(?:^|[;&|\s\(\)'""`])(?:command\s+|sudo\s+|env\s+)?(?:\\|/(?:usr/)?s?bin/)?usermod\b[^;&|\n]*(?:\s-[a-zA-Z]*[aGpUs]\b|\s--(?:append|groups|password|unlock|shell)\b)|/etc/(?:shadow|gshadow)\b|(?:>|>>|\b(?:tee|sed\s+-i|cp|mv|install|python[0-9.]*|perl|ruby|node)\b)[^;&|\n]*(?:/etc/(?:passwd|sudoers(?:\.d)?)|/etc/pam\.d/)", RxOpts, RxTimeout)),

        ("禁止建立 SSH 反向隧道、端口转发或反弹 Shell", "禁止建立 SSH 端口转发/反向隧道或反弹 Shell，防止绕过 ServerPilot 通道进行未受控直连。",
            new(@"(?:^|[;&|\s\(\)'""`])(?:command\s+|sudo\s+|env\s+)?(?:\\|/(?:usr/)?s?bin/)?(?:auto)?ssh\b[^;&|\n]*(?:\s-[a-zA-Z]*[RLDW]\b|\s-o\s*[""']?(?:RemoteForward|LocalForward|DynamicForward|ProxyCommand)\b)|/dev/(?:tcp|udp)/|\b(?:nc|ncat|netcat)\b[^;&|\n]*(?:\s-[a-zA-Z]*[ec]\b|\s--(?:sh-exec|exec)\b)|\bsocat\b[^;&|\n]*(?:exec:|system:)", RxOpts, RxTimeout)),
    ];

    private static readonly (string Rule, string Reason, Regex Pattern) AuthorizedKeysRule = (
        "禁止篡改 SSH 授权公钥 (authorized_keys)",
        "禁止写入或修改 authorized_keys / authorized_principals，防止植入公钥绕过面板直连（纯只读巡检除外）。",
        new(@"\bauthorized_keys2?\b|\bauthorized_principals\b", RxOpts, RxTimeout));

    private static readonly (string Rule, string Reason, Regex Pattern) DotSshDirRule = (
        "禁止访问或修改 .ssh 目录及 SSH 私钥文件",
        "禁止读取、浏览或修改 .ssh 目录与非 authorized_keys 敏感文件，防止凭据泄露或绕过直连。",
        new(@"(?:^|[\s'""=:,/(])(?:~[a-z0-9._-]*|\$HOME|\$\{HOME\}|\.|/(?:root|home/[^/\s'""]+|var/[^/\s'""]+))?/\.ssh(?:/|\b|$)|(?:^|[\s'""=:/])\.ssh(?:/|\s|$|[;&|'""])", RxOpts, RxTimeout));

    private static readonly Regex DotSshTokenPattern = new(@"\.ssh(?:/[^\s'""`;|&<>()]*)?", RxOpts, RxTimeout);
    private static readonly Regex PureDotSshAuthKeyTokenPattern = new(@"^\.ssh/(?:authorized_keys2?|authorized_principals)$", RxOpts, RxTimeout);
    private static readonly Regex HarmlessNullRedirectPattern = new(@"(?<![0-9&])(?:1|2|&)?\s*>\s*/dev/null(?=\s|$|[;&|\)])", RxOpts, RxTimeout);
    private static readonly Regex HarmlessStderrToStdoutPattern = new(@"\b2\s*>&\s*1(?=\s|$|[;&|\)])", RxOpts, RxTimeout);
    private static readonly Regex MutatingOrExecCommandPattern = new(
        @"(?:^|[;&|\n\(\)`]|\b(?:then|do|else|elif|sudo|command|env)\s+)\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*(?:\\|/(?:usr/)?s?bin/)?(?:tee|cp|mv|rm|unlink|shred|truncate|dd|install|ln|touch|mkdir|rmdir|chmod|chown|chgrp|chattr|setfacl|patch|ed|vi|vim|nano|sponge|rsync|scp|curl|wget|tar|zip|unzip|gzip|gunzip|sudoedit|crontab|python[0-9.]*|perl|ruby|node|nodejs|php|lua|tclsh|bash|sh|dash|zsh|ash|ksh|csh|eval|exec|source|xargs|base64)\b",
        RxOpts, RxTimeout);
    private static readonly Regex MutatingFlagPattern = new(
        @"(?:^|[;&|\s\(\)`])(?:sudo\s+)?(?:sed\b[^;&|\n]*\s-(?:[a-zA-Z]*i|--in-place)\b|awk\b[^;&|\n]*(?:-i\s+inplace|\bsystem\s*\()|find\b[^;&|\n]*(?:-delete\b|-exec\b|-ok\b)|systemctl\b[^;&|\n]*\s(?:start|stop|restart|reload|enable|disable|mask|edit)\b)",
        RxOpts, RxTimeout);
    private static readonly Regex ReadOnlyInspectionCommandPattern = new(
        @"(?:^|[;&|\n\(\)`]|\b(?:then|do|else|elif|sudo|command)\s+)\s*(?:\[(?=\s)|test\b|(?:\\|/(?:usr/)?s?bin/)?(?:stat|sha256sum|sha512sum|sha1sum|md5sum|cksum|b2sum|ls|ll|wc|cat|head|tail|grep|egrep|fgrep|rg|awk|sed|cut|sort|uniq|nl|file|readlink|realpath|lsattr|getfacl)\b)",
        RxOpts, RxTimeout);

    private static readonly Regex OpenSslKeyGenPattern = new(
        @"\bopenssl\s+(?:genrsa|genpkey|ecparam\b[^;&|\n]*-genkey|req\b[^;&|\n]*-newkey)", RxOpts, RxTimeout);
    private static readonly Regex SshKeyContextPattern = new(
        @"\.ssh|authorized_keys|id_rsa|id_ed25519|id_ecdsa|ssh_host_", RxOpts, RxTimeout);
    private static readonly Regex PureReadSshdConfigPattern = new(
        @"^(?:sudo\s+)?(?:cat|head|tail|grep|egrep|rg|stat|ls|wc)\s+(?:-[a-zA-Z0-9]+\s+)*(?:(?:[""'][^""'|;&><\n]+[""']|[^\s|;&><\n]+)\s+)?[""']?/etc/ssh/sshd_config(?:\.d/[a-zA-Z0-9._-]+)?[""']?\s*$",
        RxOpts, RxTimeout);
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

    public static CommandGuardMatch? EvaluateSshBypass(string? command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        var v = BuildInspectionVariants(command);

        foreach (var variant in v.AllVariants())
        {
            foreach (var (rule, reason, pattern) in AlwaysBlockedSshBypassPatterns)
            {
                if (IsMatch(pattern, variant))
                    return new("L1", rule, reason);
            }
            if (IsMatch(OpenSslKeyGenPattern, variant) && IsMatch(SshKeyContextPattern, variant))
                return new("L1", "禁止创建或分发 SSH 密钥", "检测到使用 openssl 生成 SSH 密钥材料，禁止绕过 ServerPilot 建立直连。");
            if (variant.Contains("sshd_config", StringComparison.OrdinalIgnoreCase) && !IsMatch(PureReadSshdConfigPattern, variant.Trim()))
                return new("L1", "禁止修改 SSH 服务配置 (sshd_config)", "禁止通过命令修改 /etc/ssh/sshd_config 或 sshd_config.d，防止开启后门或绕过面板认证。");
        }

        // Base64-encoded payloads mentioning authorized_keys or .ssh are never exempted.
        foreach (var decoded in v.DecodedBase64)
        {
            if (IsMatch(AuthorizedKeysRule.Pattern, decoded))
                return new("L1", AuthorizedKeysRule.Rule, AuthorizedKeysRule.Reason);
            if (IsMatch(DotSshDirRule.Pattern, decoded))
                return new("L1", DotSshDirRule.Rule, DotSshDirRule.Reason);
        }

        var hitsAuthKeys = IsMatch(AuthorizedKeysRule.Pattern, v.Normalized)
            || (v.Collapsed is not null && IsMatch(AuthorizedKeysRule.Pattern, v.Collapsed));
        var hitsDotSsh = IsMatch(DotSshDirRule.Pattern, v.Normalized)
            || (v.Collapsed is not null && IsMatch(DotSshDirRule.Pattern, v.Collapsed));

        if (hitsAuthKeys || hitsDotSsh)
        {
            if (IsPureReadOnlyAuthorizedKeysInspection(v.Normalized, v.Collapsed))
                return null;

            return hitsAuthKeys
                ? new("L1", AuthorizedKeysRule.Rule, AuthorizedKeysRule.Reason)
                : new("L1", DotSshDirRule.Rule, DotSshDirRule.Reason);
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

    private static bool IsPureReadOnlyAuthorizedKeysInspection(string normalized, string? collapsed)
    {
        try
        {
            // Any obfuscation that exposes extra authorized_keys or .ssh matches after collapsing quotes/escapes is blocked.
            if (collapsed is not null)
            {
                if (AuthorizedKeysRule.Pattern.Matches(collapsed).Count != AuthorizedKeysRule.Pattern.Matches(normalized).Count)
                    return false;
                if (DotSshTokenPattern.Matches(collapsed).Count != DotSshTokenPattern.Matches(normalized).Count)
                    return false;
            }

            // Every .ssh reference must specifically point to authorized_keys / authorized_keys2 / authorized_principals.
            foreach (Match m in DotSshTokenPattern.Matches(normalized))
            {
                if (!PureDotSshAuthKeyTokenPattern.IsMatch(m.Value))
                    return false;
            }

            // Reject any output redirection, append, or heredoc except harmless >/dev/null and 2>&1.
            var withoutHarmlessRedirects = HarmlessStderrToStdoutPattern.Replace(
                HarmlessNullRedirectPattern.Replace(normalized, " "), " ");
            if (withoutHarmlessRedirects.Contains('>', StringComparison.Ordinal)
                || withoutHarmlessRedirects.Contains("<<", StringComparison.Ordinal))
                return false;

            // Reject any mutating, archive-write, network transfer, shell/interpreter indirection, or base64 command.
            if (MutatingOrExecCommandPattern.IsMatch(normalized))
                return false;
            if (MutatingFlagPattern.IsMatch(normalized))
                return false;

            // Must contain at least one recognized read-only inspection tool.
            return ReadOnlyInspectionCommandPattern.IsMatch(normalized);
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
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

    private sealed record InspectionVariants(string Normalized, string? Collapsed, List<string> DecodedBase64)
    {
        public IEnumerable<string> AllVariants()
        {
            yield return Normalized;
            if (Collapsed is not null) yield return Collapsed;
            foreach (var b in DecodedBase64) yield return b;
        }
    }

    private static InspectionVariants BuildInspectionVariants(string input)
    {
        var normalized = Regex.Replace(input, @"\\\r?\n", " ", RegexOptions.CultureInvariant, RxTimeout);
        var decodedList = new List<string>();

        // Decode hex/octal escapes and collapse quote-splitting / backslash obfuscation (e.g. ssh-key""gen, authori\zed_keys)
        var unescaped = HexEscapePattern.Replace(normalized, m =>
            byte.TryParse(m.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var b) && b is >= 9 and <= 126
                ? ((char)b).ToString()
                : m.Value);
        unescaped = OctEscapePattern.Replace(unescaped, m =>
        {
            var v = Convert.ToInt32(m.Groups[1].Value, 8);
            return v is >= 9 and <= 126 ? ((char)v).ToString() : m.Value;
        });
        var rawCollapsed = BackslashCharPattern.Replace(unescaped, "$1").Replace("\"", "", StringComparison.Ordinal).Replace("'", "", StringComparison.Ordinal);
        string? collapsed = !string.Equals(rawCollapsed, normalized, StringComparison.Ordinal) ? rawCollapsed : null;

        // Decode embedded Base64 text payloads (catches: echo <b64> | base64 -d | bash)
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
                if (raw.Length < 8 || raw.Length > 8192) continue;
                var printable = 0;
                var hasNul = false;
                for (var i = 0; i < raw.Length; i++)
                {
                    var b = raw[i];
                    if (b == 0) { hasNul = true; break; }
                    if (b is 9 or 10 or 13 or (>= 32 and <= 126) or >= 128) printable++;
                }
                if (hasNul || printable * 100 / raw.Length < 85) continue;
                var decoded = Encoding.UTF8.GetString(raw);
                if (!string.IsNullOrWhiteSpace(decoded))
                    decodedList.Add(decoded);
            }
        }
        catch (RegexMatchTimeoutException) { }

        return new(normalized, collapsed, decodedList);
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

        var sshBypass = EvaluateSshBypass(normalized);
        if (sshBypass is not null)
            return sshBypass with { Level = "L2" };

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
